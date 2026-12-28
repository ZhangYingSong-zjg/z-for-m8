// SPDX-License-Identifier: GPL-3.0-or-later
// 自研：MSA SDK 小米通道 OAID 兜底（只在目标 App 进程内生效，不改系统分区/系统 provider）
//
// 背景：作业帮等接入 MSA SDK（com.bun.miitmdid）的 App，在小米机型模板下会走
// `com.bun.miitmdid.provider.xiaomi.IdentifierManager` 这条小米通道，它依赖 MIUI 私有类
// `com.android.id.impl.IdProviderImpl`（LineageOS 没有）→ ClassNotFoundException →
// isSupported()==false → OAID 拿不到（空值/全 0 固定值）。
//
// 做法：pre_app_specialize 里只记下配置值；等 post_app_specialize（进程已完成
// specialization，ART 才允许新线程 AttachCurrentThread —— 之前在 zygote 状态下
// Attach 会被 ART 拒绝并打 "Attempt to attach a thread in the zygote"）再起一个短命
// 轮询线程，等主线程的 ContextClassLoader 换成 App 自己的 PathClassLoader 后，用这个
// loader 载入 IdentifierManager，再用 JNI RegisterNatives 把 isSupported / getOAID /
// getVAID / getAAID / getUDID 这几个 native 方法替换成返回配置值的实现。所有改动只存在
// 于当前 App 进程的内存里，其他 App 不受影响。

use std::ffi::{c_char, c_void, CString};
use std::ptr;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use jni::EnvUnowned;
use jni::sys as jni_sys;

#[cfg(target_os = "android")]
#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_print(prio: i32, tag: *const c_char, fmt: *const c_char, ...) -> i32;
}

/// 模块的 file_logger 在 app 运行期不会 flush 缓冲，这里直接写 logcat 方便上机核对。
fn alog(msg: &str) {
    #[cfg(target_os = "android")]
    if let Ok(c) = CString::new(msg) {
        unsafe {
            __android_log_print(4, c"ZFMOAID".as_ptr(), c"%s".as_ptr(), c.as_ptr());
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = msg;
}

struct OaidSet {
    oaid: String,
    vaid: String,
    aaid: String,
    udid: String,
}

static OAID_VALUES: RwLock<Option<OaidSet>> = RwLock::new(None);
/// pre_app_specialize 里标记「本进程配置了 oaid」，等 post_app_specialize 再真正起线程。
static OAID_PENDING: AtomicBool = AtomicBool::new(false);
static OAID_STARTED: AtomicBool = AtomicBool::new(false);

const TARGET_CLASS: &str = "com.bun.miitmdid.provider.xiaomi.IdentifierManager";

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn splitmix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// 从 OAID 确定性派生一个 UUID 形态的值（同一轮内 VAID/AAID/UDID 稳定、彼此不同）。
fn derive_uuid(oaid: &str, tag: &str) -> String {
    let a = splitmix64(fnv1a64(format!("{oaid}|{tag}|lo").as_bytes()));
    let b = splitmix64(fnv1a64(format!("{oaid}|{tag}|hi").as_bytes()));
    let chars: Vec<char> = format!("{a:016x}{b:016x}").chars().collect();
    let mut fixed = chars.clone();
    // 版本位 = 4（随机 UUID），variant 位取 8/9/a/b
    fixed[12] = '4';
    let v = chars[16] as u8 as usize;
    fixed[16] = ['8', '9', 'a', 'b'][v & 3];
    let s: String = fixed.into_iter().collect();
    format!("{}-{}-{}-{}-{}", &s[0..8], &s[8..12], &s[12..16], &s[16..20], &s[20..32])
}

unsafe fn clear_exception(env: *mut jni_sys::JNIEnv) -> bool {
    unsafe {
        let iface = &**env;
        let api = &iface.v1_2;
        let pending = (api.ExceptionCheck)(env);
        if pending {
            (api.ExceptionClear)(env);
        }
        pending
    }
}

unsafe fn new_jstring(env: *mut jni_sys::JNIEnv, value: &str) -> jni_sys::jstring {
    if env.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        let iface = &**env;
        let api = &iface.v1_2;
        let utf16: Vec<u16> = value.encode_utf16().collect();
        (api.NewString)(env, utf16.as_ptr(), utf16.len() as jni_sys::jsize)
    }
}

/// 本次轮询里新建的局部引用统一记录，结束时一次性删除
/// （AttachCurrentThread 挂上来的原生线程没有 Java 栈帧，局部引用不主动删会一直累积）。
struct LocalRefs {
    env: *mut jni_sys::JNIEnv,
    refs: Vec<jni_sys::jobject>,
}

impl LocalRefs {
    fn keep(&mut self, r: jni_sys::jobject) -> jni_sys::jobject {
        self.refs.push(r);
        r
    }
}

impl Drop for LocalRefs {
    fn drop(&mut self) {
        unsafe {
            let iface = &**self.env;
            let api = &iface.v1_2;
            for r in self.refs.drain(..) {
                if !r.is_null() {
                    (api.DeleteLocalRef)(self.env, r);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 替换后的 native 方法（RegisterNatives 目标）
// ---------------------------------------------------------------------------

unsafe extern "system" fn spoof_is_supported(
    _env: *mut jni_sys::JNIEnv,
    _class: jni_sys::jclass,
) -> jni_sys::jboolean {
    alog("IdentifierManager.isSupported() -> true");
    true
}

unsafe extern "system" fn spoof_get_oaid(
    env: *mut jni_sys::JNIEnv,
    _class: jni_sys::jclass,
    _ctx: jni_sys::jobject,
) -> jni_sys::jstring {
    let value = oaid_value(|v| &v.oaid).unwrap_or_default();
    alog(&format!("IdentifierManager.getOAID() -> {value}"));
    unsafe { new_jstring(env, &value) }
}

unsafe extern "system" fn spoof_get_vaid(
    env: *mut jni_sys::JNIEnv,
    _class: jni_sys::jclass,
    _ctx: jni_sys::jobject,
) -> jni_sys::jstring {
    let value = oaid_value(|v| &v.vaid).unwrap_or_default();
    alog(&format!("IdentifierManager.getVAID() -> {value}"));
    unsafe { new_jstring(env, &value) }
}

unsafe extern "system" fn spoof_get_aaid(
    env: *mut jni_sys::JNIEnv,
    _class: jni_sys::jclass,
    _ctx: jni_sys::jobject,
) -> jni_sys::jstring {
    let value = oaid_value(|v| &v.aaid).unwrap_or_default();
    alog(&format!("IdentifierManager.getAAID() -> {value}"));
    unsafe { new_jstring(env, &value) }
}

unsafe extern "system" fn spoof_get_udid(
    env: *mut jni_sys::JNIEnv,
    _class: jni_sys::jclass,
    _ctx: jni_sys::jobject,
) -> jni_sys::jstring {
    let value = oaid_value(|v| &v.udid).unwrap_or_default();
    alog(&format!("IdentifierManager.getUDID() -> {value}"));
    unsafe { new_jstring(env, &value) }
}

fn oaid_value(pick: fn(&OaidSet) -> &String) -> Option<String> {
    let guard = OAID_VALUES.read().ok()?;
    guard.as_ref().map(|v| pick(v).clone())
}

// ---------------------------------------------------------------------------
// 轮询：等 App 主线程拿到自己的类加载器 → 载入目标类 → RegisterNatives
// ---------------------------------------------------------------------------

enum Outcome {
    Installed,
    Wait(String),
    ClassMissing,
    Failed(String),
}

/// 轮询一次。成功挂钩返回 `Outcome::Installed`。
unsafe fn try_hook(env: *mut jni_sys::JNIEnv, baseline: &mut Option<jni_sys::jobject>, saw_null: &mut bool) -> Outcome {
    unsafe {
        let iface = &**env;
        let api = &iface.v1_2;
        let mut refs = LocalRefs { env, refs: Vec::with_capacity(16) };

        // Looper.getMainLooper().getThread()
        let looper_cls = refs.keep((api.FindClass)(env, c"android/os/Looper".as_ptr()));
        if looper_cls.is_null() || clear_exception(env) {
            return Outcome::Failed("FindClass Looper".into());
        }
        let get_main = (api.GetStaticMethodID)(
            env,
            looper_cls,
            c"getMainLooper".as_ptr(),
            c"()Landroid/os/Looper;".as_ptr(),
        );
        if get_main.is_null() || clear_exception(env) {
            return Outcome::Failed("GetStaticMethodID getMainLooper".into());
        }
        let looper = refs.keep((api.CallStaticObjectMethodA)(env, looper_cls, get_main, ptr::null()));
        if looper.is_null() || clear_exception(env) {
            return Outcome::Failed("getMainLooper returned null".into());
        }
        let get_thread = (api.GetMethodID)(
            env,
            looper_cls,
            c"getThread".as_ptr(),
            c"()Ljava/lang/Thread;".as_ptr(),
        );
        if get_thread.is_null() || clear_exception(env) {
            return Outcome::Failed("GetMethodID Looper.getThread".into());
        }
        let main_thread = refs.keep((api.CallObjectMethodA)(env, looper, get_thread, ptr::null()));
        if main_thread.is_null() || clear_exception(env) {
            return Outcome::Failed("Looper.getThread returned null".into());
        }

        // mainThread.getContextClassLoader()
        let thread_cls = refs.keep((api.FindClass)(env, c"java/lang/Thread".as_ptr()));
        if thread_cls.is_null() || clear_exception(env) {
            return Outcome::Failed("FindClass Thread".into());
        }
        let get_ccl = (api.GetMethodID)(
            env,
            thread_cls,
            c"getContextClassLoader".as_ptr(),
            c"()Ljava/lang/ClassLoader;".as_ptr(),
        );
        if get_ccl.is_null() || clear_exception(env) {
            return Outcome::Failed("GetMethodID getContextClassLoader".into());
        }
        let loader = refs.keep((api.CallObjectMethodA)(env, main_thread, get_ccl, ptr::null()));
        if loader.is_null() || clear_exception(env) {
            *saw_null = true;
            return Outcome::Wait("main thread context loader is null".into());
        }

        // 判断这个 loader 是不是 App 自己的（主线程刚起来时可能还是 zygote 继承的 loader）。
        match *baseline {
            None if *saw_null => {
                // 见过 null，说明主线程原先没有 loader；现在这个非空的就是 App 的。
            }
            None => {
                let g = (api.NewGlobalRef)(env, loader);
                *baseline = if g.is_null() { None } else { Some(g) };
                return Outcome::Wait("captured baseline loader".into());
            }
            Some(base) => {
                if (api.IsSameObject)(env, loader, base) {
                    return Outcome::Wait("loader unchanged since baseline".into());
                }
            }
        }

        // loader.loadClass(TARGET_CLASS)
        let cl_cls = refs.keep((api.FindClass)(env, c"java/lang/ClassLoader".as_ptr()));
        if cl_cls.is_null() || clear_exception(env) {
            return Outcome::Failed("FindClass ClassLoader".into());
        }
        let load_class = (api.GetMethodID)(
            env,
            cl_cls,
            c"loadClass".as_ptr(),
            c"(Ljava/lang/String;)Ljava/lang/Class;".as_ptr(),
        );
        if load_class.is_null() || clear_exception(env) {
            return Outcome::Failed("GetMethodID loadClass".into());
        }
        let name_utf16: Vec<u16> = TARGET_CLASS.encode_utf16().collect();
        let name_str = refs.keep((api.NewString)(env, name_utf16.as_ptr(), name_utf16.len() as jni_sys::jsize));
        if name_str.is_null() || clear_exception(env) {
            return Outcome::Failed("NewString class name".into());
        }
        let arg = jni_sys::jvalue { l: name_str };
        let target_cls = refs.keep((api.CallObjectMethodA)(env, loader, load_class, &arg));
        if target_cls.is_null() || clear_exception(env) {
            return Outcome::ClassMissing;
        }

        // RegisterNatives
        let mut methods = [
            jni_sys::JNINativeMethod {
                name: c"isSupported".as_ptr() as *mut c_char,
                signature: c"()Z".as_ptr() as *mut c_char,
                fnPtr: spoof_is_supported as *mut c_void,
            },
            jni_sys::JNINativeMethod {
                name: c"getOAID".as_ptr() as *mut c_char,
                signature: c"(Landroid/content/Context;)Ljava/lang/String;".as_ptr() as *mut c_char,
                fnPtr: spoof_get_oaid as *mut c_void,
            },
            jni_sys::JNINativeMethod {
                name: c"getVAID".as_ptr() as *mut c_char,
                signature: c"(Landroid/content/Context;)Ljava/lang/String;".as_ptr() as *mut c_char,
                fnPtr: spoof_get_vaid as *mut c_void,
            },
            jni_sys::JNINativeMethod {
                name: c"getAAID".as_ptr() as *mut c_char,
                signature: c"(Landroid/content/Context;)Ljava/lang/String;".as_ptr() as *mut c_char,
                fnPtr: spoof_get_aaid as *mut c_void,
            },
            jni_sys::JNINativeMethod {
                name: c"getUDID".as_ptr() as *mut c_char,
                signature: c"(Landroid/content/Context;)Ljava/lang/String;".as_ptr() as *mut c_char,
                fnPtr: spoof_get_udid as *mut c_void,
            },
        ];
        let rc = (api.RegisterNatives)(env, target_cls, methods.as_mut_ptr(), methods.len() as jni_sys::jint);
        if rc != 0 || clear_exception(env) {
            return Outcome::Failed(format!("RegisterNatives rc={rc}"));
        }

        // 自检：直接调一次 isSupported()，应返回 true（同时触发类初始化，和 App 后续看到的是同一个类）
        let is_supported = (api.GetStaticMethodID)(env, target_cls, c"isSupported".as_ptr(), c"()Z".as_ptr());
        if is_supported.is_null() || clear_exception(env) {
            return Outcome::Failed("self-test: no isSupported".into());
        }
        let dummy = [jni_sys::jvalue { j: 0 }];
        let ok = (api.CallStaticBooleanMethodA)(env, target_cls, is_supported, dummy.as_ptr());
        let ex = clear_exception(env);
        alog(&format!("RegisterNatives ok; self-test isSupported={ok} exception={ex}"));
        if !ok || ex {
            return Outcome::Failed("self-test isSupported != true".into());
        }
        Outcome::Installed
    }
}

fn poll_thread(vm: *mut jni_sys::JavaVM) {
    let mut penv: *mut c_void = ptr::null_mut();
    let mut rc: jni_sys::jint = 0;
    let mut attached = false;
    for _ in 1..=40 {
        let mut cur: *mut c_void = ptr::null_mut();
        rc = unsafe {
            let inv = &**vm;
            (inv.v1_2.AttachCurrentThread)(vm, &mut cur, ptr::null_mut())
        };
        if rc == 0 && !cur.is_null() {
            penv = cur;
            attached = true;
            break;
        }
        // 万一调用时进程还没走出 zygote 状态，隔 25ms 再试（最多约 1 秒）
        std::thread::sleep(Duration::from_millis(25));
    }
    if !attached {
        alog(&format!("AttachCurrentThread failed rc={rc}"));
        return;
    }
    let env = penv as *mut jni_sys::JNIEnv;
    alog("poll thread attached");

    let deadline = Instant::now() + Duration::from_secs(40);
    let mut baseline: Option<jni_sys::jobject> = None;
    let mut saw_null = false;
    let mut tries: u32 = 0;
    let mut last_wait = String::new();

    loop {
        tries += 1;
        match unsafe { try_hook(env, &mut baseline, &mut saw_null) } {
            Outcome::Installed => {
                alog(&format!("MSA IdentifierManager hooked after {tries} tries"));
                break;
            }
            Outcome::Wait(reason) => {
                if reason != last_wait && tries % 10 == 0 {
                    alog(&format!("waiting: {reason} (try {tries})"));
                    last_wait = reason;
                }
            }
            Outcome::ClassMissing => {
                alog(&format!("loader ready but {TARGET_CLASS} not found (try {tries}); give up"));
                break;
            }
            Outcome::Failed(e) => {
                alog(&format!("try {tries} failed: {e}"));
            }
        }
        if Instant::now() >= deadline {
            alog(&format!("timeout after {tries} tries"));
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    if let Some(base) = baseline {
        unsafe {
            let iface = &**env;
            (iface.v1_2.DeleteGlobalRef)(env, base);
        }
    }
    unsafe {
        let inv = &**vm;
        (inv.v1_2.DetachCurrentThread)(vm);
    }
}

/// 在 pre_app_specialize 调用：记下本进程的 oaid 配置，标记待启动。
/// 真正起轮询线程要等 post_app_specialize（zygote 状态下 ART 不允许 AttachCurrentThread）。
/// 返回 true 表示钩子已安排（模块需要保持常驻）。
pub(super) fn install(_env: &mut EnvUnowned, oaid: Option<&str>) -> bool {
    let Some(oaid) = oaid.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    {
        let Ok(mut guard) = OAID_VALUES.write() else {
            alog("OAID_VALUES lock poisoned");
            return false;
        };
        *guard = Some(OaidSet {
            oaid: oaid.to_string(),
            vaid: derive_uuid(oaid, "vaid"),
            aaid: derive_uuid(oaid, "aaid"),
            udid: derive_uuid(oaid, "udid"),
        });
    }

    OAID_PENDING.store(true, Ordering::Release);
    alog(&format!("install requested: oaid={oaid}"));
    true
}

/// 在 post_app_specialize 调用：进程已完成 specialization（ART 的 zygote 标志已清掉），
/// 这时起轮询线程才能成功 AttachCurrentThread。
pub(super) fn start(env: &mut EnvUnowned) {
    if !OAID_PENDING.swap(false, Ordering::AcqRel) {
        return;
    }
    if OAID_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let raw_env = env.as_raw();
    if raw_env.is_null() {
        alog("post: raw env null");
        return;
    }
    let mut vm: *mut jni_sys::JavaVM = ptr::null_mut();
    let rc = unsafe {
        let iface = &**raw_env;
        (iface.v1_2.GetJavaVM)(raw_env, &mut vm)
    };
    if rc != 0 || vm.is_null() {
        alog(&format!("post: GetJavaVM failed rc={rc}"));
        return;
    }
    let vm_addr = vm as usize;
    let spawned = std::thread::Builder::new()
        .name("zfm-msa-oaid".to_string())
        .spawn(move || {
            poll_thread(vm_addr as *mut jni_sys::JavaVM);
        });
    if let Err(e) = spawned {
        alog(&format!("post: spawn poll thread failed: {e}"));
        return;
    }
    alog("post: poll thread spawned");
}