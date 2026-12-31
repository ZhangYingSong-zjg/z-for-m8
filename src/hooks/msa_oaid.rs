// SPDX-License-Identifier: GPL-3.0-or-later
// 自研：OAID 兜底（只在目标 App 进程内生效，不改系统分区/系统 provider）
//
// 覆盖的 OAID 获取路径（按 App 进程内能截到的入口分）：
// 1. MSA SDK（数盟/移动安全联盟 v2）小米通道：
//    `com.bun.miitmdid.provider.xiaomi.IdentifierManager` 的 native 方法
//    isSupported/getOAID/getVAID/getAAID/getUDID（作业帮等走这条）。
// 2. MSA SDK v2 数盟 native 版：`com.bun.miitmdid.e` 的 native 方法。
//    `MdidSdkHelper.<clinit>` 会调 `e.b()`；这台 LineageOS 上 libmsaoaidsec.so
//    没给这些方法注册实现（UnsatisfiedLinkError）→ 整个 SDK 起不来（河马剧场）。
//    这里把 e 的 native 全接管：版本号/证书校验返回正常值，InitSdk 直接同步回调
//    listener.onSupport(IdSupplierImpl) 并返回 1008610。
// 3. 数盟（shuzilm）SDK：`cn.shuzilm.core.DUHelper.zZVTFJRA(Context, String)`
//    返回 OAID，`Main.getOpenAnmsID` / `getQueryID` 都走它（河马剧场 OaidHelper 主路径）。
// 4. 旧的 binder 通道（com.uodis.opendevice / com.bun.lib.MsaIdInterface）由 binder.rs 拦。
//
// 时序：pre_app_specialize 里只记配置值；post_app_specialize（ART 已允许新线程
// Attach）起一个短命轮询线程，等主线程 ContextClassLoader 换成 App 自己的
// PathClassLoader 后，用这个 loader 载入上面几个类，再用 JNI RegisterNatives
// 把它们的 native 方法换成返回配置值的实现。改动只存在于当前 App 进程内存里。

use std::ffi::{c_char, c_void, CStr, CString};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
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
/// App 的 PathClassLoader 全局引用（jobject 地址，0 = 还没拿到）。
/// 后面 native 回调里要用它来载 App 里的类（如 IdSupplierImpl）。
static APP_LOADER: AtomicUsize = AtomicUsize::new(0);

const IDM_CLASS: &str = "com.bun.miitmdid.provider.xiaomi.IdentifierManager";
const BUN_E_CLASS: &str = "com.bun.miitmdid.e";
const BUN_IDSUPPLIER_IMPL: &str = "com.bun.miitmdid.pojo.IdSupplierImpl";
const SHUZILM_DUHELPER_CLASS: &str = "cn.shuzilm.core.DUHelper";
const SHUZILM_AICLIENT_CLASS: &str = "cn.shuzilm.core.AIClient";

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

/// 一条候选 native 方法：名字 + JNI 签名 + 我们的替身实现地址。
#[derive(Clone, Copy)]
struct NativeSpec {
    name: &'static CStr,
    sig: &'static CStr,
    f: usize,
}

/// 探一下类里有没有这个方法（静态、实例都试一次）。不管结果如何，挂起的异常一定清掉。
unsafe fn method_present(env: *mut jni_sys::JNIEnv, cls: jni_sys::jclass, spec: &NativeSpec) -> bool {
    unsafe {
        let api = &(**env).v1_2;
        let m = (api.GetStaticMethodID)(env, cls, spec.name.as_ptr(), spec.sig.as_ptr());
        clear_exception(env);
        if !m.is_null() {
            return true;
        }
        let m = (api.GetMethodID)(env, cls, spec.name.as_ptr(), spec.sig.as_ptr());
        clear_exception(env);
        !m.is_null()
    }
}

/// 先探存在、再 RegisterNatives：只挂类里确实有的方法（不同版本 SDK 的方法签名不一样，
/// 写死整包在别的 App 上会 rc=-1）。返回真正挂上的方法表；空 = 一个都对不上（不认识这版）。
unsafe fn register_present(
    env: *mut jni_sys::JNIEnv,
    cls: jni_sys::jclass,
    specs: &[NativeSpec],
) -> Vec<NativeSpec> {
    unsafe {
        let api = &(**env).v1_2;
        let mut picked: Vec<NativeSpec> = Vec::new();
        let mut arr: Vec<jni_sys::JNINativeMethod> = Vec::new();
        for spec in specs {
            if method_present(env, cls, spec) {
                picked.push(*spec);
                arr.push(jni_sys::JNINativeMethod {
                    name: spec.name.as_ptr() as *mut c_char,
                    signature: spec.sig.as_ptr() as *mut c_char,
                    fnPtr: spec.f as *mut c_void,
                });
            }
        }
        if arr.is_empty() {
            return Vec::new();
        }
        let rc = (api.RegisterNatives)(env, cls, arr.as_mut_ptr(), arr.len() as jni_sys::jint);
        let ex = clear_exception(env);
        if rc != 0 || ex {
            alog(&format!(
                "RegisterNatives failed rc={rc} ex={ex} ({} methods)",
                arr.len()
            ));
            return Vec::new();
        }
        picked
    }
}

/// 用已经确认过的方法表直接重挂（常驻盯防用，不再探测）。
unsafe fn register_confirmed(env: *mut jni_sys::JNIEnv, cls: jni_sys::jclass, specs: &[NativeSpec]) {
    unsafe {
        if specs.is_empty() {
            return;
        }
        let api = &(**env).v1_2;
        let mut arr: Vec<jni_sys::JNINativeMethod> = specs
            .iter()
            .map(|spec| jni_sys::JNINativeMethod {
                name: spec.name.as_ptr() as *mut c_char,
                signature: spec.sig.as_ptr() as *mut c_char,
                fnPtr: spec.f as *mut c_void,
            })
            .collect();
        (api.RegisterNatives)(env, cls, arr.as_mut_ptr(), arr.len() as jni_sys::jint);
        clear_exception(env);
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

fn oaid_value(pick: fn(&OaidSet) -> &String) -> Option<String> {
    let guard = OAID_VALUES.read().ok()?;
    guard.as_ref().map(|v| pick(v).clone())
}

/// 拿一份快照 (oaid, vaid, aaid)
fn oaid_triple() -> Option<(String, String, String)> {
    let guard = OAID_VALUES.read().ok()?;
    guard
        .as_ref()
        .map(|v| (v.oaid.clone(), v.vaid.clone(), v.aaid.clone()))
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

/// 用指定的 classloader 载入一个类（返回局部引用 jclass，可能为 null）。
unsafe fn load_via_loader(
    env: *mut jni_sys::JNIEnv,
    loader: jni_sys::jobject,
    name: &str,
) -> jni_sys::jclass {
    unsafe { load_via_loader_impl(env, loader, name, true) }
}

/// 同上，失败时不打日志（轮询探测类加载器能力时用，免得刷屏）。
unsafe fn load_via_loader_quiet(
    env: *mut jni_sys::JNIEnv,
    loader: jni_sys::jobject,
    name: &str,
) -> jni_sys::jclass {
    unsafe { load_via_loader_impl(env, loader, name, false) }
}

unsafe fn load_via_loader_impl(
    env: *mut jni_sys::JNIEnv,
    loader: jni_sys::jobject,
    name: &str,
    verbose: bool,
) -> jni_sys::jclass {
    if env.is_null() || loader.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        let iface = &**env;
        let api = &iface.v1_2;
        let cl_cls = (api.FindClass)(env, c"java/lang/ClassLoader".as_ptr());
        let __ex = clear_exception(env);
        if cl_cls.is_null() || __ex {
            return ptr::null_mut();
        }
        let load_class = (api.GetMethodID)(
            env,
            cl_cls,
            c"loadClass".as_ptr(),
            c"(Ljava/lang/String;)Ljava/lang/Class;".as_ptr(),
        );
        let __ex = clear_exception(env);
        if load_class.is_null() || __ex {
            (api.DeleteLocalRef)(env, cl_cls);
            return ptr::null_mut();
        }
        let name_str = new_jstring(env, name);
        let arg = jni_sys::jvalue { l: name_str };
        let cls = (api.CallObjectMethodA)(env, loader, load_class, &arg);
        (api.DeleteLocalRef)(env, name_str);
        (api.DeleteLocalRef)(env, cl_cls);
        if (api.ExceptionCheck)(env) {
            let desc = take_exception_text(env);
            if verbose {
                alog(&format!("loadClass({name}) failed: {desc}"));
            }
            return ptr::null_mut();
        }
        cls
    }
}

/// 用 App 的 classloader 载入类，返回局部引用 jclass（可能为 null）。
unsafe fn app_load_class(env: *mut jni_sys::JNIEnv, name: &str) -> jni_sys::jclass {
    let loader = APP_LOADER.load(Ordering::Acquire) as jni_sys::jobject;
    unsafe { load_via_loader(env, loader, name) }
}

// ---------------------------------------------------------------------------
// 1) MSA 小米通道：IdentifierManager native 方法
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

// ---------------------------------------------------------------------------
// 2) MSA SDK v2 数盟 native 版：com.bun.miitmdid.e 的 native 方法
//    （MdidSdkHelper.<clinit> 调 e.b()/e.a()；InitSdk 调 new e().a(ctx, listener)）
// ---------------------------------------------------------------------------

/// 和 App 端的 HELPER_VERSION_CODE 对齐（20230919），避免 "SDK version not match"。
const BUN_SDK_VERSION_CODE: jni_sys::jint = 20230919;
/// InitSdk 同步成功（App 侧 switch-case 1008610 打 "result ok (sync)"）。
const INIT_SYNC_OK: jni_sys::jint = 1008610;
/// InitSdk 调用出错（ErrorCode.INIT_HELPER_CALL_ERROR）。
const INIT_CALL_ERROR: jni_sys::jint = 1008615;

unsafe extern "system" fn spoof_e_version_code(
    _env: *mut jni_sys::JNIEnv,
    _cls: jni_sys::jclass,
) -> jni_sys::jint {
    BUN_SDK_VERSION_CODE
}

unsafe extern "system" fn spoof_e_version_name(
    env: *mut jni_sys::JNIEnv,
    _cls: jni_sys::jclass,
) -> jni_sys::jstring {
    unsafe { new_jstring(env, "1.0.25") }
}

unsafe extern "system" fn spoof_e_init_cert(
    _env: *mut jni_sys::JNIEnv,
    _cls: jni_sys::jclass,
    _ctx: jni_sys::jobject,
    _cert: jni_sys::jstring,
) -> jni_sys::jboolean {
    alog("e.a(ctx, cert) InitCert -> true");
    true
}

unsafe extern "system" fn spoof_e_request_perm(
    _env: *mut jni_sys::JNIEnv,
    _cls: jni_sys::jclass,
    _ctx: jni_sys::jobject,
    _cb: jni_sys::jobject,
) {
    alog("e.a(ctx, IPermissionCallbackListener) -> no-op");
}

unsafe extern "system" fn spoof_e_set_cfg(
    _env: *mut jni_sys::JNIEnv,
    _thiz: jni_sys::jobject,
    _a: jni_sys::jboolean,
    _b: jni_sys::jboolean,
    _c: jni_sys::jboolean,
) {
}

unsafe extern "system" fn spoof_e_supplier_flag(
    _env: *mut jni_sys::JNIEnv,
    _thiz: jni_sys::jobject,
    _code: jni_sys::jint,
    _supplier: jni_sys::jobject,
) -> jni_sys::jint {
    0
}

/// InitSdk 真正干活的地方（native `e.a(Context, IIdentifierListener)`）：
/// 造一个 IdSupplierImpl(oaid, vaid, aaid, true, false, false)，回调 listener，
/// 返回 1008610（同步成功）。
unsafe extern "system" fn spoof_e_init_sdk(
    env: *mut jni_sys::JNIEnv,
    _thiz: jni_sys::jobject,
    _ctx: jni_sys::jobject,
    listener: jni_sys::jobject,
) -> jni_sys::jint {
    if env.is_null() || listener.is_null() {
        return INIT_CALL_ERROR;
    }
    let Some((oaid, vaid, aaid)) = oaid_triple() else {
        return INIT_CALL_ERROR;
    };
    unsafe {
        let iface = &**env;
        let api = &iface.v1_2;

        let impl_cls = app_load_class(env, BUN_IDSUPPLIER_IMPL);
        if impl_cls.is_null() {
            alog("e.InitSdk: IdSupplierImpl class not found");
            return INIT_CALL_ERROR;
        }
        // 构造器签名随 SDK 版本不同：河马版 6 参 (SSSZZZ)V；百度版 5 参 (SSSZZ)V。
        // 两个依次试，哪个在就用哪个。
        let mut six = true;
        let mut ctor = (api.GetMethodID)(
            env,
            impl_cls,
            c"<init>".as_ptr(),
            c"(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;ZZZ)V".as_ptr(),
        );
        let ex6 = clear_exception(env);
        if ctor.is_null() || ex6 {
            six = false;
            ctor = (api.GetMethodID)(
                env,
                impl_cls,
                c"<init>".as_ptr(),
                c"(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;ZZ)V".as_ptr(),
            );
            let ex5 = clear_exception(env);
            if ctor.is_null() || ex5 {
                alog("e.InitSdk: IdSupplierImpl ctor missing (6-arg and 5-arg)");
                (api.DeleteLocalRef)(env, impl_cls);
                return INIT_CALL_ERROR;
            }
        }
        let j_oaid = new_jstring(env, &oaid);
        let j_vaid = new_jstring(env, &vaid);
        let j_aaid = new_jstring(env, &aaid);
        let mut args = vec![
            jni_sys::jvalue { l: j_oaid },
            jni_sys::jvalue { l: j_vaid },
            jni_sys::jvalue { l: j_aaid },
            jni_sys::jvalue { z: true },  // isSupported
            jni_sys::jvalue { z: false }, // isLimited
        ];
        if six {
            args.push(jni_sys::jvalue { z: false }); // isSupportRequestOAIDPermission
        }
        let supplier = (api.NewObjectA)(env, impl_cls, ctor, args.as_ptr());
        let __ex = clear_exception(env);
        if supplier.is_null() || __ex {
            alog("e.InitSdk: NewObjectA(IdSupplierImpl) failed");
            (api.DeleteLocalRef)(env, j_oaid);
            (api.DeleteLocalRef)(env, j_vaid);
            (api.DeleteLocalRef)(env, j_aaid);
            (api.DeleteLocalRef)(env, impl_cls);
            return INIT_CALL_ERROR;
        }

        // 调 listener 的回调：新版是 onSupport(IdSupplier)，老一点的是 OnSupport(boolean, IdSupplier)。
        let lcls = (api.GetObjectClass)(env, listener);
        let mut called = false;
        let mut mid = (api.GetMethodID)(
            env,
            lcls,
            c"onSupport".as_ptr(),
            c"(Lcom/bun/miitmdid/interfaces/IdSupplier;)V".as_ptr(),
        );
        let mut has_mid = !mid.is_null();
        clear_exception(env); // GetMethodID 没找到会挂异常，这里统一清掉
        if has_mid {
            let a = [jni_sys::jvalue { l: supplier }];
            (api.CallVoidMethodA)(env, listener, mid, a.as_ptr());
            called = true;
        }
        if !called {
            for name in [c"OnSupport", c"onSupport"] {
                mid = (api.GetMethodID)(
                    env,
                    lcls,
                    name.as_ptr(),
                    c"(ZLcom/bun/miitmdid/interfaces/IdSupplier;)V".as_ptr(),
                );
                has_mid = !mid.is_null();
                clear_exception(env);
                if has_mid {
                    let a = [jni_sys::jvalue { z: true }, jni_sys::jvalue { l: supplier }];
                    (api.CallVoidMethodA)(env, listener, mid, a.as_ptr());
                    called = true;
                    break;
                }
            }
        }
        let ex = clear_exception(env);
        if !called || ex {
            alog(&format!("e.InitSdk: callback failed called={called} ex={ex}"));
        } else {
            alog(&format!("e.InitSdk -> fake supplier oaid={oaid}"));
        }

        (api.DeleteLocalRef)(env, lcls);
        (api.DeleteLocalRef)(env, supplier);
        (api.DeleteLocalRef)(env, j_oaid);
        (api.DeleteLocalRef)(env, j_vaid);
        (api.DeleteLocalRef)(env, j_aaid);
        (api.DeleteLocalRef)(env, impl_cls);
        // 回调成功与否都返回同步成功码，让 App 正常走 onSupport 里的 oaid。
        INIT_SYNC_OK
    }
}

// ---------------------------------------------------------------------------
// 3) 数盟（shuzilm）SDK：DUHelper.zZVTFJRA(Context, String) -> OAID
// ---------------------------------------------------------------------------

unsafe extern "system" fn spoof_shuzilm_oaid(
    env: *mut jni_sys::JNIEnv,
    _cls: jni_sys::jclass,
    _ctx: jni_sys::jobject,
    _manufacturer: jni_sys::jstring,
) -> jni_sys::jstring {
    let value = oaid_value(|v| &v.oaid).unwrap_or_default();
    alog(&format!("shuzilm DUHelper.zZVTFJRA() -> {value}"));
    unsafe { new_jstring(env, &value) }
}

// ---------------------------------------------------------------------------
// 轮询：等 App 主线程拿到自己的类加载器 → 载入目标类 → RegisterNatives
// ---------------------------------------------------------------------------

/// 三套 OAID 钩子的候选方法表（覆盖见过的各版本 SDK 签名；类里没有的会被探掉）。
fn idm_specs() -> &'static [NativeSpec] {
    static S: OnceLock<Vec<NativeSpec>> = OnceLock::new();
    S.get_or_init(|| {
        vec![
            NativeSpec { name: c"isSupported", sig: c"()Z", f: spoof_is_supported as *mut c_void as usize },
            NativeSpec {
                name: c"getOAID",
                sig: c"(Landroid/content/Context;)Ljava/lang/String;",
                f: spoof_get_oaid as *mut c_void as usize,
            },
            NativeSpec {
                name: c"getVAID",
                sig: c"(Landroid/content/Context;)Ljava/lang/String;",
                f: spoof_get_vaid as *mut c_void as usize,
            },
            NativeSpec {
                name: c"getAAID",
                sig: c"(Landroid/content/Context;)Ljava/lang/String;",
                f: spoof_get_aaid as *mut c_void as usize,
            },
            NativeSpec {
                name: c"getUDID",
                sig: c"(Landroid/content/Context;)Ljava/lang/String;",
                f: spoof_get_udid as *mut c_void as usize,
            },
        ]
    })
}

fn bun_e_specs() -> &'static [NativeSpec] {
    static S: OnceLock<Vec<NativeSpec>> = OnceLock::new();
    S.get_or_init(|| {
        vec![
            // 河马版：b()I 返回 SDK 版本号
            NativeSpec { name: c"b", sig: c"()I", f: spoof_e_version_code as *mut c_void as usize },
            // 百度版：a()I 返回 SDK 版本号
            NativeSpec { name: c"a", sig: c"()I", f: spoof_e_version_code as *mut c_void as usize },
            NativeSpec {
                name: c"a",
                sig: c"()Ljava/lang/String;",
                f: spoof_e_version_name as *mut c_void as usize,
            },
            NativeSpec {
                name: c"a",
                sig: c"(Landroid/content/Context;Ljava/lang/String;)Z",
                f: spoof_e_init_cert as *mut c_void as usize,
            },
            NativeSpec {
                name: c"a",
                sig: c"(Landroid/content/Context;Lcom/bun/miitmdid/interfaces/IPermissionCallbackListener;)V",
                f: spoof_e_request_perm as *mut c_void as usize,
            },
            NativeSpec {
                name: c"a",
                sig: c"(Landroid/content/Context;Lcom/bun/miitmdid/interfaces/IIdentifierListener;)I",
                f: spoof_e_init_sdk as *mut c_void as usize,
            },
            NativeSpec {
                name: c"a",
                sig: c"(ILcom/bun/miitmdid/interfaces/IdSupplier;)I",
                f: spoof_e_supplier_flag as *mut c_void as usize,
            },
            NativeSpec { name: c"a", sig: c"(ZZZ)V", f: spoof_e_set_cfg as *mut c_void as usize },
        ]
    })
}

fn du_specs() -> &'static [NativeSpec] {
    static S: OnceLock<Vec<NativeSpec>> = OnceLock::new();
    S.get_or_init(|| {
        vec![NativeSpec {
            name: c"zZVTFJRA",
            sig: c"(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;",
            f: spoof_shuzilm_oaid as *mut c_void as usize,
        }]
    })
}

/// 每个目标第一次探测确认（真正挂上）的方法表；常驻重挂只用这张表。
static IDM_APPLIED: Mutex<Vec<NativeSpec>> = Mutex::new(Vec::new());
static BUN_E_APPLIED: Mutex<Vec<NativeSpec>> = Mutex::new(Vec::new());
static DU_APPLIED: Mutex<Vec<NativeSpec>> = Mutex::new(Vec::new());

enum Outcome {
    Installed,
    Wait(String),
    ClassMissing,
    /// 类在，但候选方法签名一个都对不上（不认识这版 SDK）→ 永久跳过，不再重试
    Unsupported(String),
    Failed(String),
}


/// 取主线程的 ContextClassLoader（局部引用，由 refs 负责释放）。
unsafe fn main_thread_loader(
    env: *mut jni_sys::JNIEnv,
    refs: &mut LocalRefs,
) -> Result<jni_sys::jobject, String> {
    unsafe {
        let iface = &**env;
        let api = &iface.v1_2;
        // Looper.getMainLooper().getThread()
        let looper_cls = refs.keep((api.FindClass)(env, c"android/os/Looper".as_ptr()));
        let __ex = clear_exception(env);
        if looper_cls.is_null() || __ex {
            return Err("FindClass Looper".into());
        }
        let get_main = (api.GetStaticMethodID)(
            env,
            looper_cls,
            c"getMainLooper".as_ptr(),
            c"()Landroid/os/Looper;".as_ptr(),
        );
        let __ex = clear_exception(env);
        if get_main.is_null() || __ex {
            return Err("GetStaticMethodID getMainLooper".into());
        }
        let looper = refs.keep((api.CallStaticObjectMethodA)(env, looper_cls, get_main, ptr::null()));
        let __ex = clear_exception(env);
        if looper.is_null() || __ex {
            return Err("getMainLooper returned null".into());
        }
        let get_thread = (api.GetMethodID)(
            env,
            looper_cls,
            c"getThread".as_ptr(),
            c"()Ljava/lang/Thread;".as_ptr(),
        );
        let __ex = clear_exception(env);
        if get_thread.is_null() || __ex {
            return Err("GetMethodID Looper.getThread".into());
        }
        let main_thread = refs.keep((api.CallObjectMethodA)(env, looper, get_thread, ptr::null()));
        let __ex = clear_exception(env);
        if main_thread.is_null() || __ex {
            return Err("Looper.getThread returned null".into());
        }
        // mainThread.getContextClassLoader()
        let thread_cls = refs.keep((api.FindClass)(env, c"java/lang/Thread".as_ptr()));
        let __ex = clear_exception(env);
        if thread_cls.is_null() || __ex {
            return Err("FindClass Thread".into());
        }
        let get_ccl = (api.GetMethodID)(
            env,
            thread_cls,
            c"getContextClassLoader".as_ptr(),
            c"()Ljava/lang/ClassLoader;".as_ptr(),
        );
        let __ex = clear_exception(env);
        if get_ccl.is_null() || __ex {
            return Err("GetMethodID getContextClassLoader".into());
        }
        let loader = refs.keep((api.CallObjectMethodA)(env, main_thread, get_ccl, ptr::null()));
        if (api.ExceptionCheck)(env) {
            (api.ExceptionClear)(env);
            return Err("getContextClassLoader threw".into());
        }
        Ok(loader)
    }
}

/// 取当前挂起的 Java 异常文本（会清掉异常）。
unsafe fn take_exception_text(env: *mut jni_sys::JNIEnv) -> String {
    unsafe {
        let iface = &**env;
        let api = &iface.v1_2;
        let ex = (api.ExceptionOccurred)(env);
        if ex.is_null() {
            return String::new();
        }
        (api.ExceptionClear)(env);
        let mut out = String::new();
        let th_cls = (api.FindClass)(env, c"java/lang/Throwable".as_ptr());
        let __ex = clear_exception(env);
        if !th_cls.is_null() && !__ex {
            let to_str = (api.GetMethodID)(env, th_cls, c"toString".as_ptr(), c"()Ljava/lang/String;".as_ptr());
            let __ex = clear_exception(env);
            if !to_str.is_null() && !__ex {
                let js = (api.CallObjectMethodA)(env, ex, to_str, ptr::null());
                let __ex = clear_exception(env);
                if !js.is_null() && !__ex {
                    let utf = (api.GetStringUTFChars)(env, js, ptr::null_mut());
                    if !utf.is_null() {
                        if let Ok(s) = std::ffi::CStr::from_ptr(utf).to_str() {
                            out = s.to_string();
                        }
                        (api.ReleaseStringUTFChars)(env, js, utf);
                    }
                    (api.DeleteLocalRef)(env, js);
                }
            }
            (api.DeleteLocalRef)(env, th_cls);
        }
        (api.DeleteLocalRef)(env, ex);
        out
    }
}

/// 调 obj.getClass().getName()（拿类加载器的类型用）。
unsafe fn class_name_of(env: *mut jni_sys::JNIEnv, obj: jni_sys::jobject) -> String {
    unsafe {
        let iface = &**env;
        let api = &iface.v1_2;
        if obj.is_null() {
            return String::new();
        }
        let mut out = String::new();
        let obj_cls = (api.FindClass)(env, c"java/lang/Object".as_ptr());
        let __ex = clear_exception(env);
        if obj_cls.is_null() || __ex {
            return out;
        }
        let get_class = (api.GetMethodID)(env, obj_cls, c"getClass".as_ptr(), c"()Ljava/lang/Class;".as_ptr());
        let __ex = clear_exception(env);
        if !get_class.is_null() && !__ex {
            let cls_obj = (api.CallObjectMethodA)(env, obj, get_class, ptr::null());
            let __ex = clear_exception(env);
            if !cls_obj.is_null() && !__ex {
                let cl_cls = (api.FindClass)(env, c"java/lang/Class".as_ptr());
                let __ex = clear_exception(env);
                if !cl_cls.is_null() && !__ex {
                    let get_name = (api.GetMethodID)(env, cl_cls, c"getName".as_ptr(), c"()Ljava/lang/String;".as_ptr());
                    let __ex = clear_exception(env);
                    if !get_name.is_null() && !__ex {
                        let js = (api.CallObjectMethodA)(env, cls_obj, get_name, ptr::null());
                        let __ex = clear_exception(env);
                        if !js.is_null() && !__ex {
                            let utf = (api.GetStringUTFChars)(env, js, ptr::null_mut());
                            if !utf.is_null() {
                                if let Ok(s) = std::ffi::CStr::from_ptr(utf).to_str() {
                                    out = s.to_string();
                                }
                                (api.ReleaseStringUTFChars)(env, js, utf);
                            }
                            (api.DeleteLocalRef)(env, js);
                        }
                    }
                    (api.DeleteLocalRef)(env, cl_cls);
                }
                (api.DeleteLocalRef)(env, cls_obj);
            }
        }
        (api.DeleteLocalRef)(env, obj_cls);
        out
    }
}

/// 拿 App 真正的类加载器（LoadedApk.mClassLoader）：
///   ActivityThread.currentActivityThread().mBoundApplication.info.getClassLoader()
/// 有些包（声明了 sharedUserId／进程名和包名不同）的主线程 context classloader 会被系统
/// 包成 LoadedApk$WarningContextClassLoader，它只把 loadClass 转给 system loader，
/// 载不到 App 自己的类，所以不能拿它当 App 加载器。
unsafe fn activity_thread_loader(
    env: *mut jni_sys::JNIEnv,
    refs: &mut LocalRefs,
) -> Result<jni_sys::jobject, &'static str> {
    unsafe {
        let iface = &**env;
        let api = &iface.v1_2;
        let at_cls = refs.keep((api.FindClass)(env, c"android/app/ActivityThread".as_ptr()));
        let __ex = clear_exception(env);
        if at_cls.is_null() || __ex {
            return Err("FindClass ActivityThread");
        }
        let cur_mid = (api.GetStaticMethodID)(
            env,
            at_cls,
            c"currentActivityThread".as_ptr(),
            c"()Landroid/app/ActivityThread;".as_ptr(),
        );
        let __ex = clear_exception(env);
        if cur_mid.is_null() || __ex {
            return Err("GetStaticMethodID currentActivityThread");
        }
        let at = refs.keep((api.CallStaticObjectMethodA)(env, at_cls, cur_mid, ptr::null()));
        let __ex = clear_exception(env);
        if at.is_null() || __ex {
            return Err("currentActivityThread() null");
        }
        let bind_fid = (api.GetFieldID)(
            env,
            at_cls,
            c"mBoundApplication".as_ptr(),
            c"Landroid/app/ActivityThread$AppBindData;".as_ptr(),
        );
        let __ex = clear_exception(env);
        if bind_fid.is_null() || __ex {
            return Err("GetFieldID mBoundApplication");
        }
        let data = refs.keep((api.GetObjectField)(env, at, bind_fid));
        let __ex = clear_exception(env);
        if data.is_null() || __ex {
            return Err("mBoundApplication null");
        }
        let data_cls = refs.keep((api.FindClass)(env, c"android/app/ActivityThread$AppBindData".as_ptr()));
        let __ex = clear_exception(env);
        if data_cls.is_null() || __ex {
            return Err("FindClass AppBindData");
        }
        let info_fid = (api.GetFieldID)(
            env,
            data_cls,
            c"info".as_ptr(),
            c"Landroid/app/LoadedApk;".as_ptr(),
        );
        let __ex = clear_exception(env);
        if info_fid.is_null() || __ex {
            return Err("GetFieldID AppBindData.info");
        }
        let info = refs.keep((api.GetObjectField)(env, data, info_fid));
        let __ex = clear_exception(env);
        if info.is_null() || __ex {
            return Err("AppBindData.info null");
        }
        let lp_cls = refs.keep((api.FindClass)(env, c"android/app/LoadedApk".as_ptr()));
        let __ex = clear_exception(env);
        if lp_cls.is_null() || __ex {
            return Err("FindClass LoadedApk");
        }
        let get_cl = (api.GetMethodID)(
            env,
            lp_cls,
            c"getClassLoader".as_ptr(),
            c"()Ljava/lang/ClassLoader;".as_ptr(),
        );
        let __ex = clear_exception(env);
        if get_cl.is_null() || __ex {
            return Err("GetMethodID LoadedApk.getClassLoader");
        }
        let loader = refs.keep((api.CallObjectMethodA)(env, info, get_cl, ptr::null()));
        let __ex = clear_exception(env);
        if loader.is_null() || __ex {
            return Err("LoadedApk.getClassLoader() null");
        }
        Ok(loader)
    }
}

/// 目标 1：IdentifierManager（小米通道）
unsafe fn try_identifier_manager(env: *mut jni_sys::JNIEnv, loader: jni_sys::jobject) -> Outcome {
    unsafe {
        let api = &(**env).v1_2;
        let mut refs = LocalRefs { env, refs: Vec::with_capacity(8) };
        let target_cls = refs.keep(load_via_loader(env, loader, IDM_CLASS));
        let ex = clear_exception(env);
        if target_cls.is_null() || ex {
            return Outcome::ClassMissing;
        }
        let picked = register_present(env, target_cls, idm_specs());
        if picked.is_empty() {
            return Outcome::Unsupported("IdentifierManager: no known native methods".into());
        }
        // 自检：isSupported() 应返回 true（同时触发类初始化）
        let is_supported = (api.GetStaticMethodID)(env, target_cls, c"isSupported".as_ptr(), c"()Z".as_ptr());
        let ex = clear_exception(env);
        if is_supported.is_null() || ex {
            return Outcome::Failed("IdentifierManager self-test: no isSupported".into());
        }
        let ok = (api.CallStaticBooleanMethodA)(env, target_cls, is_supported, ptr::null());
        let ex = clear_exception(env);
        alog(&format!(
            "IdentifierManager hooked; {} methods, self-test isSupported={ok} exception={ex}",
            picked.len()
        ));
        if !ok || ex {
            return Outcome::Failed("IdentifierManager self-test isSupported != true".into());
        }
        *IDM_APPLIED.lock().unwrap_or_else(|p| p.into_inner()) = picked;
        Outcome::Installed
    }
}

/// 目标 2：com.bun.miitmdid.e（MSA SDK v2 数盟 native 版）
unsafe fn try_bun_e(env: *mut jni_sys::JNIEnv, loader: jni_sys::jobject) -> Outcome {
    unsafe {
        let api = &(**env).v1_2;
        let mut refs = LocalRefs { env, refs: Vec::with_capacity(8) };
        let cls = refs.keep(load_via_loader(env, loader, BUN_E_CLASS));
        let ex = clear_exception(env);
        if cls.is_null() || ex {
            return Outcome::ClassMissing;
        }
        let picked = register_present(env, cls, bun_e_specs());
        if picked.is_empty() {
            return Outcome::Unsupported("bun.e: no known native methods".into());
        }
        // 自检：挂上的版本号方法（河马 b()I / 百度 a()I）应是我们的版本号（同时触发 <clinit>）
        let mut version_mid: Option<(jni_sys::jmethodID, &str)> = None;
        for spec in &picked {
            if spec.sig.to_bytes() == &b"()I"[..] {
                let mid = (api.GetStaticMethodID)(env, cls, spec.name.as_ptr(), spec.sig.as_ptr());
                clear_exception(env);
                if !mid.is_null() {
                    version_mid = Some((mid, spec.name.to_str().unwrap_or("?")));
                    break;
                }
            }
        }
        let Some((mid, vname)) = version_mid else {
            return Outcome::Failed(format!("bun.e self-test: no version method among {} hooked", picked.len()));
        };
        let v = (api.CallStaticIntMethodA)(env, cls, mid, ptr::null());
        let ex = clear_exception(env);
        alog(&format!(
            "bun.e hooked; {} methods, self-test {vname}()={v} ex={ex}",
            picked.len()
        ));
        if v != BUN_SDK_VERSION_CODE || ex {
            return Outcome::Failed("bun.e self-test failed".into());
        }
        *BUN_E_APPLIED.lock().unwrap_or_else(|p| p.into_inner()) = picked;
        Outcome::Installed
    }
}

/// 目标 3：cn.shuzilm.core.DUHelper.zZVTFJRA（数盟 SDK）
unsafe fn try_shuzilm(env: *mut jni_sys::JNIEnv, loader: jni_sys::jobject) -> Outcome {
    unsafe {
        let mut refs = LocalRefs { env, refs: Vec::with_capacity(8) };
        let cls = refs.keep(load_via_loader(env, loader, SHUZILM_DUHELPER_CLASS));
        let ex = clear_exception(env);
        if cls.is_null() || ex {
            return Outcome::ClassMissing;
        }
        let picked = register_present(env, cls, du_specs());
        if picked.is_empty() {
            return Outcome::Unsupported("DUHelper: no zZVTFJRA".into());
        }
        alog("DUHelper.zZVTFJRA hooked");
        *DU_APPLIED.lock().unwrap_or_else(|p| p.into_inner()) = picked;
        Outcome::Installed
    }
}

/// 3b) 数盟 SDK 的「门闸」：`Main.getOpenAnmsID` → `DUHelper.ZVTFJRA(Java)` → `h.run()`。
/// h.run 里只有当 `AIClient.isf == true` 才会去调 native `zZVTFJRA`；否则直接回调 "NA"。
/// 而 `AIClient.asynAI()` 开头有 `if (f3757a > 0) { isf = true; return; }` ——
/// 把这两个静态字段钉住，SDK 就一直走「正常取 OAID」分支，落到我们的 zZVTFJRA 钩子上。
unsafe fn force_shuzilm_ready(env: *mut jni_sys::JNIEnv, loader: jni_sys::jobject) -> bool {
    unsafe {
        let iface = &**env;
        let api = &iface.v1_2;
        let mut refs = LocalRefs { env, refs: Vec::with_capacity(4) };
        let cls = refs.keep(load_via_loader_quiet(env, loader, SHUZILM_AICLIENT_CLASS));
        if cls.is_null() {
            clear_exception(env);
            return false;
        }
        // 注：dex 里这两个字段真名是 isf 和 a（jadx 反编译里把 a 显示成了 f3757a）。
        let f_isf = (api.GetStaticFieldID)(env, cls, c"isf".as_ptr(), c"Z".as_ptr());
        if f_isf.is_null() {
            clear_exception(env);
            return false;
        }
        (api.SetStaticBooleanField)(env, cls, f_isf, true);
        let f_cnt = (api.GetStaticFieldID)(env, cls, c"a".as_ptr(), c"I".as_ptr());
        if f_cnt.is_null() {
            clear_exception(env);
            return false;
        }
        (api.SetStaticIntField)(env, cls, f_cnt, 1);
        if clear_exception(env) {
            return false;
        }
        true
    }
}

/// 3c) 静默重挂三套 OAID 钩子（只 RegisterNatives，不自检不打日志）。
/// 第三方 SDK 的 .so 往往是稍后才 System.loadLibrary 的——JNI_OnLoad 里再 RegisterNatives
/// 会把我们先前挂的绑定覆盖回原版（数盟 libdu.so 就是在 System.loadLibrary("du") 时注册的），
/// 所以轮询里要反复重挂，把绑定抢回来。只用第一次探测确认过的可用方法表，不再写死整包。
unsafe fn reapply_hooks_quiet(env: *mut jni_sys::JNIEnv, loader: jni_sys::jobject) {
    unsafe {
        let mut refs = LocalRefs { env, refs: Vec::with_capacity(12) };

        let idm = refs.keep(load_via_loader_quiet(env, loader, IDM_CLASS));
        let ex = clear_exception(env);
        if !idm.is_null() && !ex {
            let specs = IDM_APPLIED.lock().unwrap_or_else(|p| p.into_inner()).clone();
            register_confirmed(env, idm, &specs);
        }

        let bun = refs.keep(load_via_loader_quiet(env, loader, BUN_E_CLASS));
        let ex = clear_exception(env);
        if !bun.is_null() && !ex {
            let specs = BUN_E_APPLIED.lock().unwrap_or_else(|p| p.into_inner()).clone();
            register_confirmed(env, bun, &specs);
        }

        let du = refs.keep(load_via_loader_quiet(env, loader, SHUZILM_DUHELPER_CLASS));
        let ex = clear_exception(env);
        if !du.is_null() && !ex {
            let specs = DU_APPLIED.lock().unwrap_or_else(|p| p.into_inner()).clone();
            register_confirmed(env, du, &specs);
        }
    }
}

// ---------------------------------------------------------------------------
// 4) 小米 IdProviderImpl 替身注入
//    快手（com.kuaishou.nebula）识别到厂商是小米后只反射
//    `com.android.id.impl.IdProviderImpl`（v88.a），LineageOS 没这个类就放弃、
//    不兜底走 MSA。这里往 App 的 PathClassLoader 里合并一段内存 dex 补出这个类，
//    并写入本轮配置的 oaid/vaid/aaid/udid。
// ---------------------------------------------------------------------------

const IDPROVIDER_CLASS: &str = "com.android.id.impl.IdProviderImpl";
/// 由 src/hooks/idprovider/IdProviderImpl.java 编译出的内存 dex（~1.2KB）。
const IDPROVIDER_DEX: &[u8] = include_bytes!("idprovider.dex");
/// 本进程的 app PathClassLoader 是否已合并过这段 dex（只合一次，避免重复追加）。
static IDPROVIDER_MERGED: AtomicBool = AtomicBool::new(false);

/// 把本轮配置的 oaid/vaid/aaid/udid 写进 IdProviderImpl 的静态字段。
unsafe fn set_idprovider_fields(env: *mut jni_sys::JNIEnv, cls: jni_sys::jclass) -> bool {
    unsafe {
        let api = &(**env).v1_2;
        let (oaid, vaid, aaid, udid) = {
            let Ok(g) = OAID_VALUES.read() else { return false };
            match g.as_ref() {
                Some(v) => (v.oaid.clone(), v.vaid.clone(), v.aaid.clone(), v.udid.clone()),
                None => return false,
            }
        };
        let mut ok = true;
        for (name, val) in [
            (c"sOaid", &oaid),
            (c"sVaid", &vaid),
            (c"sAaid", &aaid),
            (c"sUdid", &udid),
        ] {
            let fid = (api.GetStaticFieldID)(env, cls, name.as_ptr(), c"Ljava/lang/String;".as_ptr());
            if clear_exception(env) || fid.is_null() {
                ok = false;
                continue;
            }
            let js = new_jstring(env, val);
            (api.SetStaticObjectField)(env, cls, fid, js);
            (api.DeleteLocalRef)(env, js);
            if clear_exception(env) {
                ok = false;
            }
        }
        ok
    }
}

/// 往 App 的 PathClassLoader 里追加一段内存 dex，补出 com.android.id.impl.IdProviderImpl，
/// 并写入本轮配置的 OAID 四件套。已经能载到或注入成功返回 true。
/// 只在 poll_thread 的 native 线程里调用（每进程调一次；失败由 watch 循环再试）。
unsafe fn install_idprovider(env: *mut jni_sys::JNIEnv, app_loader: jni_sys::jobject) -> bool {
    unsafe {
        let iface = &**env;
        let api = &iface.v1_2;

        // 已经能载到（本进程之前注过，或系统自带）→ 只补写字段
        let existing = load_via_loader_quiet(env, app_loader, IDPROVIDER_CLASS);
        if !existing.is_null() {
            let ok = set_idprovider_fields(env, existing);
            (api.DeleteLocalRef)(env, existing);
            alog(&format!("idprovider: already resolvable, fields set={ok}"));
            return true;
        }
        clear_exception(env);

        if !IDPROVIDER_MERGED.load(Ordering::Acquire) {
            let mut refs = LocalRefs { env, refs: Vec::with_capacity(24) };

            // 1) ByteBuffer.allocateDirect(len) → put(dex) → position(0)
            let bb_cls = refs.keep((api.FindClass)(env, c"java/nio/ByteBuffer".as_ptr()));
            if clear_exception(env) || bb_cls.is_null() {
                alog("idprovider: FindClass ByteBuffer failed");
                return false;
            }
            let alloc = (api.GetStaticMethodID)(
                env,
                bb_cls,
                c"allocateDirect".as_ptr(),
                c"(I)Ljava/nio/ByteBuffer;".as_ptr(),
            );
            if clear_exception(env) || alloc.is_null() {
                alog("idprovider: GetStaticMethodID allocateDirect failed");
                return false;
            }
            let len = IDPROVIDER_DEX.len() as jni_sys::jint;
            let a_len = [jni_sys::jvalue { i: len }];
            let buf = refs.keep((api.CallStaticObjectMethodA)(env, bb_cls, alloc, a_len.as_ptr()));
            if clear_exception(env) || buf.is_null() {
                alog("idprovider: ByteBuffer.allocateDirect failed");
                return false;
            }
            let bytes = refs.keep((api.NewByteArray)(env, len));
            if clear_exception(env) || bytes.is_null() {
                alog("idprovider: NewByteArray failed");
                return false;
            }
            (api.SetByteArrayRegion)(env, bytes, 0, len, IDPROVIDER_DEX.as_ptr() as *const jni_sys::jbyte);
            if clear_exception(env) {
                alog("idprovider: SetByteArrayRegion failed");
                return false;
            }
            let put = (api.GetMethodID)(env, bb_cls, c"put".as_ptr(), c"([B)Ljava/nio/ByteBuffer;".as_ptr());
            if clear_exception(env) || put.is_null() {
                alog("idprovider: GetMethodID put failed");
                return false;
            }
            let a_put = [jni_sys::jvalue { l: bytes }];
            let put_ret = (api.CallObjectMethodA)(env, buf, put, a_put.as_ptr());
            if !put_ret.is_null() {
                (api.DeleteLocalRef)(env, put_ret);
            }
            if clear_exception(env) {
                alog("idprovider: ByteBuffer.put failed");
                return false;
            }
            let pos = (api.GetMethodID)(env, bb_cls, c"position".as_ptr(), c"(I)Ljava/nio/ByteBuffer;".as_ptr());
            if clear_exception(env) || pos.is_null() {
                alog("idprovider: GetMethodID position failed");
                return false;
            }
            let a_pos = [jni_sys::jvalue { i: 0 }];
            let pos_ret = (api.CallObjectMethodA)(env, buf, pos, a_pos.as_ptr());
            if !pos_ret.is_null() {
                (api.DeleteLocalRef)(env, pos_ret);
            }
            if clear_exception(env) {
                alog("idprovider: ByteBuffer.position failed");
                return false;
            }

            // 2) new InMemoryDexClassLoader(buf, app_loader)
            let idcl_cls = refs.keep((api.FindClass)(env, c"dalvik/system/InMemoryDexClassLoader".as_ptr()));
            if clear_exception(env) || idcl_cls.is_null() {
                alog("idprovider: FindClass InMemoryDexClassLoader failed");
                return false;
            }
            let ctor = (api.GetMethodID)(
                env,
                idcl_cls,
                c"<init>".as_ptr(),
                c"(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V".as_ptr(),
            );
            if clear_exception(env) || ctor.is_null() {
                alog("idprovider: GetMethodID InMemoryDexClassLoader.<init> failed");
                return false;
            }
            let a_ctor = [jni_sys::jvalue { l: buf }, jni_sys::jvalue { l: app_loader }];
            let dex_loader = refs.keep((api.NewObjectA)(env, idcl_cls, ctor, a_ctor.as_ptr()));
            if (api.ExceptionCheck)(env) || dex_loader.is_null() {
                let desc = take_exception_text(env);
                alog(&format!("idprovider: InMemoryDexClassLoader failed: {desc}"));
                return false;
            }

            // 3) 取 pathList / dexElements（签名已按设备 core-libart 的 dexdump 核对）
            let bdcl_cls = refs.keep((api.FindClass)(env, c"dalvik/system/BaseDexClassLoader".as_ptr()));
            if clear_exception(env) || bdcl_cls.is_null() {
                alog("idprovider: FindClass BaseDexClassLoader failed");
                return false;
            }
            let path_list_fid = (api.GetFieldID)(
                env,
                bdcl_cls,
                c"pathList".as_ptr(),
                c"Ldalvik/system/DexPathList;".as_ptr(),
            );
            if clear_exception(env) || path_list_fid.is_null() {
                alog("idprovider: GetFieldID pathList failed");
                return false;
            }
            let dpl_cls = refs.keep((api.FindClass)(env, c"dalvik/system/DexPathList".as_ptr()));
            if clear_exception(env) || dpl_cls.is_null() {
                alog("idprovider: FindClass DexPathList failed");
                return false;
            }
            let dex_elems_fid = (api.GetFieldID)(
                env,
                dpl_cls,
                c"dexElements".as_ptr(),
                c"[Ldalvik/system/DexPathList$Element;".as_ptr(),
            );
            if clear_exception(env) || dex_elems_fid.is_null() {
                alog("idprovider: GetFieldID dexElements failed");
                return false;
            }
            let app_pl = refs.keep((api.GetObjectField)(env, app_loader, path_list_fid));
            let new_pl = refs.keep((api.GetObjectField)(env, dex_loader, path_list_fid));
            if clear_exception(env) || app_pl.is_null() || new_pl.is_null() {
                alog("idprovider: pathList null");
                return false;
            }
            let app_elems = refs.keep((api.GetObjectField)(env, app_pl, dex_elems_fid));
            let new_elems = refs.keep((api.GetObjectField)(env, new_pl, dex_elems_fid));
            if clear_exception(env) || app_elems.is_null() || new_elems.is_null() {
                alog("idprovider: dexElements null");
                return false;
            }

            // 4) 合并：app 原数组 + 内存 dex 的 Element，写回 app 的 DexPathList.dexElements
            let app_n = (api.GetArrayLength)(env, app_elems);
            let new_n = (api.GetArrayLength)(env, new_elems);
            // 必须用 DexPathList$Element 类来建新数组：之前用 java/lang/Object 建出 Object[] 写回
            // dexElements 字段，JNI 不校验类型所以能过，但 App 里自己合并 dexElements 的加固壳
            // （如芒果TV的 MgJiaGuProxyApplication）再 field.set 时就会因 Element[] vs Object[] 崩掉。
            let mut elem_cls: jni_sys::jclass = ptr::null_mut();
            for (arr, n) in [(app_elems, app_n), (new_elems, new_n)] {
                if elem_cls.is_null() && n > 0 {
                    let e0 = (api.GetObjectArrayElement)(env, arr, 0);
                    if !(api.ExceptionCheck)(env) && !e0.is_null() {
                        elem_cls = (api.GetObjectClass)(env, e0);
                    }
                    clear_exception(env);
                    if !e0.is_null() {
                        (api.DeleteLocalRef)(env, e0);
                    }
                }
            }
            if elem_cls.is_null() {
                elem_cls = (api.FindClass)(env, c"dalvik/system/DexPathList$Element".as_ptr());
                clear_exception(env);
            }
            if elem_cls.is_null() {
                alog("idprovider: cannot resolve DexPathList$Element");
                return false;
            }
            let merged = refs.keep((api.NewObjectArray)(env, app_n + new_n, elem_cls, ptr::null_mut()));
            if clear_exception(env) || merged.is_null() {
                alog("idprovider: NewObjectArray failed");
                return false;
            }
            for i in 0..app_n {
                let e = (api.GetObjectArrayElement)(env, app_elems, i);
                if clear_exception(env) || e.is_null() {
                    continue;
                }
                (api.SetObjectArrayElement)(env, merged, i, e);
                (api.DeleteLocalRef)(env, e);
                clear_exception(env);
            }
            for j in 0..new_n {
                let e = (api.GetObjectArrayElement)(env, new_elems, j);
                if clear_exception(env) || e.is_null() {
                    continue;
                }
                (api.SetObjectArrayElement)(env, merged, app_n + j, e);
                (api.DeleteLocalRef)(env, e);
                clear_exception(env);
            }
            (api.SetObjectField)(env, app_pl, dex_elems_fid, merged);
            if clear_exception(env) {
                alog("idprovider: SetObjectField dexElements failed");
                return false;
            }
            IDPROVIDER_MERGED.store(true, Ordering::Release);
            alog(&format!("idprovider: dexElements merged ({app_n}+{new_n})"));
        }

        // 5) 合并后再用 App 的 loader 载入替身类，把本轮的值写进静态字段
        let cls = load_via_loader(env, app_loader, IDPROVIDER_CLASS);
        if cls.is_null() {
            alog("idprovider: loadClass failed after merge");
            return false;
        }
        let ok = set_idprovider_fields(env, cls);
        (api.DeleteLocalRef)(env, cls);
        if ok {
            alog("idprovider: class ready, fields set");
        } else {
            alog("idprovider: class loaded but fields set failed");
        }
        ok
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

    // 阶段一：拿到 App 真正的 PathClassLoader
    //  - 首选 ActivityThread.mBoundApplication.info.getClassLoader()（LoadedApk.mClassLoader）
    //  - 备选主线程 contextCL：但它可能还是系统加载器 PathClassLoader["."]（载不到 App 的类），
    //    或被包成 LoadedApk$WarningContextClassLoader；必须真能载到目标类之一才认。
    let mut app_loader_g: jni_sys::jobject = ptr::null_mut();
    let mut last_wait_reason: &str = "";
    loop {
        let mut refs = LocalRefs { env, refs: Vec::with_capacity(24) };
        let api = unsafe { &(**env).v1_2 };
        let mut loader_opt: Option<jni_sys::jobject> = None;
        let mut src = "";
        match unsafe { activity_thread_loader(env, &mut refs) } {
            Ok(l) => {
                loader_opt = Some(l);
                src = "ActivityThread";
            }
            Err(reason) => {
                if reason != last_wait_reason {
                    alog(&format!("activity_thread loader wait: {reason}"));
                    last_wait_reason = reason;
                }
            }
        }
        if loader_opt.is_none() {
            if let Ok(l) = unsafe { main_thread_loader(env, &mut refs) } {
                if !l.is_null() {
                    let cn = unsafe { class_name_of(env, l) };
                    if !cn.ends_with("WarningContextClassLoader") {
                        for probe in [IDM_CLASS, BUN_E_CLASS, SHUZILM_DUHELPER_CLASS] {
                            let c = unsafe { load_via_loader_quiet(env, l, probe) };
                            if !c.is_null() {
                                unsafe { (api.DeleteLocalRef)(env, c) };
                                loader_opt = Some(l);
                                src = "mainThread CCL(probe ok)";
                                break;
                            }
                            unsafe { clear_exception(env) };
                        }
                    }
                }
            }
        }
        if let Some(l) = loader_opt {
            let cn = unsafe { class_name_of(env, l) };
            alog(&format!("app loader: {cn} (from {src})"));
            let g = unsafe { (api.NewGlobalRef)(env, l) };
            if !g.is_null() {
                app_loader_g = g;
            }
        }
        drop(refs);
        if !app_loader_g.is_null() {
            break;
        }
        if Instant::now() >= deadline {
            alog("timeout waiting for app classloader");
            unsafe {
                let inv = &**vm;
                (inv.v1_2.DetachCurrentThread)(vm);
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    APP_LOADER.store(app_loader_g as usize, Ordering::Release);
    alog("app classloader captured");

    // 马上注 IdProviderImpl 替身（快手：小米分支只认这个类）——越早越好，赶在 App 首次查 OAID 前
    let mut idprov_ok = unsafe { install_idprovider(env, app_loader_g) };
    if !idprov_ok {
        alog("idprovider: first attempt failed, will retry");
    }

    // 阶段二：逐个安装钩子（类不存在就跳过，不耽误其它钩子）
    let names = ["IdentifierManager", "bun.e(native)", "shuzilm DUHelper"];
    let mut pending = [true, true, true];
    let mut fail_logged = [false; 3];
    loop {
        for i in 0..3usize {
            if !pending[i] {
                continue;
            }
            let outcome = unsafe {
                match i {
                    0 => try_identifier_manager(env, app_loader_g),
                    1 => try_bun_e(env, app_loader_g),
                    _ => try_shuzilm(env, app_loader_g),
                }
            };
            match outcome {
                Outcome::Installed => {
                    alog(&format!("hooked: {}", names[i]));
                    pending[i] = false;
                }
                Outcome::ClassMissing => {
                    alog(&format!("class missing, skip: {}", names[i]));
                    pending[i] = false;
                }
                Outcome::Unsupported(e) => {
                    alog(&format!("unsupported version, skip: {} ({e})", names[i]));
                    pending[i] = false;
                }
                Outcome::Wait(_) => {}
                Outcome::Failed(e) => {
                    if !fail_logged[i] {
                        fail_logged[i] = true;
                        alog(&format!("hook not ready: {} ({e})", names[i]));
                    }
                }
            }
        }
        if !pending.iter().any(|p| *p) {
            break;
        }
        if Instant::now() >= deadline {
            alog("some hooks timed out");
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    alog("all oaid hooks settled");

    // 阶段三（常驻盯防）：第三方 .so 晚加载时 JNI_OnLoad 会把绑定重注册回原版，
    // 所以周期性地静默重挂 + 钉住数盟 AIClient 的门闸字段（isf / f3757a）。
    // 前 30 秒 120ms 一轮，之后 1s 一轮，线程常驻。
    let watch_start = Instant::now();
    let mut logged_ready = false;
    loop {
        unsafe {
            reapply_hooks_quiet(env, app_loader_g);
            if !idprov_ok {
                idprov_ok = install_idprovider(env, app_loader_g);
                if idprov_ok {
                    alog("idprovider: retry succeeded");
                }
            }
            if force_shuzilm_ready(env, app_loader_g) && !logged_ready {
                logged_ready = true;
                alog("shuzilm AIClient.isf/f3757a pinned");
            }
        }
        let nap = if watch_start.elapsed() < Duration::from_secs(30) {
            120
        } else {
            1000
        };
        std::thread::sleep(Duration::from_millis(nap));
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