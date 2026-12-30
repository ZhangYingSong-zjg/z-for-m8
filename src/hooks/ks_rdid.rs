// SPDX-License-Identifier: GPL-3.0-or-later
// 自研：快手 DFP 随机设备号（rdid）伪装——只在目标 App 进程内生效
//
// 背景：快手极速版 DeviceIdManager.readNewRandomDeviceId() 在本地没有缓存时，
// 走 EngineProxy.gRdi2() -> Watermelon.jniCommand(1114129, null, null, null)
// 取得 romId 原始串，MD5 后截 [16,32) 作为 new_random_android_id（rdid）。
// 这个 jniCommand 是 libksse.so 用 RegisterNatives 挂到 Watermelon 类上的 native 方法。
//
// 做法：在 App 进程里把 Watermelon.jniCommand 重挂到我们的实现：
//   - cmd == 1114129（gRdi2 / romId）→ 返回配置里的 ks_rdid 串（每轮换，rdid 跟着变）
//   - 其它 cmd → 原样转发给真正的实现
//
// 原函数地址的取法：jmethodID 就是 ArtMethod*，native 方法的 data_ 槽指向 JNI
// 实现地址，这个地址落在 libksse.so 的映射范围内。读 /proc/self/maps 拿 libksse.so
// 的地址范围，再扫 ArtMethod 头部若干指针槽，命中就拿到原函数（不依赖具体版本偏移）。
//
// 时序：post_app_specialize 后起一个常驻线程，等 App 的 PathClassLoader 就绪后
// 立即载入 Watermelon 类并轮询；libksse.so 一映射进来（data_ 落进它的范围）就重挂。
// 后续 JNI_OnLoad 若把绑定改回原版，线程会再挂回去（同 OAID 兜底的做法）。

use std::ffi::{c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use jni::EnvUnowned;
use jni::sys as jni_sys;

use super::msa_oaid::{
    LocalRefs, activity_thread_loader, alog, clear_exception, load_via_loader, new_jstring,
};

const WATERMELON_CLASS: &str = "com.kuaishou.dfp.envdetect.jni.Watermelon";
const JNI_COMMAND_SIG: &std::ffi::CStr =
    c"(ILjava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;";
/// gRdi2（romId）对应的 jniCommand 指令号
const CMD_GRDI2: jni_sys::jint = 1114129;

/// 配置里的 ks_rdid 串（每轮一个随机值）
static KS_RDID: RwLock<Option<String>> = RwLock::new(None);
static KS_PENDING: AtomicBool = AtomicBool::new(false);
static KS_STARTED: AtomicBool = AtomicBool::new(false);
/// 原版 jniCommand 的 native 函数地址（从 ArtMethod 抓到）
static KS_ORIG: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
/// 是否成功挂上过（用于日志节流）
static KS_HOOKED_ONCE: AtomicBool = AtomicBool::new(false);

fn rdid_value() -> Option<String> {
    let guard = KS_RDID.read().ok()?;
    guard.clone()
}

type JniCommandFn = unsafe extern "system" fn(
    *mut jni_sys::JNIEnv,
    jni_sys::jobject,
    jni_sys::jint,
    jni_sys::jobject,
    jni_sys::jobject,
    jni_sys::jobject,
) -> jni_sys::jobject;

unsafe extern "system" fn hooked_jni_command(
    env: *mut jni_sys::JNIEnv,
    thiz: jni_sys::jobject,
    cmd: jni_sys::jint,
    a: jni_sys::jobject,
    b: jni_sys::jobject,
    c: jni_sys::jobject,
) -> jni_sys::jobject {
    if cmd == CMD_GRDI2 {
        if let Some(value) = rdid_value() {
            alog(&format!("ks_rdid: jniCommand({cmd}) -> {value}"));
            return unsafe { new_jstring(env, &value) };
        }
    }
    let orig = KS_ORIG.load(Ordering::Acquire);
    if orig.is_null() {
        alog(&format!(
            "ks_rdid: jniCommand({cmd}) original not captured, return null"
        ));
        return ptr::null_mut();
    }
    let f: JniCommandFn = unsafe { std::mem::transmute(orig) };
    unsafe { f(env, thiz, cmd, a, b, c) }
}

/// 读 /proc/self/maps，返回 libksse.so 的映射范围列表（start, end）。
fn libksse_ranges() -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let Ok(text) = std::fs::read_to_string("/proc/self/maps") else {
        return out;
    };
    for line in text.lines() {
        if !line.contains("libksse.so") {
            continue;
        }
        let Some(range) = line.split_whitespace().next() else {
            continue;
        };
        let Some((s, e)) = range.split_once('-') else {
            continue;
        };
        if let (Ok(st), Ok(en)) = (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16)) {
            out.push((st, en));
        }
    }
    out
}

/// 扫 ArtMethod 头部的指针槽，找一个落在 libksse.so 映射内的（native data_ 槽）。
unsafe fn scan_libksse_ptr(mid: jni_sys::jmethodID, ranges: &[(usize, usize)]) -> Option<usize> {
    let base = (mid as usize) as *const usize;
    for i in 0..8usize {
        let w = unsafe { ptr::read_unaligned(base.add(i)) };
        if ranges.iter().any(|&(s, e)| w >= s && w < e) {
            return Some(w);
        }
    }
    None
}

/// 尝试挂一次：类能载到 + libksse 已映射 + 从 ArtMethod 抓到原函数 → RegisterNatives。
unsafe fn try_hook(env: *mut jni_sys::JNIEnv, loader: jni_sys::jobject) -> bool {
    unsafe {
        let iface = &**env;
        let api = &iface.v1_2;
        let mut refs = LocalRefs {
            env,
            refs: Vec::with_capacity(8),
        };
        let cls = refs.keep(load_via_loader(env, loader, WATERMELON_CLASS));
        if cls.is_null() || clear_exception(env) {
            return false;
        }
        let mid = (api.GetMethodID)(
            env,
            cls,
            c"jniCommand".as_ptr(),
            JNI_COMMAND_SIG.as_ptr(),
        );
        if mid.is_null() || clear_exception(env) {
            return false;
        }
        let ranges = libksse_ranges();
        if ranges.is_empty() {
            return false;
        }
        let Some(orig) = scan_libksse_ptr(mid, &ranges) else {
            return false;
        };
        KS_ORIG.store(orig as *mut c_void, Ordering::Release);
        let mut methods = [jni_sys::JNINativeMethod {
            name: c"jniCommand".as_ptr() as *mut c_char,
            signature: JNI_COMMAND_SIG.as_ptr() as *mut c_char,
            fnPtr: hooked_jni_command as *mut c_void,
        }];
        let rc = (api.RegisterNatives)(
            env,
            cls,
            methods.as_mut_ptr(),
            methods.len() as jni_sys::jint,
        );
        if rc != 0 || clear_exception(env) {
            alog(&format!("ks_rdid: RegisterNatives rc={rc}"));
            return false;
        }
        alog(&format!("ks_rdid: hooked Watermelon.jniCommand orig=0x{orig:x}"));
        true
    }
}

fn ks_poll_thread(vm: *mut jni_sys::JavaVM) {
    let mut penv: *mut c_void = ptr::null_mut();
    let mut attached = false;
    for _ in 1..=40 {
        let mut cur: *mut c_void = ptr::null_mut();
        let rc = unsafe {
            let inv = &**vm;
            (inv.v1_2.AttachCurrentThread)(vm, &mut cur, ptr::null_mut())
        };
        if rc == 0 && !cur.is_null() {
            penv = cur;
            attached = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if !attached {
        alog("ks_rdid: AttachCurrentThread failed");
        return;
    }
    let env = penv as *mut jni_sys::JNIEnv;
    alog("ks_rdid: poll thread attached");

    // 阶段一：等 App 真正的 PathClassLoader
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut loader: jni_sys::jobject = ptr::null_mut();
    loop {
        let mut refs = LocalRefs {
            env,
            refs: Vec::with_capacity(16),
        };
        let iface = unsafe { &**env };
        let api = unsafe { &iface.v1_2 };
        if let Ok(l) = unsafe { activity_thread_loader(env, &mut refs) } {
            if !l.is_null() {
                let g = unsafe { (api.NewGlobalRef)(env, l) };
                if !g.is_null() {
                    loader = g;
                }
            }
        }
        drop(refs);
        if !loader.is_null() {
            break;
        }
        if Instant::now() >= deadline {
            alog("ks_rdid: timeout waiting app classloader");
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    alog("ks_rdid: app classloader captured");

    // 阶段二：常驻轮询挂 hook（JNI_OnLoad 可能把绑定改回原版，要反复盯）
    let start = Instant::now();
    let mut last_note = Instant::now() - Duration::from_secs(60);
    loop {
        let hooked = unsafe { try_hook(env, loader) };
        if hooked {
            KS_HOOKED_ONCE.store(true, Ordering::Release);
        } else if !KS_HOOKED_ONCE.load(Ordering::Acquire)
            && last_note.elapsed() >= Duration::from_secs(5)
        {
            last_note = Instant::now();
            alog("ks_rdid: waiting for Watermelon class / libksse mapping ...");
        }
        let elapsed = start.elapsed();
        let nap = if elapsed < Duration::from_secs(5) {
            2
        } else if elapsed < Duration::from_secs(60) {
            100
        } else {
            1000
        };
        std::thread::sleep(Duration::from_millis(nap));
    }
}

/// 在 pre_app_specialize 调用：记下本进程的 ks_rdid 配置，标记待启动。
pub(super) fn install(rdid: Option<&str>) -> bool {
    let Some(value) = rdid.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    match KS_RDID.write() {
        Ok(mut guard) => *guard = Some(value.to_string()),
        Err(_) => {
            alog("ks_rdid: KS_RDID lock poisoned");
            return false;
        }
    }
    KS_PENDING.store(true, Ordering::Release);
    alog(&format!("ks_rdid: install requested rdid={value}"));
    true
}

/// 在 post_app_specialize 调用：起常驻线程（zygote 状态下 ART 拒绝 Attach）。
pub(super) fn start(env: &mut EnvUnowned) {
    if !KS_PENDING.swap(false, Ordering::AcqRel) {
        return;
    }
    if KS_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let raw_env = env.as_raw();
    if raw_env.is_null() {
        alog("ks_rdid: raw env null");
        return;
    }
    let mut vm: *mut jni_sys::JavaVM = ptr::null_mut();
    let rc = unsafe {
        let iface = &**raw_env;
        (iface.v1_2.GetJavaVM)(raw_env, &mut vm)
    };
    if rc != 0 || vm.is_null() {
        alog(&format!("ks_rdid: GetJavaVM failed rc={rc}"));
        return;
    }
    let vm_addr = vm as usize;
    let spawned = std::thread::Builder::new()
        .name("zfm-ks-rdid".to_string())
        .spawn(move || {
            ks_poll_thread(vm_addr as *mut jni_sys::JavaVM);
        });
    if let Err(e) = spawned {
        alog(&format!("ks_rdid: spawn poll thread failed: {e}"));
        return;
    }
    alog("ks_rdid: poll thread spawned");
}
