// SPDX-License-Identifier: GPL-3.0-or-later
// 自研：快手云发码设备号（did，AppEnv.DEVICE_ID）强制替换——只在目标 App 进程内生效
//
// 背景：快手极速版启动先读本地缓存 did（MMKV gifshow1/android_c_id_10560），再走云发码，
// 云发码回调 com.kwai.framework.deviceid.h$a.onGetDid() 里把云端返回的 did 写进
// v4a.a.a（AppEnv.DEVICE_ID 静态字段）。服务端一直回老 did，清数据/换参数都改不掉。
//
// 做法：post_app_specialize 后起一个常驻线程，等 App 的 PathClassLoader 就绪，
// 轮询 v4a.a.a：只要不是配置里的 ks_did，就地 SetStaticObjectField 盖回配置值。
// onGetDid 把老 did 写回后，下一次轮询（毫秒级）又会盖成新 did。
//
// 反编译出处：classes11.dex v4a.a（public static String a = "ANDROID_UNKNOWN"）。

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use jni::EnvUnowned;
use jni::sys as jni_sys;

use super::msa_oaid::{
    LocalRefs, activity_thread_loader, alog, clear_exception, load_via_loader_quiet, new_jstring,
};

const APPENV_CLASS: &str = "v4a.a";
const APPENV_DID_FIELD: &std::ffi::CStr = c"a";
const APPENV_DID_SIG: &std::ffi::CStr = c"Ljava/lang/String;";

/// 配置里的 ks_did 串（每轮一个随机值）
static KS_DID: RwLock<Option<String>> = RwLock::new(None);
static KS_PENDING: AtomicBool = AtomicBool::new(false);
static KS_STARTED: AtomicBool = AtomicBool::new(false);

fn did_value() -> Option<String> {
    let guard = KS_DID.read().ok()?;
    guard.clone()
}

/// 把 Java String 读成 Rust String（null 返回 None）。
unsafe fn jstring_to_rust(env: *mut jni_sys::JNIEnv, js: jni_sys::jobject) -> Option<String> {
    if js.is_null() {
        return None;
    }
    unsafe {
        let iface = &**env;
        let api = &iface.v1_2;
        let utf = (api.GetStringUTFChars)(env, js, ptr::null_mut());
        if utf.is_null() {
            clear_exception(env);
            return None;
        }
        let out = std::ffi::CStr::from_ptr(utf).to_string_lossy().into_owned();
        (api.ReleaseStringUTFChars)(env, js, utf);
        Some(out)
    }
}

fn ks_did_poll_thread(vm: *mut jni_sys::JavaVM) {
    let target = match did_value() {
        Some(v) => v,
        None => {
            alog("ks_did: no target did configured");
            return;
        }
    };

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
        alog("ks_did: AttachCurrentThread failed");
        return;
    }
    let env = penv as *mut jni_sys::JNIEnv;
    alog(&format!("ks_did: poll thread attached target={target}"));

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
            alog("ks_did: timeout waiting app classloader");
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    alog("ks_did: app classloader captured");

    // 阶段二：常驻轮询，发现 v4a.a.a 不是目标值就改回去
    let start = Instant::now();
    let mut set_count: u64 = 0;
    let mut last_log = Instant::now() - Duration::from_secs(600);
    let mut last_miss_log = Instant::now() - Duration::from_secs(600);
    loop {
        let mut replaced_from: Option<String> = None;
        let mut pass_ok = false;
        {
            let mut refs = LocalRefs {
                env,
                refs: Vec::with_capacity(8),
            };
            let iface = unsafe { &**env };
            let api = unsafe { &iface.v1_2 };
            let cls = refs.keep(unsafe { load_via_loader_quiet(env, loader, APPENV_CLASS) });
            if !cls.is_null() && unsafe { !clear_exception(env) } {
                let fid = unsafe {
                    (api.GetStaticFieldID)(
                        env,
                        cls,
                        APPENV_DID_FIELD.as_ptr(),
                        APPENV_DID_SIG.as_ptr(),
                    )
                };
                if !fid.is_null() && unsafe { !clear_exception(env) } {
                    let cur = refs.keep(unsafe { (api.GetStaticObjectField)(env, cls, fid) });
                    let cur_str = if cur.is_null() {
                        None
                    } else {
                        unsafe { jstring_to_rust(env, cur) }
                    };
                    if cur_str.as_deref() == Some(target.as_str()) {
                        pass_ok = true;
                    } else {
                        let js = unsafe { new_jstring(env, &target) };
                        if !js.is_null() {
                            unsafe { (api.SetStaticObjectField)(env, cls, fid, js) };
                            let _ = unsafe { clear_exception(env) };
                            unsafe { (api.DeleteLocalRef)(env, js) };
                            pass_ok = true;
                            replaced_from =
                                Some(cur_str.unwrap_or_else(|| "<null>".to_string()));
                        }
                    }
                }
            }
        }

        if let Some(old) = replaced_from {
            set_count += 1;
            if last_log.elapsed() >= Duration::from_millis(1000) {
                last_log = Instant::now();
                alog(&format!(
                    "ks_did: AppEnv.DEVICE_ID {old} -> {target} (set #{set_count})"
                ));
            }
        } else if !pass_ok && last_miss_log.elapsed() >= Duration::from_secs(5) {
            last_miss_log = Instant::now();
            alog("ks_did: waiting for v4a.a / field a ...");
        }

        let elapsed = start.elapsed();
        let nap = if elapsed < Duration::from_secs(15) {
            3
        } else if elapsed < Duration::from_secs(60) {
            10
        } else {
            100
        };
        std::thread::sleep(Duration::from_millis(nap));
    }
}

/// 在 pre_app_specialize 调用：记下本进程的 ks_did 配置，标记待启动。
pub(super) fn install(did: Option<&str>) -> bool {
    let Some(value) = did.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    match KS_DID.write() {
        Ok(mut guard) => *guard = Some(value.to_string()),
        Err(_) => {
            alog("ks_did: KS_DID lock poisoned");
            return false;
        }
    }
    KS_PENDING.store(true, Ordering::Release);
    alog(&format!("ks_did: install requested did={value}"));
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
        alog("ks_did: raw env null");
        return;
    }
    let mut vm: *mut jni_sys::JavaVM = ptr::null_mut();
    let rc = unsafe {
        let iface = &**raw_env;
        (iface.v1_2.GetJavaVM)(raw_env, &mut vm)
    };
    if rc != 0 || vm.is_null() {
        alog(&format!("ks_did: GetJavaVM failed rc={rc}"));
        return;
    }
    let vm_addr = vm as usize;
    let spawned = std::thread::Builder::new()
        .name("zfm-ks-did".to_string())
        .spawn(move || {
            ks_did_poll_thread(vm_addr as *mut jni_sys::JavaVM);
        });
    if let Err(e) = spawned {
        alog(&format!("ks_did: spawn poll thread failed: {e}"));
        return;
    }
    alog("ks_did: poll thread spawned");
}
