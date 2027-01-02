// SPDX-License-Identifier: GPL-3.0-or-later
// 自研：SIM 推送回调（TelephonyCallback → IPhoneStateListener）代理。
//
// 系统服务 TelephonyRegistry 会把真实的 ServiceState / SignalStrength / CellInfo /
// DataConnectionState / TelephonyDisplayInfo 用 oneway 事务主动推给 App 注册时传过去的
// IPhoneStateListener binder（走 App 进程的 Binder.onTransact，不经过 BinderProxy.transactNative，
// 所以拦系统服务回包那套碰不到它）。
//
// 做法（全程只在当前 App 进程内存里）：
// 1) binder.rs 拦到 ITelephonyRegistry.listenWithEventList(4) 的请求 Parcel 时调
//    wrap_listen：用进程内 InMemoryDexClassLoader 载入 phonestate.dex 里的
//    zf.telephony.PhoneStateProxy，把请求里的 listener binder 原位替换成代理 binder；
// 2) 回调进来时代理的 onTransact 调本文件的 nativeOnTransact：按事件号造伪造对象，
//    写一个新 Parcel 调原 binder.transact（本地 binder 直接同步走原 onTransact），
//    原 IPhoneStateListenerStub 照常把伪造对象分发给 App 的 executor；
// 3) 其它事件（通话状态等）原样转发。

use std::ffi::{c_char, c_void};
use std::mem::ManuallyDrop;
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::JObject;
use jni::sys as jni_sys;
use jni::{Env, EnvUnowned, jni_sig, jni_str};
use log::{info, warn};

use super::binder::{self, BinderConfig};

#[cfg(target_os = "android")]
#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_print(prio: i32, tag: *const c_char, fmt: *const c_char, ...) -> i32;
}

/// 运行期 file_logger 在 App 进程里只缓冲不落盘（同 msa_oaid::alog），直接写 logcat 方便真机核对。
pub(super) fn alog(msg: &str) {
    #[cfg(target_os = "android")]
    if let Ok(c) = std::ffi::CString::new(msg) {
        unsafe {
            __android_log_print(4, c"ZFPHONE".as_ptr(), c"%s".as_ptr(), c.as_ptr());
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = msg;
}

/// 由 src/hooks/phoneproxy/PhoneStateProxy.java 编译出的内存 dex（~3KB）。
const PHONE_PROXY_DEX: &[u8] = include_bytes!("phonestate.dex");
const PHONE_PROXY_CLASS: &str = "zf.telephony.PhoneStateProxy";
const NET_PROXY_CLASS: &str = "zf.telephony.NetworkMessengerProxy";
const LISTENER_DESCRIPTOR: &str = "com.android.internal.telephony.IPhoneStateListener";

/// zf.telephony.PhoneStateProxy 的 jclass 全局引用（0 = 尚未加载）。
static PROXY_CLASS_GLOBAL: AtomicUsize = AtomicUsize::new(0);
/// PhoneStateProxy.rewriteListen(Parcel)Landroid/os/Parcel; 的方法 ID。
static REWRITE_LISTEN_MID: AtomicUsize = AtomicUsize::new(0);
/// zf.telephony.NetworkMessengerProxy 的 jclass 全局引用（0 = 尚未加载）。
static NET_PROXY_CLASS_GLOBAL: AtomicUsize = AtomicUsize::new(0);
/// NetworkMessengerProxy.rewriteListen(Parcel)Landroid/os/Parcel; 的方法 ID。
static REWRITE_NET_LISTEN_MID: AtomicUsize = AtomicUsize::new(0);
/// NetworkMessengerProxy.rewriteRequest(Parcel)Landroid/os/Parcel; 的方法 ID。
static REWRITE_NET_REQUEST_MID: AtomicUsize = AtomicUsize::new(0);
/// 已伪造的推送回调计数（日志限流用）。
static DELIVER_COUNT: AtomicU32 = AtomicU32::new(0);
/// nativeOnTransact 进入次数（logcat 诊断限流用）。
static PUSH_COUNT: AtomicU32 = AtomicU32::new(0);
/// 预造的假对象（全局引用地址，0 = 尚未准备）。
static TPL_SS: AtomicUsize = AtomicUsize::new(0);
static TPL_SIG: AtomicUsize = AtomicUsize::new(0);
static TPL_CELLS: AtomicUsize = AtomicUsize::new(0);
static TPL_DISPLAY: AtomicUsize = AtomicUsize::new(0);
static TPL_READY: AtomicBool = AtomicBool::new(false);
static TPL_LOCK: Mutex<()> = Mutex::new(());

unsafe fn to_global(env: *mut jni_sys::JNIEnv, obj: &JObject) -> usize {
    if env.is_null() {
        return 0;
    }
    unsafe {
        let api = &(**env).v1_2;
        let g = (api.NewGlobalRef)(env, obj.as_raw());
        if g.is_null() {
            0
        } else {
            g as usize
        }
    }
}

/// 在可信 JNI 上下文（binder.rs 的 hooked_transact_native，调用方是 boot class BinderProxy）里
/// 预先把假 ServiceState / SignalStrength / CellInfo 列表 / TelephonyDisplayInfo 造好缓存成全局引用。
/// 原因：推送到达时代理类的 native 方法属于 App 域（InMemoryDexClassLoader），ART 会拦对 @hide
/// 构造器/字段的 JNI 查找（报 NoSuchMethodError）；预造好对象后，回调里只用公开的 Parcel API
/// 序列化它们即可。
pub(super) fn prepare_templates(jenv: &mut Env, raw_env: *mut jni_sys::JNIEnv) {
    if TPL_READY.load(Ordering::Acquire) {
        return;
    }
    let Ok(_guard) = TPL_LOCK.lock() else {
        return;
    };
    if TPL_READY.load(Ordering::Acquire) {
        return;
    }
    let Some(cfg) = binder::binder_config() else {
        alog("tpl: binder_config None");
        return;
    };
    if !cfg.force_cellular {
        return;
    }
    let env = raw_env;

    let Some(ss) = binder::sim_build_service_state(jenv, cfg) else {
        jenv.exception_clear();
        alog("tpl: sim_build_service_state failed");
        return;
    };
    let ss_g = unsafe { to_global(env, &ss) };
    let Some(sig) = binder::sim_build_signal_strength(jenv, cfg) else {
        jenv.exception_clear();
        alog("tpl: sim_build_signal_strength failed");
        return;
    };
    let sig_g = unsafe { to_global(env, &sig) };
    let Some(info) = binder::sim_build_cell_info(jenv, cfg) else {
        jenv.exception_clear();
        alog("tpl: sim_build_cell_info failed");
        return;
    };
    let Some(list) = binder::new_array_list(jenv) else {
        alog("tpl: new_array_list failed");
        return;
    };
    binder::array_list_add(jenv, &list, &info);
    let cells_g = unsafe { to_global(env, &list) };
    let Ok(dcls) = jenv.find_class(jni_str!("android/telephony/TelephonyDisplayInfo")) else {
        jenv.exception_clear();
        alog("tpl: find TelephonyDisplayInfo failed");
        return;
    };
    let net = cfg.mobile_network.telephony_type_code();
    let dobj = jenv.new_object(
        &dcls,
        jni_sig!("(II)V"),
        &[
            jni::objects::JValue::Int(net),
            jni::objects::JValue::Int(0),
        ],
    );
    let Ok(dobj) = dobj else {
        jenv.exception_clear();
        alog("tpl: new TelephonyDisplayInfo failed");
        return;
    };
    let disp_g = unsafe { to_global(env, &dobj) };
    if ss_g == 0 || sig_g == 0 || cells_g == 0 || disp_g == 0 {
        alog("tpl: NewGlobalRef failed");
        return;
    }
    TPL_SS.store(ss_g, Ordering::Release);
    TPL_SIG.store(sig_g, Ordering::Release);
    TPL_CELLS.store(cells_g, Ordering::Release);
    TPL_DISPLAY.store(disp_g, Ordering::Release);
    TPL_READY.store(true, Ordering::Release);
    alog("tpl: fake objects cached");
}
/// 加载/RegisterNatives 只做一次，串行化避免并发首次加载。
static INIT_LOCK: Mutex<()> = Mutex::new(());

unsafe fn clear_exception(env: *mut jni_sys::JNIEnv) -> bool {
    unsafe {
        let api = &(**env).v1_2;
        let pending = (api.ExceptionCheck)(env);
        if pending {
            (api.ExceptionClear)(env);
        }
        pending
    }
}

unsafe fn new_jstring(env: *mut jni_sys::JNIEnv, value: &str) -> jni_sys::jstring {
    unsafe {
        let api = &(**env).v1_2;
        let utf16: Vec<u16> = value.encode_utf16().collect();
        (api.NewString)(env, utf16.as_ptr(), utf16.len() as jni_sys::jsize)
    }
}

/// 首次调用时把 phonestate.dex 用 InMemoryDexClassLoader 载入本进程，注册 nativeOnTransact，
/// 缓存 jclass 全局引用和 wrapListen 方法 ID。只在 App 进程内生效，不改任何系统状态。
unsafe fn ensure_phone_proxy(env: *mut jni_sys::JNIEnv) -> bool {
    if env.is_null() {
        return false;
    }
    if PROXY_CLASS_GLOBAL.load(Ordering::Acquire) != 0 {
        return true;
    }
    let Ok(_guard) = INIT_LOCK.lock() else {
        return false;
    };
    if PROXY_CLASS_GLOBAL.load(Ordering::Acquire) != 0 {
        return true;
    }
    unsafe {
        let api = &(**env).v1_2;
        let cat = |msg: &str| {
            warn!("phonestate: {msg}");
            alog(&format!("ensure: {msg}"));
        };

        // 1) ByteBuffer.allocateDirect(len) → put(dex) → position(0)
        let bb_cls = (api.FindClass)(env, c"java/nio/ByteBuffer".as_ptr());
        if clear_exception(env) || bb_cls.is_null() {
            cat("FindClass ByteBuffer failed");
            return false;
        }
        let alloc = (api.GetStaticMethodID)(
            env,
            bb_cls,
            c"allocateDirect".as_ptr(),
            c"(I)Ljava/nio/ByteBuffer;".as_ptr(),
        );
        if clear_exception(env) || alloc.is_null() {
            cat("GetStaticMethodID allocateDirect failed");
            return false;
        }
        let len = PHONE_PROXY_DEX.len() as jni_sys::jint;
        let a_len = [jni_sys::jvalue { i: len }];
        let buf = (api.CallStaticObjectMethodA)(env, bb_cls, alloc, a_len.as_ptr());
        if clear_exception(env) || buf.is_null() {
            cat("ByteBuffer.allocateDirect failed");
            return false;
        }
        let bytes = (api.NewByteArray)(env, len);
        if clear_exception(env) || bytes.is_null() {
            cat("NewByteArray failed");
            return false;
        }
        (api.SetByteArrayRegion)(
            env,
            bytes,
            0,
            len,
            PHONE_PROXY_DEX.as_ptr() as *const jni_sys::jbyte,
        );
        if clear_exception(env) {
            cat("SetByteArrayRegion failed");
            return false;
        }
        let put = (api.GetMethodID)(
            env,
            bb_cls,
            c"put".as_ptr(),
            c"([B)Ljava/nio/ByteBuffer;".as_ptr(),
        );
        if clear_exception(env) || put.is_null() {
            cat("GetMethodID put failed");
            return false;
        }
        let a_put = [jni_sys::jvalue { l: bytes }];
        let put_ret = (api.CallObjectMethodA)(env, buf, put, a_put.as_ptr());
        if !put_ret.is_null() {
            (api.DeleteLocalRef)(env, put_ret);
        }
        if clear_exception(env) {
            cat("ByteBuffer.put failed");
            return false;
        }
        let pos = (api.GetMethodID)(
            env,
            bb_cls,
            c"position".as_ptr(),
            c"(I)Ljava/nio/ByteBuffer;".as_ptr(),
        );
        if clear_exception(env) || pos.is_null() {
            cat("GetMethodID position failed");
            return false;
        }
        let a_pos = [jni_sys::jvalue { i: 0 }];
        let pos_ret = (api.CallObjectMethodA)(env, buf, pos, a_pos.as_ptr());
        if !pos_ret.is_null() {
            (api.DeleteLocalRef)(env, pos_ret);
        }
        if clear_exception(env) {
            cat("ByteBuffer.position failed");
            return false;
        }

        // 2) 父加载器用系统 ClassLoader（代理类只引用框架公开类，不依赖 App 的类）
        let cl_cls = (api.FindClass)(env, c"java/lang/ClassLoader".as_ptr());
        if clear_exception(env) || cl_cls.is_null() {
            cat("FindClass ClassLoader failed");
            return false;
        }
        let get_sys = (api.GetStaticMethodID)(
            env,
            cl_cls,
            c"getSystemClassLoader".as_ptr(),
            c"()Ljava/lang/ClassLoader;".as_ptr(),
        );
        let mut parent: jni_sys::jobject = ptr::null_mut();
        if !clear_exception(env) && !get_sys.is_null() {
            parent = (api.CallStaticObjectMethodA)(env, cl_cls, get_sys, ptr::null());
            if clear_exception(env) {
                parent = ptr::null_mut();
            }
        }

        // 3) new InMemoryDexClassLoader(buf, parent)
        let idcl_cls = (api.FindClass)(env, c"dalvik/system/InMemoryDexClassLoader".as_ptr());
        if clear_exception(env) || idcl_cls.is_null() {
            cat("FindClass InMemoryDexClassLoader failed");
            return false;
        }
        let ctor = (api.GetMethodID)(
            env,
            idcl_cls,
            c"<init>".as_ptr(),
            c"(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V".as_ptr(),
        );
        if clear_exception(env) || ctor.is_null() {
            cat("GetMethodID InMemoryDexClassLoader.<init> failed");
            return false;
        }
        let a_ctor = [
            jni_sys::jvalue { l: buf },
            jni_sys::jvalue { l: parent },
        ];
        let loader = (api.NewObjectA)(env, idcl_cls, ctor, a_ctor.as_ptr());
        if clear_exception(env) || loader.is_null() {
            cat("InMemoryDexClassLoader ctor failed");
            return false;
        }

        // 4) loadClass("zf.telephony.PhoneStateProxy")
        let load = (api.GetMethodID)(
            env,
            cl_cls,
            c"loadClass".as_ptr(),
            c"(Ljava/lang/String;)Ljava/lang/Class;".as_ptr(),
        );
        if clear_exception(env) || load.is_null() {
            cat("GetMethodID loadClass failed");
            return false;
        }
        let cls_name = new_jstring(env, PHONE_PROXY_CLASS);
        if cls_name.is_null() {
            clear_exception(env);
            cat("new String failed");
            return false;
        }
        let a_load = [jni_sys::jvalue { l: cls_name }];
        let cls = (api.CallObjectMethodA)(env, loader, load, a_load.as_ptr());
        if clear_exception(env) || cls.is_null() {
            cat("loadClass PhoneStateProxy failed");
            return false;
        }

        // 5) RegisterNatives(nativeOnTransact)
        let mut method = [jni_sys::JNINativeMethod {
            name: c"nativeOnTransact".as_ptr() as *mut c_char,
            signature: c"(Landroid/os/IBinder;ILandroid/os/Parcel;Landroid/os/Parcel;I)Z".as_ptr()
                as *mut c_char,
            fnPtr: phone_proxy_native_on_transact as *mut c_void,
        }];
        let rc = (api.RegisterNatives)(env, cls, method.as_mut_ptr(), 1);
        if rc != 0 || clear_exception(env) {
            cat("RegisterNatives failed");
            return false;
        }

        // 6) 缓存 rewriteListen(Parcel)Parcel 方法 ID 与 jclass 全局引用
        let wrap = (api.GetStaticMethodID)(
            env,
            cls,
            c"rewriteListen".as_ptr(),
            c"(Landroid/os/Parcel;)Landroid/os/Parcel;".as_ptr(),
        );
        if clear_exception(env) || wrap.is_null() {
            cat("GetStaticMethodID rewriteListen failed");
            return false;
        }
        let g = (api.NewGlobalRef)(env, cls);
        if g.is_null() {
            cat("NewGlobalRef failed");
            return false;
        }
        REWRITE_LISTEN_MID.store(wrap as usize, Ordering::Release);
        PROXY_CLASS_GLOBAL.store(g as usize, Ordering::Release);

        // 7) 同一个 dex 里还含 NetworkMessengerProxy（VPN 网络回调代理）：
        //    加载类、注册两个 native scrub 方法、缓存 rewriteListen 方法 ID。
        let net_name = new_jstring(env, NET_PROXY_CLASS);
        if !net_name.is_null() {
            let a_load2 = [jni_sys::jvalue { l: net_name }];
            let cls2 = (api.CallObjectMethodA)(env, loader, load, a_load2.as_ptr());
            if !clear_exception(env) && !cls2.is_null() {
                let mut methods = [
                    jni_sys::JNINativeMethod {
                        name: c"nativeScrubCapabilities".as_ptr() as *mut c_char,
                        signature: c"(Landroid/net/NetworkCapabilities;)V".as_ptr() as *mut c_char,
                        fnPtr: super::binder::network_proxy_scrub_capabilities as *mut c_void,
                    },
                    jni_sys::JNINativeMethod {
                        name: c"nativeScrubLinkProperties".as_ptr() as *mut c_char,
                        signature: c"(Landroid/net/LinkProperties;)V".as_ptr() as *mut c_char,
                        fnPtr: super::binder::network_proxy_scrub_link_properties as *mut c_void,
                    },
                ];
                let rc2 = (api.RegisterNatives)(env, cls2, methods.as_mut_ptr(), 2);
                if rc2 == 0 && !clear_exception(env) {
                    let mid2 = (api.GetStaticMethodID)(
                        env,
                        cls2,
                        c"rewriteListen".as_ptr(),
                        c"(Landroid/os/Parcel;)Landroid/os/Parcel;".as_ptr(),
                    );
                    if !clear_exception(env) && !mid2.is_null() {
                        let mid3 = (api.GetStaticMethodID)(
                            env,
                            cls2,
                            c"rewriteRequest".as_ptr(),
                            c"(Landroid/os/Parcel;)Landroid/os/Parcel;".as_ptr(),
                        );
                        if !clear_exception(env) && !mid3.is_null() {
                            REWRITE_NET_REQUEST_MID.store(mid3 as usize, Ordering::Release);
                        } else {
                            cat("GetStaticMethodID rewriteRequest(net) failed");
                        }
                        let g2 = (api.NewGlobalRef)(env, cls2);
                        if !g2.is_null() {
                            REWRITE_NET_LISTEN_MID.store(mid2 as usize, Ordering::Release);
                            NET_PROXY_CLASS_GLOBAL.store(g2 as usize, Ordering::Release);
                            info!("phonestate: NetworkMessengerProxy loaded");
                        } else {
                            cat("NewGlobalRef NetworkMessengerProxy failed");
                        }
                    } else {
                        cat("GetStaticMethodID rewriteListen(net) failed");
                    }
                } else {
                    clear_exception(env);
                    cat("RegisterNatives NetworkMessengerProxy failed");
                }
            } else {
                clear_exception(env);
                cat("loadClass NetworkMessengerProxy failed");
            }
        } else {
            clear_exception(env);
            cat("new String NetworkMessengerProxy failed");
        }
        // 在可信上下文里提前缓存 NetworkCapabilities 隐藏字段的 jfieldID，
        // 之后回调代理 native 方法（App 域）直接用缓存的 ID 清洗。
        super::binder::prepare_netcap_fields(env);
        info!("phonestate: PhoneStateProxy loaded (dex {} bytes)", PHONE_PROXY_DEX.len());
        alog(&format!("ensure: PhoneStateProxy loaded (dex {} bytes)", PHONE_PROXY_DEX.len()));
        true
    }
}

/// 在 hooked_transact_native 拦到 ITelephonyRegistry.listenWithEventList 的请求 Parcel 时调用：
/// 调 Java 侧 rewriteListen 生成一个把 listener 换成代理 binder 的新 Parcel（原 Parcel 不能原位改，
/// 那样会在 Parcel.mObjects 里留重复偏移）。返回新 Parcel 局部引用（调用方 transact 后
/// 用 recycle_parcel 回收）；失败/不匹配返回空。
pub(super) fn wrap_listen(env: *mut jni_sys::JNIEnv, parcel: jni_sys::jobject) -> jni_sys::jobject {
    if env.is_null() || parcel.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        if !ensure_phone_proxy(env) {
            alog("wrap_listen: ensure_phone_proxy failed");
            return ptr::null_mut();
        }
        let api = &(**env).v1_2;
        let cls = PROXY_CLASS_GLOBAL.load(Ordering::Acquire) as jni_sys::jclass;
        let mid = REWRITE_LISTEN_MID.load(Ordering::Acquire) as jni_sys::jmethodID;
        if cls.is_null() || mid.is_null() {
            return ptr::null_mut();
        }
        let args = [jni_sys::jvalue { l: parcel }];
        let out = (api.CallStaticObjectMethodA)(env, cls, mid, args.as_ptr());
        let had_exc = clear_exception(env);
        if had_exc {
            warn!("phonestate: rewriteListen threw exception");
            alog("wrap_listen: rewriteListen threw exception");
        }
        if out.is_null() {
            alog("wrap_listen: rewriteListen returned null");
        } else {
            info!("phonestate: listener binder swapped to proxy");
            alog("wrap_listen: listener binder swapped to proxy (new parcel)");
        }
        out
    }
}

/// 拦截到 IConnectivityManager.listenForNetwork 请求时调用：把 Parcel 里的 Messenger
/// binder 换成 NetworkMessengerProxy（实时网络回调也要洗掉 VPN transport/LinkProperties）。
pub(super) fn wrap_connectivity_listen(
    env: *mut jni_sys::JNIEnv,
    parcel: jni_sys::jobject,
) -> jni_sys::jobject {
    if env.is_null() || parcel.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        if !ensure_phone_proxy(env) {
            return ptr::null_mut();
        }
        let api = &(**env).v1_2;
        let cls = NET_PROXY_CLASS_GLOBAL.load(Ordering::Acquire) as jni_sys::jclass;
        let mid = REWRITE_NET_LISTEN_MID.load(Ordering::Acquire) as jni_sys::jmethodID;
        if cls.is_null() || mid.is_null() {
            return ptr::null_mut();
        }
        let args = [jni_sys::jvalue { l: parcel }];
        let out = (api.CallStaticObjectMethodA)(env, cls, mid, args.as_ptr());
        let had_exc = clear_exception(env);
        if had_exc {
            alog("wrap_connectivity_listen: rewriteListen threw");
        }
        if out.is_null() {
            alog("wrap_connectivity_listen: rewriteListen returned null");
        } else {
            info!("phonestate: NetworkMessengerProxy swapped in listenForNetwork");
        }
        out
    }
}

/// 拦截到 IConnectivityManager.requestNetwork 请求时调用（与 listenForNetwork 同一代理）。
pub(super) fn wrap_connectivity_request(
    env: *mut jni_sys::JNIEnv,
    parcel: jni_sys::jobject,
) -> jni_sys::jobject {
    if env.is_null() || parcel.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        if !ensure_phone_proxy(env) {
            return ptr::null_mut();
        }
        let api = &(**env).v1_2;
        let cls = NET_PROXY_CLASS_GLOBAL.load(Ordering::Acquire) as jni_sys::jclass;
        let mid = REWRITE_NET_REQUEST_MID.load(Ordering::Acquire) as jni_sys::jmethodID;
        if cls.is_null() || mid.is_null() {
            return ptr::null_mut();
        }
        let args = [jni_sys::jvalue { l: parcel }];
        let out = (api.CallStaticObjectMethodA)(env, cls, mid, args.as_ptr());
        let had_exc = clear_exception(env);
        if had_exc {
            alog("wrap_connectivity_request: rewriteRequest threw");
        }
        if !out.is_null() {
            info!("phonestate: NetworkMessengerProxy swapped in requestNetwork");
        }
        out
    }
}

/// 调完 transact 后回收 rewriteListen 新建的 Parcel 并删除其局部引用。
pub(super) fn recycle_parcel(env: *mut jni_sys::JNIEnv, parcel: jni_sys::jobject) {
    if env.is_null() || parcel.is_null() {
        return;
    }
    unsafe {
        let api = &(**env).v1_2;
        let cls = (api.FindClass)(env, c"android/os/Parcel".as_ptr());
        if !clear_exception(env) && !cls.is_null() {
            let mid = (api.GetMethodID)(env, cls, c"recycle".as_ptr(), c"()V".as_ptr());
            if !clear_exception(env) && !mid.is_null() {
                (api.CallVoidMethodA)(env, parcel, mid, ptr::null());
                clear_exception(env);
            }
            (api.DeleteLocalRef)(env, cls);
        }
        (api.DeleteLocalRef)(env, parcel);
    }
}

fn new_parcel<'local>(jenv: &mut Env<'local>) -> Option<JObject<'local>> {
    let cls = match jenv.find_class(jni_str!("android/os/Parcel")) {
        Ok(c) => c,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    match jenv
        .call_static_method(
            &cls,
            jni_str!("obtain"),
            jni_sig!("()Landroid/os/Parcel;"),
            &[],
        )
        .and_then(|v| v.l())
    {
        Ok(p) => Some(p),
        Err(_) => {
            jenv.exception_clear();
            None
        }
    }
}

fn write_listener_token(jenv: &mut Env, parcel: &JObject) -> bool {
    let Ok(desc) = jenv.new_string(LISTENER_DESCRIPTOR) else {
        jenv.exception_clear();
        return false;
    };
    let ok = jenv
        .call_method(
            parcel,
            jni_str!("writeInterfaceToken"),
            jni_sig!("(Ljava/lang/String;)V"),
            &[jni::objects::JValue::Object(&desc)],
        )
        .is_ok();
    if !ok {
        jenv.exception_clear();
    }
    ok
}

/// 用新 Parcel 把（伪造的）回调参数转交给 App 自己的 IPhoneStateListenerStub。
fn finish_deliver(
    jenv: &mut Env,
    orig: &JObject,
    parcel: &JObject,
    code: i32,
) -> bool {
    let null = JObject::null();
    let r = jenv.call_method(
        orig,
        jni_str!("transact"),
        jni_sig!("(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z"),
        &[
            jni::objects::JValue::Int(code),
            jni::objects::JValue::Object(parcel),
            jni::objects::JValue::Object(&null),
            jni::objects::JValue::Int(1),
        ],
    );
    let ok = match r {
        Ok(v) => v.z().unwrap_or(false),
        Err(_) => {
            jenv.exception_clear();
            false
        }
    };
    if !ok {
        alog(&format!("deliver: orig.transact failed code={code}"));
    }
    let _ = jenv.call_method(parcel, jni_str!("recycle"), jni_sig!("()V"), &[]);
    jenv.exception_clear();
    if ok {
        let n = DELIVER_COUNT.fetch_add(1, Ordering::Relaxed);
        if n < 16 {
            info!("phonestate: push callback code={code} spoofed (#{})", n + 1);
        }
    }
    ok
}

fn deliver_typed_object(jenv: &mut Env, orig: &JObject, code: i32, obj: &JObject) -> bool {
    let Some(parcel) = new_parcel(jenv) else {
        alog("deliver_typed_object: Parcel.obtain failed");
        return false;
    };
    if !write_listener_token(jenv, &parcel) {
        alog("deliver_typed_object: writeInterfaceToken failed");
        return false;
    }
    let w = jenv.call_method(
        &parcel,
        jni_str!("writeTypedObject"),
        jni_sig!("(Landroid/os/Parcelable;I)V"),
        &[jni::objects::JValue::Object(obj), jni::objects::JValue::Int(0)],
    );
    if w.is_err() {
        jenv.exception_clear();
        alog("deliver_typed_object: writeTypedObject threw");
        return false;
    }
    finish_deliver(jenv, orig, &parcel, code)
}

fn deliver_typed_list(jenv: &mut Env, orig: &JObject, code: i32, list: &JObject) -> bool {
    let Some(parcel) = new_parcel(jenv) else {
        alog("deliver_typed_list: Parcel.obtain failed");
        return false;
    };
    if !write_listener_token(jenv, &parcel) {
        alog("deliver_typed_list: writeInterfaceToken failed");
        return false;
    }
    let w = jenv.call_method(
        &parcel,
        jni_str!("writeTypedList"),
        jni_sig!("(Ljava/util/List;)V"),
        &[jni::objects::JValue::Object(list)],
    );
    if w.is_err() {
        jenv.exception_clear();
        alog("deliver_typed_list: writeTypedList threw");
        return false;
    }
    finish_deliver(jenv, orig, &parcel, code)
}

fn deliver_int(jenv: &mut Env, orig: &JObject, code: i32, value: i32) -> bool {
    let Some(parcel) = new_parcel(jenv) else {
        alog("deliver_int: Parcel.obtain failed");
        return false;
    };
    if !write_listener_token(jenv, &parcel) {
        alog("deliver_int: writeInterfaceToken failed");
        return false;
    }
    let w = jenv.call_method(
        &parcel,
        jni_str!("writeInt"),
        jni_sig!("(I)V"),
        &[jni::objects::JValue::Int(value)],
    );
    if w.is_err() {
        jenv.exception_clear();
        alog("deliver_int: writeInt threw");
        return false;
    }
    finish_deliver(jenv, orig, &parcel, code)
}

fn deliver_two_ints(jenv: &mut Env, orig: &JObject, code: i32, a: i32, b: i32) -> bool {
    let Some(parcel) = new_parcel(jenv) else {
        alog("deliver_two_ints: Parcel.obtain failed");
        return false;
    };
    if !write_listener_token(jenv, &parcel) {
        alog("deliver_two_ints: writeInterfaceToken failed");
        return false;
    }
    for v in [a, b] {
        let w = jenv.call_method(
            &parcel,
            jni_str!("writeInt"),
            jni_sig!("(I)V"),
            &[jni::objects::JValue::Int(v)],
        );
        if w.is_err() {
            jenv.exception_clear();
            alog("deliver_two_ints: writeInt threw");
            return false;
        }
    }
    finish_deliver(jenv, orig, &parcel, code)
}

/// IPhoneStateListener 各事务号（Android 15 / IPhoneStateListener.Stub）。
const TX_SERVICE_STATE_CHANGED: i32 = 1;
const TX_DATA_CONNECTION_STATE_CHANGED: i32 = 8;
const TX_SIGNAL_STRENGTHS_CHANGED: i32 = 10;
const TX_CELL_INFO_CHANGED: i32 = 11;
const TX_DISPLAY_INFO_CHANGED: i32 = 21;
const TX_ACTIVE_DATA_SUB_ID_CHANGED: i32 = 23;
const TX_RADIO_POWER_STATE_CHANGED: i32 = 24;
/// 假 SIM 的默认订阅 ID（与 binder.rs 的 ACTIVE_SUB_ID 一致）。
const SIM_ACTIVE_SUB_ID: i32 = 1;
/// TelephonyManager.RADIO_POWER_STATE_ON
const RADIO_POWER_STATE_ON: i32 = 1;

fn deliver_for_code(jenv: &mut Env, orig: &JObject, code: i32, cfg: &BinderConfig) -> bool {
    match code {
        TX_SERVICE_STATE_CHANGED => {
            let p = TPL_SS.load(Ordering::Acquire);
            if p != 0 {
                let obj = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, p as jni_sys::jobject) });
                return deliver_typed_object(jenv, orig, code, &obj);
            }
            let Some(ss) = binder::sim_build_service_state(jenv, cfg) else {
                jenv.exception_clear();
                alog("deliver: sim_build_service_state failed");
                return false;
            };
            deliver_typed_object(jenv, orig, code, &ss)
        }
        TX_SIGNAL_STRENGTHS_CHANGED => {
            let p = TPL_SIG.load(Ordering::Acquire);
            if p != 0 {
                let obj = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, p as jni_sys::jobject) });
                return deliver_typed_object(jenv, orig, code, &obj);
            }
            let Some(ss) = binder::sim_build_signal_strength(jenv, cfg) else {
                jenv.exception_clear();
                alog("deliver: sim_build_signal_strength failed");
                return false;
            };
            deliver_typed_object(jenv, orig, code, &ss)
        }
        TX_CELL_INFO_CHANGED => {
            let p = TPL_CELLS.load(Ordering::Acquire);
            if p != 0 {
                let obj = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, p as jni_sys::jobject) });
                return deliver_typed_list(jenv, orig, code, &obj);
            }
            let Some(info) = binder::sim_build_cell_info(jenv, cfg) else {
                jenv.exception_clear();
                alog("deliver: sim_build_cell_info failed");
                return false;
            };
            let Some(list) = binder::new_array_list(jenv) else {
                alog("deliver: new_array_list failed");
                return false;
            };
            binder::array_list_add(jenv, &list, &info);
            deliver_typed_list(jenv, orig, code, &list)
        }
        TX_DATA_CONNECTION_STATE_CHANGED => deliver_two_ints(
            jenv,
            orig,
            code,
            binder::TELEPHONY_DATA_CONNECTED,
            cfg.mobile_network.telephony_type_code(),
        ),
        TX_DISPLAY_INFO_CHANGED => {
            let p = TPL_DISPLAY.load(Ordering::Acquire);
            if p != 0 {
                let obj = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, p as jni_sys::jobject) });
                return deliver_typed_object(jenv, orig, code, &obj);
            }
            let Ok(cls) = jenv.find_class(jni_str!("android/telephony/TelephonyDisplayInfo")) else {
                jenv.exception_clear();
                alog("deliver: find TelephonyDisplayInfo failed");
                return false;
            };
            let net = cfg.mobile_network.telephony_type_code();
            let obj = jenv.new_object(
                &cls,
                jni_sig!("(II)V"),
                &[
                    jni::objects::JValue::Int(net),
                    jni::objects::JValue::Int(0),
                ],
            );
            let Ok(obj) = obj else {
                jenv.exception_clear();
                alog("deliver: new TelephonyDisplayInfo failed");
                return false;
            };
            deliver_typed_object(jenv, orig, code, &obj)
        }
        TX_ACTIVE_DATA_SUB_ID_CHANGED => {
            deliver_int(jenv, orig, code, SIM_ACTIVE_SUB_ID)
        }
        TX_RADIO_POWER_STATE_CHANGED => {
            deliver_int(jenv, orig, code, RADIO_POWER_STATE_ON)
        }
        _ => false,
    }
}

/// PhoneStateProxy.nativeOnTransact 的 native 实现。
/// 返回 1 表示已伪造并转交；0 由 Java 侧把原 Parcel 原样转给原 binder。
unsafe extern "C" fn phone_proxy_native_on_transact(
    env: *mut jni_sys::JNIEnv,
    _cls: jni_sys::jclass,
    orig: jni_sys::jobject,
    code: jni_sys::jint,
    _data: jni_sys::jobject,
    _reply: jni_sys::jobject,
    _flags: jni_sys::jint,
) -> jni_sys::jboolean {
    if env.is_null() || orig.is_null() {
        return false;
    }
    let seq = PUSH_COUNT.fetch_add(1, Ordering::Relaxed);
    let Some(cfg) = binder::binder_config() else {
        alog("nativeOnTransact: binder_config None");
        return false;
    };
    if !cfg.force_cellular {
        alog("nativeOnTransact: force_cellular=false");
        return false;
    }
    if seq < 24 {
        alog(&format!("nativeOnTransact: code={code}"));
    }
    let mut unowned = unsafe { EnvUnowned::from_raw(env) };
    let handled = unowned
        .with_env(|jenv| -> Result<bool, jni::errors::Error> {
            let orig_obj = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, orig) });
            Ok(deliver_for_code(jenv, &orig_obj, code, cfg))
        })
        .resolve::<ThrowRuntimeExAndDefault>();
    if seq < 24 {
        alog(&format!("nativeOnTransact: code={code} handled={handled}"));
    }
    handled
}
