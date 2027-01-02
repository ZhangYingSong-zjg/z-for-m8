// SPDX-License-Identifier: GPL-3.0-or-later
// 自研：屏幕参数伪装（纯目标 App 进程内，不再用 companion 全局 wm size/density）。
//
// 背景：原来靠 companion 执行 `wm size` / `wm density` 全局覆盖整机显示，
// 会改到系统设置、别的 App 也跟着变。现在改成只在目标 App 进程里改写它自己的
// Resources/DisplayMetrics/Configuration：
//   - Resources.getDisplayMetrics()：widthPixels / heightPixels / densityDpi / density /
//     xdpi / ydpi / noncompat* 全部换成模板值；
//   - Resources.getConfiguration()：densityDpi / screenWidthDp / screenHeightDp /
//     smallestScreenWidthDp，以及 windowConfiguration 的 mBounds / mMaxBounds Rect；
//     （WindowMetricsController.getCurrentWindowMetrics() 就是从
//      context.getResources().getConfiguration().windowConfiguration.getBounds() 取
//      bounds，所以 WindowMetrics.bounds 也一起变模板值）
//   - 同时处理 Resources.getSystem() 与 ActivityThread.getSystemContext().getResources()。
// Display.* 系列（getRealSize/getMode/supportedModes/getRefreshRate/realMetrics）仍由
// binder.rs 的 IDisplayManager.getDisplayInfo 回包补丁负责，这里不管。
//
// 实现：post_app_specialize 后起一个原生线程（同 msa_oaid 的 AttachCurrentThread 模式），
// 轮询等 App 进程的 Resources 就绪后改写；之后定期回补（系统配置变更会把
// Configuration 重写回真机值）。全程只改本进程内存里的 Java 对象，不写系统设置/属性。

use std::ffi::{CStr, CString};
use std::ptr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use jni::EnvUnowned;
use jni::sys as jni_sys;
use log::info;

use super::DisplaySpoof;

#[cfg(target_os = "android")]
#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_print(prio: i32, tag: *const std::ffi::c_char, fmt: *const std::ffi::c_char, ...)
        -> i32;
}

fn alog(msg: &str) {
    #[cfg(target_os = "android")]
    if let Ok(c) = CString::new(msg) {
        unsafe {
            __android_log_print(4, c"ZFDISP".as_ptr(), c"%s".as_ptr(), c.as_ptr());
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = msg;
}

static DISPLAY: OnceLock<DisplaySpoof> = OnceLock::new();
static PENDING: AtomicBool = AtomicBool::new(false);
static STARTED: AtomicBool = AtomicBool::new(false);

/// 在 pre_app_specialize（hooks::install）调用：登记本 App 的屏幕模板并标记待启动。
pub(super) fn install(display: Option<&DisplaySpoof>) -> bool {
    let Some(d) = display.copied() else {
        return false;
    };
    let _ = DISPLAY.set(d);
    PENDING.store(true, Ordering::Release);
    true
}

/// 在 post_app_specialize 调用：ART 已清掉 zygote 标志后起线程（同 msa_oaid::start）。
pub(super) fn start(env: &mut EnvUnowned) {
    if !PENDING.swap(false, Ordering::AcqRel) {
        return;
    }
    if STARTED.swap(true, Ordering::AcqRel) {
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
    let Some(display) = DISPLAY.get().copied() else {
        alog("post: DISPLAY missing");
        return;
    };
    // 在 App 主线程继续往下执行前先同步改一次：此时 Activity 的 Resources 往往还没创建，
    // 先改掉 ResourcesManager.mResConfiguration 及已有 Resources，避免 Activity.onCreate
    // 第一轮读取 DisplayMetrics 时抢在后台轮询线程前面拿到真机值。
    let Some(ids) = (unsafe { build_ids(raw_env) }) else {
        alog("post: build_ids failed");
        return;
    };
    let sync_patched = unsafe { patch_once(raw_env, &ids, &display) };
    if sync_patched {
        let msg = format!(
            "sync patch Resources: {}x{} dpi={:?} ppi={:?}",
            display.width, display.height, display.density_dpi, display.ppi
        );
        info!("display: {msg}");
        alog(&format!("display: {msg}"));
    }
    let vm_addr = vm as usize;
    let spawned = std::thread::Builder::new()
        .name("zfm-display".to_string())
        .spawn(move || {
            display_thread(vm_addr as *mut jni_sys::JavaVM, ids, display, sync_patched);
        });
    if let Err(e) = spawned {
        alog(&format!("post: spawn thread failed: {e}"));
        return;
    }
    info!("display: spoof thread spawned");
}

struct Ids {
    at_cls: jni_sys::jclass,
    mid_current_at: jni_sys::jmethodID,
    mid_get_app: jni_sys::jmethodID,
    mid_get_sysctx: jni_sys::jmethodID,
    ctx_cls: jni_sys::jclass,
    mid_get_res: jni_sys::jmethodID,
    res_cls: jni_sys::jclass,
    mid_res_get_dm: jni_sys::jmethodID,
    mid_res_get_cfg: jni_sys::jmethodID,
    mid_res_get_system: jni_sys::jmethodID,
    resmgr_cls: jni_sys::jclass,
    mid_resmgr_get_instance: jni_sys::jmethodID,
    f_resmgr_config: jni_sys::jfieldID,
    f_res_history: jni_sys::jfieldID,
    mid_coll_to_array: jni_sys::jmethodID,
    dm_cls: jni_sys::jclass,
    f_dm_w: jni_sys::jfieldID,
    f_dm_h: jni_sys::jfieldID,
    f_dm_dpi: jni_sys::jfieldID,
    f_dm_density: jni_sys::jfieldID,
    f_dm_scaled: jni_sys::jfieldID,
    f_dm_xdpi: jni_sys::jfieldID,
    f_dm_ydpi: jni_sys::jfieldID,
    f_dm_nc_w: jni_sys::jfieldID,
    f_dm_nc_h: jni_sys::jfieldID,
    f_dm_nc_dpi: jni_sys::jfieldID,
    f_dm_nc_density: jni_sys::jfieldID,
    f_dm_nc_scaled: jni_sys::jfieldID,
    f_dm_nc_xdpi: jni_sys::jfieldID,
    f_dm_nc_ydpi: jni_sys::jfieldID,
    cfg_cls: jni_sys::jclass,
    f_cfg_dpi: jni_sys::jfieldID,
    f_cfg_sw: jni_sys::jfieldID,
    f_cfg_sh: jni_sys::jfieldID,
    f_cfg_ssw: jni_sys::jfieldID,
    f_cfg_orient: jni_sys::jfieldID,
    f_cfg_wc: jni_sys::jfieldID,
    wc_cls: jni_sys::jclass,
    f_wc_bounds: jni_sys::jfieldID,
    f_wc_maxbounds: jni_sys::jfieldID,
    f_wc_appbounds: jni_sys::jfieldID,
    f_res_impl: jni_sys::jfieldID,
    f_impl_da: jni_sys::jfieldID,
    f_da_cfg: jni_sys::jfieldID,
    rect_cls: jni_sys::jclass,
    f_rect_l: jni_sys::jfieldID,
    f_rect_t: jni_sys::jfieldID,
    f_rect_r: jni_sys::jfieldID,
    f_rect_b: jni_sys::jfieldID,
}

// Ids 只保存 JNI 全局引用 / 方法字段 ID，跨线程使用是 JNI 规范允许的。
unsafe impl Send for Ids {}

unsafe fn clear_exception(env: *mut jni_sys::JNIEnv) {
    let api = unsafe { &(**env).v1_2 };
    unsafe {
        if (api.ExceptionCheck)(env) {
            (api.ExceptionClear)(env);
        }
    }
}

/// 调用返回 jobject 后统一处理：有挂起异常则清掉并返回 null。
unsafe fn take(env: *mut jni_sys::JNIEnv, value: jni_sys::jobject) -> jni_sys::jobject {
    let api = unsafe { &(**env).v1_2 };
    unsafe {
        if (api.ExceptionCheck)(env) {
            (api.ExceptionClear)(env);
            return ptr::null_mut();
        }
    }
    value
}

unsafe fn global_class(env: *mut jni_sys::JNIEnv, name: &CStr) -> Option<jni_sys::jclass> {
    let api = unsafe { &(**env).v1_2 };
    unsafe {
        let c = (api.FindClass)(env, name.as_ptr());
        if c.is_null() {
            clear_exception(env);
            alog(&format!("FindClass failed: {}", name.to_string_lossy()));
            return None;
        }
        let g = (api.NewGlobalRef)(env, c as jni_sys::jobject) as jni_sys::jclass;
        (api.DeleteLocalRef)(env, c as jni_sys::jobject);
        if g.is_null() { None } else { Some(g) }
    }
}

unsafe fn static_mid(
    env: *mut jni_sys::JNIEnv,
    cls: jni_sys::jclass,
    name: &CStr,
    sig: &CStr,
) -> Option<jni_sys::jmethodID> {
    let api = unsafe { &(**env).v1_2 };
    unsafe {
        let m = (api.GetStaticMethodID)(env, cls, name.as_ptr(), sig.as_ptr());
        if m.is_null() {
            clear_exception(env);
            alog(&format!(
                "GetStaticMethodID failed: {} {}",
                name.to_string_lossy(),
                sig.to_string_lossy()
            ));
            return None;
        }
        Some(m)
    }
}

unsafe fn method_id(
    env: *mut jni_sys::JNIEnv,
    cls: jni_sys::jclass,
    name: &CStr,
    sig: &CStr,
) -> Option<jni_sys::jmethodID> {
    let api = unsafe { &(**env).v1_2 };
    unsafe {
        let m = (api.GetMethodID)(env, cls, name.as_ptr(), sig.as_ptr());
        if m.is_null() {
            clear_exception(env);
            alog(&format!(
                "GetMethodID failed: {} {}",
                name.to_string_lossy(),
                sig.to_string_lossy()
            ));
            return None;
        }
        Some(m)
    }
}

/// 取实例字段 ID；不存在时清异常并返回 null（可选字段用，必需字段调用方会检查）。
unsafe fn field_id(
    env: *mut jni_sys::JNIEnv,
    cls: jni_sys::jclass,
    name: &CStr,
    sig: &CStr,
) -> jni_sys::jfieldID {
    let api = unsafe { &(**env).v1_2 };
    unsafe {
        let f = (api.GetFieldID)(env, cls, name.as_ptr(), sig.as_ptr());
        if f.is_null() {
            clear_exception(env);
        }
        f
    }
}

unsafe fn static_field_id(
    env: *mut jni_sys::JNIEnv,
    cls: jni_sys::jclass,
    name: &CStr,
    sig: &CStr,
) -> jni_sys::jfieldID {
    let api = unsafe { &(**env).v1_2 };
    unsafe {
        let f = (api.GetStaticFieldID)(env, cls, name.as_ptr(), sig.as_ptr());
        if f.is_null() {
            clear_exception(env);
        }
        f
    }
}

unsafe fn build_ids(env: *mut jni_sys::JNIEnv) -> Option<Ids> {
    unsafe {
        let api = &(**env).v1_2;
        let at_cls = global_class(env, c"android/app/ActivityThread")?;
        let mid_current_at = static_mid(
            env,
            at_cls,
            c"currentActivityThread",
            c"()Landroid/app/ActivityThread;",
        )?;
        let mid_get_app = method_id(env, at_cls, c"getApplication", c"()Landroid/app/Application;")?;
        let mid_get_sysctx = method_id(
            env,
            at_cls,
            c"getSystemContext",
            c"()Landroid/app/ContextImpl;",
        )?;
        let ctx_cls = global_class(env, c"android/content/Context")?;
        let mid_get_res =
            method_id(env, ctx_cls, c"getResources", c"()Landroid/content/res/Resources;")?;
        let res_cls = global_class(env, c"android/content/res/Resources")?;
        let mid_res_get_dm = method_id(
            env,
            res_cls,
            c"getDisplayMetrics",
            c"()Landroid/util/DisplayMetrics;",
        )?;
        let mid_res_get_cfg = method_id(
            env,
            res_cls,
            c"getConfiguration",
            c"()Landroid/content/res/Configuration;",
        )?;
        let mid_res_get_system =
            static_mid(env, res_cls, c"getSystem", c"()Landroid/content/res/Resources;")?;
        // ResourcesManager.mResConfiguration：新建 ResourcesImpl 的配置模板，提前改掉可避免
        // Activity 的 Resources 刚创建、主线程还没被轮询线程改到就读 DisplayMetrics 的竞态。
        let resmgr_cls = global_class(env, c"android/app/ResourcesManager")?;
        let mid_resmgr_get_instance = static_mid(
            env,
            resmgr_cls,
            c"getInstance",
            c"()Landroid/app/ResourcesManager;",
        )?;
        let f_resmgr_config = field_id(
            env,
            resmgr_cls,
            c"mResConfiguration",
            c"Landroid/content/res/Configuration;",
        );
        let f_res_history =
            static_field_id(env, res_cls, c"sResourcesHistory", c"Ljava/util/Set;");
        let coll_cls = global_class(env, c"java/util/Collection")?;
        let mid_coll_to_array =
            method_id(env, coll_cls, c"toArray", c"()[Ljava/lang/Object;")?;
        (api.DeleteGlobalRef)(env, coll_cls as jni_sys::jobject);
        let dm_cls = global_class(env, c"android/util/DisplayMetrics")?;
        let f_dm_w = field_id(env, dm_cls, c"widthPixels", c"I");
        let f_dm_h = field_id(env, dm_cls, c"heightPixels", c"I");
        let f_dm_dpi = field_id(env, dm_cls, c"densityDpi", c"I");
        let f_dm_density = field_id(env, dm_cls, c"density", c"F");
        let f_dm_scaled = field_id(env, dm_cls, c"scaledDensity", c"F");
        let f_dm_xdpi = field_id(env, dm_cls, c"xdpi", c"F");
        let f_dm_ydpi = field_id(env, dm_cls, c"ydpi", c"F");
        let f_dm_nc_w = field_id(env, dm_cls, c"noncompatWidthPixels", c"I");
        let f_dm_nc_h = field_id(env, dm_cls, c"noncompatHeightPixels", c"I");
        let f_dm_nc_dpi = field_id(env, dm_cls, c"noncompatDensityDpi", c"I");
        let f_dm_nc_density = field_id(env, dm_cls, c"noncompatDensity", c"F");
        let f_dm_nc_scaled = field_id(env, dm_cls, c"noncompatScaledDensity", c"F");
        let f_dm_nc_xdpi = field_id(env, dm_cls, c"noncompatXdpi", c"F");
        let f_dm_nc_ydpi = field_id(env, dm_cls, c"noncompatYdpi", c"F");
        let cfg_cls = global_class(env, c"android/content/res/Configuration")?;
        let f_cfg_dpi = field_id(env, cfg_cls, c"densityDpi", c"I");
        let f_cfg_sw = field_id(env, cfg_cls, c"screenWidthDp", c"I");
        let f_cfg_sh = field_id(env, cfg_cls, c"screenHeightDp", c"I");
        let f_cfg_ssw = field_id(env, cfg_cls, c"smallestScreenWidthDp", c"I");
        let f_cfg_orient = field_id(env, cfg_cls, c"orientation", c"I");
        let f_cfg_wc = field_id(
            env,
            cfg_cls,
            c"windowConfiguration",
            c"Landroid/app/WindowConfiguration;",
        );
        let wc_cls = global_class(env, c"android/app/WindowConfiguration")?;
        let f_wc_bounds = field_id(env, wc_cls, c"mBounds", c"Landroid/graphics/Rect;");
        let f_wc_maxbounds = field_id(env, wc_cls, c"mMaxBounds", c"Landroid/graphics/Rect;");
        let f_wc_appbounds = field_id(env, wc_cls, c"mAppBounds", c"Landroid/graphics/Rect;");
        // Display.getSize() → DisplayInfo.getAppMetrics() 读的是 ResourcesImpl 里
        // DisplayAdjustments 自己那份 Configuration 拷贝（mDisplayAdjustments.mConfiguration），
        // 不是 Resources.getConfiguration() 那个对象，所以要顺着这条链一起改。
        let res_impl_cls = global_class(env, c"android/content/res/ResourcesImpl")?;
        let f_res_impl = field_id(
            env,
            res_cls,
            c"mResourcesImpl",
            c"Landroid/content/res/ResourcesImpl;",
        );
        let f_impl_da = field_id(
            env,
            res_impl_cls,
            c"mDisplayAdjustments",
            c"Landroid/view/DisplayAdjustments;",
        );
        let da_cls = global_class(env, c"android/view/DisplayAdjustments")?;
        let f_da_cfg = field_id(
            env,
            da_cls,
            c"mConfiguration",
            c"Landroid/content/res/Configuration;",
        );
        (api.DeleteGlobalRef)(env, res_impl_cls as jni_sys::jobject);
        (api.DeleteGlobalRef)(env, da_cls as jni_sys::jobject);
        let rect_cls = global_class(env, c"android/graphics/Rect")?;
        let f_rect_l = field_id(env, rect_cls, c"left", c"I");
        let f_rect_t = field_id(env, rect_cls, c"top", c"I");
        let f_rect_r = field_id(env, rect_cls, c"right", c"I");
        let f_rect_b = field_id(env, rect_cls, c"bottom", c"I");
        Some(Ids {
            at_cls,
            mid_current_at,
            mid_get_app,
            mid_get_sysctx,
            ctx_cls: ctx_cls,
            mid_get_res,
            res_cls,
            mid_res_get_dm,
            mid_res_get_cfg,
            mid_res_get_system,
            resmgr_cls,
            mid_resmgr_get_instance,
            f_resmgr_config,
            f_res_history,
            mid_coll_to_array,
            dm_cls,
            f_dm_w,
            f_dm_h,
            f_dm_dpi,
            f_dm_density,
            f_dm_scaled,
            f_dm_xdpi,
            f_dm_ydpi,
            f_dm_nc_w,
            f_dm_nc_h,
            f_dm_nc_dpi,
            f_dm_nc_density,
            f_dm_nc_scaled,
            f_dm_nc_xdpi,
            f_dm_nc_ydpi,
            cfg_cls,
            f_cfg_dpi,
            f_cfg_sw,
            f_cfg_sh,
            f_cfg_ssw,
            f_cfg_orient,
            f_cfg_wc,
            wc_cls,
            f_wc_bounds,
            f_wc_maxbounds,
            f_wc_appbounds,
            f_res_impl,
            f_impl_da,
            f_da_cfg,
            rect_cls,
            f_rect_l,
            f_rect_t,
            f_rect_r,
            f_rect_b,
        })
    }
}

unsafe fn set_rect(
    env: *mut jni_sys::JNIEnv,
    ids: &Ids,
    rect: jni_sys::jobject,
    l: i32,
    t: i32,
    r: i32,
    b: i32,
) {
    let api = unsafe { &(**env).v1_2 };
    unsafe {
        if !ids.f_rect_l.is_null() {
            (api.SetIntField)(env, rect, ids.f_rect_l, l);
        }
        if !ids.f_rect_t.is_null() {
            (api.SetIntField)(env, rect, ids.f_rect_t, t);
        }
        if !ids.f_rect_r.is_null() {
            (api.SetIntField)(env, rect, ids.f_rect_r, r);
        }
        if !ids.f_rect_b.is_null() {
            (api.SetIntField)(env, rect, ids.f_rect_b, b);
        }
    }
}

unsafe fn patch_dm(
    env: *mut jni_sys::JNIEnv,
    ids: &Ids,
    dm: jni_sys::jobject,
    d: &DisplaySpoof,
) {
    let api = unsafe { &(**env).v1_2 };
    let w = d.width as i32;
    let h = d.height as i32;
    unsafe {
        if !ids.f_dm_w.is_null() {
            (api.SetIntField)(env, dm, ids.f_dm_w, w);
        }
        if !ids.f_dm_h.is_null() {
            (api.SetIntField)(env, dm, ids.f_dm_h, h);
        }
        if let Some(dpi) = d.density_dpi {
            let dpi = dpi as i32;
            let density = dpi as f32 / 160.0;
            if !ids.f_dm_dpi.is_null() {
                (api.SetIntField)(env, dm, ids.f_dm_dpi, dpi);
            }
            if !ids.f_dm_density.is_null() {
                (api.SetFloatField)(env, dm, ids.f_dm_density, density);
            }
            if !ids.f_dm_scaled.is_null() {
                (api.SetFloatField)(env, dm, ids.f_dm_scaled, density);
            }
            if let Some(ppi) = d.ppi {
                if !ids.f_dm_xdpi.is_null() {
                    (api.SetFloatField)(env, dm, ids.f_dm_xdpi, ppi);
                }
                if !ids.f_dm_ydpi.is_null() {
                    (api.SetFloatField)(env, dm, ids.f_dm_ydpi, ppi);
                }
            }
            if !ids.f_dm_nc_w.is_null() {
                (api.SetIntField)(env, dm, ids.f_dm_nc_w, w);
            }
            if !ids.f_dm_nc_h.is_null() {
                (api.SetIntField)(env, dm, ids.f_dm_nc_h, h);
            }
            if !ids.f_dm_nc_dpi.is_null() {
                (api.SetIntField)(env, dm, ids.f_dm_nc_dpi, dpi);
            }
            if !ids.f_dm_nc_density.is_null() {
                (api.SetFloatField)(env, dm, ids.f_dm_nc_density, density);
            }
            if !ids.f_dm_nc_scaled.is_null() {
                (api.SetFloatField)(env, dm, ids.f_dm_nc_scaled, density);
            }
            if let Some(ppi) = d.ppi {
                if !ids.f_dm_nc_xdpi.is_null() {
                    (api.SetFloatField)(env, dm, ids.f_dm_nc_xdpi, ppi);
                }
                if !ids.f_dm_nc_ydpi.is_null() {
                    (api.SetFloatField)(env, dm, ids.f_dm_nc_ydpi, ppi);
                }
            }
        }
    }
    clear_exception(env);
}

unsafe fn patch_cfg(
    env: *mut jni_sys::JNIEnv,
    ids: &Ids,
    cfg: jni_sys::jobject,
    d: &DisplaySpoof,
) {
    let api = unsafe { &(**env).v1_2 };
    let w = d.width as i32;
    let h = d.height as i32;
    unsafe {
        let orientation = if ids.f_cfg_orient.is_null() {
            1
        } else {
            (api.GetIntField)(env, cfg, ids.f_cfg_orient)
        };
        let landscape = orientation == 2;
        let (bw, bh) = if landscape { (h, w) } else { (w, h) };
        if let Some(dpi) = d.density_dpi {
            let dpi_i = dpi as i32;
            let dp_w = ((bw as f64) * 160.0 / dpi_i as f64).round() as i32;
            let dp_h = ((bh as f64) * 160.0 / dpi_i as f64).round() as i32;
            if !ids.f_cfg_dpi.is_null() {
                (api.SetIntField)(env, cfg, ids.f_cfg_dpi, dpi_i);
            }
            if !ids.f_cfg_sw.is_null() {
                (api.SetIntField)(env, cfg, ids.f_cfg_sw, dp_w);
            }
            if !ids.f_cfg_sh.is_null() {
                (api.SetIntField)(env, cfg, ids.f_cfg_sh, dp_h);
            }
            if !ids.f_cfg_ssw.is_null() {
                (api.SetIntField)(env, cfg, ids.f_cfg_ssw, dp_w.min(dp_h));
            }
        }
        if !ids.f_cfg_wc.is_null() {
            let wc = (api.GetObjectField)(env, cfg, ids.f_cfg_wc);
            let wc = take(env, wc);
            if !wc.is_null() {
                if !ids.f_wc_bounds.is_null() {
                    let rect = (api.GetObjectField)(env, wc, ids.f_wc_bounds);
                    let rect = take(env, rect);
                    if !rect.is_null() {
                        set_rect(env, ids, rect, 0, 0, bw, bh);
                        (api.DeleteLocalRef)(env, rect);
                    }
                }
                if !ids.f_wc_maxbounds.is_null() {
                    let rect = (api.GetObjectField)(env, wc, ids.f_wc_maxbounds);
                    let rect = take(env, rect);
                    if !rect.is_null() {
                        set_rect(env, ids, rect, 0, 0, bw, bh);
                        (api.DeleteLocalRef)(env, rect);
                    }
                }
                // DisplayInfo.getMetricsWithSize 里如果 appBounds 非空会优先拿它的宽高，
                // Display.getSize() 走的就是这条（appBounds 是真实 1080x2248 的旧值）。
                if !ids.f_wc_appbounds.is_null() {
                    let rect = (api.GetObjectField)(env, wc, ids.f_wc_appbounds);
                    let rect = take(env, rect);
                    if !rect.is_null() {
                        set_rect(env, ids, rect, 0, 0, bw, bh);
                        (api.DeleteLocalRef)(env, rect);
                    }
                }
                (api.DeleteLocalRef)(env, wc);
            }
        }
    }
    clear_exception(env);
}

unsafe fn patch_resources(
    env: *mut jni_sys::JNIEnv,
    ids: &Ids,
    res: jni_sys::jobject,
    d: &DisplaySpoof,
) -> bool {
    let api = unsafe { &(**env).v1_2 };
    let mut ok = false;
    unsafe {
        let dm = (api.CallObjectMethodA)(env, res, ids.mid_res_get_dm, ptr::null());
        let dm = take(env, dm);
        if !dm.is_null() {
            patch_dm(env, ids, dm, d);
            (api.DeleteLocalRef)(env, dm);
            ok = true;
        }
        let cfg = (api.CallObjectMethodA)(env, res, ids.mid_res_get_cfg, ptr::null());
        let cfg = take(env, cfg);
        if !cfg.is_null() {
            patch_cfg(env, ids, cfg, d);
            (api.DeleteLocalRef)(env, cfg);
            ok = true;
        }
        // 同步改 ResourcesImpl.mDisplayAdjustments.mConfiguration（Display.getSize 的数据源）
        if !ids.f_res_impl.is_null() && !ids.f_impl_da.is_null() && !ids.f_da_cfg.is_null() {
            let resimpl = (api.GetObjectField)(env, res, ids.f_res_impl);
            let resimpl = take(env, resimpl);
            if !resimpl.is_null() {
                let da = (api.GetObjectField)(env, resimpl, ids.f_impl_da);
                let da = take(env, da);
                if !da.is_null() {
                    let dacfg = (api.GetObjectField)(env, da, ids.f_da_cfg);
                    let dacfg = take(env, dacfg);
                    if !dacfg.is_null() {
                        patch_cfg(env, ids, dacfg, d);
                        (api.DeleteLocalRef)(env, dacfg);
                    }
                    (api.DeleteLocalRef)(env, da);
                }
                (api.DeleteLocalRef)(env, resimpl);
            }
        }
    }
    ok
}

/// 用 Context 对象的 getResources() 拿 Resources 并改写。
unsafe fn patch_ctx(
    env: *mut jni_sys::JNIEnv,
    ids: &Ids,
    ctx: jni_sys::jobject,
    d: &DisplaySpoof,
) -> bool {
    let api = unsafe { &(**env).v1_2 };
    unsafe {
        let res = (api.CallObjectMethodA)(env, ctx, ids.mid_get_res, ptr::null());
        let res = take(env, res);
        if res.is_null() {
            return false;
        }
        let ok = patch_resources(env, ids, res, d);
        (api.DeleteLocalRef)(env, res);
        ok
    }
}

/// 执行一次完整的屏幕参数补丁：ResourcesManager 模板配置 + Application/系统 Context +
/// Resources.getSystem() + 进程内全部 Resources（sResourcesHistory）。
unsafe fn patch_once(
    env: *mut jni_sys::JNIEnv,
    ids: &Ids,
    display: &DisplaySpoof,
) -> bool {
    let api = unsafe { &(**env).v1_2 };
    let mut any = false;
    unsafe {
        // 0) ResourcesManager.mResConfiguration（新建 Resources 的模板配置）
        if !ids.f_resmgr_config.is_null() {
            let resmgr = (api.CallStaticObjectMethodA)(
                env,
                ids.resmgr_cls,
                ids.mid_resmgr_get_instance,
                ptr::null(),
            );
            let resmgr = take(env, resmgr);
            if !resmgr.is_null() {
                let mgr_cfg = (api.GetObjectField)(env, resmgr, ids.f_resmgr_config);
                let mgr_cfg = take(env, mgr_cfg);
                if !mgr_cfg.is_null() {
                    patch_cfg(env, ids, mgr_cfg, display);
                    (api.DeleteLocalRef)(env, mgr_cfg);
                    any = true;
                }
                (api.DeleteLocalRef)(env, resmgr);
            }
        }
        // 1) ActivityThread -> Application / SystemContext 的 Resources
        let at = (api.CallStaticObjectMethodA)(
            env,
            ids.at_cls,
            ids.mid_current_at,
            ptr::null(),
        );
        let at = take(env, at);
        if !at.is_null() {
            let app = (api.CallObjectMethodA)(env, at, ids.mid_get_app, ptr::null());
            let app = take(env, app);
            if !app.is_null() {
                if patch_ctx(env, ids, app, display) {
                    any = true;
                }
                (api.DeleteLocalRef)(env, app);
            }
            let sysctx =
                (api.CallObjectMethodA)(env, at, ids.mid_get_sysctx, ptr::null());
            let sysctx = take(env, sysctx);
            if !sysctx.is_null() {
                if patch_ctx(env, ids, sysctx, display) {
                    any = true;
                }
                (api.DeleteLocalRef)(env, sysctx);
            }
            (api.DeleteLocalRef)(env, at);
        }
        // 2) Resources.getSystem()
        let sysres = (api.CallStaticObjectMethodA)(
            env,
            ids.res_cls,
            ids.mid_res_get_system,
            ptr::null(),
        );
        let sysres = take(env, sysres);
        if !sysres.is_null() {
            if patch_resources(env, ids, sysres, display) {
                any = true;
            }
            (api.DeleteLocalRef)(env, sysres);
        }
        // 3) Resources.sResourcesHistory：进程内所有 Resources 实例（Application / Activity 的
        //    ContextThemeWrapper / Resources.getSystem 等各有自己的 Resources 对象，App 的
        //    getResources() 往往不是 Application 那一个，必须全量覆盖）。
        if !ids.f_res_history.is_null() && !ids.mid_coll_to_array.is_null() {
            let history =
                (api.GetStaticObjectField)(env, ids.res_cls, ids.f_res_history);
            let history = take(env, history);
            if !history.is_null() {
                let arr = (api.CallObjectMethodA)(
                    env,
                    history,
                    ids.mid_coll_to_array,
                    ptr::null(),
                );
                let arr = take(env, arr);
                if !arr.is_null() {
                    let len = (api.GetArrayLength)(env, arr);
                    let n = if len > 128 { 128 } else { len };
                    for i in 0..n {
                        let res = (api.GetObjectArrayElement)(env, arr, i);
                        if (api.ExceptionCheck)(env) {
                            (api.ExceptionClear)(env);
                            break;
                        }
                        if !res.is_null() {
                            if patch_resources(env, ids, res, display) {
                                any = true;
                            }
                            (api.DeleteLocalRef)(env, res);
                        }
                    }
                    (api.DeleteLocalRef)(env, arr);
                }
                (api.DeleteLocalRef)(env, history);
            }
        }
    }
    any
}

fn display_thread(
    vm: *mut jni_sys::JavaVM,
    ids: Ids,
    display: DisplaySpoof,
    mut logged_ok: bool,
) {
    let mut penv: *mut std::ffi::c_void = ptr::null_mut();
    let mut rc: jni_sys::jint = 0;
    let mut attached = false;
    for _ in 1..=40 {
        let mut cur: *mut std::ffi::c_void = ptr::null_mut();
        rc = unsafe {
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
        alog(&format!("attach failed rc={rc}"));
        return;
    }
    let env = penv as *mut jni_sys::JNIEnv;
    alog("attached");

    let mut iter: u64 = 0;
    loop {
        let any = unsafe { patch_once(env, &ids, &display) };
        if any && !logged_ok {
            logged_ok = true;
            let msg = format!(
                "patched app Resources: {}x{} dpi={:?} ppi={:?}",
                display.width, display.height, display.density_dpi, display.ppi
            );
            info!("display: {msg}");
            alog(&format!("display: {msg}"));
        }
        // 启动阶段别睡：Activity 的 Resources 是在 post_app_specialize 之后才创建的，
        // 如果还按 10ms 轮询，App 第一次 getDisplayMetrics() 可能抢在补丁前拿到真机值。
        // 前 ~800 轮无间隔紧贴轮询（8 核上另占一核，窗口缩到亚毫秒级），之后再逐步放慢。
        let sleep_ms: u64 = if iter < 800 {
            0
        } else if iter < 1000 {
            1
        } else if iter < 1200 {
            10
        } else if iter < 1400 {
            100
        } else if iter < 1500 {
            500
        } else if iter < 1600 {
            2000
        } else {
            10000
        };
        if sleep_ms > 0 {
            std::thread::sleep(Duration::from_millis(sleep_ms));
        } else {
            std::thread::yield_now();
        }
        iter = iter.wrapping_add(1);
    }
}
