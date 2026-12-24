// SPDX-License-Identifier: GPL-3.0-or-later
// 按 App 进程隔离的时区伪装（不依赖 LSPosed / Xposed）

use std::ffi::CString;
use std::sync::Mutex;

use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::JValue;
use jni::{EnvUnowned, jni_sig, jni_str};
use log::debug;

use crate::sys;

static PENDING_TZ: Mutex<Option<CString>> = Mutex::new(None);

fn lock_pending() -> std::sync::MutexGuard<'static, Option<CString>> {
    PENDING_TZ
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(super) fn set_pending(tz: &str) {
    if let Ok(cstr) = CString::new(tz) {
        *lock_pending() = Some(cstr);
    }
}

/// 在 pre_app_specialize 与 post_app_specialize 各调用一次，覆盖 zygote 重置。
pub(super) fn apply(env: &mut EnvUnowned) {
    let tz = match lock_pending().clone() {
        Some(tz) => tz,
        None => return,
    };
    let tz_str = tz.to_string_lossy().into_owned();
    sys::setenv_tz(&tz_str);

    let mut unowned = unsafe { EnvUnowned::from_raw(env.as_raw()) };
    unowned
        .with_env(|jenv| -> Result<(), jni::errors::Error> {
            // java.util.TimeZone.setDefault(TimeZone.getTimeZone(tz))
            if let Ok(jtz_cls) = jenv.find_class(jni_str!("java/util/TimeZone")) {
                let tz_name = jenv.new_string(&tz_str)?;
                if let Ok(obj) = jenv
                    .call_static_method(
                        &jtz_cls,
                        jni_str!("getTimeZone"),
                        jni_sig!("(Ljava/lang/String;)Ljava/util/TimeZone;"),
                        &[JValue::Object(&tz_name)],
                    )
                    .and_then(|v| v.l())
                {
                    let _ = jenv.call_static_method(
                        &jtz_cls,
                        jni_str!("setDefault"),
                        jni_sig!("(Ljava/util/TimeZone;)V"),
                        &[JValue::Object(&obj)],
                    );
                }
                jenv.exception_clear();
            } else {
                jenv.exception_clear();
            }

            // System.setProperty("user.timezone", tz)
            if let Ok(sys_cls) = jenv.find_class(jni_str!("java/lang/System")) {
                if let (Ok(k), Ok(v)) = (
                    jenv.new_string("user.timezone"),
                    jenv.new_string(&tz_str),
                ) {
                    let _ = jenv.call_static_method(
                        &sys_cls,
                        jni_str!("setProperty"),
                        jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"),
                        &[JValue::Object(&k), JValue::Object(&v)],
                    );
                }
                jenv.exception_clear();
            } else {
                jenv.exception_clear();
            }

            // ICU 时区（部分 App 使用 android.icu.util.TimeZone）
            if let Ok(icu_cls) = jenv.find_class(jni_str!("android/icu/util/TimeZone")) {
                let tz_name = jenv.new_string(&tz_str)?;
                if let Ok(obj) = jenv
                    .call_static_method(
                        &icu_cls,
                        jni_str!("getTimeZone"),
                        jni_sig!("(Ljava/lang/String;)Landroid/icu/util/TimeZone;"),
                        &[JValue::Object(&tz_name)],
                    )
                    .and_then(|v| v.l())
                {
                    let _ = jenv.call_static_method(
                        &icu_cls,
                        jni_str!("setDefault"),
                        jni_sig!("(Landroid/icu/util/TimeZone;)V"),
                        &[JValue::Object(&obj)],
                    );
                }
                jenv.exception_clear();
            } else {
                jenv.exception_clear();
            }
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
    debug!("Applied per-app timezone: {tz_str}");
}

pub(super) fn reapply(env: &mut EnvUnowned) {
    if lock_pending().is_some() {
        apply(env);
    }
}