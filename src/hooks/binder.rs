// SPDX-License-Identifier: GPL-3.0-or-later
// 自研 Zygisk 原生 Binder 回包拦截（不依赖 LSPosed / Xposed）
//
// 思路：通过 Zygisk API 的 hook_jni_native_methods 替换进程内
// android.os.BinderProxy.transactNative，在系统服务返回后、Java 层拿到结果前
// 改写 Parcel 回包。所有修改只发生在当前 App 进程内，不改系统分区、不改全局设置。

use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::{c_char, c_void};
use std::mem::ManuallyDrop;
use std::sync::atomic::{AtomicI32, AtomicPtr, Ordering};
use std::sync::{Mutex, OnceLock};

use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JObject, JString, JValue};
use jni::strings::JNIStr;
use jni::sys::{JNIEnv, JNINativeMethod, jboolean, jint, jobject};
use jni::{Env, EnvUnowned, jni_sig, jni_str};
use log::{debug, info};
use zygisk_api::api::{V4, ZygiskApi};

use super::HookConfig;
use super::power::PowerSpoof;

const TRANSACTION_INTERFACE: i32 = 1_598_968_902;
const TRANSACTION_PING: i32 = 1_599_098_439;
const TRANSACTION_DUMP: i32 = 1_598_246_212;
const FLAG_ONEWAY: i32 = 1;
const DEFAULT_CALL_TRANSACTION: i32 = 21;

const TRANSPORT_CELLULAR: i64 = 0;
const TRANSPORT_WIFI: i64 = 1;
const TRANSPORT_ETHERNET: i64 = 3;
const TYPE_CELLULAR: i32 = 0;
const TYPE_WIFI: i32 = 1;
const TYPE_ETHERNET: i32 = 9;
const TYPE_VPN: i32 = 17;

#[derive(Clone, Debug)]
pub(super) struct BinderConfig {
    pub force_wifi: bool,
    pub android_id: Option<String>,
    pub serial: Option<String>,
    pub imei: Option<String>,
    pub bluetooth_mac: Option<String>,
    pub ram_gb: Option<u32>,
    pub location: Option<(f64, f64)>,
    pub wifi_mac: Option<String>,
    pub wifi_ssid: Option<String>,
    pub wifi_bssid: Option<String>,
    pub ip_address: Option<String>,
    pub power: PowerSpoof,
    /// 对所有普通第三方 App 生效的 ROM 痕迹隐藏（ServiceManager.listServices 过滤）。
    pub rom_hide: bool,
    /// 未配置改参的普通 App：只做最小 ROM 隐藏，跳过其它服务识别，降低开销。
    pub minimal: bool,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
enum ServiceKind {
    ContentProvider,
    Connectivity,
    Activity,
    Location,
    Wifi,
    DeviceIdentifiers,
    Telephony,
    Bluetooth,
    Battery,
    BatteryStats,
    Other,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ContentCallKind {
    None,
    AndroidId,
    BluetoothAddress,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum MethodAction {
    None,
    ContentCall,
    GetNetworkCapabilities,
    GetAllNetworkCapabilities,
    GetActiveNetworkInfo,
    GetAllNetworkInfo,
    GetMemoryInfo,
    GetLastLocation,
    GetWifiConnectionInfo,
    DeviceSerial,
    Imei,
    BluetoothAddress,
    RegisterReceiver,
    BatteryProperty,
    BatteryCharging,
    ListServices,
}

static BINDER_CFG: OnceLock<BinderConfig> = OnceLock::new();
static ORIG_TRANSACT_NATIVE: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static PROXY_CACHE: OnceLock<Mutex<HashMap<(i64, i32), ServiceKind>>> = OnceLock::new();
static TX_CACHE: OnceLock<Mutex<HashMap<(u8, i32), MethodAction>>> = OnceLock::new();
static CALL_TX_CODE: OnceLock<i32> = OnceLock::new();
static HAS_ATTRIBUTION_SOURCE: OnceLock<bool> = OnceLock::new();
static PROCESS_START: OnceLock<std::time::Instant> = OnceLock::new();
/// android.os.IServiceManager$Stub.TRANSACTION_listServices（运行时从 framework 读取，默认 4）。
static SM_LIST_CODE: AtomicI32 = AtomicI32::new(4);

thread_local! {
    static IN_HOOK: Cell<bool> = const { Cell::new(false) };
}

struct ReentrancyGuard;
impl ReentrancyGuard {
    fn enter() -> Option<Self> {
        if IN_HOOK.with(|c| c.get()) {
            return None;
        }
        IN_HOOK.with(|c| c.set(true));
        Some(Self)
    }
}
impl Drop for ReentrancyGuard {
    fn drop(&mut self) {
        IN_HOOK.with(|c| c.set(false));
    }
}

#[inline]
unsafe fn call_orig(
    raw_env: *mut JNIEnv,
    thiz: jobject,
    code: jint,
    data: jobject,
    reply: jobject,
    flags: jint,
) -> jboolean {
    let ptr = ORIG_TRANSACT_NATIVE.load(Ordering::Acquire);
    if ptr.is_null() {
        return false;
    }
    let orig: unsafe extern "C" fn(*mut JNIEnv, jobject, jint, jobject, jobject, jint) -> jboolean =
        unsafe { core::mem::transmute(ptr) };
    unsafe { orig(raw_env, thiz, code, data, reply, flags) }
}

unsafe extern "C" fn hooked_transact_native(
    raw_env: *mut JNIEnv,
    thiz: jobject,
    code: jint,
    data: jobject,
    reply: jobject,
    flags: jint,
) -> jboolean {
    if raw_env.is_null()
        || thiz.is_null()
        || data.is_null()
        || reply.is_null()
        || (flags & FLAG_ONEWAY) != 0
        || code == TRANSACTION_INTERFACE
        || code == TRANSACTION_PING
        || code == TRANSACTION_DUMP
    {
        return unsafe { call_orig(raw_env, thiz, code, data, reply, flags) };
    }

    let Some(_guard) = ReentrancyGuard::enter() else {
        return unsafe { call_orig(raw_env, thiz, code, data, reply, flags) };
    };

    let Some(cfg) = BINDER_CFG.get() else {
        return unsafe { call_orig(raw_env, thiz, code, data, reply, flags) };
    };

    // 最小 ROM 隐藏模式：普通 App 只关心 ServiceManager.listServices 这一笔事务，
    // 其它服务直接放行，避免给所有 App 的每次 Binder 调用增加代理识别开销。
    if cfg.minimal && code != SM_LIST_CODE.load(Ordering::Acquire) {
        return unsafe { call_orig(raw_env, thiz, code, data, reply, flags) };
    }

    let mut action = MethodAction::None;
    let mut content_call_kind = ContentCallKind::None;
    let mut battery_prop_id: i32 = -1;

    let mut unowned = unsafe { EnvUnowned::from_raw(raw_env) };
    unowned
        .with_env(|jenv| -> Result<(), jni::errors::Error> {
            if cfg.rom_hide && code == SM_LIST_CODE.load(Ordering::Acquire) {
                let data_obj = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, data) });
                if is_service_manager_list_request(jenv, &data_obj) {
                    action = MethodAction::ListServices;
                    return Ok(());
                }
            }
            if cfg.minimal {
                return Ok(());
            }
            let proxy = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, thiz) });
            let service = classify_proxy(jenv, &proxy);
            if service == ServiceKind::Other {
                return Ok(());
            }
            let act = resolve_action(jenv, service, code, cfg);
            if act == MethodAction::None {
                return Ok(());
            }
            if act == MethodAction::ContentCall {
                let data_obj = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, data) });
                content_call_kind = classify_settings_call(jenv, &data_obj, cfg);
                if content_call_kind == ContentCallKind::None {
                    return Ok(());
                }
            } else if act == MethodAction::BatteryProperty {
                let data_obj = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, data) });
                battery_prop_id = read_parcel_call_int(jenv, &data_obj).unwrap_or(-1);
                if battery_prop_id < 0 {
                    return Ok(());
                }
            }
            action = act;
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();

    let orig_ret = unsafe { call_orig(raw_env, thiz, code, data, reply, flags) };

    // 进程刚启动后的前 10 秒：处理完 Binder 事务后检查时区是否被 ActivityThread 重置，
    // 被重置则立刻设回本 App 的目标时区（见 timezone::ensure_default 注释）。
    if PROCESS_START
        .get()
        .is_some_and(|t| t.elapsed().as_secs_f32() < 10.0)
    {
        let mut unowned_tz = unsafe { EnvUnowned::from_raw(raw_env) };
        unowned_tz
            .with_env(|jenv| -> Result<(), jni::errors::Error> {
                super::timezone::ensure_default(jenv);
                Ok(())
            })
            .resolve::<ThrowRuntimeExAndDefault>();
    }

    if !orig_ret || action == MethodAction::None {
        return orig_ret;
    }

    let mut unowned_post = unsafe { EnvUnowned::from_raw(raw_env) };
    unowned_post
        .with_env(|jenv| -> Result<(), jni::errors::Error> {
            let reply_obj = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, reply) });
            match action {
                MethodAction::ContentCall => {
                    if content_call_kind == ContentCallKind::AndroidId {
                        if let Some(ref aid) = cfg.android_id {
                            patch_settings_bundle_reply(jenv, &reply_obj, aid);
                        }
                    } else if content_call_kind == ContentCallKind::BluetoothAddress {
                        if let Some(ref bt) = cfg.bluetooth_mac {
                            patch_settings_bundle_reply(jenv, &reply_obj, bt);
                        }
                    }
                }
                MethodAction::GetNetworkCapabilities => {
                    if cfg.force_wifi {
                        patch_network_capabilities_reply(jenv, &reply_obj, cfg);
                    }
                }
                MethodAction::GetAllNetworkCapabilities => {
                    if cfg.force_wifi {
                        patch_all_network_capabilities_reply(jenv, &reply_obj, cfg);
                    }
                }
                MethodAction::GetActiveNetworkInfo => {
                    if cfg.force_wifi {
                        patch_network_info_reply(jenv, &reply_obj);
                    }
                }
                MethodAction::GetAllNetworkInfo => {
                    if cfg.force_wifi {
                        patch_all_network_info_reply(jenv, &reply_obj);
                    }
                }
                MethodAction::GetMemoryInfo => {
                    if let Some(ram_gb) = cfg.ram_gb {
                        patch_memory_info_reply(jenv, &reply_obj, ram_gb);
                    }
                }
                MethodAction::GetLastLocation => {
                    if let Some((lat, lon)) = cfg.location {
                        patch_location_reply(jenv, &reply_obj, lat, lon);
                    }
                }
                MethodAction::GetWifiConnectionInfo => {
                    if cfg.wifi_mac.is_some()
                        || cfg.wifi_ssid.is_some()
                        || cfg.wifi_bssid.is_some()
                        || cfg.ip_address.is_some()
                    {
                        patch_wifi_info_reply(jenv, &reply_obj, cfg);
                    }
                }
                MethodAction::DeviceSerial => {
                    if let Some(ref serial) = cfg.serial {
                        replace_string_reply(jenv, &reply_obj, serial, true);
                    }
                }
                MethodAction::Imei => {
                    if let Some(ref imei) = cfg.imei {
                        replace_string_reply(jenv, &reply_obj, imei, true);
                    }
                }
                MethodAction::BluetoothAddress => {
                    if let Some(ref bt) = cfg.bluetooth_mac {
                        replace_string_reply(jenv, &reply_obj, bt, true);
                    }
                }
                MethodAction::RegisterReceiver => {
                    if cfg.power.has_battery_or_headset() {
                        patch_receiver_intent_reply(jenv, &reply_obj, &cfg.power);
                    }
                }
                MethodAction::BatteryProperty => {
                    if battery_prop_id >= 0 {
                        patch_battery_property_reply(jenv, &reply_obj, battery_prop_id, &cfg.power);
                    }
                }
                MethodAction::BatteryCharging => {
                    if let Some(mode) = cfg.power.charging {
                        patch_battery_charging_reply(jenv, &reply_obj, mode.is_charging());
                    }
                }
                MethodAction::ListServices => {
                    filter_service_list_reply(jenv, &reply_obj);
                }
                MethodAction::None => {}
            }
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();

    orig_ret
}

fn proxy_cache_key(jenv: &mut Env, proxy: &JObject) -> Option<(i64, i32)> {
    let native_ptr = jenv
        .get_field(proxy, jni_str!("mNativeData"), jni_sig!("J"))
        .and_then(|v| v.j())
        .or_else(|_| {
            jenv.exception_clear();
            jenv.get_field(proxy, jni_str!("mObject"), jni_sig!("J"))
                .and_then(|v| v.j())
        })
        .ok()?;
    jenv.exception_clear();
    if native_ptr == 0 {
        return None;
    }

    let sys_cls = match jenv.find_class(jni_str!("java/lang/System")) {
        Ok(c) => c,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    let hash = match jenv
        .call_static_method(
            &sys_cls,
            jni_str!("identityHashCode"),
            jni_sig!("(Ljava/lang/Object;)I"),
            &[JValue::Object(proxy)],
        )
        .and_then(|v| v.i())
    {
        Ok(h) => h,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };

    Some((native_ptr, hash))
}

fn classify_proxy(jenv: &mut Env, proxy: &JObject) -> ServiceKind {
    let cache_key = proxy_cache_key(jenv, proxy);
    let cache = PROXY_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(key) = cache_key
        && let Ok(guard) = cache.lock()
        && let Some(kind) = guard.get(&key)
    {
        return *kind;
    }

    let desc = match jenv
        .call_method(
            proxy,
            jni_str!("getInterfaceDescriptor"),
            jni_sig!("()Ljava/lang/String;"),
            &[],
        )
        .and_then(|v| v.l())
    {
        Ok(obj) if !obj.is_null() => {
            let jstr = unsafe { JString::from_raw(jenv, obj.into_raw()) };
            jstr.try_to_string(jenv).unwrap_or_default()
        }
        _ => {
            jenv.exception_clear();
            return ServiceKind::Other;
        }
    };

    let kind = match desc.as_str() {
        "android.content.IContentProvider" => ServiceKind::ContentProvider,
        "android.net.IConnectivityManager" => ServiceKind::Connectivity,
        "android.app.IActivityManager" => ServiceKind::Activity,
        "android.location.ILocationManager" => ServiceKind::Location,
        "android.net.wifi.IWifiManager" => ServiceKind::Wifi,
        "android.os.IDeviceIdentifiersPolicyService" => ServiceKind::DeviceIdentifiers,
        "com.android.internal.telephony.ITelephony" => ServiceKind::Telephony,
        "android.bluetooth.IBluetoothManager" => ServiceKind::Bluetooth,
        "android.os.IBatteryPropertiesRegistrar" => ServiceKind::Battery,
        "com.android.internal.app.IBatteryStats" => ServiceKind::BatteryStats,
        _ => ServiceKind::Other,
    };

    if let Some(key) = cache_key
        && let Ok(mut guard) = cache.lock()
    {
        if guard.len() > 512 {
            guard.clear();
        }
        guard.insert(key, kind);
    }

    kind
}

fn resolve_call_tx_code(jenv: &mut Env) -> i32 {
    *CALL_TX_CODE.get_or_init(|| {
        if let Ok(cls) = jenv.find_class(jni_str!("android/content/IContentProvider"))
            && let Ok(val) = jenv
                .get_static_field(&cls, jni_str!("CALL_TRANSACTION"), jni_sig!("I"))
                .and_then(|v| v.i())
        {
            return val;
        }
        jenv.exception_clear();
        DEFAULT_CALL_TRANSACTION
    })
}

fn fallback_tx_name(
    jenv: &mut Env,
    stub_cls: &jni::objects::JClass,
    service: ServiceKind,
    code: i32,
) -> Option<&'static str> {
    let candidates: &[(&JNIStr, &'static str)] = match service {
        ServiceKind::Connectivity => &[
            (
                jni_str!("TRANSACTION_getNetworkCapabilities"),
                "getNetworkCapabilities",
            ),
            (
                jni_str!("TRANSACTION_getAllNetworkCapabilities"),
                "getAllNetworkCapabilities",
            ),
            (
                jni_str!("TRANSACTION_getActiveNetworkInfo"),
                "getActiveNetworkInfo",
            ),
            (jni_str!("TRANSACTION_getNetworkInfo"), "getNetworkInfo"),
            (
                jni_str!("TRANSACTION_getNetworkInfoForType"),
                "getNetworkInfoForType",
            ),
            (
                jni_str!("TRANSACTION_getAllNetworkInfo"),
                "getAllNetworkInfo",
            ),
        ],
        ServiceKind::Activity => &[
            (jni_str!("TRANSACTION_getMemoryInfo"), "getMemoryInfo"),
            (
                jni_str!("TRANSACTION_registerReceiver"),
                "registerReceiver",
            ),
            (
                jni_str!("TRANSACTION_registerReceiverWithFeature"),
                "registerReceiverWithFeature",
            ),
        ],
        ServiceKind::Battery => &[(jni_str!("TRANSACTION_getProperty"), "getProperty")],
        ServiceKind::BatteryStats => &[(jni_str!("TRANSACTION_isCharging"), "isCharging")],
        ServiceKind::Location => &[(jni_str!("TRANSACTION_getLastLocation"), "getLastLocation")],
        ServiceKind::Wifi => &[(
            jni_str!("TRANSACTION_getConnectionInfo"),
            "getConnectionInfo",
        )],
        ServiceKind::DeviceIdentifiers => &[
            (jni_str!("TRANSACTION_getSerial"), "getSerial"),
            (
                jni_str!("TRANSACTION_getSerialForPackage"),
                "getSerialForPackage",
            ),
        ],
        ServiceKind::Telephony => &[
            (jni_str!("TRANSACTION_getImeiForSlot"), "getImeiForSlot"),
            (
                jni_str!("TRANSACTION_getDeviceIdWithFeature"),
                "getDeviceIdWithFeature",
            ),
            (jni_str!("TRANSACTION_getDeviceId"), "getDeviceId"),
            (jni_str!("TRANSACTION_getMeidForSlot"), "getMeidForSlot"),
        ],
        ServiceKind::Bluetooth => &[(jni_str!("TRANSACTION_getAddress"), "getAddress")],
        _ => &[],
    };

    for (field, name) in candidates {
        if let Ok(val) = jenv
            .get_static_field(stub_cls, *field, jni_sig!("I"))
            .and_then(|v| v.i())
            && val == code
        {
            return Some(*name);
        }
        jenv.exception_clear();
    }
    None
}

fn resolve_action(
    jenv: &mut Env,
    service: ServiceKind,
    code: i32,
    cfg: &BinderConfig,
) -> MethodAction {
    if service == ServiceKind::ContentProvider {
        if cfg.android_id.is_none() && cfg.bluetooth_mac.is_none() {
            return MethodAction::None;
        }
        return if code == resolve_call_tx_code(jenv) {
            MethodAction::ContentCall
        } else {
            MethodAction::None
        };
    }

    let service_key = match service {
        ServiceKind::Connectivity => {
            if !cfg.force_wifi {
                return MethodAction::None;
            }
            1u8
        }
        ServiceKind::Activity => {
            if cfg.ram_gb.is_none() && !cfg.power.has_battery_or_headset() {
                return MethodAction::None;
            }
            2u8
        }
        ServiceKind::Location => {
            if cfg.location.is_none() {
                return MethodAction::None;
            }
            3u8
        }
        ServiceKind::Wifi => {
            if cfg.wifi_mac.is_none()
                && cfg.wifi_ssid.is_none()
                && cfg.wifi_bssid.is_none()
                && cfg.ip_address.is_none()
            {
                return MethodAction::None;
            }
            4u8
        }
        ServiceKind::DeviceIdentifiers => {
            if cfg.serial.is_none() {
                return MethodAction::None;
            }
            5u8
        }
        ServiceKind::Telephony => {
            if cfg.imei.is_none() {
                return MethodAction::None;
            }
            6u8
        }
        ServiceKind::Bluetooth => {
            if cfg.bluetooth_mac.is_none() {
                return MethodAction::None;
            }
            7u8
        }
        ServiceKind::Battery => {
            if cfg.power.battery_level.is_none() && cfg.power.charging.is_none() {
                return MethodAction::None;
            }
            8u8
        }
        ServiceKind::BatteryStats => {
            if cfg.power.charging.is_none() {
                return MethodAction::None;
            }
            9u8
        }
        _ => return MethodAction::None,
    };

    let tx_cache = TX_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = tx_cache.lock()
        && let Some(act) = guard.get(&(service_key, code))
    {
        return *act;
    }

    let stub_name = match service {
        ServiceKind::Connectivity => jni_str!("android/net/IConnectivityManager$Stub"),
        ServiceKind::Activity => jni_str!("android/app/IActivityManager$Stub"),
        ServiceKind::Location => jni_str!("android/location/ILocationManager$Stub"),
        ServiceKind::Wifi => jni_str!("android/net/wifi/IWifiManager$Stub"),
        ServiceKind::DeviceIdentifiers => {
            jni_str!("android/os/IDeviceIdentifiersPolicyService$Stub")
        }
        ServiceKind::Telephony => jni_str!("com/android/internal/telephony/ITelephony$Stub"),
        ServiceKind::Bluetooth => jni_str!("android/bluetooth/IBluetoothManager$Stub"),
        ServiceKind::Battery => jni_str!("android/os/IBatteryPropertiesRegistrar$Stub"),
        ServiceKind::BatteryStats => jni_str!("com/android/internal/app/IBatteryStats$Stub"),
        _ => return MethodAction::None,
    };

    let mut method_name = String::new();
    if let Ok(stub_cls) = jenv.find_class(stub_name) {
        if let Ok(obj) = jenv
            .call_static_method(
                &stub_cls,
                jni_str!("getDefaultTransactionName"),
                jni_sig!("(I)Ljava/lang/String;"),
                &[JValue::Int(code)],
            )
            .and_then(|v| v.l())
            && !obj.is_null()
        {
            let jstr = unsafe { JString::from_raw(jenv, obj.into_raw()) };
            method_name = jstr.try_to_string(jenv).unwrap_or_default();
        } else {
            jenv.exception_clear();
        }
        if method_name.is_empty()
            && let Some(fb) = fallback_tx_name(jenv, &stub_cls, service, code)
        {
            method_name = fb.to_string();
        }
    } else {
        jenv.exception_clear();
    }

    // 个别 ROM 的 getDefaultTransactionName 返回空但字段常量也取不到时，按已知事务号兜底。
    if method_name.is_empty() && service == ServiceKind::DeviceIdentifiers {
        if code == 1 {
            method_name = "getSerial".to_string();
        } else if code == 2 {
            method_name = "getSerialForPackage".to_string();
        }
    }

    let action = match (service, method_name.as_str()) {
        (ServiceKind::Connectivity, "getNetworkCapabilities") => {
            MethodAction::GetNetworkCapabilities
        }
        (ServiceKind::Connectivity, "getAllNetworkCapabilities") => {
            MethodAction::GetAllNetworkCapabilities
        }
        (
            ServiceKind::Connectivity,
            "getActiveNetworkInfo" | "getNetworkInfo" | "getNetworkInfoForType",
        ) => MethodAction::GetActiveNetworkInfo,
        (ServiceKind::Connectivity, "getAllNetworkInfo") => MethodAction::GetAllNetworkInfo,
        (ServiceKind::Activity, "getMemoryInfo") => MethodAction::GetMemoryInfo,
        (ServiceKind::Activity, name) if name.starts_with("registerReceiver") => {
            MethodAction::RegisterReceiver
        }
        (ServiceKind::Battery, "getProperty") => MethodAction::BatteryProperty,
        (ServiceKind::BatteryStats, "isCharging") => MethodAction::BatteryCharging,
        (ServiceKind::Location, "getLastLocation") => MethodAction::GetLastLocation,
        (ServiceKind::Wifi, "getConnectionInfo") => MethodAction::GetWifiConnectionInfo,
        (ServiceKind::DeviceIdentifiers, name) if name.contains("Serial") => {
            MethodAction::DeviceSerial
        }
        (ServiceKind::Telephony, name)
            if name.contains("Imei") || name.starts_with("getDeviceId") || name.contains("Meid") =>
        {
            MethodAction::Imei
        }
        (ServiceKind::Bluetooth, "getAddress") => MethodAction::BluetoothAddress,
        _ => MethodAction::None,
    };

    if let Ok(mut guard) = tx_cache.lock() {
        guard.insert((service_key, code), action);
    }

    action
}

fn has_attribution_source_class(jenv: &mut Env) -> bool {
    *HAS_ATTRIBUTION_SOURCE.get_or_init(|| {
        let ok = jenv
            .find_class(jni_str!("android/content/AttributionSource"))
            .is_ok();
        jenv.exception_clear();
        ok
    })
}

fn read_parcel_string(jenv: &mut Env, parcel: &JObject) -> Option<String> {
    let obj = match jenv
        .call_method(
            parcel,
            jni_str!("readString"),
            jni_sig!("()Ljava/lang/String;"),
            &[],
        )
        .and_then(|v| v.l())
    {
        Ok(o) => o,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    if obj.is_null() {
        return Some(String::new());
    }
    let jstr = unsafe { JString::from_raw(jenv, obj.into_raw()) };
    Some(jstr.try_to_string(jenv).unwrap_or_default())
}

fn match_settings_method_arg(method: &str, arg: &str, cfg: &BinderConfig) -> ContentCallKind {
    if method == "GET_secure" && cfg.android_id.is_some() && arg == "android_id" {
        return ContentCallKind::AndroidId;
    }
    if method == "GET_secure" && cfg.bluetooth_mac.is_some() && arg == "bluetooth_address" {
        return ContentCallKind::BluetoothAddress;
    }
    ContentCallKind::None
}

fn classify_settings_call(
    jenv: &mut Env,
    data_obj: &JObject,
    cfg: &BinderConfig,
) -> ContentCallKind {
    let orig_pos = match jenv
        .call_method(data_obj, jni_str!("dataPosition"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
    {
        Ok(pos) => pos,
        Err(_) => {
            jenv.exception_clear();
            return ContentCallKind::None;
        }
    };

    let restore_pos = |jenv: &mut Env| {
        jenv.exception_clear();
        let _ = jenv.call_method(
            data_obj,
            jni_str!("setDataPosition"),
            jni_sig!("(I)V"),
            &[JValue::Int(orig_pos)],
        );
        jenv.exception_clear();
    };

    let _ = jenv.call_method(
        data_obj,
        jni_str!("setDataPosition"),
        jni_sig!("(I)V"),
        &[JValue::Int(0)],
    );
    jenv.exception_clear();

    let Ok(iface_str) = jenv.new_string("android.content.IContentProvider") else {
        restore_pos(jenv);
        return ContentCallKind::None;
    };
    if jenv
        .call_method(
            data_obj,
            jni_str!("enforceInterface"),
            jni_sig!("(Ljava/lang/String;)V"),
            &[JValue::Object(&iface_str)],
        )
        .is_err()
    {
        restore_pos(jenv);
        return ContentCallKind::None;
    }

    let mut result = ContentCallKind::None;

    if has_attribution_source_class(jenv) {
        // 注意：不能通过 AttributionSource.CREATOR 解析——它在构造时会检查
        // Binder.isDirectlyHandlingTransaction()，而我们在调用原 transactNative
        // 之前解析，会直接抛 SecurityException。改用它内部的 AttributionSourceState
        // CREATOR（Parcel 字节布局与 AttributionSource.writeToParcel 完全一致，无校验）。
        if let Ok(attr_cls) =
            jenv.find_class(jni_str!("android/content/AttributionSourceState"))
            && let Ok(creator_obj) = jenv
                .get_static_field(
                    &attr_cls,
                    jni_str!("CREATOR"),
                    jni_sig!("Landroid/os/Parcelable$Creator;"),
                )
                .and_then(|v| v.l())
        {
            if jenv
                .call_method(
                    &creator_obj,
                    jni_str!("createFromParcel"),
                    jni_sig!("(Landroid/os/Parcel;)Ljava/lang/Object;"),
                    &[JValue::Object(data_obj)],
                )
                .is_ok()
            {
                if let (Some(authority), Some(method), Some(arg)) = (
                    read_parcel_string(jenv, data_obj),
                    read_parcel_string(jenv, data_obj),
                    read_parcel_string(jenv, data_obj),
                ) && authority == "settings"
                {
                    result = match_settings_method_arg(&method, &arg, cfg);
                }
            } else {
                jenv.exception_clear();
            }
        } else {
            jenv.exception_clear();
        }
    } else {
        let _calling_pkg = read_parcel_string(jenv, data_obj);
        if let Some(s1) = read_parcel_string(jenv, data_obj) {
            if s1 == "settings" {
                if let (Some(method), Some(arg)) = (
                    read_parcel_string(jenv, data_obj),
                    read_parcel_string(jenv, data_obj),
                ) {
                    result = match_settings_method_arg(&method, &arg, cfg);
                }
            } else if let Some(s2) = read_parcel_string(jenv, data_obj)
                && s2 == "settings"
                && let (Some(method), Some(arg)) = (
                    read_parcel_string(jenv, data_obj),
                    read_parcel_string(jenv, data_obj),
                )
            {
                result = match_settings_method_arg(&method, &arg, cfg);
            }
        }
    }

    restore_pos(jenv);
    result
}

fn reset_reply_cursor(jenv: &mut Env, reply: &JObject) {
    let _ = jenv.call_method(
        reply,
        jni_str!("setDataPosition"),
        jni_sig!("(I)V"),
        &[JValue::Int(0)],
    );
    jenv.exception_clear();
}

fn is_service_manager_list_request(jenv: &mut Env, data_obj: &JObject) -> bool {
    let orig_pos = match jenv
        .call_method(data_obj, jni_str!("dataPosition"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
    {
        Ok(pos) => pos,
        Err(_) => {
            jenv.exception_clear();
            return false;
        }
    };
    let _ = jenv.call_method(
        data_obj,
        jni_str!("setDataPosition"),
        jni_sig!("(I)V"),
        &[JValue::Int(0)],
    );
    jenv.exception_clear();
    let mut matched = false;
    if let Ok(iface) = jenv.new_string("android.os.IServiceManager") {
        matched = jenv
            .call_method(
                data_obj,
                jni_str!("enforceInterface"),
                jni_sig!("(Ljava/lang/String;)V"),
                &[JValue::Object(&iface)],
            )
            .is_ok();
    }
    jenv.exception_clear();
    let _ = jenv.call_method(
        data_obj,
        jni_str!("setDataPosition"),
        jni_sig!("(I)V"),
        &[JValue::Int(orig_pos)],
    );
    jenv.exception_clear();
    matched
}

fn hidden_service_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("lineage") || name == "profile"
}

/// 把 IServiceManager.listServices 回包里带 lineage 的服务名和 `profile` 原地替换成
/// 等长下划线：数组长度、Parcel 字节数不变，Java 侧只看到一堆不存在对应服务的占位名。
fn filter_service_list_reply(jenv: &mut Env, reply: &JObject) {
    reset_reply_cursor(jenv, reply);
    if jenv
        .call_method(reply, jni_str!("readException"), jni_sig!("()V"), &[])
        .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }
    let count = match jenv
        .call_method(reply, jni_str!("readInt"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
    {
        Ok(n) if (0..=10_000).contains(&n) => n,
        _ => {
            jenv.exception_clear();
            reset_reply_cursor(jenv, reply);
            return;
        }
    };
    for _ in 0..count {
        let start = match jenv
            .call_method(reply, jni_str!("dataPosition"), jni_sig!("()I"), &[])
            .and_then(|v| v.i())
        {
            Ok(p) => p,
            Err(_) => break,
        };
        let Some(name) = read_parcel_string(jenv, reply) else {
            break;
        };
        let end = match jenv
            .call_method(reply, jni_str!("dataPosition"), jni_sig!("()I"), &[])
            .and_then(|v| v.i())
        {
            Ok(p) => p,
            Err(_) => break,
        };
        if name.is_empty() || !hidden_service_name(&name) {
            continue;
        }
        let replacement = "_".repeat(name.chars().count());
        let Ok(rep) = jenv.new_string(&replacement) else {
            jenv.exception_clear();
            break;
        };
        let _ = jenv.call_method(
            reply,
            jni_str!("setDataPosition"),
            jni_sig!("(I)V"),
            &[JValue::Int(start)],
        );
        let _ = jenv.call_method(
            reply,
            jni_str!("writeString"),
            jni_sig!("(Ljava/lang/String;)V"),
            &[JValue::Object(&rep)],
        );
        let _ = jenv.call_method(
            reply,
            jni_str!("setDataPosition"),
            jni_sig!("(I)V"),
            &[JValue::Int(end)],
        );
        jenv.exception_clear();
    }
    reset_reply_cursor(jenv, reply);
}

fn clear_and_write_no_exception(jenv: &mut Env, reply: &JObject) {
    let _ = jenv.call_method(
        reply,
        jni_str!("setDataSize"),
        jni_sig!("(I)V"),
        &[JValue::Int(0)],
    );
    reset_reply_cursor(jenv, reply);
    let _ = jenv.call_method(reply, jni_str!("writeNoException"), jni_sig!("()V"), &[]);
}

/// 读取 Binder data Parcel 里接口令牌后的第一个 int（BatteryProperties.getProperty 的 id）。
fn read_parcel_call_int(jenv: &mut Env, parcel: &JObject) -> Option<i32> {
    let pos = jenv
        .call_method(parcel, jni_str!("dataPosition"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
        .ok()?;
    let _ = jenv.call_method(
        parcel,
        jni_str!("setDataPosition"),
        jni_sig!("(I)V"),
        &[JValue::Int(0)],
    );
    let result = match jenv.call_method(
        parcel,
        jni_str!("readInterfaceToken"),
        jni_sig!("()Ljava/lang/CharSequence;"),
        &[],
    ) {
        Ok(_) => jenv
            .call_method(parcel, jni_str!("readInt"), jni_sig!("()I"), &[])
            .and_then(|v| v.i())
            .ok(),
        Err(_) => None,
    };
    let _ = jenv.call_method(
        parcel,
        jni_str!("setDataPosition"),
        jni_sig!("(I)V"),
        &[JValue::Int(pos)],
    );
    if result.is_none() {
        jenv.exception_clear();
    }
    result
}

fn bundle_put_int(jenv: &mut Env, bundle: &JObject, key: &str, value: i32) {
    let Ok(k) = jenv.new_string(key) else {
        jenv.exception_clear();
        return;
    };
    let _ = jenv.call_method(
        bundle,
        jni_str!("putInt"),
        jni_sig!("(Ljava/lang/String;I)V"),
        &[JValue::Object(&k), JValue::Int(value)],
    );
    jenv.exception_clear();
}

fn bundle_put_bool(jenv: &mut Env, bundle: &JObject, key: &str, value: bool) {
    let Ok(k) = jenv.new_string(key) else {
        jenv.exception_clear();
        return;
    };
    let _ = jenv.call_method(
        bundle,
        jni_str!("putBoolean"),
        jni_sig!("(Ljava/lang/String;Z)V"),
        &[JValue::Object(&k), JValue::Bool(value)],
    );
    jenv.exception_clear();
}

fn bundle_put_string(jenv: &mut Env, bundle: &JObject, key: &str, value: Option<&str>) {
    let Ok(k) = jenv.new_string(key) else {
        jenv.exception_clear();
        return;
    };
    let v = match value {
        Some(s) => match jenv.new_string(s) {
            Ok(s) => Some(s),
            Err(_) => {
                jenv.exception_clear();
                return;
            }
        },
        None => None,
    };
    let null_obj = JObject::null();
    let obj: &JObject = match &v {
        Some(s) => s,
        None => &null_obj,
    };
    let _ = jenv.call_method(
        bundle,
        jni_str!("putString"),
        jni_sig!("(Ljava/lang/String;Ljava/lang/String;)V"),
        &[JValue::Object(&k), JValue::Object(obj)],
    );
    jenv.exception_clear();
}

fn patch_battery_intent(jenv: &mut Env, intent: &JObject, power: &PowerSpoof) -> bool {
    if power.battery_level.is_none() && power.battery_temp_decic.is_none() && power.charging.is_none()
    {
        return false;
    }
    let extras = match jenv
        .call_method(intent, jni_str!("getExtras"), jni_sig!("()Landroid/os/Bundle;"), &[])
        .and_then(|v| v.l())
    {
        Ok(obj) if !obj.is_null() => obj,
        _ => {
            jenv.exception_clear();
            return false;
        }
    };
    bundle_put_bool(jenv, &extras, "present", true);
    bundle_put_int(jenv, &extras, "health", 2);
    if let Some(level) = power.battery_level {
        bundle_put_int(jenv, &extras, "level", i32::from(level));
        bundle_put_int(jenv, &extras, "scale", 100);
        bundle_put_int(jenv, &extras, "voltage", 3800 + i32::from(level) * 4);
    }
    if let Some(temp) = power.battery_temp_decic {
        bundle_put_int(jenv, &extras, "temperature", temp);
    }
    if let Some(charging) = power.charging {
        bundle_put_int(jenv, &extras, "status", charging.status());
        bundle_put_int(jenv, &extras, "plugged", charging.plugged());
    }
    true
}

fn patch_headset_intent(jenv: &mut Env, intent: &JObject, power: &PowerSpoof) -> bool {
    let Some(mode) = power.headset else {
        return false;
    };
    let extras = match jenv
        .call_method(intent, jni_str!("getExtras"), jni_sig!("()Landroid/os/Bundle;"), &[])
        .and_then(|v| v.l())
    {
        Ok(obj) if !obj.is_null() => obj,
        _ => {
            jenv.exception_clear();
            return false;
        }
    };
    let plugged = matches!(mode, super::power::HeadsetMode::Plugged);
    bundle_put_int(jenv, &extras, "state", if plugged { 1 } else { 0 });
    bundle_put_int(jenv, &extras, "microphone", if plugged { 1 } else { 0 });
    bundle_put_string(
        jenv,
        &extras,
        "name",
        if plugged { Some("Wired Headset") } else { None },
    );
    true
}

/// 改写 registerReceiver 返回的 sticky Intent（电量/温度/充电状态/耳机状态）。
fn patch_receiver_intent_reply(jenv: &mut Env, reply: &JObject, power: &PowerSpoof) {
    reset_reply_cursor(jenv, reply);
    if jenv
        .call_method(reply, jni_str!("readException"), jni_sig!("()V"), &[])
        .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(present) = jenv
        .call_method(reply, jni_str!("readInt"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    if present == 0 {
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(intent_cls) = jenv.find_class(jni_str!("android/content/Intent")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(creator_obj) = jenv
        .get_static_field(
            &intent_cls,
            jni_str!("CREATOR"),
            jni_sig!("Landroid/os/Parcelable$Creator;"),
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(intent_obj) = jenv
        .call_method(
            &creator_obj,
            jni_str!("createFromParcel"),
            jni_sig!("(Landroid/os/Parcel;)Ljava/lang/Object;"),
            &[JValue::Object(reply)],
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let action = match jenv
        .call_method(
            &intent_obj,
            jni_str!("getAction"),
            jni_sig!("()Ljava/lang/String;"),
            &[],
        )
        .and_then(|v| v.l())
    {
        Ok(obj) if !obj.is_null() => {
            let jstr = unsafe { JString::from_raw(jenv, obj.into_raw()) };
            jstr.try_to_string(jenv).ok()
        }
        _ => {
            jenv.exception_clear();
            None
        }
    };
    let patched = match action.as_deref() {
        Some("android.intent.action.BATTERY_CHANGED") => {
            patch_battery_intent(jenv, &intent_obj, power)
        }
        Some("android.intent.action.HEADSET_PLUG") => patch_headset_intent(jenv, &intent_obj, power),
        _ => false,
    };
    if !patched {
        reset_reply_cursor(jenv, reply);
        return;
    }
    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeInt"),
        jni_sig!("(I)V"),
        &[JValue::Int(1)],
    );
    let _ = jenv.call_method(
        &intent_obj,
        jni_str!("writeToParcel"),
        jni_sig!("(Landroid/os/Parcel;I)V"),
        &[JValue::Object(reply), JValue::Int(0)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

/// 改写 BatteryManager.getIntProperty/getLongProperty 的 Binder 回包。
fn patch_battery_property_reply(
    jenv: &mut Env,
    reply: &JObject,
    prop_id: i32,
    power: &PowerSpoof,
) {
    let new_value: Option<i64> = match prop_id {
        4 => power.battery_level.map(i64::from),
        6 => power.charging.map(|m| i64::from(m.status())),
        _ => None,
    };
    let Some(new_value) = new_value else {
        return;
    };
    reset_reply_cursor(jenv, reply);
    if jenv
        .call_method(reply, jni_str!("readException"), jni_sig!("()V"), &[])
        .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(result) = jenv
        .call_method(reply, jni_str!("readInt"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(present) = jenv
        .call_method(reply, jni_str!("readInt"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    if result != 0 || present == 0 {
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(bp_cls) = jenv.find_class(jni_str!("android/os/BatteryProperty")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(creator_obj) = jenv
        .get_static_field(
            &bp_cls,
            jni_str!("CREATOR"),
            jni_sig!("Landroid/os/Parcelable$Creator;"),
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(prop_obj) = jenv
        .call_method(
            &creator_obj,
            jni_str!("createFromParcel"),
            jni_sig!("(Landroid/os/Parcel;)Ljava/lang/Object;"),
            &[JValue::Object(reply)],
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let _ = jenv.call_method(
        &prop_obj,
        jni_str!("setLong"),
        jni_sig!("(J)V"),
        &[JValue::Long(new_value)],
    );
    jenv.exception_clear();
    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeInt"),
        jni_sig!("(I)V"),
        &[JValue::Int(result)],
    );
    let _ = jenv.call_method(
        reply,
        jni_str!("writeInt"),
        jni_sig!("(I)V"),
        &[JValue::Int(1)],
    );
    let _ = jenv.call_method(
        &prop_obj,
        jni_str!("writeToParcel"),
        jni_sig!("(Landroid/os/Parcel;I)V"),
        &[JValue::Object(reply), JValue::Int(0)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

/// 改写 BatteryManager.isCharging() 走到的 IBatteryStats.isCharging() 回包。
fn patch_battery_charging_reply(jenv: &mut Env, reply: &JObject, charging: bool) {
    reset_reply_cursor(jenv, reply);
    if jenv
        .call_method(reply, jni_str!("readException"), jni_sig!("()V"), &[])
        .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }
    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeInt"),
        jni_sig!("(I)V"),
        &[JValue::Int(if charging { 1 } else { 0 })],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

fn patch_settings_bundle_reply(jenv: &mut Env, reply: &JObject, new_val: &str) {
    reset_reply_cursor(jenv, reply);
    if jenv
        .call_method(reply, jni_str!("readException"), jni_sig!("()V"), &[])
        .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }

    let Ok(bundle_obj) = jenv
        .call_method(
            reply,
            jni_str!("readBundle"),
            jni_sig!("()Landroid/os/Bundle;"),
            &[],
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };

    if bundle_obj.is_null() {
        reset_reply_cursor(jenv, reply);
        return;
    }

    let Ok(k) = jenv.new_string("value") else {
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(v) = jenv.new_string(new_val) else {
        reset_reply_cursor(jenv, reply);
        return;
    };
    if jenv
        .call_method(
            &bundle_obj,
            jni_str!("putString"),
            jni_sig!("(Ljava/lang/String;Ljava/lang/String;)V"),
            &[JValue::Object(&k), JValue::Object(&v)],
        )
        .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }

    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeBundle"),
        jni_sig!("(Landroid/os/Bundle;)V"),
        &[JValue::Object(&bundle_obj)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
    debug!("BinderProxy patched settings value -> {new_val}");
}

fn scrub_network_capabilities(
    jenv: &mut Env,
    caps_obj: &JObject,
    cfg: &BinderConfig,
) -> bool {
    if caps_obj.is_null() {
        return false;
    }
    let mut changed = false;
    let Ok(transports) = jenv
        .get_field(caps_obj, jni_str!("mTransportTypes"), jni_sig!("J"))
        .and_then(|v| v.j())
    else {
        jenv.exception_clear();
        return false;
    };
    let mut next = transports;
    next &= !(1i64 << TRANSPORT_ETHERNET);
    next &= !(1i64 << TRANSPORT_CELLULAR);
    next |= 1i64 << TRANSPORT_WIFI;
    if next != transports {
        if jenv
            .set_field(
                caps_obj,
                jni_str!("mTransportTypes"),
                jni_sig!("J"),
                JValue::Long(next),
            )
            .is_err()
        {
            jenv.exception_clear();
            return false;
        }
        changed = true;
    }
    jenv.exception_clear();

    // 同时改写 NetworkCapabilities 里的 TransportInfo（Android 12+ 为 WifiInfo），
    // 避免 App 通过 getTransportInfo() 拿到真实 SSID/BSSID/IP/MAC。
    if let Ok(ti) = jenv
        .get_field(
            caps_obj,
            jni_str!("mTransportInfo"),
            jni_sig!("Landroid/net/TransportInfo;"),
        )
        .and_then(|v| v.l())
    {
        if !ti.is_null() && patch_wifi_info_object(jenv, &ti, cfg) {
            changed = true;
        }
    }
    jenv.exception_clear();
    changed
}

fn patch_network_capabilities_reply(jenv: &mut Env, reply: &JObject, cfg: &BinderConfig) {
    reset_reply_cursor(jenv, reply);
    if jenv
        .call_method(reply, jni_str!("readException"), jni_sig!("()V"), &[])
        .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }

    let Ok(present) = jenv
        .call_method(reply, jni_str!("readInt"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    if present == 0 {
        reset_reply_cursor(jenv, reply);
        return;
    }

    let Ok(nc_cls) = jenv.find_class(jni_str!("android/net/NetworkCapabilities")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(creator_obj) = jenv
        .get_static_field(
            &nc_cls,
            jni_str!("CREATOR"),
            jni_sig!("Landroid/os/Parcelable$Creator;"),
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(caps_obj) = jenv
        .call_method(
            &creator_obj,
            jni_str!("createFromParcel"),
            jni_sig!("(Landroid/os/Parcel;)Ljava/lang/Object;"),
            &[JValue::Object(reply)],
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };

    if !scrub_network_capabilities(jenv, &caps_obj, cfg) {
        reset_reply_cursor(jenv, reply);
        return;
    }

    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeInt"),
        jni_sig!("(I)V"),
        &[JValue::Int(1)],
    );
    let _ = jenv.call_method(
        &caps_obj,
        jni_str!("writeToParcel"),
        jni_sig!("(Landroid/os/Parcel;I)V"),
        &[JValue::Object(reply), JValue::Int(0)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

fn patch_all_network_capabilities_reply(jenv: &mut Env, reply: &JObject, cfg: &BinderConfig) {
    reset_reply_cursor(jenv, reply);
    if jenv
        .call_method(reply, jni_str!("readException"), jni_sig!("()V"), &[])
        .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }

    let Ok(nc_cls) = jenv.find_class(jni_str!("android/net/NetworkCapabilities")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(creator_obj) = jenv
        .get_static_field(
            &nc_cls,
            jni_str!("CREATOR"),
            jni_sig!("Landroid/os/Parcelable$Creator;"),
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(arr_obj) = jenv
        .call_method(
            reply,
            jni_str!("createTypedArray"),
            jni_sig!("(Landroid/os/Parcelable$Creator;)[Ljava/lang/Object;"),
            &[JValue::Object(&creator_obj)],
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    if arr_obj.is_null() {
        reset_reply_cursor(jenv, reply);
        return;
    }

    let Ok(refl_cls) = jenv.find_class(jni_str!("java/lang/reflect/Array")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let len = jenv
        .call_static_method(
            &refl_cls,
            jni_str!("getLength"),
            jni_sig!("(Ljava/lang/Object;)I"),
            &[JValue::Object(&arr_obj)],
        )
        .and_then(|v| v.i())
        .unwrap_or(0);

    let mut changed = false;
    for i in 0..len {
        if let Ok(item) = jenv
            .call_static_method(
                &refl_cls,
                jni_str!("get"),
                jni_sig!("(Ljava/lang/Object;I)Ljava/lang/Object;"),
                &[JValue::Object(&arr_obj), JValue::Int(i)],
            )
            .and_then(|v| v.l())
            && scrub_network_capabilities(jenv, &item, cfg)
        {
            changed = true;
        }
        jenv.exception_clear();
    }

    if !changed {
        reset_reply_cursor(jenv, reply);
        return;
    }

    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeTypedArray"),
        jni_sig!("([Landroid/os/Parcelable;I)V"),
        &[JValue::Object(&arr_obj), JValue::Int(0)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

fn scrub_network_info(jenv: &mut Env, info_obj: &JObject) -> bool {
    if info_obj.is_null() {
        return false;
    }
    let net_type = jenv
        .call_method(info_obj, jni_str!("getType"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
        .unwrap_or(-1);
    if net_type == TYPE_WIFI {
        jenv.exception_clear();
        return false;
    }
    if !matches!(net_type, TYPE_ETHERNET | TYPE_VPN | TYPE_CELLULAR) {
        jenv.exception_clear();
        return false;
    }
    if jenv
        .set_field(
            info_obj,
            jni_str!("mNetworkType"),
            jni_sig!("I"),
            JValue::Int(TYPE_WIFI),
        )
        .is_err()
    {
        jenv.exception_clear();
        return false;
    }
    jenv.exception_clear();
    if let Ok(wifi_str) = jenv.new_string("WIFI") {
        let _ = jenv.set_field(
            info_obj,
            jni_str!("mTypeName"),
            jni_sig!("Ljava/lang/String;"),
            JValue::Object(&wifi_str),
        );
    }
    jenv.exception_clear();
    true
}

fn patch_network_info_reply(jenv: &mut Env, reply: &JObject) {
    reset_reply_cursor(jenv, reply);
    if jenv
        .call_method(reply, jni_str!("readException"), jni_sig!("()V"), &[])
        .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(present) = jenv
        .call_method(reply, jni_str!("readInt"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    if present == 0 {
        reset_reply_cursor(jenv, reply);
        return;
    }

    let Ok(ni_cls) = jenv.find_class(jni_str!("android/net/NetworkInfo")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(creator_obj) = jenv
        .get_static_field(
            &ni_cls,
            jni_str!("CREATOR"),
            jni_sig!("Landroid/os/Parcelable$Creator;"),
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(info_obj) = jenv
        .call_method(
            &creator_obj,
            jni_str!("createFromParcel"),
            jni_sig!("(Landroid/os/Parcel;)Ljava/lang/Object;"),
            &[JValue::Object(reply)],
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };

    if !scrub_network_info(jenv, &info_obj) {
        reset_reply_cursor(jenv, reply);
        return;
    }

    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeInt"),
        jni_sig!("(I)V"),
        &[JValue::Int(1)],
    );
    let _ = jenv.call_method(
        &info_obj,
        jni_str!("writeToParcel"),
        jni_sig!("(Landroid/os/Parcel;I)V"),
        &[JValue::Object(reply), JValue::Int(0)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

fn patch_all_network_info_reply(jenv: &mut Env, reply: &JObject) {
    reset_reply_cursor(jenv, reply);
    if jenv
        .call_method(reply, jni_str!("readException"), jni_sig!("()V"), &[])
        .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(ni_cls) = jenv.find_class(jni_str!("android/net/NetworkInfo")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(creator_obj) = jenv
        .get_static_field(
            &ni_cls,
            jni_str!("CREATOR"),
            jni_sig!("Landroid/os/Parcelable$Creator;"),
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(arr_obj) = jenv
        .call_method(
            reply,
            jni_str!("createTypedArray"),
            jni_sig!("(Landroid/os/Parcelable$Creator;)[Ljava/lang/Object;"),
            &[JValue::Object(&creator_obj)],
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    if arr_obj.is_null() {
        reset_reply_cursor(jenv, reply);
        return;
    }

    let Ok(refl_cls) = jenv.find_class(jni_str!("java/lang/reflect/Array")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let len = jenv
        .call_static_method(
            &refl_cls,
            jni_str!("getLength"),
            jni_sig!("(Ljava/lang/Object;)I"),
            &[JValue::Object(&arr_obj)],
        )
        .and_then(|v| v.i())
        .unwrap_or(0);

    let mut changed = false;
    for i in 0..len {
        if let Ok(item) = jenv
            .call_static_method(
                &refl_cls,
                jni_str!("get"),
                jni_sig!("(Ljava/lang/Object;I)Ljava/lang/Object;"),
                &[JValue::Object(&arr_obj), JValue::Int(i)],
            )
            .and_then(|v| v.l())
            && scrub_network_info(jenv, &item)
        {
            changed = true;
        }
        jenv.exception_clear();
    }

    if !changed {
        reset_reply_cursor(jenv, reply);
        return;
    }

    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeTypedArray"),
        jni_sig!("([Landroid/os/Parcelable;I)V"),
        &[JValue::Object(&arr_obj), JValue::Int(0)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

/// 全量替换字符串回包。`overwrite_exception = true` 时连系统返回的
/// SecurityException 也一并覆盖（用于 Build.getSerial() 绕过无权限抛错）。
fn replace_string_reply(jenv: &mut Env, reply: &JObject, value: &str, overwrite_exception: bool) {
    reset_reply_cursor(jenv, reply);
    if !overwrite_exception
        && jenv
            .call_method(reply, jni_str!("readException"), jni_sig!("()V"), &[])
            .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(jstr) = jenv.new_string(value) else {
        reset_reply_cursor(jenv, reply);
        return;
    };
    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeString"),
        jni_sig!("(Ljava/lang/String;)V"),
        &[JValue::Object(&jstr)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
    debug!("BinderProxy patched String reply -> {value}");
}

fn patch_memory_info_reply(jenv: &mut Env, reply: &JObject, ram_gb: u32) {
    reset_reply_cursor(jenv, reply);
    if jenv
        .call_method(reply, jni_str!("readException"), jni_sig!("()V"), &[])
        .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(present) = jenv
        .call_method(reply, jni_str!("readInt"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    if present == 0 {
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(mi_cls) = jenv.find_class(jni_str!("android/app/ActivityManager$MemoryInfo")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(creator_obj) = jenv
        .get_static_field(
            &mi_cls,
            jni_str!("CREATOR"),
            jni_sig!("Landroid/os/Parcelable$Creator;"),
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(info_obj) = jenv
        .call_method(
            &creator_obj,
            jni_str!("createFromParcel"),
            jni_sig!("(Landroid/os/Parcel;)Ljava/lang/Object;"),
            &[JValue::Object(reply)],
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let total_bytes = i64::from(ram_gb) * 1024 * 1024 * 1024;
    let avail_bytes = total_bytes * 42 / 100;
    let threshold_bytes = total_bytes / 12;
    let _ = jenv.set_field(
        &info_obj,
        jni_str!("totalMem"),
        jni_sig!("J"),
        JValue::Long(total_bytes),
    );
    let _ = jenv.set_field(
        &info_obj,
        jni_str!("availMem"),
        jni_sig!("J"),
        JValue::Long(avail_bytes),
    );
    let _ = jenv.set_field(
        &info_obj,
        jni_str!("threshold"),
        jni_sig!("J"),
        JValue::Long(threshold_bytes),
    );
    let _ = jenv.set_field(
        &info_obj,
        jni_str!("lowMemory"),
        jni_sig!("Z"),
        JValue::Bool(false),
    );
    jenv.exception_clear();

    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeInt"),
        jni_sig!("(I)V"),
        &[JValue::Int(1)],
    );
    let _ = jenv.call_method(
        &info_obj,
        jni_str!("writeToParcel"),
        jni_sig!("(Landroid/os/Parcel;I)V"),
        &[JValue::Object(reply), JValue::Int(0)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

fn patch_location_reply(jenv: &mut Env, reply: &JObject, lat: f64, lon: f64) {
    reset_reply_cursor(jenv, reply);
    if jenv
        .call_method(reply, jni_str!("readException"), jni_sig!("()V"), &[])
        .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(present) = jenv
        .call_method(reply, jni_str!("readInt"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(loc_cls) = jenv.find_class(jni_str!("android/location/Location")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let loc_obj = if present != 0 {
        let Ok(creator_obj) = jenv
            .get_static_field(
                &loc_cls,
                jni_str!("CREATOR"),
                jni_sig!("Landroid/os/Parcelable$Creator;"),
            )
            .and_then(|v| v.l())
        else {
            jenv.exception_clear();
            reset_reply_cursor(jenv, reply);
            return;
        };
        let Ok(obj) = jenv
            .call_method(
                &creator_obj,
                jni_str!("createFromParcel"),
                jni_sig!("(Landroid/os/Parcel;)Ljava/lang/Object;"),
                &[JValue::Object(reply)],
            )
            .and_then(|v| v.l())
        else {
            jenv.exception_clear();
            reset_reply_cursor(jenv, reply);
            return;
        };
        obj
    } else {
        let Ok(prov) = jenv.new_string("fused") else {
            reset_reply_cursor(jenv, reply);
            return;
        };
        let Ok(obj) = jenv.new_object(
            &loc_cls,
            jni_sig!("(Ljava/lang/String;)V"),
            &[JValue::Object(&prov)],
        ) else {
            jenv.exception_clear();
            reset_reply_cursor(jenv, reply);
            return;
        };
        obj
    };
    let _ = jenv.call_method(
        &loc_obj,
        jni_str!("setLatitude"),
        jni_sig!("(D)V"),
        &[JValue::Double(lat)],
    );
    let _ = jenv.call_method(
        &loc_obj,
        jni_str!("setLongitude"),
        jni_sig!("(D)V"),
        &[JValue::Double(lon)],
    );
    let _ = jenv.call_method(
        &loc_obj,
        jni_str!("setAccuracy"),
        jni_sig!("(F)V"),
        &[JValue::Float(12.0)],
    );
    let _ = jenv.call_method(
        &loc_obj,
        jni_str!("setAltitude"),
        jni_sig!("(D)V"),
        &[JValue::Double(18.0)],
    );
    let _ = jenv.call_method(
        &loc_obj,
        jni_str!("setSpeed"),
        jni_sig!("(F)V"),
        &[JValue::Float(0.0)],
    );
    if let Ok(sys_cls) = jenv.find_class(jni_str!("java/lang/System"))
        && let Ok(now_ms) = jenv
            .call_static_method(
                &sys_cls,
                jni_str!("currentTimeMillis"),
                jni_sig!("()J"),
                &[],
            )
            .and_then(|v| v.j())
    {
        let _ = jenv.call_method(
            &loc_obj,
            jni_str!("setTime"),
            jni_sig!("(J)V"),
            &[JValue::Long(now_ms)],
        );
    }
    if let Ok(sc_cls) = jenv.find_class(jni_str!("android/os/SystemClock"))
        && let Ok(elapsed) = jenv
            .call_static_method(
                &sc_cls,
                jni_str!("elapsedRealtimeNanos"),
                jni_sig!("()J"),
                &[],
            )
            .and_then(|v| v.j())
    {
        let _ = jenv.call_method(
            &loc_obj,
            jni_str!("setElapsedRealtimeNanos"),
            jni_sig!("(J)V"),
            &[JValue::Long(elapsed)],
        );
    }
    jenv.exception_clear();

    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeInt"),
        jni_sig!("(I)V"),
        &[JValue::Int(1)],
    );
    let _ = jenv.call_method(
        &loc_obj,
        jni_str!("writeToParcel"),
        jni_sig!("(Landroid/os/Parcel;I)V"),
        &[JValue::Object(reply), JValue::Int(0)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

/// 改写一个 WifiInfo 对象的身份字段（getConnectionInfo 的 Parcel 回包与
/// NetworkCapabilities.mTransportInfo 复用同一逻辑）。成功改写至少一项返回 true。
fn patch_wifi_info_object(jenv: &mut Env, wi_obj: &JObject, cfg: &BinderConfig) -> bool {
    if wi_obj.is_null() {
        return false;
    }
    let mut changed = false;

    if let Some(mac) = cfg.wifi_mac.as_deref()
        && let Ok(mac_str) = jenv.new_string(mac)
    {
        if jenv
            .set_field(
                wi_obj,
                jni_str!("mMacAddress"),
                jni_sig!("Ljava/lang/String;"),
                JValue::Object(&mac_str),
            )
            .is_ok()
        {
            changed = true;
        }
        jenv.exception_clear();
    }

    if let Some(ssid) = cfg.wifi_ssid.as_deref() {
        let plain = ssid.trim_matches('"');
        let mut set_ssid = false;
        if let Ok(ssid_str) = jenv.new_string(plain) {
            // Android 11+：WifiInfo 不再有 mSSID 字符串，而是 mWifiSsid: WifiSsid 对象。
            if let Ok(ws_cls) = jenv.find_class(jni_str!("android/net/wifi/WifiSsid")) {
                if let Ok(ws_obj) = jenv
                    .call_static_method(
                        &ws_cls,
                        jni_str!("fromUtf8Text"),
                        jni_sig!("(Ljava/lang/CharSequence;)Landroid/net/wifi/WifiSsid;"),
                        &[JValue::Object(&ssid_str)],
                    )
                    .and_then(|v| v.l())
                {
                    if !ws_obj.is_null()
                        && jenv
                            .set_field(
                                wi_obj,
                                jni_str!("mWifiSsid"),
                                jni_sig!("Landroid/net/wifi/WifiSsid;"),
                                JValue::Object(&ws_obj),
                            )
                            .is_ok()
                    {
                        changed = true;
                        set_ssid = true;
                    }
                    jenv.exception_clear();
                } else {
                    jenv.exception_clear();
                }
            } else {
                jenv.exception_clear();
            }
        }
        // 旧版本兼容：部分 ROM 仍保存 mSSID 字符串。
        if !set_ssid {
            let quoted = format!("\"{plain}\"");
            if let Ok(q) = jenv.new_string(&quoted)
                && jenv
                    .set_field(
                        wi_obj,
                        jni_str!("mSSID"),
                        jni_sig!("Ljava/lang/String;"),
                        JValue::Object(&q),
                    )
                    .is_ok()
            {
                changed = true;
            }
            jenv.exception_clear();
        }
    }

    if let Some(bssid) = cfg.wifi_bssid.as_deref()
        && let Ok(bssid_str) = jenv.new_string(bssid)
    {
        if jenv
            .set_field(
                wi_obj,
                jni_str!("mBSSID"),
                jni_sig!("Ljava/lang/String;"),
                JValue::Object(&bssid_str),
            )
            .is_ok()
        {
            changed = true;
        }
        jenv.exception_clear();
    }

    if let Some(ip) = cfg.ip_address.as_deref() {
        // Android 12+：mIpAddress 类型是 java.net.InetAddress（不是 int）。
        if let Ok(ip_str) = jenv.new_string(ip) {
            if let Ok(inet_cls) = jenv.find_class(jni_str!("java/net/InetAddress")) {
                if let Ok(addr_obj) = jenv
                    .call_static_method(
                        &inet_cls,
                        jni_str!("getByName"),
                        jni_sig!("(Ljava/lang/String;)Ljava/net/InetAddress;"),
                        &[JValue::Object(&ip_str)],
                    )
                    .and_then(|v| v.l())
                {
                    if !addr_obj.is_null()
                        && jenv
                            .set_field(
                                wi_obj,
                                jni_str!("mIpAddress"),
                                jni_sig!("Ljava/net/InetAddress;"),
                                JValue::Object(&addr_obj),
                            )
                            .is_ok()
                    {
                        changed = true;
                    }
                    jenv.exception_clear();
                } else {
                    jenv.exception_clear();
                }
            } else {
                jenv.exception_clear();
            }
        }
    }

    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mNetworkId"),
        jni_sig!("I"),
        JValue::Int(101),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(wi_obj, jni_str!("mRssi"), jni_sig!("I"), JValue::Int(-45));
    jenv.exception_clear();
    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mLinkSpeed"),
        jni_sig!("I"),
        JValue::Int(866),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mFrequency"),
        jni_sig!("I"),
        JValue::Int(5180),
    );
    jenv.exception_clear();

    changed
}

fn patch_wifi_info_reply(jenv: &mut Env, reply: &JObject, cfg: &BinderConfig) {
    reset_reply_cursor(jenv, reply);
    if jenv
        .call_method(reply, jni_str!("readException"), jni_sig!("()V"), &[])
        .is_err()
    {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(present) = jenv
        .call_method(reply, jni_str!("readInt"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    if present == 0 {
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(wi_cls) = jenv.find_class(jni_str!("android/net/wifi/WifiInfo")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(creator_obj) = jenv
        .get_static_field(
            &wi_cls,
            jni_str!("CREATOR"),
            jni_sig!("Landroid/os/Parcelable$Creator;"),
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(wi_obj) = jenv
        .call_method(
            &creator_obj,
            jni_str!("createFromParcel"),
            jni_sig!("(Landroid/os/Parcel;)Ljava/lang/Object;"),
            &[JValue::Object(reply)],
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };

    patch_wifi_info_object(jenv, &wi_obj, cfg);

    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeInt"),
        jni_sig!("(I)V"),
        &[JValue::Int(1)],
    );
    let _ = jenv.call_method(
        &wi_obj,
        jni_str!("writeToParcel"),
        jni_sig!("(Landroid/os/Parcel;I)V"),
        &[JValue::Object(reply), JValue::Int(0)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

/// 读取 android.os.IServiceManager$Stub.TRANSACTION_listServices 的真实值（Android 版本间可能变化）。
fn init_service_manager_list_code(env: &mut EnvUnowned) {
    let mut env_copy = unsafe { EnvUnowned::from_raw(env.as_raw()) };
    env_copy
        .with_env(|jenv| -> Result<(), jni::errors::Error> {
            if let Ok(stub) = jenv.find_class(jni_str!("android/os/IServiceManager$Stub"))
                && let Ok(v) = jenv.get_static_field(
                    &stub,
                    jni_str!("TRANSACTION_listServices"),
                    jni_sig!("I"),
                )
                && let Ok(code) = v.i()
                && code > 0
            {
                SM_LIST_CODE.store(code, Ordering::Release);
            }
            jenv.exception_clear();
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
}

/// 安装 BinderProxy 原生 method hook；成功返回 true。
pub(super) fn install(
    api: &mut ZygiskApi<V4>,
    env: &mut EnvUnowned,
    hook_cfg: &HookConfig,
) -> bool {
    let needs = hook_cfg.rom_hide
        || hook_cfg.android_id.is_some()
        || hook_cfg.serial.is_some()
        || hook_cfg.imei.is_some()
        || hook_cfg.bluetooth_mac.is_some()
        || hook_cfg.ram_gb.is_some()
        || (hook_cfg.latitude.is_some() && hook_cfg.longitude.is_some())
        || hook_cfg.wifi_mac.is_some()
        || hook_cfg.wifi_ssid.is_some()
        || hook_cfg.wifi_bssid.is_some()
        || hook_cfg.ip_address.is_some()
        || hook_cfg.force_wifi
        || hook_cfg.power.any();
    if !needs {
        return false;
    }

    let cfg = BinderConfig {
        // 工作室场景：无 SIM、以网卡联网，所有已配置改参的 App 都按 Wi-Fi 呈现。
        force_wifi: hook_cfg.force_wifi,
        android_id: hook_cfg.android_id.clone(),
        serial: hook_cfg.serial.clone(),
        imei: hook_cfg.imei.clone(),
        bluetooth_mac: hook_cfg.bluetooth_mac.clone(),
        ram_gb: hook_cfg.ram_gb,
        location: match (hook_cfg.latitude, hook_cfg.longitude) {
            (Some(lat), Some(lon)) => Some((lat, lon)),
            _ => None,
        },
        wifi_mac: hook_cfg.wifi_mac.clone(),
        wifi_ssid: hook_cfg.wifi_ssid.clone(),
        wifi_bssid: hook_cfg.wifi_bssid.clone(),
        ip_address: hook_cfg.ip_address.clone(),
        power: hook_cfg.power.clone(),
        rom_hide: hook_cfg.rom_hide,
        minimal: !(hook_cfg.android_id.is_some()
            || hook_cfg.serial.is_some()
            || hook_cfg.imei.is_some()
            || hook_cfg.bluetooth_mac.is_some()
            || hook_cfg.ram_gb.is_some()
            || (hook_cfg.latitude.is_some() && hook_cfg.longitude.is_some())
            || hook_cfg.wifi_mac.is_some()
            || hook_cfg.wifi_ssid.is_some()
            || hook_cfg.wifi_bssid.is_some()
            || hook_cfg.ip_address.is_some()
            || hook_cfg.force_wifi
            || hook_cfg.power.any()),
    };
    let _ = BINDER_CFG.set(cfg.clone());
    let _ = PROCESS_START.set(std::time::Instant::now());
    init_service_manager_list_code(env);

    let mut methods = [JNINativeMethod {
        name: c"transactNative".as_ptr() as *mut c_char,
        signature: c"(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z".as_ptr() as *mut c_char,
        fnPtr: hooked_transact_native as *mut c_void,
    }];

    let env_copy = unsafe { EnvUnowned::from_raw(env.as_raw()) };
    unsafe {
        api.hook_jni_native_methods(env_copy, jni_str!("android/os/BinderProxy"), &mut methods);
    }

    if methods[0].fnPtr.is_null() || methods[0].fnPtr == (hooked_transact_native as *mut c_void) {
        return false;
    }

    ORIG_TRANSACT_NATIVE.store(methods[0].fnPtr, Ordering::Release);
    info!(
        "Installed Zygisk BinderProxy hook: aid={} serial={} imei={} bt={} wifi={} force_wifi={} ram={:?} loc={} power={}",
        cfg.android_id.as_deref().unwrap_or("-"),
        cfg.serial.as_deref().unwrap_or("-"),
        cfg.imei.as_deref().unwrap_or("-"),
        cfg.bluetooth_mac.as_deref().unwrap_or("-"),
        cfg.wifi_mac.as_deref().unwrap_or("-"),
        cfg.force_wifi,
        cfg.ram_gb,
        cfg.location.is_some(),
        cfg.power.any()
    );
    true
}