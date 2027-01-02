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
use log::{debug, info, warn};
use zygisk_api::api::{V4, ZygiskApi};

use super::{Carrier, DisplaySpoof, HookConfig, MobileNetwork};
use super::power::PowerSpoof;

#[cfg(target_os = "android")]
#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_print(prio: i32, tag: *const c_char, fmt: *const c_char, ...) -> i32;
}

/// 临时诊断：直接写 logcat（file_logger 在 pre_app_specialize 之后不会 flush 缓冲区）。
pub(super) fn diag(msg: &str) {
    #[cfg(all(target_os = "android", debug_assertions))]
    {
        if let Ok(c) = std::ffi::CString::new(msg) {
            unsafe {
                __android_log_print(4, c"ZFMDBG".as_ptr(), c"%s".as_ptr(), c.as_ptr());
            }
        }
    }
    #[cfg(not(all(target_os = "android", debug_assertions)))]
    {
        let _ = msg;
    }
}

const TRANSACTION_INTERFACE: i32 = 1_598_968_902;
const TRANSACTION_PING: i32 = 1_599_098_439;
const TRANSACTION_DUMP: i32 = 1_598_246_212;
const FLAG_ONEWAY: i32 = 1;
const DEFAULT_CALL_TRANSACTION: i32 = 21;

const TRANSPORT_CELLULAR: i64 = 0;
const TRANSPORT_WIFI: i64 = 1;
const TRANSPORT_ETHERNET: i64 = 3;
const TYPE_MOBILE: i32 = 0;
const TYPE_CELLULAR: i32 = 0;
const TYPE_WIFI: i32 = 1;
const TYPE_ETHERNET: i32 = 9;
const TYPE_VPN: i32 = 17;

const CAP_INTERNET: i64 = 1 << 12;
const CAP_NOT_RESTRICTED: i64 = 1 << 13;
const CAP_TRUSTED: i64 = 1 << 14;
const CAP_NOT_VPN: i64 = 1 << 15;
const CAP_VALIDATED: i64 = 1 << 16;
const CAP_NOT_ROAMING: i64 = 1 << 18;
const CAP_FOREGROUND: i64 = 1 << 19;
const CAP_NOT_CONGESTED: i64 = 1 << 20;
const CAP_NOT_SUSPENDED: i64 = 1 << 21;
const CAP_NOT_METERED: i64 = 1 << 11;
const CAP_PARTIAL_CONNECTIVITY: i64 = 1 << 24;
const CAP_TEMPORARILY_NOT_METERED: i64 = 1 << 25;
const CAP_LOCAL_NETWORK: i64 = 1 << 36;
const CAP_NOT_BANDWIDTH_CONSTRAINED: i64 = 1 << 37;

pub(super) const TELEPHONY_DATA_CONNECTED: i32 = 2;
const TELEPHONY_SIM_STATE_READY: i32 = 5;
const TELEPHONY_SIM_STATE_ABSENT: i32 = 1;
const TELEPHONY_PHONE_TYPE_GSM: i32 = 1;
const TELEPHONY_NETWORK_COUNTRY_ISO: &str = "cn";
/// NetworkRegistrationInfo 的 accessNetworkTechnology 存的是 TelephonyManager.NETWORK_TYPE_*：
/// NR=20，LTE=13（不是 RIL 的 14，14 在 NETWORK_TYPE 里是 eHRPD）。
const NET_TYPE_LTE: i32 = 13;
const NET_TYPE_NR: i32 = 20;
const CELL_CONNECTION_PRIMARY_SERVING: i32 = 1;
const WIFI_STATE_DISABLED: i32 = 1;
const ACTIVE_SUB_ID: i32 = 1;
const PHONE_ID: i32 = 0;
const SLOT_INDEX: i32 = 0;

#[derive(Clone, Debug)]
pub(super) struct BinderConfig {
    pub force_cellular: bool,
    pub mobile_network: MobileNetwork,
    pub carrier: Carrier,
    pub android_id: Option<String>,
    pub serial: Option<String>,
    pub imei: Option<String>,
    pub bluetooth_mac: Option<String>,
    pub ram_gb: Option<u32>,
    /// 屏幕参数伪装（DisplayInfo / Display.Mode / DisplayCutout）
    pub display: Option<DisplaySpoof>,
    pub location: Option<(f64, f64)>,
    pub wifi_mac: Option<String>,
    pub ip_address: Option<String>,
    pub oaid: Option<String>,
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
    Subscription,
    Bluetooth,
    Battery,
    BatteryStats,
    Oaid,
    MsaId,
    Display,
    TelephonyRegistry,
    PackageManager,
    Other,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ContentCallKind {
    None,
    AndroidId,
    BluetoothAddress,
    HideVpnSetting,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum MethodAction {
    None,
    ContentCall,
    GetNetworkCapabilities,
    GetAllNetworkCapabilities,
    GetActiveNetworkInfo,
    GetAllNetworkInfo,
    GetLinkProperties,
    GetMemoryInfo,
    GetLastLocation,
    GetWifiConnectionInfo,
    GetWifiEnabledState,
    TelephonyDataState,
    TelephonyDataStateForSub,
    TelephonyNetworkType,
    TelephonyNetworkTypeSub,
    TelephonySimState,
    TelephonySimStateForSlot,
    TelephonyPhoneType,
    TelephonyCountryIso,
    TelephonyDataEnabled,
    TelephonyDataEnabledSub,
    TelephonyHasIcc,
    TelephonyHasIccForSlot,
    TelephonyCarrierId,
    TelephonyCarrierName,
    TelephonyServiceState,
    TelephonySignalStrength,
    TelephonyAllCellInfo,
    TelephonyCellLocation,
    SubDefaultId,
    SubGetSubId,
    SubPhoneId,
    SubSlotIndex,
    SubActiveCount,
    SubActiveIdList,
    SubActiveInfoList,
    SubActiveInfoSingle,
    SubActiveInfoSlot,
    SubActiveInfoForIccId,
    SubIsActiveId,
    SubPhoneNumber,
    SubEnabledSubId,
    SubOpportunisticList,
    DeviceSerial,
    Imei,
    BluetoothAddress,
    RegisterReceiver,
    BatteryProperty,
    BatteryCharging,
    Oaid,
    OaidTrackLimited,
    OaidEmpty,
    OaidFlagTrue,
    GetDisplayInfo,
    ConnectivityListen,
    ConnectivityRequestNetwork,
    PackageGetInstalled,
    PackageGetPackageInfo,
    PackageQueryIntentServices,
    TelephonyRegistryListen,
    ListServices,
}

static BINDER_CFG: OnceLock<BinderConfig> = OnceLock::new();

/// 供同模块的 phonestate.rs 读取本轮 SIM 配置（carrier / 制式 / force_cellular）。
pub(super) fn binder_config() -> Option<&'static BinderConfig> {
    BINDER_CFG.get()
}
#[derive(Copy, Clone)]
struct NetCapFields {
    transport_types: jni::sys::jfieldID,
    network_capabilities: jni::sys::jfieldID,
    forbidden_capabilities: jni::sys::jfieldID,
    transport_info: jni::sys::jfieldID,
    network_specifier: jni::sys::jfieldID,
    ssid: jni::sys::jfieldID,
    signal_strength: jni::sys::jfieldID,
    up_kbps: jni::sys::jfieldID,
    down_kbps: jni::sys::jfieldID,
    underlying_networks: jni::sys::jfieldID,
    owner_uid: jni::sys::jfieldID,
    administrator_uids: jni::sys::jfieldID,
}

unsafe impl Send for NetCapFields {}
unsafe impl Sync for NetCapFields {}

static NETCAP_FIELDS: OnceLock<Option<NetCapFields>> = OnceLock::new();

/// 在可信 JNI 上下文（binder hook，调用方为 boot class 的 BinderProxy）里预先解析
/// NetworkCapabilities 的隐藏字段 ID。回调代理的 native 方法运行在 App 域 dex 类里，
/// 直接 GetFieldID 会被 ART hidden-API 限制拦掉（表现为字段读不到、VPN transport 洗不掉），
/// 所以必须提前缓存 jfieldID，回调里只用缓存的 ID 做 Get/Set。
pub(super) unsafe fn prepare_netcap_fields(env: *mut JNIEnv) {
    if env.is_null() || NETCAP_FIELDS.get().is_some() {
        return;
    }
    unsafe {
        let api = &(**env).v1_2;
        let cls = (api.FindClass)(env, c"android/net/NetworkCapabilities".as_ptr());
        if cls.is_null() || (api.ExceptionCheck)(env) {
            (api.ExceptionClear)(env);
            return;
        }
        let fid = |name: &std::ffi::CStr, sig: &std::ffi::CStr| -> jni::sys::jfieldID {
            let f = (api.GetFieldID)(env, cls, name.as_ptr(), sig.as_ptr());
            if (api.ExceptionCheck)(env) {
                (api.ExceptionClear)(env);
                return std::ptr::null_mut();
            }
            f
        };
        let fields = NetCapFields {
            transport_types: fid(c"mTransportTypes", c"J"),
            network_capabilities: fid(c"mNetworkCapabilities", c"J"),
            forbidden_capabilities: fid(c"mForbiddenNetworkCapabilities", c"J"),
            transport_info: fid(c"mTransportInfo", c"Landroid/net/TransportInfo;"),
            network_specifier: fid(c"mNetworkSpecifier", c"Landroid/net/NetworkSpecifier;"),
            ssid: fid(c"mSSID", c"Ljava/lang/String;"),
            signal_strength: fid(c"mSignalStrength", c"I"),
            up_kbps: fid(c"mLinkUpBandwidthKbps", c"I"),
            down_kbps: fid(c"mLinkDownBandwidthKbps", c"I"),
            underlying_networks: fid(c"mUnderlyingNetworks", c"[Landroid/net/Network;"),
            owner_uid: fid(c"mOwnerUid", c"I"),
            administrator_uids: fid(c"mAdministratorUids", c"[I"),
        };
        if fields.transport_types.is_null()
            || fields.network_capabilities.is_null()
            || fields.transport_info.is_null()
        {
            warn!("binder: prepare_netcap_fields missing required field ids");
            let _ = NETCAP_FIELDS.set(None);
            return;
        }
        let _ = NETCAP_FIELDS.set(Some(fields));
    }
}

/// 供 phonestate.rs 的 NetworkMessengerProxy native 方法调用：
/// 用预缓存的 jfieldID 对回调 Message Bundle 里的 NetworkCapabilities 做 VPN 清洗
/// （与同步回包 scrub_network_capabilities 同样的蜂窝化结果）。
pub(super) unsafe extern "C" fn network_proxy_scrub_capabilities(
    env: *mut JNIEnv,
    _class: jni::sys::jclass,
    obj: jobject,
) {
    if env.is_null() || obj.is_null() {
        return;
    }
    let Some(Some(f)) = NETCAP_FIELDS.get().copied() else {
        return;
    };
    let Some(cfg) = binder_config() else {
        return;
    };
    unsafe {
        let api = &(**env).v1_2;
        if !f.transport_types.is_null() {
            (api.SetLongField)(env, obj, f.transport_types, 1i64 << TRANSPORT_CELLULAR);
        }
        if !f.network_capabilities.is_null() {
            let mut caps = (api.GetLongField)(env, obj, f.network_capabilities);
            caps &= !(CAP_NOT_METERED
                | CAP_TEMPORARILY_NOT_METERED
                | CAP_PARTIAL_CONNECTIVITY
                | CAP_LOCAL_NETWORK
                | CAP_NOT_BANDWIDTH_CONSTRAINED);
            caps |= CAP_INTERNET
                | CAP_NOT_RESTRICTED
                | CAP_TRUSTED
                | CAP_NOT_VPN
                | CAP_VALIDATED
                | CAP_NOT_ROAMING
                | CAP_FOREGROUND
                | CAP_NOT_CONGESTED
                | CAP_NOT_SUSPENDED;
            (api.SetLongField)(env, obj, f.network_capabilities, caps);
        }
        if !f.forbidden_capabilities.is_null() {
            (api.SetLongField)(env, obj, f.forbidden_capabilities, 0);
        }
        let null_obj: jobject = std::ptr::null_mut();
        if !f.transport_info.is_null() {
            (api.SetObjectField)(env, obj, f.transport_info, null_obj);
        }
        if !f.network_specifier.is_null() {
            (api.SetObjectField)(env, obj, f.network_specifier, null_obj);
        }
        if !f.ssid.is_null() {
            (api.SetObjectField)(env, obj, f.ssid, null_obj);
        }
        if !f.underlying_networks.is_null() {
            (api.SetObjectField)(env, obj, f.underlying_networks, null_obj);
        }
        if !f.administrator_uids.is_null() {
            // 注意：NetworkCapabilities.writeToParcel() 会直接读 mAdministratorUids.length，
            // 置 null 会导致 Parcel 序列化 NPE（回调直接被代理丢掉），必须写成空 int[]。
            let empty_uids = (api.NewIntArray)(env, 0);
            if !empty_uids.is_null() {
                (api.SetObjectField)(env, obj, f.administrator_uids, empty_uids);
                (api.DeleteLocalRef)(env, empty_uids);
            } else if (api.ExceptionCheck)(env) {
                (api.ExceptionClear)(env);
            }
        }
        if !f.owner_uid.is_null() {
            (api.SetIntField)(env, obj, f.owner_uid, -1);
        }
        if !f.signal_strength.is_null() {
            (api.SetIntField)(env, obj, f.signal_strength, 3);
        }
        let (up, down) = if cfg.mobile_network.is_5g() {
            (100_000i32, 500_000i32)
        } else {
            (50_000i32, 150_000i32)
        };
        if !f.up_kbps.is_null() {
            (api.SetIntField)(env, obj, f.up_kbps, up);
        }
        if !f.down_kbps.is_null() {
            (api.SetIntField)(env, obj, f.down_kbps, down);
        }
        if (api.ExceptionCheck)(env) {
            (api.ExceptionClear)(env);
        }
    }
}

/// 对网络回调 Message Bundle 里的 LinkProperties 做同一套 VPN 清洗。
pub(super) unsafe extern "C" fn network_proxy_scrub_link_properties(
    env: *mut JNIEnv,
    _class: jni::sys::jclass,
    obj: jobject,
) {
    if env.is_null() || obj.is_null() {
        return;
    }
    let mut unowned = unsafe { EnvUnowned::from_raw(env) };
    unowned
        .with_env(|jenv| -> Result<(), jni::errors::Error> {
            if let Some(cfg) = binder_config() {
                let obj = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, obj) });
                let obj_ref: &JObject = &obj;
                scrub_link_properties(jenv, obj_ref, cfg);
            }
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
}

static ORIG_TRANSACT_NATIVE: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_LIST_AUDIO_PORTS: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static PROXY_CACHE: OnceLock<Mutex<HashMap<(i64, i32), ServiceKind>>> = OnceLock::new();
static TX_CACHE: OnceLock<Mutex<HashMap<(u8, i32), MethodAction>>> = OnceLock::new();
static CALL_TX_CODE: OnceLock<i32> = OnceLock::new();
static HAS_ATTRIBUTION_SOURCE: OnceLock<bool> = OnceLock::new();
static PROCESS_START: OnceLock<std::time::Instant> = OnceLock::new();
/// android.os.IServiceManager$Stub.TRANSACTION_listServices（运行时从 framework 读取，默认 4）。
static SM_LIST_CODE: AtomicI32 = AtomicI32::new(4);
static BINDER_CALL_COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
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
    let n = BINDER_CALL_COUNT.fetch_add(1, Ordering::Relaxed);
    if n < 60 {
        info!("binder call #{n}: code={code} flags={flags} thiz_null={} data_null={} reply_null={}", thiz.is_null(), data.is_null(), reply.is_null());
    }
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
    // 部分 Telephony/ISub 事务的第一个 int 参数（slot 下标 / subId），以及 ISub 的第一个字符串参数。
    let mut call_arg_int: Option<i32> = None;
    let mut call_arg_str: Option<String> = None;
    // 非空时用这个新 Parcel 代替原 data 调原始 transactNative（目前只有 TelephonyRegistry listen 用）。
    let mut replaced_data: jobject = std::ptr::null_mut();

    if n < 80 {
        diag(&format!("call#{n} code={code} flags={flags}"));
    }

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
            if service != ServiceKind::Other
                && matches!(service, ServiceKind::Battery | ServiceKind::BatteryStats | ServiceKind::Oaid | ServiceKind::Activity)
            {
                diag(&format!("probe svc={service:?} code={code} act={act:?}"));
            }
            if matches!(service, ServiceKind::Battery | ServiceKind::BatteryStats | ServiceKind::Oaid)
                || matches!(act, MethodAction::RegisterReceiver | MethodAction::BatteryProperty | MethodAction::BatteryCharging)
            {
                info!("binder probe: service={service:?} code={code} act={act:?}");
            }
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
                battery_prop_id = read_parcel_call_int(
                    jenv,
                    &data_obj,
                    "android.os.IBatteryPropertiesRegistrar",
                )
                .unwrap_or(-1);
                if battery_prop_id < 0 {
                    return Ok(());
                }
            } else if matches!(
                act,
                MethodAction::TelephonySimStateForSlot
                    | MethodAction::TelephonyHasIccForSlot
                    | MethodAction::TelephonyServiceState
                    | MethodAction::TelephonySignalStrength
                    | MethodAction::TelephonyCarrierId
                    | MethodAction::TelephonyCarrierName
                    | MethodAction::TelephonyNetworkTypeSub
                    | MethodAction::TelephonyDataStateForSub
                    | MethodAction::TelephonyDataEnabledSub
            ) {
                let data_obj = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, data) });
                call_arg_int = read_parcel_call_int(
                    jenv,
                    &data_obj,
                    "com.android.internal.telephony.ITelephony",
                );
            } else if matches!(
                act,
                MethodAction::SubActiveInfoSlot
                    | MethodAction::SubGetSubId
                    | MethodAction::SubPhoneId
                    | MethodAction::SubSlotIndex
                    | MethodAction::SubActiveInfoSingle
                    | MethodAction::SubIsActiveId
                    | MethodAction::SubPhoneNumber
                    | MethodAction::SubEnabledSubId
            ) {
                let data_obj = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, data) });
                call_arg_int = read_parcel_call_int(
                    jenv,
                    &data_obj,
                    "com.android.internal.telephony.ISub",
                );
            } else if act == MethodAction::SubActiveInfoForIccId {
                let data_obj = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, data) });
                call_arg_str = read_parcel_call_string(
                    jenv,
                    &data_obj,
                    "com.android.internal.telephony.ISub",
                );
            } else if act == MethodAction::TelephonyRegistryListen {
                // 推送回调入口：先在这个可信 JNI 上下文（调用类是 boot 的 BinderProxy）里把假
                // ServiceState/SignalStrength/CellInfo/DisplayInfo 预造好缓存（真回调线程里代理类
                // 属 App 域，JNI 查 @hide 构造器会被 ART 拦）；再调 Java 侧 rewriteListen 生成
                // 一个把 IPhoneStateListener binder 换成代理 binder 的新 Parcel 代替原 data。
                super::phonestate::alog("binder: TelephonyRegistryListen hit");
                super::phonestate::prepare_templates(jenv, raw_env);
                let new_parcel = super::phonestate::wrap_listen(raw_env, data);
                if !new_parcel.is_null() {
                    replaced_data = new_parcel;
                }
            } else if act == MethodAction::ConnectivityListen {
                // VPN 隐藏：registerNetworkCallback 内部走 listenForNetwork，把请求里的
                // Messenger binder 换成 NetworkMessengerProxy，后续 realtime NetworkCapabilities/
                // LinkProperties 回调也会先经过同一套 native 清洗。
                let new_parcel = super::phonestate::wrap_connectivity_listen(raw_env, data);
                if !new_parcel.is_null() {
                    replaced_data = new_parcel;
                }
            } else if act == MethodAction::ConnectivityRequestNetwork {
                let new_parcel = super::phonestate::wrap_connectivity_request(raw_env, data);
                if !new_parcel.is_null() {
                    replaced_data = new_parcel;
                }
            }
            action = act;
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();

    match action {
        MethodAction::BatteryProperty => {
            info!("binder: BatteryProperty id={battery_prop_id}");
        }
        MethodAction::BatteryCharging => info!("binder: BatteryCharging"),
        MethodAction::RegisterReceiver => info!("binder: RegisterReceiver"),
        MethodAction::Oaid => info!("binder: Oaid getOaid"),
        _ => {}
    }

    let send_data = if replaced_data.is_null() { data } else { replaced_data };
    let orig_ret = unsafe { call_orig(raw_env, thiz, code, send_data, reply, flags) };
    if !replaced_data.is_null() {
        unsafe { super::phonestate::recycle_parcel(raw_env, replaced_data) };
    }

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
                    } else if content_call_kind == ContentCallKind::HideVpnSetting {
                        patch_settings_bundle_reply(jenv, &reply_obj, "");
                    }
                }
                MethodAction::ConnectivityListen => {}
                MethodAction::ConnectivityRequestNetwork => {}
                MethodAction::PackageGetInstalled => {
                    patch_package_list_reply(jenv, &reply_obj, 0);
                }
                MethodAction::PackageGetPackageInfo => {
                    patch_package_info_reply(jenv, &reply_obj);
                }
                MethodAction::PackageQueryIntentServices => {
                    patch_package_list_reply(jenv, &reply_obj, 1);
                }
                MethodAction::GetNetworkCapabilities => {
                    if cfg.force_cellular {
                        patch_network_capabilities_reply(jenv, &reply_obj, cfg);
                    }
                }
                MethodAction::GetAllNetworkCapabilities => {
                    if cfg.force_cellular {
                        patch_all_network_capabilities_reply(jenv, &reply_obj, cfg);
                    }
                }
                MethodAction::GetActiveNetworkInfo => {
                    if cfg.force_cellular {
                        patch_network_info_reply(jenv, &reply_obj, cfg);
                    }
                }
                MethodAction::GetAllNetworkInfo => {
                    if cfg.force_cellular {
                        patch_all_network_info_reply(jenv, &reply_obj, cfg);
                    }
                }
                MethodAction::GetLinkProperties => {
                    if cfg.force_cellular {
                        patch_link_properties_reply(jenv, &reply_obj, cfg);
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
                    if cfg.force_cellular || cfg.wifi_mac.is_some() {
                        patch_wifi_info_reply(jenv, &reply_obj, cfg);
                    }
                }
                MethodAction::GetWifiEnabledState => {
                    if cfg.force_cellular {
                        replace_int_reply(jenv, &reply_obj, WIFI_STATE_DISABLED, true);
                    }
                }
                MethodAction::TelephonyDataState => {
                    if cfg.force_cellular {
                        replace_int_reply(jenv, &reply_obj, TELEPHONY_DATA_CONNECTED, true);
                    }
                }
                MethodAction::TelephonyDataStateForSub => {
                    if cfg.force_cellular {
                        // 参数是 subId：默认订阅=已连接(2)，其它 subId 返回 DATA_DISCONNECTED(0)。
                        let sub = call_arg_int.unwrap_or(ACTIVE_SUB_ID);
                        let state = if sub == ACTIVE_SUB_ID {
                            TELEPHONY_DATA_CONNECTED
                        } else {
                            0
                        };
                        replace_int_reply(jenv, &reply_obj, state, true);
                    }
                }
                MethodAction::TelephonyNetworkType => {
                    if cfg.force_cellular {
                        replace_int_reply(
                            jenv,
                            &reply_obj,
                            cfg.mobile_network.telephony_type_code(),
                            true,
                        );
                    }
                }
                MethodAction::TelephonyNetworkTypeSub => {
                    if cfg.force_cellular {
                        // 参数是 subId：默认订阅给 5G/4G 制式，其它 subId 返回 NETWORK_TYPE_UNKNOWN(0)。
                        let sub = call_arg_int.unwrap_or(ACTIVE_SUB_ID);
                        let code = if sub == ACTIVE_SUB_ID {
                            cfg.mobile_network.telephony_type_code()
                        } else {
                            0
                        };
                        replace_int_reply(jenv, &reply_obj, code, true);
                    }
                }
                MethodAction::TelephonySimState => {
                    if cfg.force_cellular {
                        replace_int_reply(jenv, &reply_obj, TELEPHONY_SIM_STATE_READY, true);
                    }
                }
                MethodAction::TelephonySimStateForSlot => {
                    if cfg.force_cellular {
                        let slot = call_arg_int.unwrap_or(SLOT_INDEX);
                        let state = if slot == SLOT_INDEX {
                            TELEPHONY_SIM_STATE_READY
                        } else {
                            TELEPHONY_SIM_STATE_ABSENT
                        };
                        replace_int_reply(jenv, &reply_obj, state, true);
                    }
                }
                MethodAction::TelephonyPhoneType => {
                    if cfg.force_cellular {
                        replace_int_reply(jenv, &reply_obj, TELEPHONY_PHONE_TYPE_GSM, true);
                    }
                }
                MethodAction::TelephonyCountryIso => {
                    if cfg.force_cellular {
                        replace_string_reply(
                            jenv,
                            &reply_obj,
                            TELEPHONY_NETWORK_COUNTRY_ISO,
                            true,
                        );
                    }
                }
                MethodAction::TelephonyDataEnabled | MethodAction::TelephonyHasIcc => {
                    if cfg.force_cellular {
                        replace_int_reply(jenv, &reply_obj, 1, true);
                    }
                }
                MethodAction::TelephonyDataEnabledSub => {
                    if cfg.force_cellular {
                        // 参数是 subId：默认订阅开了数据，其它 subId 返回 false。
                        let sub = call_arg_int.unwrap_or(ACTIVE_SUB_ID);
                        let enabled = if sub == ACTIVE_SUB_ID { 1 } else { 0 };
                        replace_int_reply(jenv, &reply_obj, enabled, true);
                    }
                }
                MethodAction::TelephonyHasIccForSlot => {
                    if cfg.force_cellular {
                        let slot = call_arg_int.unwrap_or(SLOT_INDEX);
                        let has_icc = if slot == SLOT_INDEX { 1 } else { 0 };
                        replace_int_reply(jenv, &reply_obj, has_icc, true);
                    }
                }
                MethodAction::TelephonyCarrierId => {
                    if cfg.force_cellular {
                        // 参数是 subId：默认订阅给本卡 carrierId，其它 subId 返回 UNKNOWN_CARRIER_ID(-1)。
                        let sub = call_arg_int.unwrap_or(ACTIVE_SUB_ID);
                        let id = if sub == ACTIVE_SUB_ID {
                            cfg.carrier.carrier_id()
                        } else {
                            -1
                        };
                        replace_int_reply(jenv, &reply_obj, id, true);
                    }
                }
                MethodAction::TelephonyCarrierName => {
                    if cfg.force_cellular {
                        let sub = call_arg_int.unwrap_or(ACTIVE_SUB_ID);
                        let name = if sub == ACTIVE_SUB_ID {
                            cfg.carrier.carrier_id_name()
                        } else {
                            None
                        };
                        match name {
                            Some(name) => replace_string_reply(jenv, &reply_obj, name, true),
                            None => replace_null_string_reply(jenv, &reply_obj),
                        }
                    }
                }
                MethodAction::TelephonyServiceState => {
                    if cfg.force_cellular {
                        // 参数是 slotIndex：卡槽 0 返回有服务状态，其它槽位返回默认「无服务」ServiceState。
                        let slot = call_arg_int.unwrap_or(SLOT_INDEX);
                        if slot == SLOT_INDEX {
                            patch_service_state_reply(jenv, &reply_obj, &cfg);
                        } else {
                            patch_default_service_state_reply(jenv, &reply_obj);
                        }
                    }
                }
                MethodAction::TelephonySignalStrength => {
                    if cfg.force_cellular {
                        // 参数是 subId：默认订阅给假信号，其它 subId 返回全无效 SignalStrength。
                        let sub = call_arg_int.unwrap_or(ACTIVE_SUB_ID);
                        if sub == ACTIVE_SUB_ID {
                            patch_signal_strength_reply(jenv, &reply_obj, &cfg);
                        } else {
                            patch_default_signal_strength_reply(jenv, &reply_obj);
                        }
                    }
                }
                MethodAction::TelephonyAllCellInfo => {
                    if cfg.force_cellular {
                        patch_all_cell_info_reply(jenv, &reply_obj, &cfg);
                    }
                }
                MethodAction::TelephonyCellLocation => {
                    if cfg.force_cellular {
                        patch_cell_location_reply(jenv, &reply_obj, &cfg);
                    }
                }
                MethodAction::SubDefaultId => {
                    if cfg.force_cellular {
                        replace_int_reply(jenv, &reply_obj, ACTIVE_SUB_ID, true);
                    }
                }
                MethodAction::SubGetSubId => {
                    if cfg.force_cellular {
                        // 参数是 slotIndex：卡槽 0 对应默认订阅 subId=1，其它槽位无订阅返回 -1。
                        let slot = call_arg_int.unwrap_or(SLOT_INDEX);
                        let sub = if slot == SLOT_INDEX { ACTIVE_SUB_ID } else { -1 };
                        replace_int_reply(jenv, &reply_obj, sub, true);
                    }
                }
                MethodAction::SubPhoneId => {
                    if cfg.force_cellular {
                        // 参数是 subId：只有默认订阅属于 phone 0，其它返回 -1。
                        let sub = call_arg_int.unwrap_or(ACTIVE_SUB_ID);
                        let phone = if sub == ACTIVE_SUB_ID { PHONE_ID } else { -1 };
                        replace_int_reply(jenv, &reply_obj, phone, true);
                    }
                }
                MethodAction::SubSlotIndex => {
                    if cfg.force_cellular {
                        // 参数是 subId：只有默认订阅在卡槽 0，其它返回 -1。
                        let sub = call_arg_int.unwrap_or(ACTIVE_SUB_ID);
                        let slot = if sub == ACTIVE_SUB_ID { SLOT_INDEX } else { -1 };
                        replace_int_reply(jenv, &reply_obj, slot, true);
                    }
                }
                MethodAction::SubIsActiveId => {
                    if cfg.force_cellular {
                        // isActiveSubId(subId)：只有默认订阅是激活的。
                        let sub = call_arg_int.unwrap_or(ACTIVE_SUB_ID);
                        let active = if sub == ACTIVE_SUB_ID { 1 } else { 0 };
                        replace_int_reply(jenv, &reply_obj, active, true);
                    }
                }
                MethodAction::SubActiveCount => {
                    if cfg.force_cellular {
                        replace_int_reply(jenv, &reply_obj, 1, true);
                    }
                }
                MethodAction::SubActiveIdList => {
                    if cfg.force_cellular {
                        replace_int_array_single_reply(jenv, &reply_obj, ACTIVE_SUB_ID);
                    }
                }
                MethodAction::SubActiveInfoList => {
                    if cfg.force_cellular {
                        patch_sub_info_list_reply(jenv, &reply_obj, &cfg);
                    }
                }
                MethodAction::SubOpportunisticList => {
                    if cfg.force_cellular {
                        patch_empty_list_reply(jenv, &reply_obj);
                    }
                }
                MethodAction::SubActiveInfoSingle => {
                    if cfg.force_cellular {
                        // 参数是 subId：只有默认订阅有 SubscriptionInfo，其它返回 null。
                        let sub = call_arg_int.unwrap_or(ACTIVE_SUB_ID);
                        if sub == ACTIVE_SUB_ID {
                            patch_sub_info_single_reply(jenv, &reply_obj, &cfg);
                        } else {
                            write_null_typed_object_reply(jenv, &reply_obj);
                        }
                    }
                }
                MethodAction::SubActiveInfoSlot => {
                    if cfg.force_cellular {
                        let slot = call_arg_int.unwrap_or(SLOT_INDEX);
                        if slot == SLOT_INDEX {
                            patch_sub_info_single_reply(jenv, &reply_obj, &cfg);
                        } else {
                            write_null_typed_object_reply(jenv, &reply_obj);
                        }
                    }
                }
                MethodAction::SubActiveInfoForIccId => {
                    if cfg.force_cellular {
                        // 参数是 ICCID 字符串：只有跟本卡假 ICCID 完全一致才返回 SubscriptionInfo。
                        let hit = call_arg_str.as_deref() == Some(cfg.carrier.iccid());
                        if hit {
                            patch_sub_info_single_reply(jenv, &reply_obj, &cfg);
                        } else {
                            write_null_typed_object_reply(jenv, &reply_obj);
                        }
                    }
                }
                MethodAction::SubPhoneNumber => {
                    if cfg.force_cellular {
                        // 参数是 subId：默认订阅有本机号码（空串，真机未写号码时也是空串），其它返回 null。
                        let sub = call_arg_int.unwrap_or(ACTIVE_SUB_ID);
                        if sub == ACTIVE_SUB_ID {
                            replace_string_reply(jenv, &reply_obj, "", true);
                        } else {
                            replace_null_string_reply(jenv, &reply_obj);
                        }
                    }
                }
                MethodAction::SubEnabledSubId => {
                    if cfg.force_cellular {
                        // getEnabledSubscriptionId(slotIndex)：卡槽 0 有启用的订阅 1，其它槽位 -1。
                        let slot = call_arg_int.unwrap_or(SLOT_INDEX);
                        let sub = if slot == SLOT_INDEX { ACTIVE_SUB_ID } else { -1 };
                        replace_int_reply(jenv, &reply_obj, sub, true);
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
                MethodAction::Oaid => {
                    if let Some(ref oaid) = cfg.oaid {
                        replace_string_reply(jenv, &reply_obj, oaid, true);
                    }
                }
                MethodAction::OaidTrackLimited => {
                    if cfg.oaid.is_some() {
                        replace_int_reply(jenv, &reply_obj, 0, true);
                    }
                }
                MethodAction::OaidEmpty => {
                    if cfg.oaid.is_some() {
                        replace_string_reply(jenv, &reply_obj, "", true);
                    }
                }
                MethodAction::OaidFlagTrue => {
                    if cfg.oaid.is_some() {
                        replace_int_reply(jenv, &reply_obj, 1, true);
                    }
                }
                MethodAction::GetDisplayInfo => {
                    if let Some(ref display) = cfg.display {
                        patch_display_info_reply(jenv, &reply_obj, display);
                    }
                }
                MethodAction::TelephonyRegistryListen => {}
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
            info!("binder classify: getInterfaceDescriptor failed");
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
        "com.android.internal.telephony.ISub" => ServiceKind::Subscription,
        "android.bluetooth.IBluetoothManager" => ServiceKind::Bluetooth,
        "android.os.IBatteryPropertiesRegistrar" => ServiceKind::Battery,
        "com.android.internal.app.IBatteryStats" => ServiceKind::BatteryStats,
        "com.uodis.opendevice.aidl.OpenDeviceIdentifierService"
        | "com.uodis.opendevice.aidl.IOpenDeviceIdentifierService"
        | "com.uodis.opendevice.IOpenDeviceIdentifierService" => ServiceKind::Oaid,
        // MSA 旧版 SDK 的 AIDL：getOAID/getAAID/getVAID/isDataArrived/isSupported/shutDown。
        "com.bun.lib.MsaIdInterface" => ServiceKind::MsaId,
        "android.hardware.display.IDisplayManager" => ServiceKind::Display,
        "com.android.internal.telephony.ITelephonyRegistry" => ServiceKind::TelephonyRegistry,
        "android.content.pm.IPackageManager" => ServiceKind::PackageManager,
        _ => ServiceKind::Other,
    };
    info!("binder classify: desc={desc} kind={kind:?}");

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
            (
                jni_str!("TRANSACTION_getActiveLinkProperties"),
                "getActiveLinkProperties",
            ),
            (
                jni_str!("TRANSACTION_getLinkProperties"),
                "getLinkProperties",
            ),
            (
                jni_str!("TRANSACTION_getLinkPropertiesForType"),
                "getLinkPropertiesForType",
            ),
            (
                jni_str!("TRANSACTION_getRedactedLinkPropertiesForPackage"),
                "getRedactedLinkPropertiesForPackage",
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
        ServiceKind::Wifi => &[
            (
                jni_str!("TRANSACTION_getConnectionInfo"),
                "getConnectionInfo",
            ),
            (
                jni_str!("TRANSACTION_getWifiEnabledState"),
                "getWifiEnabledState",
            ),
        ],
        ServiceKind::DeviceIdentifiers => &[
            (jni_str!("TRANSACTION_getSerial"), "getSerial"),
            (
                jni_str!("TRANSACTION_getSerialForPackage"),
                "getSerialForPackage",
            ),
        ],
        ServiceKind::Display => &[(
            jni_str!("TRANSACTION_getDisplayInfo"),
            "getDisplayInfo",
        )],
        ServiceKind::TelephonyRegistry => &[(
            jni_str!("TRANSACTION_listenWithEventList"),
            "listenWithEventList",
        )],
        ServiceKind::Telephony => &[
            (jni_str!("TRANSACTION_getImeiForSlot"), "getImeiForSlot"),
            (
                jni_str!("TRANSACTION_getDeviceIdWithFeature"),
                "getDeviceIdWithFeature",
            ),
            (jni_str!("TRANSACTION_getDeviceId"), "getDeviceId"),
            (jni_str!("TRANSACTION_getMeidForSlot"), "getMeidForSlot"),
            (jni_str!("TRANSACTION_getDataStateForSubId"), "getDataStateForSubId"),
            (
                jni_str!("TRANSACTION_getNetworkTypeForSubscriber"),
                "getNetworkTypeForSubscriber",
            ),
            (
                jni_str!("TRANSACTION_getDataNetworkTypeForSubscriber"),
                "getDataNetworkTypeForSubscriber",
            ),
            (
                jni_str!("TRANSACTION_getVoiceNetworkTypeForSubscriber"),
                "getVoiceNetworkTypeForSubscriber",
            ),
            (
                jni_str!("TRANSACTION_getSimStateForSlotIndex"),
                "getSimStateForSlotIndex",
            ),
            (
                jni_str!("TRANSACTION_getActivePhoneTypeForSlot"),
                "getActivePhoneTypeForSlot",
            ),
            (
                jni_str!("TRANSACTION_getNetworkCountryIsoForPhone"),
                "getNetworkCountryIsoForPhone",
            ),
            (
                jni_str!("TRANSACTION_isDataEnabledForReason"),
                "isDataEnabledForReason",
            ),
            (jni_str!("TRANSACTION_isDataEnabled"), "isDataEnabled"),
            (
                jni_str!("TRANSACTION_hasIccCardUsingSlotIndex"),
                "hasIccCardUsingSlotIndex",
            ),
            (jni_str!("TRANSACTION_hasIccCard"), "hasIccCard"),
            (
                jni_str!("TRANSACTION_getSubscriptionCarrierId"),
                "getSubscriptionCarrierId",
            ),
            (
                jni_str!("TRANSACTION_getSubscriptionCarrierName"),
                "getSubscriptionCarrierName",
            ),
            (
                jni_str!("TRANSACTION_getSubscriptionSpecificCarrierId"),
                "getSubscriptionSpecificCarrierId",
            ),
            (
                jni_str!("TRANSACTION_getSubscriptionSpecificCarrierName"),
                "getSubscriptionSpecificCarrierName",
            ),
            (
                jni_str!("TRANSACTION_getServiceStateForSlot"),
                "getServiceStateForSlot",
            ),
            (
                jni_str!("TRANSACTION_getSignalStrength"),
                "getSignalStrength",
            ),
            (jni_str!("TRANSACTION_getAllCellInfo"), "getAllCellInfo"),
            (jni_str!("TRANSACTION_getCellLocation"), "getCellLocation"),
        ],
        ServiceKind::Subscription => &[
            (jni_str!("TRANSACTION_getDefaultSubId"), "getDefaultSubId"),
            (
                jni_str!("TRANSACTION_getDefaultSubIdAsUser"),
                "getDefaultSubIdAsUser",
            ),
            (
                jni_str!("TRANSACTION_getDefaultDataSubId"),
                "getDefaultDataSubId",
            ),
            (
                jni_str!("TRANSACTION_getDefaultVoiceSubId"),
                "getDefaultVoiceSubId",
            ),
            (
                jni_str!("TRANSACTION_getDefaultVoiceSubIdAsUser"),
                "getDefaultVoiceSubIdAsUser",
            ),
            (
                jni_str!("TRANSACTION_getDefaultSmsSubId"),
                "getDefaultSmsSubId",
            ),
            (
                jni_str!("TRANSACTION_getDefaultSmsSubIdAsUser"),
                "getDefaultSmsSubIdAsUser",
            ),
            (jni_str!("TRANSACTION_getPhoneId"), "getPhoneId"),
            (jni_str!("TRANSACTION_getSlotIndex"), "getSlotIndex"),
            (jni_str!("TRANSACTION_getSubId"), "getSubId"),
            (
                jni_str!("TRANSACTION_getActiveDataSubscriptionId"),
                "getActiveDataSubscriptionId",
            ),
            (jni_str!("TRANSACTION_getActiveSubIdList"), "getActiveSubIdList"),
            (
                jni_str!("TRANSACTION_getActiveSubInfoCount"),
                "getActiveSubInfoCount",
            ),
            (
                jni_str!("TRANSACTION_getActiveSubInfoCountMax"),
                "getActiveSubInfoCountMax",
            ),
            (
                jni_str!("TRANSACTION_getActiveSubscriptionInfoList"),
                "getActiveSubscriptionInfoList",
            ),
            (
                jni_str!("TRANSACTION_getActiveSubscriptionInfo"),
                "getActiveSubscriptionInfo",
            ),
            (
                jni_str!("TRANSACTION_getActiveSubscriptionInfoForSimSlotIndex"),
                "getActiveSubscriptionInfoForSimSlotIndex",
            ),
            (
                jni_str!("TRANSACTION_getActiveSubscriptionInfoForIccId"),
                "getActiveSubscriptionInfoForIccId",
            ),
            (jni_str!("TRANSACTION_isActiveSubId"), "isActiveSubId"),
            (jni_str!("TRANSACTION_isSubscriptionEnabled"), "isSubscriptionEnabled"),
            (jni_str!("TRANSACTION_getPhoneNumber"), "getPhoneNumber"),
            (
                jni_str!("TRANSACTION_getPhoneNumberFromFirstAvailableSource"),
                "getPhoneNumberFromFirstAvailableSource",
            ),
            (
                jni_str!("TRANSACTION_getPreferredDataSubscriptionId"),
                "getPreferredDataSubscriptionId",
            ),
            (
                jni_str!("TRANSACTION_getEnabledSubscriptionId"),
                "getEnabledSubscriptionId",
            ),
            (
                jni_str!("TRANSACTION_getAccessibleSubscriptionInfoList"),
                "getAccessibleSubscriptionInfoList",
            ),
            (jni_str!("TRANSACTION_getAllSubInfoList"), "getAllSubInfoList"),
            (
                jni_str!("TRANSACTION_getAvailableSubscriptionInfoList"),
                "getAvailableSubscriptionInfoList",
            ),
            (
                jni_str!("TRANSACTION_getOpportunisticSubscriptions"),
                "getOpportunisticSubscriptions",
            ),
            (
                jni_str!("TRANSACTION_getSubscriptionInfoListAssociatedWithUser"),
                "getSubscriptionInfoListAssociatedWithUser",
            ),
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
    if service == ServiceKind::Oaid {
        // OaidService AIDL：事务 1 = getOaid():String，事务 2 = isOaidTrackLimited():boolean。
        return if cfg.oaid.is_none() {
            MethodAction::None
        } else if code == 1 {
            MethodAction::Oaid
        } else if code == 2 {
            MethodAction::OaidTrackLimited
        } else {
            MethodAction::None
        };
    }

    if service == ServiceKind::MsaId {
        // MsaIdInterface：1=getOAID，2=getAAID，3=getVAID，4=isDataArrived，5=isSupported。
        // AAID 暂不投放，先返回空串；VAID 与 OAID 共用本 App 的假身份。
        return if cfg.oaid.is_none() {
            MethodAction::None
        } else {
            match code {
                1 | 3 => MethodAction::Oaid,
                2 => MethodAction::OaidEmpty,
                4 | 5 => MethodAction::OaidFlagTrue,
                _ => MethodAction::None,
            }
        };
    }

    let service_key = match service {
        ServiceKind::Connectivity => {
            if !cfg.force_cellular {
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
            if !cfg.force_cellular && cfg.wifi_mac.is_none() {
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
            if cfg.imei.is_none() && !cfg.force_cellular {
                return MethodAction::None;
            }
            6u8
        }
        ServiceKind::Subscription => {
            if !cfg.force_cellular {
                return MethodAction::None;
            }
            10u8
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
        ServiceKind::Display => {
            if cfg.display.is_none() {
                return MethodAction::None;
            }
            11u8
        }
        ServiceKind::TelephonyRegistry => {
            if !cfg.force_cellular {
                return MethodAction::None;
            }
            12u8
        }
        ServiceKind::PackageManager => 13u8,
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
        ServiceKind::Subscription => jni_str!("com/android/internal/telephony/ISub$Stub"),
        ServiceKind::Bluetooth => jni_str!("android/bluetooth/IBluetoothManager$Stub"),
        ServiceKind::Battery => jni_str!("android/os/IBatteryPropertiesRegistrar$Stub"),
        ServiceKind::BatteryStats => jni_str!("com/android/internal/app/IBatteryStats$Stub"),
        ServiceKind::Display => jni_str!("android/hardware/display/IDisplayManager$Stub"),
        ServiceKind::TelephonyRegistry => {
            jni_str!("com/android/internal/telephony/ITelephonyRegistry$Stub")
        }
        ServiceKind::PackageManager => jni_str!("android/content/pm/IPackageManager$Stub"),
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

    diag(&format!("resolve svc={service:?} code={code} name={method_name:?}"));

    let action = match (service, method_name.as_str()) {
        (ServiceKind::Connectivity, "getNetworkCapabilities") => {
            MethodAction::GetNetworkCapabilities
        }
        (ServiceKind::Connectivity, "getAllNetworkCapabilities") => {
            MethodAction::GetAllNetworkCapabilities
        }
        (ServiceKind::Connectivity, "listenForNetwork") if cfg.force_cellular => {
            MethodAction::ConnectivityListen
        }
        (ServiceKind::Connectivity, "requestNetwork") if cfg.force_cellular => {
            MethodAction::ConnectivityRequestNetwork
        }
        (
            ServiceKind::Connectivity,
            "getActiveNetworkInfo"
            | "getActiveNetworkInfoForUid"
            | "getNetworkInfo"
            | "getNetworkInfoForType"
            | "getNetworkInfoForUid",
        ) => MethodAction::GetActiveNetworkInfo,
        (ServiceKind::Connectivity, "getAllNetworkInfo") => MethodAction::GetAllNetworkInfo,
        (
            ServiceKind::Connectivity,
            "getActiveLinkProperties"
            | "getLinkProperties"
            | "getLinkPropertiesForType"
            | "getRedactedLinkPropertiesForPackage",
        ) => MethodAction::GetLinkProperties,
        (ServiceKind::Activity, "getMemoryInfo") => MethodAction::GetMemoryInfo,
        (ServiceKind::Display, "getDisplayInfo") => MethodAction::GetDisplayInfo,
        (ServiceKind::PackageManager, "getInstalledPackages" | "getInstalledApplications") => {
            MethodAction::PackageGetInstalled
        }
        (ServiceKind::PackageManager, "getPackageInfo" | "getPackageInfoVersioned") => {
            MethodAction::PackageGetPackageInfo
        }
        (ServiceKind::PackageManager, "queryIntentServices") => {
            MethodAction::PackageQueryIntentServices
        }
        (ServiceKind::TelephonyRegistry, "listenWithEventList") if cfg.force_cellular => {
            MethodAction::TelephonyRegistryListen
        }
        (ServiceKind::Activity, name) if name.starts_with("registerReceiver") => {
            MethodAction::RegisterReceiver
        }
        (ServiceKind::Battery, "getProperty") => MethodAction::BatteryProperty,
        (ServiceKind::BatteryStats, "isCharging") => MethodAction::BatteryCharging,
        (ServiceKind::Location, "getLastLocation") => MethodAction::GetLastLocation,
        (ServiceKind::Wifi, "getConnectionInfo") => MethodAction::GetWifiConnectionInfo,
        (ServiceKind::Wifi, "getWifiEnabledState" | "getWifiState") if cfg.force_cellular => {
            MethodAction::GetWifiEnabledState
        }
        (ServiceKind::DeviceIdentifiers, name) if name.contains("Serial") => {
            MethodAction::DeviceSerial
        }
        (ServiceKind::Telephony, name)
            if name.contains("Imei") || name.starts_with("getDeviceId") || name.contains("Meid") =>
        {
            MethodAction::Imei
        }
        (ServiceKind::Telephony, "getDataStateForSubId") if cfg.force_cellular => {
            MethodAction::TelephonyDataStateForSub
        }
        (ServiceKind::Telephony, name)
            if cfg.force_cellular && name.starts_with("getDataState") =>
        {
            MethodAction::TelephonyDataState
        }
        (
            ServiceKind::Telephony,
            "getNetworkTypeForSubscriber"
            | "getDataNetworkTypeForSubscriber"
            | "getVoiceNetworkTypeForSubscriber",
        ) if cfg.force_cellular => MethodAction::TelephonyNetworkTypeSub,
        (ServiceKind::Telephony, name)
            if cfg.force_cellular && name.contains("NetworkType") && !name.contains("Name") =>
        {
            MethodAction::TelephonyNetworkType
        }
        (ServiceKind::Telephony, "getSimStateForSlotIndex") if cfg.force_cellular => {
            MethodAction::TelephonySimStateForSlot
        }
        (ServiceKind::Telephony, name) if cfg.force_cellular && name.starts_with("getSimState") => {
            MethodAction::TelephonySimState
        }
        (ServiceKind::Telephony, name)
            if cfg.force_cellular && name.starts_with("getActivePhoneType") =>
        {
            MethodAction::TelephonyPhoneType
        }
        (ServiceKind::Telephony, name)
            if cfg.force_cellular && name.starts_with("getNetworkCountryIso") =>
        {
            MethodAction::TelephonyCountryIso
        }
        (ServiceKind::Telephony, name)
            if cfg.force_cellular
                && (name == "isDataEnabled"
                    || name == "isDataEnabledForReason"
                    || name == "getDataEnabled") =>
        {
            MethodAction::TelephonyDataEnabledSub
        }
        (ServiceKind::Telephony, "hasIccCardUsingSlotIndex") if cfg.force_cellular => {
            MethodAction::TelephonyHasIccForSlot
        }
        (ServiceKind::Telephony, name) if cfg.force_cellular && name.starts_with("hasIccCard") => {
            MethodAction::TelephonyHasIcc
        }
        (
            ServiceKind::Telephony,
            "getSubscriptionCarrierId" | "getSubscriptionSpecificCarrierId",
        ) if cfg.force_cellular => MethodAction::TelephonyCarrierId,
        (
            ServiceKind::Telephony,
            "getSubscriptionCarrierName" | "getSubscriptionSpecificCarrierName",
        ) if cfg.force_cellular => MethodAction::TelephonyCarrierName,
        (ServiceKind::Telephony, "getServiceStateForSlot") if cfg.force_cellular => {
            MethodAction::TelephonyServiceState
        }
        (ServiceKind::Telephony, "getSignalStrength") if cfg.force_cellular => {
            MethodAction::TelephonySignalStrength
        }
        (ServiceKind::Telephony, "getAllCellInfo") if cfg.force_cellular => {
            MethodAction::TelephonyAllCellInfo
        }
        (ServiceKind::Telephony, "getCellLocation") if cfg.force_cellular => {
            MethodAction::TelephonyCellLocation
        }
        (
            ServiceKind::Subscription,
            "getDefaultSubId"
            | "getDefaultSubIdAsUser"
            | "getDefaultDataSubId"
            | "getDefaultVoiceSubId"
            | "getDefaultVoiceSubIdAsUser"
            | "getDefaultSmsSubId"
            | "getDefaultSmsSubIdAsUser"
            | "getActiveDataSubscriptionId"
            | "getPreferredDataSubscriptionId",
        ) => MethodAction::SubDefaultId,
        (ServiceKind::Subscription, "getSubId") => MethodAction::SubGetSubId,
        (ServiceKind::Subscription, "getPhoneId") => MethodAction::SubPhoneId,
        (ServiceKind::Subscription, "getSlotIndex") => MethodAction::SubSlotIndex,
        (ServiceKind::Subscription, "isActiveSubId" | "isSubscriptionEnabled") => {
            MethodAction::SubIsActiveId
        }
        (
            ServiceKind::Subscription,
            "getPhoneNumber" | "getPhoneNumberFromFirstAvailableSource",
        ) => MethodAction::SubPhoneNumber,
        (ServiceKind::Subscription, "getEnabledSubscriptionId") => {
            MethodAction::SubEnabledSubId
        }
        (
            ServiceKind::Subscription,
            "getActiveSubInfoCount" | "getActiveSubInfoCountMax",
        ) => MethodAction::SubActiveCount,
        (ServiceKind::Subscription, "getActiveSubIdList") => MethodAction::SubActiveIdList,
        (
            ServiceKind::Subscription,
            "getActiveSubscriptionInfoList"
            | "getAccessibleSubscriptionInfoList"
            | "getAllSubInfoList"
            | "getAvailableSubscriptionInfoList"
            | "getSubscriptionInfoListAssociatedWithUser",
        ) if cfg.force_cellular => MethodAction::SubActiveInfoList,
        (ServiceKind::Subscription, "getOpportunisticSubscriptions") if cfg.force_cellular => {
            MethodAction::SubOpportunisticList
        }
        (ServiceKind::Subscription, "getActiveSubscriptionInfo") if cfg.force_cellular => {
            MethodAction::SubActiveInfoSingle
        }
        (ServiceKind::Subscription, "getActiveSubscriptionInfoForIccId")
            if cfg.force_cellular =>
        {
            MethodAction::SubActiveInfoForIccId
        }
        (ServiceKind::Subscription, "getActiveSubscriptionInfoForSimSlotIndex")
            if cfg.force_cellular =>
        {
            MethodAction::SubActiveInfoSlot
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
    // VPN/全局代理相关设置一律隐藏（目标 App 进程内看到空值）。
    let hide_vpn = (method == "GET_secure"
        && matches!(arg, "always_on_vpn_app" | "always_on_vpn_lockdown" | "vpn_key"))
        || (method == "GET_global"
            && matches!(
                arg,
                "http_proxy"
                    | "global_http_proxy_host"
                    | "global_http_proxy_port"
                    | "global_http_proxy_exclusion_list"
                    | "global_proxy_pac_url"
            ));
    if hide_vpn {
        return ContentCallKind::HideVpnSetting;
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

/// 需要从目标 App 的 PackageManager 查询结果里隐藏的 VPN/代理客户端包名。
/// org.soutaproxy 是本机 ST 加速器的实际包名（持有 BIND_VPN_SERVICE）；其余为常见 VPN 客户端。
fn is_hidden_vpn_package(pkg: &str) -> bool {
    matches!(
        pkg,
        "org.soutaproxy"
            | "com.android.vpndialogs"
            | "com.wireguard.android"
            | "net.openvpn.openvpn"
            | "de.blinkt.openvpn"
            | "com.v2ray.ang"
            | "io.nekohasekai.sagernet"
            | "com.github.kr328.clash"
            | "com.github.metacubex.clash"
            | "com.github.metacubex.clash.meta"
            | "com.protonvpn.android"
            | "com.expressvpn.vpn"
            | "com.nordvpn.android"
            | "com.surfshark.vpnclient.android"
            | "org.torproject.android"
            | "com.psiphon3"
            | "com.fast.free.unblock.secure.vpn"
            | "com.ovpn"
            | "net.easyconnect.freemium"
    )
}

fn package_name_from_item(jenv: &mut Env, item: &JObject, kind: u8) -> Option<String> {
    let pkg_obj = if kind == 0 {
        match jenv
            .get_field(item, jni_str!("packageName"), jni_sig!("Ljava/lang/String;"))
            .and_then(|v| v.l())
        {
            Ok(o) => o,
            Err(_) => {
                jenv.exception_clear();
                return None;
            }
        }
    } else {
        let si = match jenv
            .get_field(
                item,
                jni_str!("serviceInfo"),
                jni_sig!("Landroid/content/pm/ServiceInfo;"),
            )
            .and_then(|v| v.l())
        {
            Ok(o) => o,
            Err(_) => {
                jenv.exception_clear();
                return None;
            }
        };
        if si.is_null() {
            return None;
        }
        match jenv
            .get_field(&si, jni_str!("packageName"), jni_sig!("Ljava/lang/String;"))
            .and_then(|v| v.l())
        {
            Ok(o) => o,
            Err(_) => {
                jenv.exception_clear();
                return None;
            }
        }
    };
    if pkg_obj.is_null() {
        return None;
    }
    let jstr = unsafe { JString::from_raw(jenv, pkg_obj.into_raw()) };
    jstr.try_to_string(jenv).ok()
}

/// 过滤 IPackageManager.getInstalledPackages / getInstalledApplications /
/// queryIntentServices 返回的 ParceledListSlice，把 VPN 客户端包从列表里去掉。
/// kind: 0 = PackageInfo/ApplicationInfo（packageName 字段），
///       1 = ResolveInfo（serviceInfo.packageName 字段）。
fn patch_package_list_reply(jenv: &mut Env, reply: &JObject, kind: u8) {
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
    let Ok(slice_cls) = jenv.find_class(jni_str!("android/content/pm/ParceledListSlice")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(creator_obj) = jenv
        .get_static_field(
            &slice_cls,
            jni_str!("CREATOR"),
            jni_sig!("Landroid/os/Parcelable$Creator;"),
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(slice_obj) = jenv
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
    if slice_obj.is_null() {
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(list_obj) = jenv
        .call_method(
            &slice_obj,
            jni_str!("getList"),
            jni_sig!("()Ljava/util/List;"),
            &[],
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    if list_obj.is_null() {
        reset_reply_cursor(jenv, reply);
        return;
    }
    let Ok(size) = jenv
        .call_method(&list_obj, jni_str!("size"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let mut removed = false;
    for idx in (0..size).rev() {
        let Ok(item) = jenv
            .call_method(
                &list_obj,
                jni_str!("get"),
                jni_sig!("(I)Ljava/lang/Object;"),
                &[JValue::Int(idx)],
            )
            .and_then(|v| v.l())
        else {
            jenv.exception_clear();
            continue;
        };
        if item.is_null() {
            continue;
        }
        if let Some(pkg) = package_name_from_item(jenv, &item, kind)
            && is_hidden_vpn_package(&pkg)
        {
            if jenv
                .call_method(
                    &list_obj,
                    jni_str!("remove"),
                    jni_sig!("(I)Ljava/lang/Object;"),
                    &[JValue::Int(idx)],
                )
                .is_err()
            {
                jenv.exception_clear();
            } else {
                removed = true;
            }
        }
    }
    if removed {
        clear_and_write_no_exception(jenv, reply);
        let _ = jenv.call_method(
            reply,
            jni_str!("writeInt"),
            jni_sig!("(I)V"),
            &[JValue::Int(1)],
        );
        let _ = jenv.call_method(
            &slice_obj,
            jni_str!("writeToParcel"),
            jni_sig!("(Landroid/os/Parcel;I)V"),
            &[JValue::Object(reply), JValue::Int(0)],
        );
        jenv.exception_clear();
        debug!("binder: PackageManager list scrubbed (kind={kind})");
    }
    reset_reply_cursor(jenv, reply);
}

/// 隐藏 VPN 客户端包的单包查询：getPackageInfo 命中隐藏包时回 null（Java 层表现为 NameNotFoundException）。
fn patch_package_info_reply(jenv: &mut Env, reply: &JObject) {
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
    let Ok(pi_cls) = jenv.find_class(jni_str!("android/content/pm/PackageInfo")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(creator_obj) = jenv
        .get_static_field(
            &pi_cls,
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
    if info_obj.is_null() {
        reset_reply_cursor(jenv, reply);
        return;
    }
    let pkg = match jenv
        .get_field(&info_obj, jni_str!("packageName"), jni_sig!("Ljava/lang/String;"))
        .and_then(|v| v.l())
    {
        Ok(o) if !o.is_null() => {
            let js = unsafe { JString::from_raw(jenv, o.into_raw()) };
            js.try_to_string(jenv).ok()
        }
        _ => {
            jenv.exception_clear();
            None
        }
    };
    if let Some(p) = pkg
        && is_hidden_vpn_package(&p)
    {
        clear_and_write_no_exception(jenv, reply);
        let _ = jenv.call_method(
            reply,
            jni_str!("writeInt"),
            jni_sig!("(I)V"),
            &[JValue::Int(0)],
        );
        jenv.exception_clear();
        debug!("binder: PackageManager getPackageInfo hidden {p}");
    }
    reset_reply_cursor(jenv, reply);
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
fn read_parcel_call_int(jenv: &mut Env, parcel: &JObject, expected_token: &str) -> Option<i32> {
    let pos = jenv
        .call_method(parcel, jni_str!("dataPosition"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
        .ok()?;
    // Android 15 的 Parcel data 在接口令牌字符串前有系统保留前缀（实测 12 字节），
    // 这里按 4 字节步进扫描找到接口令牌字符串，再读其后的第一个 int。
    let mut found = None;
    for off in [12i32, 0, 4, 8, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60] {
        let _ = jenv.call_method(
            parcel,
            jni_str!("setDataPosition"),
            jni_sig!("(I)V"),
            &[JValue::Int(off)],
        );
        let tok = jenv
            .call_method(
                parcel,
                jni_str!("readString"),
                jni_sig!("()Ljava/lang/String;"),
                &[],
            )
            .and_then(|v| v.l())
            .ok()
            .and_then(|obj| {
                if obj.is_null() {
                    None
                } else {
                    let js = unsafe { JString::from_raw(jenv, obj.into_raw()) };
                    js.try_to_string(jenv).ok()
                }
            });
        jenv.exception_clear();
        if tok.as_deref() == Some(expected_token) {
            found = jenv
                .call_method(parcel, jni_str!("readInt"), jni_sig!("()I"), &[])
                .and_then(|v| v.i())
                .ok();
            break;
        }
    }
    let _ = jenv.call_method(
        parcel,
        jni_str!("setDataPosition"),
        jni_sig!("(I)V"),
        &[JValue::Int(pos)],
    );
    jenv.exception_clear();
    if let Some(id) = found {
        diag(&format!("parcel token={expected_token} id={id}"));
    } else {
        diag("parcel token not found");
    }
    found
}

/// 读取 Binder data Parcel 里接口令牌后的第一个字符串（ISub.getActiveSubscriptionInfoForIccId 的 iccId）。
fn read_parcel_call_string(jenv: &mut Env, parcel: &JObject, expected_token: &str) -> Option<String> {
    let pos = jenv
        .call_method(parcel, jni_str!("dataPosition"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
        .ok()?;
    let mut found = None;
    for off in [12i32, 0, 4, 8, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60] {
        let _ = jenv.call_method(
            parcel,
            jni_str!("setDataPosition"),
            jni_sig!("(I)V"),
            &[JValue::Int(off)],
        );
        let tok = jenv
            .call_method(
                parcel,
                jni_str!("readString"),
                jni_sig!("()Ljava/lang/String;"),
                &[],
            )
            .and_then(|v| v.l())
            .ok()
            .and_then(|obj| {
                if obj.is_null() {
                    None
                } else {
                    let js = unsafe { JString::from_raw(jenv, obj.into_raw()) };
                    js.try_to_string(jenv).ok()
                }
            });
        jenv.exception_clear();
        if tok.as_deref() == Some(expected_token) {
            found = read_parcel_string(jenv, parcel);
            break;
        }
    }
    let _ = jenv.call_method(
        parcel,
        jni_str!("setDataPosition"),
        jni_sig!("(I)V"),
        &[JValue::Int(pos)],
    );
    jenv.exception_clear();
    if let Some(ref s) = found {
        diag(&format!("parcel token={expected_token} str={s}"));
    } else {
        diag("parcel token not found (string)");
    }
    found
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
    diag(&format!(
        "battintent level={:?} temp={:?} charging={:?}",
        power.battery_level, power.battery_temp_decic, power.charging
    ));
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
        bundle_put_int(
            jenv,
            &extras,
            "charge_counter",
            (i32::from(level) * 4_500_000 / 100).max(0),
        );
    }
    if let Some(temp) = power.battery_temp_decic {
        bundle_put_int(jenv, &extras, "temperature", temp);
    }
    if let Some(charging) = power.charging {
        bundle_put_int(jenv, &extras, "status", charging.status());
        bundle_put_int(jenv, &extras, "plugged", charging.plugged());
    }
    // Intent.getExtras() 返回的是 mExtras 的拷贝，改完必须 replaceExtras 写回 Intent。
    let replaced = jenv
        .call_method(
            intent,
            jni_str!("replaceExtras"),
            jni_sig!("(Landroid/os/Bundle;)Landroid/content/Intent;"),
            &[JValue::Object(&extras)],
        )
        .is_ok();
    diag(&format!("battintent replace ok={replaced}"));
    jenv.exception_clear();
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
    let _ = jenv.call_method(
        intent,
        jni_str!("replaceExtras"),
        jni_sig!("(Landroid/os/Bundle;)Landroid/content/Intent;"),
        &[JValue::Object(&extras)],
    );
    jenv.exception_clear();
    true
}

/// 改写 registerReceiver 返回的 sticky Intent（电量/温度/充电状态/耳机状态）。
fn patch_receiver_intent_reply(jenv: &mut Env, reply: &JObject, power: &PowerSpoof) {
    diag("receiver patch enter");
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
        diag("receiver patch: no present");
        info!("receiver patch: no sticky intent in reply");
        reset_reply_cursor(jenv, reply);
        return;
    }
    diag(&format!("receiver patch present={present}"));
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
    diag(&format!("receiver patch action={action:?} patched={patched}"));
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
        1 => power.battery_level.map(|level| i64::from(level) * 4_500_000 / 100),
        4 => power.battery_level.map(i64::from),
        6 => power.charging.map(|m| i64::from(m.status())),
        _ => None,
    };
    diag(&format!("battprop id={prop_id} new={new_value:?}"));
    let Some(new_value) = new_value else {
        return;
    };
    info!("battery patch: id={prop_id} new={new_value}");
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
    diag(&format!("battprop head result={result} present={present}"));
    info!("battery reply head: result={result} present={present}");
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
    let set_ret = jenv.call_method(
        &prop_obj,
        jni_str!("setLong"),
        jni_sig!("(J)V"),
        &[JValue::Long(new_value)],
    );
    diag(&format!("battprop setLong ok={}", set_ret.is_ok()));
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
    diag(&format!("battprop wrote new={new_value}"));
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
    let next_transports = 1i64 << TRANSPORT_CELLULAR;
    if next_transports != transports {
        if jenv
            .set_field(
                caps_obj,
                jni_str!("mTransportTypes"),
                jni_sig!("J"),
                JValue::Long(next_transports),
            )
            .is_err()
        {
            jenv.exception_clear();
            return false;
        }
        changed = true;
    }
    jenv.exception_clear();

    // 蜂窝网络能力位：去掉 Wi-Fi 专属的 NOT_METERED / LOCAL_NETWORK 等，
    // 保留并补齐蜂窝常见的联网、可信、已验证、前台、非漫游等能力。
    if let Ok(mut caps) = jenv
        .get_field(caps_obj, jni_str!("mNetworkCapabilities"), jni_sig!("J"))
        .and_then(|v| v.j())
    {
        caps &= !(CAP_NOT_METERED
            | CAP_TEMPORARILY_NOT_METERED
            | CAP_PARTIAL_CONNECTIVITY
            | CAP_LOCAL_NETWORK
            | CAP_NOT_BANDWIDTH_CONSTRAINED);
        caps |= CAP_INTERNET
            | CAP_NOT_RESTRICTED
            | CAP_TRUSTED
            | CAP_NOT_VPN
            | CAP_VALIDATED
            | CAP_NOT_ROAMING
            | CAP_FOREGROUND
            | CAP_NOT_CONGESTED
            | CAP_NOT_SUSPENDED;
        if jenv
            .set_field(
                caps_obj,
                jni_str!("mNetworkCapabilities"),
                jni_sig!("J"),
                JValue::Long(caps),
            )
            .is_ok()
        {
            changed = true;
        }
        jenv.exception_clear();
    }

    let _ = jenv.set_field(
        caps_obj,
        jni_str!("mForbiddenNetworkCapabilities"),
        jni_sig!("J"),
        JValue::Long(0),
    );
    jenv.exception_clear();

    // 清掉 VPN 残留字段：underlyingNetworks（API 31+）和 ownerUid（VPN 会是 VPN App 的 uid）。
    let null_obj = JObject::null();
    let _ = jenv.set_field(
        caps_obj,
        jni_str!("mUnderlyingNetworks"),
        jni_sig!("[Landroid/net/Network;"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        caps_obj,
        jni_str!("mOwnerUid"),
        jni_sig!("I"),
        JValue::Int(-1),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        caps_obj,
        jni_str!("mAdministratorUids"),
        jni_sig!("[I"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();

    // 清掉 Wi-Fi 的 TransportInfo / NetworkSpecifier / SSID，避免 toString 或 getter 泄露。
    let null_obj = JObject::null();
    let _ = jenv.set_field(
        caps_obj,
        jni_str!("mTransportInfo"),
        jni_sig!("Landroid/net/TransportInfo;"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        caps_obj,
        jni_str!("mNetworkSpecifier"),
        jni_sig!("Landroid/net/NetworkSpecifier;"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        caps_obj,
        jni_str!("mSSID"),
        jni_sig!("Ljava/lang/String;"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();

    let _ = jenv.set_field(
        caps_obj,
        jni_str!("mSignalStrength"),
        jni_sig!("I"),
        JValue::Int(3),
    );
    jenv.exception_clear();
    let (up_kbps, down_kbps) = if cfg.mobile_network.is_5g() {
        (100_000, 500_000)
    } else {
        (50_000, 150_000)
    };
    let _ = jenv.set_field(
        caps_obj,
        jni_str!("mLinkUpBandwidthKbps"),
        jni_sig!("I"),
        JValue::Int(up_kbps),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        caps_obj,
        jni_str!("mLinkDownBandwidthKbps"),
        jni_sig!("I"),
        JValue::Int(down_kbps),
    );
    jenv.exception_clear();

    changed = true;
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

fn scrub_network_info(jenv: &mut Env, info_obj: &JObject, cfg: &BinderConfig) -> bool {
    if info_obj.is_null() {
        return false;
    }
    if jenv
        .set_field(
            info_obj,
            jni_str!("mNetworkType"),
            jni_sig!("I"),
            JValue::Int(TYPE_MOBILE),
        )
        .is_err()
    {
        jenv.exception_clear();
        return false;
    }
    jenv.exception_clear();
    if let Ok(mobile_str) = jenv.new_string("MOBILE")
        && jenv
            .set_field(
                info_obj,
                jni_str!("mTypeName"),
                jni_sig!("Ljava/lang/String;"),
                JValue::Object(&mobile_str),
            )
            .is_err()
    {
        jenv.exception_clear();
    }
    jenv.exception_clear();
    let _ = jenv.set_field(
        info_obj,
        jni_str!("mSubtype"),
        jni_sig!("I"),
        JValue::Int(cfg.mobile_network.telephony_type_code()),
    );
    jenv.exception_clear();
    if let Ok(subtype) = jenv.new_string(cfg.mobile_network.type_name()) {
        let _ = jenv.set_field(
            info_obj,
            jni_str!("mSubtypeName"),
            jni_sig!("Ljava/lang/String;"),
            JValue::Object(&subtype),
        );
    }
    jenv.exception_clear();

    // 原对象可能来自 Wi-Fi 断开/受限状态，必须把状态同步改为 CONNECTED，
    // 否则 getActiveNetworkInfo().isConnected() 仍返回 false，App 会当成断网。
    if let Ok(state_cls) = jenv.find_class(jni_str!("android/net/NetworkInfo$State"))
        && let Ok(connected) = jenv.get_static_field(
            &state_cls,
            jni_str!("CONNECTED"),
            jni_sig!("Landroid/net/NetworkInfo$State;"),
        )
        && let Ok(state_obj) = connected.l()
    {
        let _ = jenv.set_field(
            info_obj,
            jni_str!("mState"),
            jni_sig!("Landroid/net/NetworkInfo$State;"),
            JValue::Object(&state_obj),
        );
    }
    jenv.exception_clear();
    if let Ok(dstate_cls) = jenv.find_class(jni_str!("android/net/NetworkInfo$DetailedState"))
        && let Ok(connected) = jenv.get_static_field(
            &dstate_cls,
            jni_str!("CONNECTED"),
            jni_sig!("Landroid/net/NetworkInfo$DetailedState;"),
        )
        && let Ok(dstate_obj) = connected.l()
    {
        let _ = jenv.set_field(
            info_obj,
            jni_str!("mDetailedState"),
            jni_sig!("Landroid/net/NetworkInfo$DetailedState;"),
            JValue::Object(&dstate_obj),
        );
    }
    jenv.exception_clear();
    let _ = jenv.set_field(
        info_obj,
        jni_str!("mIsAvailable"),
        jni_sig!("Z"),
        JValue::Bool(true),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        info_obj,
        jni_str!("mRoaming"),
        jni_sig!("Z"),
        JValue::Bool(false),
    );
    jenv.exception_clear();
    let null_str = JObject::null();
    let _ = jenv.set_field(
        info_obj,
        jni_str!("mReason"),
        jni_sig!("Ljava/lang/String;"),
        JValue::Object(&null_str),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        info_obj,
        jni_str!("mExtraInfo"),
        jni_sig!("Ljava/lang/String;"),
        JValue::Object(&null_str),
    );
    jenv.exception_clear();
    true
}

fn patch_network_info_reply(jenv: &mut Env, reply: &JObject, cfg: &BinderConfig) {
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

    if !scrub_network_info(jenv, &info_obj, cfg) {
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

fn patch_all_network_info_reply(jenv: &mut Env, reply: &JObject, cfg: &BinderConfig) {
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
            && scrub_network_info(jenv, &item, cfg)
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

// ===================== SIM「有卡」全套伪装（ServiceState / 信号 / 基站 / 运营商ID / 订阅信息） =====================

/// 由 force_cellular 的 mobile_network + carrier 推出的整套假 SIM 档案。
struct SimProfile {
    is_5g: bool,
    alpha: &'static str,
    numeric: &'static str,
    mcc: &'static str,
    mnc: &'static str,
    carrier_id: i32,
    iccid: &'static str,
    ril_tech: i32,
    pci: i32,
    tac: i32,
    arfcn: i32,
    band: i32,
    bandwidth_khz: i32,
    nci: i64,
    ci: i32,
}

impl SimProfile {
    fn from_cfg(cfg: &BinderConfig) -> Self {
        let is_5g = cfg.mobile_network.is_5g();
        Self {
            is_5g,
            alpha: cfg.carrier.name_cn(),
            numeric: cfg.carrier.numeric(),
            mcc: cfg.carrier.mcc(),
            mnc: cfg.carrier.mnc(),
            carrier_id: cfg.carrier.carrier_id(),
            iccid: cfg.carrier.iccid(),
            ril_tech: if is_5g { NET_TYPE_NR } else { NET_TYPE_LTE },
            // 5G：n78 / 3409MHz / PCI 397；4G：B3 / 1850MHz / PCI 231；TAC 统一 40128。
            pci: if is_5g { 397 } else { 231 },
            tac: 40128,
            arfcn: if is_5g { 627264 } else { 1650 },
            band: if is_5g { 78 } else { 3 },
            bandwidth_khz: if is_5g { 100000 } else { 20000 },
            nci: 724279611,
            ci: 86420113,
        }
    }
}

fn sim_set_int(jenv: &mut Env, obj: &JObject, name: &JNIStr, value: i32) {
    let _ = jenv.set_field(obj, name, jni_sig!("I"), JValue::Int(value));
    jenv.exception_clear();
}

fn sim_set_bool(jenv: &mut Env, obj: &JObject, name: &JNIStr, value: bool) {
    let _ = jenv.set_field(obj, name, jni_sig!("Z"), JValue::Bool(value));
    jenv.exception_clear();
}

fn sim_set_float(jenv: &mut Env, obj: &JObject, name: &JNIStr, value: f32) {
    let _ = jenv.set_field(obj, name, jni_sig!("F"), JValue::Float(value));
    jenv.exception_clear();
}

/// 走反射造 int[]（jni 0.22 里没有直接 new_int_array 的封装）。
fn sim_new_int_array<'local>(jenv: &mut Env<'local>, values: &[i32]) -> Option<JObject<'local>> {
    let int_cls = match jenv.find_class(jni_str!("java/lang/Integer")) {
        Ok(c) => c,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    let int_type = match jenv
        .get_static_field(&int_cls, jni_str!("TYPE"), jni_sig!("Ljava/lang/Class;"))
        .and_then(|v| v.l())
    {
        Ok(v) => v,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    let arr_cls = match jenv.find_class(jni_str!("java/lang/reflect/Array")) {
        Ok(c) => c,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    let arr = match jenv
        .call_static_method(
            &arr_cls,
            jni_str!("newInstance"),
            jni_sig!("(Ljava/lang/Class;I)Ljava/lang/Object;"),
            &[JValue::Object(&int_type), JValue::Int(values.len() as i32)],
        )
        .and_then(|v| v.l())
    {
        Ok(v) => v,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    for (idx, value) in values.iter().enumerate() {
        let _ = jenv.call_static_method(
            &arr_cls,
            jni_str!("setInt"),
            jni_sig!("(Ljava/lang/Object;II)V"),
            &[
                JValue::Object(&arr),
                JValue::Int(idx as i32),
                JValue::Int(*value),
            ],
        );
        jenv.exception_clear();
    }
    Some(arr)
}

/// 走反射造 float[]（Display.Mode 的 mAlternativeRefreshRates / DisplayInfo.supportedRefreshRates 用）。
fn sim_new_float_array<'local>(jenv: &mut Env<'local>, values: &[f32]) -> Option<JObject<'local>> {
    let float_cls = match jenv.find_class(jni_str!("java/lang/Float")) {
        Ok(c) => c,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    let float_type = match jenv
        .get_static_field(&float_cls, jni_str!("TYPE"), jni_sig!("Ljava/lang/Class;"))
        .and_then(|v| v.l())
    {
        Ok(v) => v,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    let arr_cls = match jenv.find_class(jni_str!("java/lang/reflect/Array")) {
        Ok(c) => c,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    let arr = match jenv
        .call_static_method(
            &arr_cls,
            jni_str!("newInstance"),
            jni_sig!("(Ljava/lang/Class;I)Ljava/lang/Object;"),
            &[JValue::Object(&float_type), JValue::Int(values.len() as i32)],
        )
        .and_then(|v| v.l())
    {
        Ok(v) => v,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    for (idx, value) in values.iter().enumerate() {
        let _ = jenv.call_static_method(
            &arr_cls,
            jni_str!("setFloat"),
            jni_sig!("(Ljava/lang/Object;IF)V"),
            &[
                JValue::Object(&arr),
                JValue::Int(idx as i32),
                JValue::Float(*value),
            ],
        );
        jenv.exception_clear();
    }
    Some(arr)
}

/// 造 ArrayList<Integer>（NetworkRegistrationInfo 的 availableServices 用）。
fn sim_new_int_list<'local>(jenv: &mut Env<'local>, values: &[i32]) -> Option<JObject<'local>> {
    let list = new_array_list(jenv)?;
    let int_cls = match jenv.find_class(jni_str!("java/lang/Integer")) {
        Ok(c) => c,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    for value in values {
        let item = match jenv
            .call_static_method(
                &int_cls,
                jni_str!("valueOf"),
                jni_sig!("(I)Ljava/lang/Integer;"),
                &[JValue::Int(*value)],
            )
            .and_then(|v| v.l())
        {
            Ok(v) => v,
            Err(_) => {
                jenv.exception_clear();
                return None;
            }
        };
        array_list_add(jenv, &list, &item);
    }
    Some(list)
}

/// Class.forName(cls) + Array.newInstance(..., 0) 造空数组（UiccAccessRule[] 用）。
fn sim_new_empty_array<'local>(jenv: &mut Env<'local>, class_name: &str) -> Option<JObject<'local>> {
    let cls_name = match jenv.new_string(class_name) {
        Ok(s) => s,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    let class_cls = match jenv.find_class(jni_str!("java/lang/Class")) {
        Ok(c) => c,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    let elem = match jenv
        .call_static_method(
            &class_cls,
            jni_str!("forName"),
            jni_sig!("(Ljava/lang/String;)Ljava/lang/Class;"),
            &[JValue::Object(&cls_name)],
        )
        .and_then(|v| v.l())
    {
        Ok(v) => v,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    let arr_cls = match jenv.find_class(jni_str!("java/lang/reflect/Array")) {
        Ok(c) => c,
        Err(_) => {
            jenv.exception_clear();
            return None;
        }
    };
    match jenv
        .call_static_method(
            &arr_cls,
            jni_str!("newInstance"),
            jni_sig!("(Ljava/lang/Class;I)Ljava/lang/Object;"),
            &[JValue::Object(&elem), JValue::Int(0)],
        )
        .and_then(|v| v.l())
    {
        Ok(v) => Some(v),
        Err(_) => {
            jenv.exception_clear();
            None
        }
    }
}

/// 假小区身份：5G 用 CellIdentityNr（n78），4G 用 CellIdentityLte（B3）。
fn sim_new_cell_identity<'local>(jenv: &mut Env<'local>, cfg: &BinderConfig) -> Option<JObject<'local>> {
    let profile = SimProfile::from_cfg(cfg);
    let mcc = jenv.new_string(profile.mcc).ok()?;
    let mnc = jenv.new_string(profile.mnc).ok()?;
    let alpha_long = jenv.new_string(profile.alpha).ok()?;
    let alpha_short = jenv.new_string(profile.alpha).ok()?;
    let additional_plmns = new_array_list(jenv)?;
    let bands = sim_new_int_array(jenv, &[profile.band])?;
    if profile.is_5g {
        let cls = jenv.find_class(jni_str!("android/telephony/CellIdentityNr")).ok()?;
        jenv.new_object(
            &cls,
            jni_sig!("(III[ILjava/lang/String;Ljava/lang/String;JLjava/lang/String;Ljava/lang/String;Ljava/util/Collection;)V"),
            &[
                JValue::Int(profile.pci),
                JValue::Int(profile.tac),
                JValue::Int(profile.arfcn),
                JValue::Object(&bands),
                JValue::Object(&mcc),
                JValue::Object(&mnc),
                JValue::Long(profile.nci),
                JValue::Object(&alpha_long),
                JValue::Object(&alpha_short),
                JValue::Object(&additional_plmns),
            ],
        )
        .ok()
    } else {
        let cls = jenv.find_class(jni_str!("android/telephony/CellIdentityLte")).ok()?;
        let null_obj = JObject::null();
        jenv.new_object(
            &cls,
            jni_sig!("(IIII[IILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/util/Collection;Landroid/telephony/ClosedSubscriberGroupInfo;)V"),
            &[
                JValue::Int(profile.ci),
                JValue::Int(profile.pci),
                JValue::Int(profile.tac),
                JValue::Int(profile.arfcn),
                JValue::Object(&bands),
                JValue::Int(profile.bandwidth_khz),
                JValue::Object(&mcc),
                JValue::Object(&mnc),
                JValue::Object(&alpha_long),
                JValue::Object(&alpha_short),
                JValue::Object(&additional_plmns),
                JValue::Object(&null_obj),
            ],
        )
        .ok()
    }
}

fn sim_new_signal_strength_nr<'local>(jenv: &mut Env<'local>) -> Option<JObject<'local>> {
    let cls = jenv.find_class(jni_str!("android/telephony/CellSignalStrengthNr")).ok()?;
    jenv.new_object(
        &cls,
        jni_sig!("(IIIIII)V"),
        &[
            JValue::Int(-84), // csiRsrp
            JValue::Int(-11), // csiRsrq
            JValue::Int(14),  // csiSinr
            JValue::Int(-78), // ssRsrp → level 3
            JValue::Int(-10), // ssRsrq
            JValue::Int(18),  // ssSinr
        ],
    )
    .ok()
}

fn sim_new_signal_strength_lte<'local>(jenv: &mut Env<'local>) -> Option<JObject<'local>> {
    let cls = jenv.find_class(jni_str!("android/telephony/CellSignalStrengthLte")).ok()?;
    jenv.new_object(
        &cls,
        jni_sig!("(IIIIIII)V"),
        &[
            JValue::Int(-75),      // rssi
            JValue::Int(-88),      // rsrp
            JValue::Int(-10),      // rsrq
            JValue::Int(14),       // rssnr
            JValue::Int(i32::MAX), // cqiTableIndex（不可用）
            JValue::Int(12),       // cqi
            JValue::Int(1),        // timingAdvance
        ],
    )
    .ok()
}

pub(super) fn sim_build_service_state<'local>(
    jenv: &mut Env<'local>,
    cfg: &BinderConfig,
) -> Option<JObject<'local>> {
    let profile = SimProfile::from_cfg(cfg);
    let alpha = jenv.new_string(profile.alpha).ok()?;
    let alpha_short = jenv.new_string(profile.alpha).ok()?;
    let numeric = jenv.new_string(profile.numeric).ok()?;
    let ss_cls = jenv.find_class(jni_str!("android/telephony/ServiceState")).ok()?;
    let ss = jenv.new_object(&ss_cls, jni_sig!("()V"), &[]).ok()?;

    sim_set_int(jenv, &ss, jni_str!("mVoiceRegState"), 0);
    sim_set_int(jenv, &ss, jni_str!("mDataRegState"), 0);
    let _ = jenv.set_field(&ss, jni_str!("mOperatorAlphaLong"), jni_sig!("Ljava/lang/String;"), JValue::Object(&alpha));
    jenv.exception_clear();
    let _ = jenv.set_field(&ss, jni_str!("mOperatorAlphaShort"), jni_sig!("Ljava/lang/String;"), JValue::Object(&alpha_short));
    jenv.exception_clear();
    let _ = jenv.set_field(&ss, jni_str!("mOperatorNumeric"), jni_sig!("Ljava/lang/String;"), JValue::Object(&numeric));
    jenv.exception_clear();
    sim_set_int(jenv, &ss, jni_str!("mChannelNumber"), profile.arfcn);
    let bandwidths = sim_new_int_array(jenv, &[profile.bandwidth_khz])?;
    // 直接 set_field 设 int[] 字段在 jni 0.22 下静默失败（实测 mCellBandwidths 仍为空），改走公开 setter。
    let _ = jenv.call_method(
        &ss,
        jni_str!("setCellBandwidths"),
        jni_sig!("([I)V"),
        &[JValue::Object(&bandwidths)],
    );
    jenv.exception_clear();
    let _ = jenv.call_method(
        &ss,
        jni_str!("setNrFrequencyRange"),
        jni_sig!("(I)V"),
        &[JValue::Int(if profile.is_5g { 1 } else { 0 })],
    );
    jenv.exception_clear();
    sim_set_int(jenv, &ss, jni_str!("mArfcnRsrpBoost"), 0);
    sim_set_bool(jenv, &ss, jni_str!("mIsEmergencyOnly"), false);

    let cell = sim_new_cell_identity(jenv, cfg)?;

    let nri_cls = jenv
        .find_class(jni_str!("android/telephony/NetworkRegistrationInfo"))
        .ok()?;

    // SERVICE_TYPE_VOICE=1；SERVICE_TYPE_DATA=2 / SMS=3 / VIDEO=4
    let voice_services = sim_new_int_list(jenv, &[1])?;
    let data_services = sim_new_int_list(jenv, &[2, 3, 4])?;

    let voice_nri = jenv
        .new_object(
            &nri_cls,
            jni_sig!("(IIIIIZLjava/util/List;Landroid/telephony/CellIdentity;Ljava/lang/String;ZIII)V"),
            &[
                JValue::Int(1), // DOMAIN_CS
                JValue::Int(1), // TRANSPORT_WWAN
                JValue::Int(1), // REGISTRATION_STATE_HOME
                JValue::Int(profile.ril_tech),
                JValue::Int(0), // rejectCause
                JValue::Bool(false),
                JValue::Object(&voice_services),
                JValue::Object(&cell),
                JValue::Object(&numeric),
                JValue::Bool(false), // cssSupported
                JValue::Int(0),      // roamingIndicator
                JValue::Int(0),      // systemIsInPrl
                JValue::Int(0),      // defaultRoamingIndicator
            ],
        )
        .ok()?;

    let null_obj = JObject::null();
    let data_nri = jenv
        .new_object(
            &nri_cls,
            jni_sig!("(IIIIIZLjava/util/List;Landroid/telephony/CellIdentity;Ljava/lang/String;IZZZLandroid/telephony/VopsSupportInfo;)V"),
            &[
                JValue::Int(2), // DOMAIN_PS
                JValue::Int(1),
                JValue::Int(1),
                JValue::Int(profile.ril_tech),
                JValue::Int(0),
                JValue::Bool(false),
                JValue::Object(&data_services),
                JValue::Object(&cell),
                JValue::Object(&numeric),
                JValue::Int(20),             // maxDataCalls
                JValue::Bool(false),         // dcNrRestricted
                JValue::Bool(profile.is_5g), // nrAvailable
                JValue::Bool(profile.is_5g), // enDcAvailable
                JValue::Object(&null_obj),   // vopsSupportInfo
            ],
        )
        .ok()?;

    let list = jenv
        .get_field(
            &ss,
            jni_str!("mNetworkRegistrationInfos"),
            jni_sig!("Ljava/util/List;"),
        )
        .and_then(|v| v.l())
        .ok()?;
    if list.is_null() {
        return None;
    }
    array_list_add(jenv, &list, &voice_nri);
    array_list_add(jenv, &list, &data_nri);

    Some(ss)
}

pub(super) fn sim_build_signal_strength<'local>(
    jenv: &mut Env<'local>,
    cfg: &BinderConfig,
) -> Option<JObject<'local>> {
    let profile = SimProfile::from_cfg(cfg);
    let cls = jenv.find_class(jni_str!("android/telephony/SignalStrength")).ok()?;
    let ss = jenv.new_object(&cls, jni_sig!("()V"), &[]).ok()?;
    if profile.is_5g {
        let nr = sim_new_signal_strength_nr(jenv)?;
        let _ = jenv.set_field(&ss, jni_str!("mNr"), jni_sig!("Landroid/telephony/CellSignalStrengthNr;"), JValue::Object(&nr));
        jenv.exception_clear();
    } else {
        let lte = sim_new_signal_strength_lte(jenv)?;
        let _ = jenv.set_field(&ss, jni_str!("mLte"), jni_sig!("Landroid/telephony/CellSignalStrengthLte;"), JValue::Object(&lte));
        jenv.exception_clear();
    }
    Some(ss)
}

pub(super) fn sim_build_cell_info<'local>(
    jenv: &mut Env<'local>,
    cfg: &BinderConfig,
) -> Option<JObject<'local>> {
    let profile = SimProfile::from_cfg(cfg);
    let cell = sim_new_cell_identity(jenv, cfg)?;
    let clock_cls = jenv.find_class(jni_str!("android/os/SystemClock")).ok()?;
    let timestamp = jenv
        .call_static_method(
            &clock_cls,
            jni_str!("elapsedRealtimeNanos"),
            jni_sig!("()J"),
            &[],
        )
        .and_then(|v| v.j())
        .unwrap_or(0);
    jenv.exception_clear();
    if profile.is_5g {
        let sig = sim_new_signal_strength_nr(jenv)?;
        let cls = jenv.find_class(jni_str!("android/telephony/CellInfoNr")).ok()?;
        jenv.new_object(
            &cls,
            jni_sig!("(IZJLandroid/telephony/CellIdentityNr;Landroid/telephony/CellSignalStrengthNr;)V"),
            &[
                JValue::Int(CELL_CONNECTION_PRIMARY_SERVING),
                JValue::Bool(true),
                JValue::Long(timestamp),
                JValue::Object(&cell),
                JValue::Object(&sig),
            ],
        )
        .ok()
    } else {
        let sig = sim_new_signal_strength_lte(jenv)?;
        let cfg_cls = jenv.find_class(jni_str!("android/telephony/CellConfigLte")).ok()?;
        let cell_cfg = jenv.new_object(&cfg_cls, jni_sig!("()V"), &[]).ok()?;
        let cls = jenv.find_class(jni_str!("android/telephony/CellInfoLte")).ok()?;
        jenv.new_object(
            &cls,
            jni_sig!("(IZJLandroid/telephony/CellIdentityLte;Landroid/telephony/CellSignalStrengthLte;Landroid/telephony/CellConfigLte;)V"),
            &[
                JValue::Int(CELL_CONNECTION_PRIMARY_SERVING),
                JValue::Bool(true),
                JValue::Long(timestamp),
                JValue::Object(&cell),
                JValue::Object(&sig),
                JValue::Object(&cell_cfg),
            ],
        )
        .ok()
    }
}

fn sim_new_subscription_info<'local>(
    jenv: &mut Env<'local>,
    cfg: &BinderConfig,
) -> Option<JObject<'local>> {
    let profile = SimProfile::from_cfg(cfg);
    let cls = jenv.find_class(jni_str!("android/telephony/SubscriptionInfo")).ok()?;
    let icc = jenv.new_string(profile.iccid).ok()?;
    let display = jenv.new_string(profile.alpha).ok()?;
    // 运营商 ID 表里查不到（广电 46015）时 carrierId=-1、carrierName 为 null，与真机一致。
    let carrier = jenv.new_string(profile.alpha).ok();
    let empty = jenv.new_string("").ok()?;
    let mcc = jenv.new_string(profile.mcc).ok()?;
    let mnc = jenv.new_string(profile.mnc).ok()?;
    let iso = jenv.new_string("cn").ok()?;
    let rules = sim_new_empty_array(jenv, "android.telephony.UiccAccessRule")?;
    let null_obj = JObject::null();
    let carrier_obj = match (profile.carrier_id >= 0, &carrier) {
        (true, Some(c)) => JValue::Object(c),
        _ => JValue::Object(&null_obj),
    };
    jenv.new_object(
        &cls,
        jni_sig!("(ILjava/lang/String;ILjava/lang/CharSequence;Ljava/lang/CharSequence;IILjava/lang/String;ILandroid/graphics/Bitmap;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Z[Landroid/telephony/UiccAccessRule;Ljava/lang/String;IZLjava/lang/String;ZIIILjava/lang/String;[Landroid/telephony/UiccAccessRule;ZI)V"),
        &[
            JValue::Int(ACTIVE_SUB_ID),      // subscriptionId
            JValue::Object(&icc),            // iccId
            JValue::Int(SLOT_INDEX),         // simSlotIndex
            JValue::Object(&display),        // displayName
            carrier_obj,                     // carrierName
            JValue::Int(1),                  // displayNameSource: NAME_SOURCE_SIM_SPN
            JValue::Int(0),                  // iconTint
            JValue::Object(&empty),          // number
            JValue::Int(0),                  // dataRoaming
            JValue::Object(&null_obj),       // iconBitmap
            JValue::Object(&mcc),            // mcc
            JValue::Object(&mnc),            // mnc
            JValue::Object(&iso),            // countryIso
            JValue::Bool(false),             // isEmbedded
            JValue::Object(&rules),          // accessRules
            JValue::Object(&empty),          // cardString
            JValue::Int(1),                  // cardId
            JValue::Bool(false),             // isOpportunistic
            JValue::Object(&null_obj),       // groupUuid
            JValue::Bool(false),             // isGroupDisabled
            JValue::Int(profile.carrier_id), // carrierId
            JValue::Int(0),                  // profileClass
            JValue::Int(0),                  // type
            JValue::Object(&null_obj),       // groupOwner
            JValue::Object(&null_obj),       // carrierConfigAccessRules
            JValue::Bool(true),              // areUiccApplicationsEnabled
            JValue::Int(0),                  // portIndex
        ],
    )
    .ok()
}

fn write_typed_object_reply(jenv: &mut Env, reply: &JObject, obj: &JObject) {
    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeTypedObject"),
        jni_sig!("(Landroid/os/Parcelable;I)V"),
        &[JValue::Object(obj), JValue::Int(0)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

fn write_null_typed_object_reply(jenv: &mut Env, reply: &JObject) {
    let null_obj = JObject::null();
    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeTypedObject"),
        jni_sig!("(Landroid/os/Parcelable;I)V"),
        &[JValue::Object(&null_obj), JValue::Int(0)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

fn write_typed_list_reply(jenv: &mut Env, reply: &JObject, list: &JObject) {
    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeTypedList"),
        jni_sig!("(Ljava/util/List;)V"),
        &[JValue::Object(list)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

fn patch_service_state_reply(jenv: &mut Env, reply: &JObject, cfg: &BinderConfig) {
    match sim_build_service_state(jenv, cfg) {
        Some(ss) => write_typed_object_reply(jenv, reply, &ss),
        None => {
            jenv.exception_clear();
            reset_reply_cursor(jenv, reply);
        }
    }
}

fn patch_signal_strength_reply(jenv: &mut Env, reply: &JObject, cfg: &BinderConfig) {
    match sim_build_signal_strength(jenv, cfg) {
        Some(ss) => write_typed_object_reply(jenv, reply, &ss),
        None => {
            jenv.exception_clear();
            reset_reply_cursor(jenv, reply);
        }
    }
}

/// 无卡槽位的 ServiceState：直接用无参构造（默认 OUT_OF_SERVICE、channel=-1、空 NRI 列表）。
fn patch_default_service_state_reply(jenv: &mut Env, reply: &JObject) {
    let Some(ss) = jenv
        .find_class(jni_str!("android/telephony/ServiceState"))
        .ok()
        .and_then(|cls| jenv.new_object(&cls, jni_sig!("()V"), &[]).ok())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    write_typed_object_reply(jenv, reply, &ss);
}

/// 非默认订阅的 SignalStrength：无参构造即全无效（level=0、dBm=MAX）。
fn patch_default_signal_strength_reply(jenv: &mut Env, reply: &JObject) {
    let Some(strength) = jenv
        .find_class(jni_str!("android/telephony/SignalStrength"))
        .ok()
        .and_then(|cls| jenv.new_object(&cls, jni_sig!("()V"), &[]).ok())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    write_typed_object_reply(jenv, reply, &strength);
}

/// 空 typed list 回包（getOpportunisticSubscriptions 等）。
fn patch_empty_list_reply(jenv: &mut Env, reply: &JObject) {
    let Some(list) = new_array_list(jenv) else {
        reset_reply_cursor(jenv, reply);
        return;
    };
    write_typed_list_reply(jenv, reply, &list);
}

fn patch_all_cell_info_reply(jenv: &mut Env, reply: &JObject, cfg: &BinderConfig) {
    let Some(info) = sim_build_cell_info(jenv, cfg) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Some(list) = new_array_list(jenv) else {
        reset_reply_cursor(jenv, reply);
        return;
    };
    array_list_add(jenv, &list, &info);
    write_typed_list_reply(jenv, reply, &list);
}

fn patch_cell_location_reply(jenv: &mut Env, reply: &JObject, cfg: &BinderConfig) {
    let Some(cell) = sim_new_cell_identity(jenv, cfg) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    write_typed_object_reply(jenv, reply, &cell);
}

fn patch_sub_info_list_reply(jenv: &mut Env, reply: &JObject, cfg: &BinderConfig) {
    let Some(info) = sim_new_subscription_info(jenv, cfg) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Some(list) = new_array_list(jenv) else {
        reset_reply_cursor(jenv, reply);
        return;
    };
    array_list_add(jenv, &list, &info);
    write_typed_list_reply(jenv, reply, &list);
}

fn patch_sub_info_single_reply(jenv: &mut Env, reply: &JObject, cfg: &BinderConfig) {
    let Some(info) = sim_new_subscription_info(jenv, cfg) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    write_typed_object_reply(jenv, reply, &info);
}

fn replace_int_reply(jenv: &mut Env, reply: &JObject, value: i32, overwrite_exception: bool) {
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
    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeInt"),
        jni_sig!("(I)V"),
        &[JValue::Int(value)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

fn replace_int_array_single_reply(jenv: &mut Env, reply: &JObject, value: i32) {
    reset_reply_cursor(jenv, reply);
    let Ok(int_cls) = jenv.find_class(jni_str!("java/lang/Integer")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(int_type) = jenv
        .get_static_field(&int_cls, jni_str!("TYPE"), jni_sig!("Ljava/lang/Class;"))
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(array_cls) = jenv.find_class(jni_str!("java/lang/reflect/Array")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(arr_obj) = jenv
        .call_static_method(
            &array_cls,
            jni_str!("newInstance"),
            jni_sig!("(Ljava/lang/Class;I)Ljava/lang/Object;"),
            &[JValue::Object(&int_type), JValue::Int(1)],
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let _ = jenv.call_static_method(
        &array_cls,
        jni_str!("setInt"),
        jni_sig!("(Ljava/lang/Object;II)V"),
        &[JValue::Object(&arr_obj), JValue::Int(0), JValue::Int(value)],
    );
    jenv.exception_clear();

    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeIntArray"),
        jni_sig!("([I)V"),
        &[JValue::Object(&arr_obj)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
}

/// 回包写成 Java null 字符串（writeString(null)），用于「无此数据」的字符串返回值。
fn replace_null_string_reply(jenv: &mut Env, reply: &JObject) {
    reset_reply_cursor(jenv, reply);
    clear_and_write_no_exception(jenv, reply);
    let null_obj = JObject::null();
    let _ = jenv.call_method(
        reply,
        jni_str!("writeString"),
        jni_sig!("(Ljava/lang/String;)V"),
        &[JValue::Object(&null_obj)],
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

/// 把 `Display.Mode[]` 里每个元素（`Display$Mode` 的私有 final 字段）改成模板值：
/// 统一成「模板分辨率 @ 主刷新率」，可选刷新档位统一为 [60]，HDR 类型统一为 1/2/3/4。
fn patch_display_mode_array(
    jenv: &mut Env,
    info: &JObject,
    field: &JNIStr,
    width: i32,
    height: i32,
    refresh: f32,
    alt_rates: &JObject,
    hdr_types: &JObject,
) {
    let Ok(modes) = jenv
        .get_field(info, field, jni_sig!("[Landroid/view/Display$Mode;"))
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        return;
    };
    if modes.is_null() {
        return;
    }
    let Ok(array_cls) = jenv.find_class(jni_str!("java/lang/reflect/Array")) else {
        jenv.exception_clear();
        return;
    };
    let Ok(len) = jenv
        .call_static_method(
            &array_cls,
            jni_str!("getLength"),
            jni_sig!("(Ljava/lang/Object;)I"),
            &[JValue::Object(&modes)],
        )
        .and_then(|v| v.i())
    else {
        jenv.exception_clear();
        return;
    };
    for idx in 0..len {
        let Ok(mode) = jenv
            .call_static_method(
                &array_cls,
                jni_str!("get"),
                jni_sig!("(Ljava/lang/Object;I)Ljava/lang/Object;"),
                &[JValue::Object(&modes), JValue::Int(idx)],
            )
            .and_then(|v| v.l())
        else {
            jenv.exception_clear();
            continue;
        };
        if mode.is_null() {
            continue;
        }
        sim_set_int(jenv, &mode, jni_str!("mModeId"), 1);
        sim_set_int(jenv, &mode, jni_str!("mWidth"), width);
        sim_set_int(jenv, &mode, jni_str!("mHeight"), height);
        sim_set_float(jenv, &mode, jni_str!("mPeakRefreshRate"), refresh);
        sim_set_float(jenv, &mode, jni_str!("mVsyncRate"), refresh);
        let _ = jenv.set_field(
            &mode,
            jni_str!("mAlternativeRefreshRates"),
            jni_sig!("[F"),
            JValue::Object(alt_rates),
        );
        jenv.exception_clear();
        let _ = jenv.set_field(
            &mode,
            jni_str!("mSupportedHdrTypes"),
            jni_sig!("[I"),
            JValue::Object(hdr_types),
        );
        jenv.exception_clear();
    }
}

/// 造 `DisplayCutout`：安全区 inset 取 top，挖孔区域只给顶部矩形（其余三个 null，
/// 构造器内部把 null 当 ZERO_RECT 处理）。
fn build_display_cutout<'local>(
    jenv: &mut Env<'local>,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
) -> Option<JObject<'local>> {
    let insets_cls = jenv.find_class(jni_str!("android/graphics/Insets")).ok()?;
    let insets = jenv
        .call_static_method(
            &insets_cls,
            jni_str!("of"),
            jni_sig!("(IIII)Landroid/graphics/Insets;"),
            &[
                JValue::Int(0),
                JValue::Int(top),
                JValue::Int(0),
                JValue::Int(0),
            ],
        )
        .ok()?
        .l()
        .ok()?;
    let rect_cls = jenv.find_class(jni_str!("android/graphics/Rect")).ok()?;
    let top_rect = jenv
        .new_object(
            &rect_cls,
            jni_sig!("(IIII)V"),
            &[
                JValue::Int(left),
                JValue::Int(top),
                JValue::Int(right),
                JValue::Int(bottom),
            ],
        )
        .ok()?;
    let cutout_cls = jenv.find_class(jni_str!("android/view/DisplayCutout")).ok()?;
    let null_obj = JObject::null();
    jenv.new_object(
        &cutout_cls,
        jni_sig!(
            "(Landroid/graphics/Insets;Landroid/graphics/Rect;Landroid/graphics/Rect;Landroid/graphics/Rect;Landroid/graphics/Rect;)V"
        ),
        &[
            JValue::Object(&insets),
            JValue::Object(&null_obj),
            JValue::Object(&top_rect),
            JValue::Object(&null_obj),
            JValue::Object(&null_obj),
        ],
    )
    .ok()
}

/// 改写 `IDisplayManager.getDisplayInfo` 回包里的 `DisplayInfo`：
/// 分辨率 / 密度 / 像素密度 / 刷新率 / 挖孔 / 模式列表全部换成模板值，再重新序列化回 Parcel。
fn patch_display_info_reply(jenv: &mut Env, reply: &JObject, display: &DisplaySpoof) {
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
    let Ok(info_cls) = jenv.find_class(jni_str!("android/view/DisplayInfo")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(creator_obj) = jenv
        .get_static_field(
            &info_cls,
            jni_str!("CREATOR"),
            jni_sig!("Landroid/os/Parcelable$Creator;"),
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(info) = jenv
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

    // 旋转 90/270 时逻辑尺寸与物理尺寸互换（native_w/native_h 是竖屏原生方向）。
    let rotation = jenv
        .get_field(&info, jni_str!("rotation"), jni_sig!("I"))
        .and_then(|v| v.i())
        .unwrap_or(0);
    jenv.exception_clear();
    let native_w = display.width as i32;
    let native_h = display.height as i32;
    let (logical_w, logical_h) = if rotation == 1 || rotation == 3 {
        (native_h, native_w)
    } else {
        (native_w, native_h)
    };
    for (name, value) in [
        (jni_str!("appWidth"), logical_w),
        (jni_str!("appHeight"), logical_h),
        (jni_str!("smallestNominalAppWidth"), logical_w),
        (jni_str!("smallestNominalAppHeight"), logical_h),
        (jni_str!("largestNominalAppWidth"), logical_w),
        (jni_str!("largestNominalAppHeight"), logical_h),
        (jni_str!("logicalWidth"), logical_w),
        (jni_str!("logicalHeight"), logical_h),
    ] {
        sim_set_int(jenv, &info, name, value);
    }
    if let Some(dpi) = display.density_dpi {
        sim_set_int(jenv, &info, jni_str!("logicalDensityDpi"), dpi as i32);
    }
    if let Some(ppi) = display.ppi {
        sim_set_float(jenv, &info, jni_str!("physicalXDpi"), ppi);
        sim_set_float(jenv, &info, jni_str!("physicalYDpi"), ppi);
    }

    if let Some(refresh) = display.refresh_rate {
        // 只模拟单档主模式：modeId/defaultModeId 指向被改成 mModeId=1 的那个 Mode。
        sim_set_int(jenv, &info, jni_str!("modeId"), 1);
        sim_set_int(jenv, &info, jni_str!("defaultModeId"), 1);
        sim_set_int(jenv, &info, jni_str!("userPreferredModeId"), -1);
        sim_set_float(jenv, &info, jni_str!("renderFrameRate"), refresh);
        sim_set_float(jenv, &info, jni_str!("refreshRateOverride"), 0.0);
        let rates: Vec<f32> = if (refresh - 60.0).abs() < 1.0 {
            vec![60.0]
        } else if refresh > 60.0 {
            vec![60.0, refresh]
        } else {
            vec![refresh]
        };
        if let Some(arr) = sim_new_float_array(jenv, &rates) {
            let _ = jenv.set_field(
                &info,
                jni_str!("supportedRefreshRates"),
                jni_sig!("[F"),
                JValue::Object(&arr),
            );
            jenv.exception_clear();
        }
        if let (Some(alt), Some(hdr)) = (
            sim_new_float_array(jenv, &[60.0]),
            sim_new_int_array(jenv, &[1, 2, 3, 4]),
        ) {
            patch_display_mode_array(
                jenv,
                &info,
                jni_str!("supportedModes"),
                native_w,
                native_h,
                refresh,
                &alt,
                &hdr,
            );
            patch_display_mode_array(
                jenv,
                &info,
                jni_str!("appsSupportedModes"),
                native_w,
                native_h,
                refresh,
                &alt,
                &hdr,
            );
        }
    }

    if let Some((left, top, right, bottom)) = display.cutout {
        match build_display_cutout(jenv, left, top, right, bottom) {
            Some(cutout) => {
                let _ = jenv.set_field(
                    &info,
                    jni_str!("displayCutout"),
                    jni_sig!("Landroid/view/DisplayCutout;"),
                    JValue::Object(&cutout),
                );
                jenv.exception_clear();
            }
            None => jenv.exception_clear(),
        }
    }

    clear_and_write_no_exception(jenv, reply);
    let _ = jenv.call_method(
        reply,
        jni_str!("writeInt"),
        jni_sig!("(I)V"),
        &[JValue::Int(1)],
    );
    let _ = jenv.call_method(
        &info,
        jni_str!("writeToParcel"),
        jni_sig!("(Landroid/os/Parcel;I)V"),
        &[JValue::Object(reply), JValue::Int(0)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
    debug!(
        "BinderProxy patched DisplayInfo reply -> {}x{} dpi={:?} ppi={:?} refresh={:?} cutout={:?}",
        display.width, display.height, display.density_dpi, display.ppi, display.refresh_rate, display.cutout
    );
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
    let null_obj = JObject::null();
    let mut changed = false;

    // 蜂窝模式下 WiFi 必须呈现为未连接；仅保留设备硬件 MAC 保持身份一致。
    let mac = cfg.wifi_mac.as_deref().unwrap_or("02:00:00:00:00:00");
    if let Ok(mac_str) = jenv.new_string(mac)
        && jenv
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

    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mBSSID"),
        jni_sig!("Ljava/lang/String;"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mSSID"),
        jni_sig!("Ljava/lang/String;"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mWifiSsid"),
        jni_sig!("Landroid/net/wifi/WifiSsid;"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mIpAddress"),
        jni_sig!("Ljava/net/InetAddress;"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();

    if let Ok(st_cls) = jenv.find_class(jni_str!("android/net/wifi/SupplicantState")) {
        if let Ok(disc) = jenv
            .get_static_field(
                &st_cls,
                jni_str!("DISCONNECTED"),
                jni_sig!("Landroid/net/wifi/SupplicantState;"),
            )
            .and_then(|v| v.l())
            && !disc.is_null()
            && jenv
                .set_field(
                    wi_obj,
                    jni_str!("mSupplicantState"),
                    jni_sig!("Landroid/net/wifi/SupplicantState;"),
                    JValue::Object(&disc),
                )
                .is_ok()
        {
            changed = true;
        }
        jenv.exception_clear();
    } else {
        jenv.exception_clear();
    }

    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mNetworkId"),
        jni_sig!("I"),
        JValue::Int(-1),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(wi_obj, jni_str!("mRssi"), jni_sig!("I"), JValue::Int(-127));
    jenv.exception_clear();
    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mLinkSpeed"),
        jni_sig!("I"),
        JValue::Int(0),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mFrequency"),
        jni_sig!("I"),
        JValue::Int(0),
    );
    jenv.exception_clear();

    // Android 15 WifiInfo.toString() 还会拼接 mNetworkKey、链路速率、WiFi 标准、
    // 安全类型、MLO/供应商信息等字段；未连接时这些都必须为空/零，避免从字符串里漏出真实路由器信息。
    macro_rules! clear_str {
        ($name:literal) => {{
            let _ = jenv.set_field(
                wi_obj,
                jni_str!($name),
                jni_sig!("Ljava/lang/String;"),
                JValue::Object(&null_obj),
            );
            jenv.exception_clear();
        }};
    }
    clear_str!("mNetworkKey");
    clear_str!("mFqdn");
    clear_str!("mProviderFriendlyName");
    clear_str!("mRequestingPackageName");
    clear_str!("mPasspointUniqueId");

    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mAffiliatedMloLinks"),
        jni_sig!("Ljava/util/List;"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mAffiliatedMloLinksMap"),
        jni_sig!("Landroid/util/SparseArray;"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mInformationElements"),
        jni_sig!("Ljava/util/List;"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mVendorData"),
        jni_sig!("Ljava/util/List;"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();
    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mApMldMacAddress"),
        jni_sig!("Landroid/net/MacAddress;"),
        JValue::Object(&null_obj),
    );
    jenv.exception_clear();

    macro_rules! clear_int {
        ($name:literal, $val:expr) => {{
            let _ = jenv.set_field(wi_obj, jni_str!($name), jni_sig!("I"), JValue::Int($val));
            jenv.exception_clear();
        }};
    }
    clear_int!("mTxLinkSpeed", 0);
    clear_int!("mRxLinkSpeed", 0);
    clear_int!("mMaxSupportedTxLinkSpeed", 0);
    clear_int!("mMaxSupportedRxLinkSpeed", 0);
    clear_int!("mWifiStandard", 0);
    clear_int!("mSecurityType", 0);
    clear_int!("mApMloLinkId", 0);
    clear_int!("score", 0);
    clear_int!("mSubscriptionId", -1);
    clear_int!("mIsPrimary", -1);

    let _ = jenv.set_field(
        wi_obj,
        jni_str!("mLastRssiUpdateMillis"),
        jni_sig!("J"),
        JValue::Long(0),
    );
    jenv.exception_clear();

    macro_rules! clear_bool {
        ($name:literal) => {{
            let _ = jenv.set_field(
                wi_obj,
                jni_str!($name),
                jni_sig!("Z"),
                JValue::Bool(false),
            );
            jenv.exception_clear();
        }};
    }
    clear_bool!("mMeteredHint");
    clear_bool!("mIsUsable");
    clear_bool!("mTrusted");
    clear_bool!("mCarrierMerged");
    clear_bool!("mRestricted");
    clear_bool!("mEphemeral");
    clear_bool!("mOemPaid");
    clear_bool!("mOemPrivate");
    clear_bool!("mOsuAp");
    clear_bool!("mIsHiddenSsid");
    clear_bool!("mApTidToLinkMappingNegotiationSupported");

    changed = true;
    changed
}

fn make_inet_address<'local>(jenv: &mut Env<'local>, ip: &str) -> Option<JObject<'local>> {
    let ip_str = jenv.new_string(ip).ok()?;
    let inet_cls = jenv.find_class(jni_str!("java/net/InetAddress")).ok()?;
    match jenv.call_static_method(
        &inet_cls,
        jni_str!("getByName"),
        jni_sig!("(Ljava/lang/String;)Ljava/net/InetAddress;"),
        &[JValue::Object(&ip_str)],
    ) {
        Ok(v) => match v.l() {
            Ok(obj) if !obj.is_null() => Some(obj),
            _ => {
                jenv.exception_clear();
                None
            }
        },
        Err(_) => {
            jenv.exception_clear();
            None
        }
    }
}

fn new_link_address<'local>(
    jenv: &mut Env<'local>,
    inet: &JObject<'local>,
    prefix: i32,
) -> Option<JObject<'local>> {
    let cls = jenv.find_class(jni_str!("android/net/LinkAddress")).ok()?;
    match jenv.new_object(
        &cls,
        jni_sig!("(Ljava/net/InetAddress;I)V"),
        &[JValue::Object(inet), JValue::Int(prefix)],
    ) {
        Ok(obj) => Some(obj),
        Err(_) => {
            jenv.exception_clear();
            None
        }
    }
}

fn new_route_info<'local>(
    jenv: &mut Env<'local>,
    la: &JObject<'local>,
    iface: &str,
) -> Option<JObject<'local>> {
    let cls = jenv.find_class(jni_str!("android/net/RouteInfo")).ok()?;
    let iface_str = jenv.new_string(iface).ok()?;
    let null_obj = JObject::null();
    match jenv.new_object(
        &cls,
        jni_sig!("(Landroid/net/LinkAddress;Ljava/net/InetAddress;Ljava/lang/String;)V"),
        &[
            JValue::Object(la),
            JValue::Object(&null_obj),
            JValue::Object(&iface_str),
        ],
    ) {
        Ok(obj) => Some(obj),
        Err(_) => {
            jenv.exception_clear();
            None
        }
    }
}

pub(super) fn new_array_list<'local>(jenv: &mut Env<'local>) -> Option<JObject<'local>> {
    let cls = jenv.find_class(jni_str!("java/util/ArrayList")).ok()?;
    match jenv.new_object(&cls, jni_sig!("()V"), &[]) {
        Ok(obj) => Some(obj),
        Err(_) => {
            jenv.exception_clear();
            None
        }
    }
}

pub(super) fn array_list_add(jenv: &mut Env, list: &JObject, obj: &JObject) {
    let _ = jenv.call_method(
        list,
        jni_str!("add"),
        jni_sig!("(Ljava/lang/Object;)Z"),
        &[JValue::Object(obj)],
    );
    jenv.exception_clear();
}

fn subnet_v4(ip: &str) -> Option<String> {
    let octets: Vec<u8> = ip
        .split('.')
        .map(|part| part.parse::<u8>().ok())
        .collect::<Option<Vec<_>>>()?;
    if octets.len() != 4 {
        return None;
    }
    Some(format!("{}.{}.{}.0", octets[0], octets[1], octets[2]))
}

fn scrub_link_properties(jenv: &mut Env, lp_obj: &JObject, cfg: &BinderConfig) -> bool {
    if lp_obj.is_null() {
        return false;
    }
    if jenv
        .call_method(lp_obj, jni_str!("clear"), jni_sig!("()V"), &[])
        .is_err()
    {
        jenv.exception_clear();
        return false;
    }
    let iface = "rmnet_data0";
    if let Ok(iface_str) = jenv.new_string(iface) {
        if jenv
            .call_method(
                lp_obj,
                jni_str!("setInterfaceName"),
                jni_sig!("(Ljava/lang/String;)V"),
                &[JValue::Object(&iface_str)],
            )
            .is_err()
        {
            jenv.exception_clear();
            return false;
        }
    } else {
        jenv.exception_clear();
        return false;
    }

    let ip = cfg.ip_address.as_deref().unwrap_or("10.0.0.2");
    if let Some(inet) = make_inet_address(jenv, ip)
        && let Some(la) = new_link_address(jenv, &inet, 24)
        && let Some(list) = new_array_list(jenv)
    {
        array_list_add(jenv, &list, &la);
        let _ = jenv.call_method(
            lp_obj,
            jni_str!("setLinkAddresses"),
            jni_sig!("(Ljava/util/Collection;)V"),
            &[JValue::Object(&list)],
        );
        jenv.exception_clear();

        if let Some(zero) = make_inet_address(jenv, "0.0.0.0")
            && let Some(zero_la) = new_link_address(jenv, &zero, 0)
            && let Some(route) = new_route_info(jenv, &zero_la, iface)
        {
            let _ = jenv.call_method(
                lp_obj,
                jni_str!("addRoute"),
                jni_sig!("(Landroid/net/RouteInfo;)Z"),
                &[JValue::Object(&route)],
            );
            jenv.exception_clear();
        }
        let subnet = subnet_v4(ip).unwrap_or_else(|| "10.0.0.0".to_string());
        if let Some(sub_inet) = make_inet_address(jenv, &subnet)
            && let Some(sub_la) = new_link_address(jenv, &sub_inet, 24)
            && let Some(route) = new_route_info(jenv, &sub_la, iface)
        {
            let _ = jenv.call_method(
                lp_obj,
                jni_str!("addRoute"),
                jni_sig!("(Landroid/net/RouteInfo;)Z"),
                &[JValue::Object(&route)],
            );
            jenv.exception_clear();
        }
    }

    let (dns1, dns2) = cfg.carrier.dns();
    if let Some(dns_list) = new_array_list(jenv) {
        for dns in [dns1, dns2] {
            if let Some(addr) = make_inet_address(jenv, dns) {
                array_list_add(jenv, &dns_list, &addr);
            }
        }
        let _ = jenv.call_method(
            lp_obj,
            jni_str!("setDnsServers"),
            jni_sig!("(Ljava/util/Collection;)V"),
            &[JValue::Object(&dns_list)],
        );
        jenv.exception_clear();
    }

    let _ = jenv.call_method(
        lp_obj,
        jni_str!("setMtu"),
        jni_sig!("(I)V"),
        &[JValue::Int(1500)],
    );
    jenv.exception_clear();
    let _ = jenv.call_method(
        lp_obj,
        jni_str!("setWakeOnLanSupported"),
        jni_sig!("(Z)V"),
        &[JValue::Bool(false)],
    );
    jenv.exception_clear();
    true
}

fn patch_link_properties_reply(jenv: &mut Env, reply: &JObject, cfg: &BinderConfig) {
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
    let Ok(lp_cls) = jenv.find_class(jni_str!("android/net/LinkProperties")) else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(creator_obj) = jenv
        .get_static_field(
            &lp_cls,
            jni_str!("CREATOR"),
            jni_sig!("Landroid/os/Parcelable$Creator;"),
        )
        .and_then(|v| v.l())
    else {
        jenv.exception_clear();
        reset_reply_cursor(jenv, reply);
        return;
    };
    let Ok(lp_obj) = jenv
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
    if !scrub_link_properties(jenv, &lp_obj, cfg) {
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
        &lp_obj,
        jni_str!("writeToParcel"),
        jni_sig!("(Landroid/os/Parcel;I)V"),
        &[JValue::Object(reply), JValue::Int(0)],
    );
    jenv.exception_clear();
    reset_reply_cursor(jenv, reply);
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

macro_rules! audio_get_obj {
    ($jenv:expr, $obj:expr, $name:literal, $sig:literal) => {{
        match $jenv.call_method($obj, jni_str!($name), jni_sig!($sig), &[]) {
            Ok(v) => match v.l() {
                Ok(o) if !o.is_null() => Some(o),
                _ => {
                    $jenv.exception_clear();
                    None
                }
            },
            Err(_) => {
                $jenv.exception_clear();
                None
            }
        }
    }};
}

macro_rules! audio_get_int {
    ($jenv:expr, $obj:expr, $name:literal, $sig:literal) => {{
        match $jenv.call_method($obj, jni_str!($name), jni_sig!($sig), &[]) {
            Ok(v) => v.i().ok(),
            Err(_) => {
                $jenv.exception_clear();
                None
            }
        }
    }};
}

/// 按配置改写 AudioManager.listAudioDevicePorts 填充的端口列表：
/// - headset=unplugged：移除系统的有线耳机/耳麦端口；
/// - headset=plugged：如果没有有线耳机端口，就补一个 TYPE_WIRED_HEADSET 的假端口。
fn patch_audio_ports(jenv: &mut Env, list: &JObject, mode: super::power::HeadsetMode) {
    let plugged = matches!(mode, super::power::HeadsetMode::Plugged);
    let size = match jenv
        .call_method(list, jni_str!("size"), jni_sig!("()I"), &[])
        .and_then(|v| v.i())
    {
        Ok(v) => v,
        Err(_) => {
            jenv.exception_clear();
            return;
        }
    };
    let mut items: Vec<(i32, i32)> = Vec::new();
    for i in 0..size {
        let port = match jenv
            .call_method(
                list,
                jni_str!("get"),
                jni_sig!("(I)Ljava/lang/Object;"),
                &[JValue::Int(i)],
            )
            .and_then(|v| v.l())
        {
            Ok(o) if !o.is_null() => o,
            _ => {
                jenv.exception_clear();
                continue;
            }
        };
        let role = audio_get_int!(jenv, &port, "role", "()I").unwrap_or(-1);
        let ty = audio_get_int!(jenv, &port, "type", "()I").unwrap_or(-1);
        items.push((role, ty));
    }
    let is_wired = |ty: i32| ty == 4 || ty == 8; // OUT_WIRED_HEADSET / OUT_WIRED_HEADPHONES
    if plugged {
        if items.iter().any(|(role, ty)| *role == 2 && is_wired(*ty)) {
            return;
        }
        let Some(tpl_idx) = items.iter().position(|(role, _)| *role == 2) else {
            return;
        };
        let tpl = match jenv
            .call_method(
                list,
                jni_str!("get"),
                jni_sig!("(I)Ljava/lang/Object;"),
                &[JValue::Int(tpl_idx as i32)],
            )
            .and_then(|v| v.l())
        {
            Ok(o) if !o.is_null() => o,
            _ => {
                jenv.exception_clear();
                return;
            }
        };
        let Some(handle) = audio_get_obj!(jenv, &tpl, "handle", "()Landroid/media/AudioHandle;") else {
            return;
        };
        let Ok(wired_name) = jenv.new_string("Wired Headset") else {
            jenv.exception_clear();
            return;
        };
        let Some(sampling) = audio_get_obj!(jenv, &tpl, "samplingRates", "()[I") else {
            return;
        };
        let Some(chan_masks) = audio_get_obj!(jenv, &tpl, "channelMasks", "()[I") else {
            return;
        };
        let Some(chan_idx) = audio_get_obj!(jenv, &tpl, "channelIndexMasks", "()[I") else {
            return;
        };
        let Some(formats) = audio_get_obj!(jenv, &tpl, "formats", "()[I") else {
            return;
        };
        let Some(gains) = audio_get_obj!(jenv, &tpl, "gains", "()[Landroid/media/AudioGain;") else {
            return;
        };
        let Ok(addr) = jenv.new_string("") else {
            jenv.exception_clear();
            return;
        };
        let Ok(cls) = jenv.find_class(jni_str!("android/media/AudioDevicePort")) else {
            jenv.exception_clear();
            return;
        };
        let null_obj = JObject::null();
        let args = [
            JValue::Object(&handle),
            JValue::Object(&wired_name),
            JValue::Object(&sampling),
            JValue::Object(&chan_masks),
            JValue::Object(&chan_idx),
            JValue::Object(&formats),
            JValue::Object(&gains),
            JValue::Int(4), // AUDIO_DEVICE_OUT_WIRED_HEADSET
            JValue::Object(&addr),
            JValue::Object(&null_obj),
            JValue::Object(&null_obj),
        ];
        match jenv.new_object(
            &cls,
            jni_sig!(
                "(Landroid/media/AudioHandle;Ljava/lang/String;[I[I[I[I[Landroid/media/AudioGain;ILjava/lang/String;[I[I)V"
            ),
            &args,
        ) {
            Ok(fake) => {
                let _ = jenv.call_method(
                    list,
                    jni_str!("add"),
                    jni_sig!("(Ljava/lang/Object;)Z"),
                    &[JValue::Object(&fake)],
                );
                jenv.exception_clear();
            }
            Err(_) => {
                jenv.exception_clear();
            }
        }
    } else {
        for i in (0..size).rev() {
            if let Some((_, ty)) = items.get(i as usize) {
                if is_wired(*ty) {
                    let _ = jenv.call_method(
                        list,
                        jni_str!("remove"),
                        jni_sig!("(I)Ljava/lang/Object;"),
                        &[JValue::Int(i)],
                    );
                    jenv.exception_clear();
                }
            }
        }
    }
}

type ListAudioPortsFn = unsafe extern "C" fn(*mut c_void, jobject, jobject, jobject) -> jint;

unsafe extern "C" fn hooked_list_audio_device_ports(
    raw_env: *mut *const jni::sys::JNINativeInterface_,
    thiz: jobject,
    ports: jobject,
    generation: jobject,
) -> jint {
    let ptr = ORIG_LIST_AUDIO_PORTS.load(Ordering::Acquire);
    if ptr.is_null() {
        return -1;
    }
    let orig: ListAudioPortsFn = unsafe { core::mem::transmute(ptr) };
    let ret = unsafe { orig(raw_env as *mut c_void, thiz, ports, generation) };
    if ret == 0 {
        if let Some(cfg) = BINDER_CFG.get() {
            if let Some(mode) = cfg.power.headset {
                let mut unowned = unsafe { EnvUnowned::from_raw(raw_env) };
                let _ = unowned
                    .with_env(|jenv| -> Result<(), jni::errors::Error> {
                        let list = ManuallyDrop::new(unsafe { JObject::from_raw(jenv, ports) });
                        patch_audio_ports(jenv, &list, mode);
                        Ok(())
                    })
                    .resolve::<ThrowRuntimeExAndDefault>();
            }
        }
    }
    ret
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
        || hook_cfg.display.is_some()
        || (hook_cfg.latitude.is_some() && hook_cfg.longitude.is_some())
        || hook_cfg.wifi_mac.is_some()
        || hook_cfg.ip_address.is_some()
        || hook_cfg.oaid.is_some()
        || hook_cfg.force_cellular
        || hook_cfg.power.any();
    if !needs {
        return false;
    }

    let cfg = BinderConfig {
        // 工作室场景：无 SIM、以网卡联网，所有已配置改参的 App 都按 4G/5G 蜂窝数据呈现。
        force_cellular: hook_cfg.force_cellular,
        mobile_network: hook_cfg.mobile_network,
        carrier: hook_cfg.carrier,
        android_id: hook_cfg.android_id.clone(),
        serial: hook_cfg.serial.clone(),
        imei: hook_cfg.imei.clone(),
        bluetooth_mac: hook_cfg.bluetooth_mac.clone(),
        ram_gb: hook_cfg.ram_gb,
        display: hook_cfg.display,
        location: match (hook_cfg.latitude, hook_cfg.longitude) {
            (Some(lat), Some(lon)) => Some((lat, lon)),
            _ => None,
        },
        wifi_mac: hook_cfg.wifi_mac.clone(),
        ip_address: hook_cfg.ip_address.clone(),
        oaid: hook_cfg.oaid.clone(),
        power: hook_cfg.power.clone(),
        rom_hide: hook_cfg.rom_hide,
        minimal: !(hook_cfg.android_id.is_some()
            || hook_cfg.serial.is_some()
            || hook_cfg.imei.is_some()
            || hook_cfg.bluetooth_mac.is_some()
            || hook_cfg.ram_gb.is_some()
            || hook_cfg.display.is_some()
            || (hook_cfg.latitude.is_some() && hook_cfg.longitude.is_some())
            || hook_cfg.wifi_mac.is_some()
            || hook_cfg.ip_address.is_some()
            || hook_cfg.oaid.is_some()
            || hook_cfg.force_cellular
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

    if hook_cfg.power.headset.is_some() {
        let mut audio_methods = [JNINativeMethod {
            name: c"listAudioPorts".as_ptr() as *mut c_char,
            signature: c"(Ljava/util/ArrayList;[I)I".as_ptr() as *mut c_char,
            fnPtr: hooked_list_audio_device_ports as *mut c_void,
        }];
        let audio_env = unsafe { EnvUnowned::from_raw(env.as_raw()) };
        unsafe {
            api.hook_jni_native_methods(audio_env, jni_str!("android/media/AudioSystem"), &mut audio_methods);
        }
        if !audio_methods[0].fnPtr.is_null()
            && audio_methods[0].fnPtr != (hooked_list_audio_device_ports as *mut c_void)
        {
            ORIG_LIST_AUDIO_PORTS.store(audio_methods[0].fnPtr, Ordering::Release);
            info!("Installed AudioSystem.listAudioPorts hook");
        }
    }

    info!(
        "Installed Zygisk BinderProxy hook: aid={} serial={} imei={} bt={} wifi={} cellular={} net={}/{} ram={:?} display={} loc={} power={}",
        cfg.android_id.as_deref().unwrap_or("-"),
        cfg.serial.as_deref().unwrap_or("-"),
        cfg.imei.as_deref().unwrap_or("-"),
        cfg.bluetooth_mac.as_deref().unwrap_or("-"),
        cfg.wifi_mac.as_deref().unwrap_or("-"),
        cfg.force_cellular,
        cfg.mobile_network.short_name(),
        cfg.carrier.key(),
        cfg.ram_gb,
        cfg.display.is_some(),
        cfg.location.is_some(),
        cfg.power.any()
    );
    true
}