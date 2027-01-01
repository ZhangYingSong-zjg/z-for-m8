// SPDX-License-Identifier: GPL-3.0-or-later
// 自研 Zygisk 改参 hook 总入口（不使用 LSPosed / Xposed）

mod binder;
mod cpu_profile;
mod display;
mod phonestate;
mod msa_oaid;
mod native;
mod power;
mod timezone;

use std::net::Ipv4Addr;

use jni::EnvUnowned;
use log::{info, warn};
use zygisk_api::api::{V4, ZygiskApi};

use crate::config::MergedAppConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum MobileNetwork {
    FourG,
    FiveG,
    /// 不伪装网络：沿用设备真实网络（WiFi / 蜂窝均可）。
    /// 默认值。只有显式配了 4g/5g 才强制蜂窝，避免身份改参把 App 的网络判断搞坏。
    #[default]
    Keep,
}

impl MobileNetwork {
    fn from_config(value: Option<&str>) -> Self {
        match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("4g") | Some("lte") => Self::FourG,
            Some("5g") | Some("nr") => Self::FiveG,
            _ => Self::Keep,
        }
    }

    pub(super) fn is_5g(self) -> bool {
        matches!(self, Self::FiveG)
    }

    /// TelephonyManager.NETWORK_TYPE_NR / NETWORK_TYPE_LTE
    pub(super) fn telephony_type_code(self) -> i32 {
        if self.is_5g() { 20 } else { 13 }
    }

    pub(super) fn type_name(self) -> &'static str {
        if self.is_5g() { "NR" } else { "LTE" }
    }

    pub(super) fn short_name(self) -> &'static str {
        match self {
            Self::FiveG => "5G",
            Self::FourG => "4G",
            Self::Keep => "keep",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Carrier {
    #[default]
    Cmcc,
    Cucc,
    Ctcc,
    Cbn,
}

impl Carrier {
    fn from_config(value: Option<&str>) -> Self {
        match value.map(str::trim).map(str::to_ascii_lowercase) {
            Some(v) if v == "cucc" || v == "unicom" => Self::Cucc,
            Some(v) if v == "ctcc" || v == "telecom" => Self::Ctcc,
            Some(v) if v == "cbn" || v == "broadnet" => Self::Cbn,
            _ => Self::Cmcc,
        }
    }

    pub(super) fn key(self) -> &'static str {
        match self {
            Self::Cmcc => "cmcc",
            Self::Cucc => "cucc",
            Self::Ctcc => "ctcc",
            Self::Cbn => "cbn",
        }
    }

    pub(super) fn name_cn(self) -> &'static str {
        match self {
            Self::Cmcc => "中国移动",
            Self::Cucc => "中国联通",
            Self::Ctcc => "中国电信",
            Self::Cbn => "中国广电",
        }
    }

    pub(super) fn numeric(self) -> &'static str {
        match self {
            Self::Cmcc => "46000",
            Self::Cucc => "46001",
            Self::Ctcc => "46011",
            Self::Cbn => "46015",
        }
    }

    pub(super) fn mcc(self) -> &'static str {
        "460"
    }

    pub(super) fn mnc(self) -> &'static str {
        match self {
            Self::Cmcc => "00",
            Self::Cucc => "01",
            Self::Ctcc => "11",
            Self::Cbn => "15",
        }
    }

    /// AOSP `carrier_list.textpb` 里的 canonical carrier id（`getSimCarrierId` 用）。
    /// 移动 1435 / 联通 1436 / 电信 2237；广电 46015 在 AOSP 表里没有条目，真机解析不出来
    /// （`getSimCarrierId` 返回 UNKNOWN_CARRIER_ID=-1、名称为 null），保持一致。
    pub(super) fn carrier_id(self) -> i32 {
        match self {
            Self::Cmcc => 1435,
            Self::Cucc => 1436,
            Self::Ctcc => 2237,
            Self::Cbn => -1,
        }
    }

    /// 运营商 ID 名称；查不到 ID（广电）时为 None（对应真机返回 null）。
    pub(super) fn carrier_id_name(self) -> Option<&'static str> {
        match self {
            Self::Cmcc => Some("China Mobile"),
            Self::Cucc => Some("China Unicom"),
            Self::Ctcc => Some("China Telecom"),
            Self::Cbn => None,
        }
    }

    /// 假 ICCID（`SubscriptionInfo.getIccId()`）。20 位、号段按运营商区分、末位通过 Luhn 校验。
    /// 号段：移动 898600 / 联通 898601 / 电信 898603 / 广电 898615。
    pub(super) fn iccid(self) -> &'static str {
        match self {
            Self::Cmcc => "89860010261231000008",
            Self::Cucc => "89860110261231000007",
            Self::Ctcc => "89860310261231000005",
            Self::Cbn => "89861510261231000001",
        }
    }

    pub(super) fn dns(self) -> (&'static str, &'static str) {
        match self {
            Self::Cmcc => ("211.136.17.107", "211.136.20.203"),
            Self::Cucc => ("202.106.0.20", "202.106.46.151"),
            Self::Ctcc => ("202.96.128.86", "202.96.134.33"),
            Self::Cbn => ("211.136.17.107", "114.114.114.114"),
        }
    }
}

/// 屏幕参数伪装（Binder DisplayInfo 回包 + 进程内 Resources/DisplayMetrics/Configuration 改写）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct DisplaySpoof {
    pub width: u32,
    pub height: u32,
    /// logicalDensityDpi（模板 dpi，120–640）
    pub density_dpi: Option<u32>,
    /// physicalXDpi / physicalYDpi（模板 screen_ppi）
    pub ppi: Option<f32>,
    /// 主刷新率（模板 refresh_rate，如 120.0）
    pub refresh_rate: Option<f32>,
    /// 挖孔安全区 (left, top, right, bottom)，屏幕物理像素坐标
    pub cutout: Option<(i32, i32, i32, i32)>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct HookConfig {
    pub force_cellular: bool,
    pub mobile_network: MobileNetwork,
    pub carrier: Carrier,
    pub serial: Option<String>,
    pub android_id: Option<String>,
    pub imei: Option<String>,
    pub bluetooth_mac: Option<String>,
    pub wifi_mac: Option<String>,
    pub ip_address: Option<String>,
    pub oaid: Option<String>,
    pub build_date_utc: Option<i64>,
    pub timezone: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub ram_gb: Option<u32>,
    /// 存储容量伪装（GB，按 /data 的 0.914227 比例折算成 statfs 总字节数）
    pub storage_gb: Option<u32>,
    /// CPU 资料档位（"sm8650"）
    pub cpu_profile: Option<String>,
    /// 屏幕参数伪装
    pub display: Option<DisplaySpoof>,
    pub gpu_vendor: Option<String>,
    pub gpu_renderer: Option<String>,
    pub gpu_gl_version: Option<String>,
    /// 模板 SoC 型号（用于 /sys/devices/soc0/machine 假文件）
    pub soc_model: Option<String>,
    /// 模板市场名（用于 /proc/device-tree/model 假文件）
    pub marketname: Option<String>,
    /// 内核版本伪装：uname().release + System.getProperty("os.version") + `uname -r` 子进程
    pub uname_release: Option<String>,
    /// 内核编译版本伪装：uname().version + `uname -v` 子进程
    pub uname_version: Option<String>,
    pub power: power::PowerSpoof,
    /// 按模板生成的假 build.prop 文件（虚拟路径 → 内容），只在当前 App 进程内重定向。
    pub fake_buildprops: Vec<(String, Vec<u8>)>,
    /// 已 patch 的属性区私有副本（`/dev/__properties__/<context>` → 区域字节），
    /// 同样只在当前 App 进程内做 VFS 重定向，保证直接读属性区文件的检测器看到假值。
    pub fake_prop_areas: Vec<(String, Vec<u8>)>,
    /// 当前 App 的最终属性表（key, value），用于伪造 getprop 子进程输出。
    pub prop_values: Vec<(String, String)>,
    /// 对所有第三方 App 生效的 ROM 痕迹隐藏（Binder 服务列表 + 框架路径隐藏）。
    pub rom_hide: bool,
}

fn clean(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty() && *v != "__DELETE__" && *v != "__EMPTY__")
        .map(str::to_string)
}

fn clean_mac(value: &Option<String>) -> Option<String> {
    let mac = clean(value)?.to_ascii_lowercase();
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2 || u8::from_str_radix(p, 16).is_err())
    {
        return None;
    }
    Some(mac)
}

fn clean_hex(value: &Option<String>, len: usize) -> Option<String> {
    let v = clean(value)?.to_ascii_lowercase();
    if v.len() == len && v.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(v)
    } else {
        None
    }
}

/// uname 字段校验：utsname 每个字段是 65 字节（含结尾 NUL），只接受可打印 ASCII。
/// 内核 release 不允许空白；version 允许空格（`#1 SMP PREEMPT ...`）。
fn clean_uname(value: &Option<String>, allow_space: bool) -> Option<String> {
    let v = clean(value)?;
    if v.len() > 64 || !v.is_ascii() {
        return None;
    }
    let ok = if allow_space {
        v.bytes().all(|b| (0x20..=0x7e).contains(&b))
    } else {
        v.bytes().all(|b| (0x21..=0x7e).contains(&b))
    };
    ok.then_some(v)
}

/// 用与属性层完全同一份合并属性表生成假 build.prop 内容，覆盖真机存在的三个分区
/// 以及产品/系统扩展分区的常见路径（真机没有也给出虚拟文件，避免被 ENOENT 识别）。
///
/// 不再手写简化字段列表：直接序列化 [`Config::build_merged_property_map_with_explicit`]
/// 的结果，分区族、指纹派生的 type/tags/flavor/description、custom_props 一次到位，
/// 避免 build.prop 和 COW/getprop 出现两套数据。
fn build_fake_buildprops(merged: &MergedAppConfig) -> Vec<(String, Vec<u8>)> {
    let (map, _) = crate::config::Config::build_merged_property_map_with_explicit(merged);
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut content = String::from("# generated by z-for-m8 from active template\n");
    for key in keys {
        if let Some(value) = map.get(key) {
            content.push_str(key);
            content.push('=');
            content.push_str(value);
            content.push('\n');
        }
    }
    let bytes = content.into_bytes();
    [
        "/system/build.prop",
        "/vendor/build.prop",
        "/odm/etc/build.prop",
        "/product/build.prop",
        "/product/etc/build.prop",
        "/system_ext/build.prop",
        "/system_ext/etc/build.prop",
    ]
    .iter()
    .map(|path| ((*path).to_string(), bytes.clone()))
    .collect()
}

/// 从合并配置组装屏幕伪装参数；宽高缺失或挖孔矩形越界时忽略挖孔。
fn build_display_spoof(merged: &MergedAppConfig) -> Option<DisplaySpoof> {
    let width = merged.screen_width?;
    let height = merged.screen_height?;
    let cutout = match (
        merged.cutout_left,
        merged.cutout_top,
        merged.cutout_right,
        merged.cutout_bottom,
    ) {
        (Some(l), Some(t), Some(r), Some(b))
            if l >= 0 && t >= 0 && r > l && b > t && r <= width as i32 && b <= height as i32 =>
        {
            Some((l, t, r, b))
        }
        _ => None,
    };
    Some(DisplaySpoof {
        width,
        height,
        density_dpi: merged.dpi,
        ppi: merged.screen_ppi.map(|v| v as f32),
        refresh_rate: merged.refresh_rate.map(|v| v as f32),
        cutout,
    })
}

impl HookConfig {
    pub(super) fn from_merged(merged: &MergedAppConfig) -> Self {
        let serial_raw = merged.effective_serial();
        let serial = clean_hex(&serial_raw, 8);
        let android_id = clean_hex(&merged.android_id, 16);
        let imei = clean(&merged.imei).filter(|s| {
            s.len() == 15 && s.chars().all(|c| c.is_ascii_digit())
        });
        let bluetooth_mac = clean_mac(&merged.bluetooth_mac);
        let wifi_mac = clean_mac(&merged.wifi_mac);
        // 兼容老配置：旧版 192.168/10.0.2 是 WiFi 内网特征，蜂窝模式下忽略并回退到蜂窝内网 IP。
        let ip_address = clean(&merged.ip_address)
            .filter(|s| s.parse::<Ipv4Addr>().is_ok())
            .filter(|s| !s.starts_with("192.168.") && !s.starts_with("10.0.2."));
        let timezone = clean(&merged.timezone).filter(|s| {
            s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'))
        });
        let latitude = merged
            .latitude
            .filter(|v| v.is_finite() && (-90.0..=90.0).contains(v));
        let longitude = merged
            .longitude
            .filter(|v| v.is_finite() && (-180.0..=180.0).contains(v));
        let location_ok = latitude.is_some() && longitude.is_some();
        let display = build_display_spoof(merged);
        let storage_gb = merged.storage_gb.filter(|v| (16..=4096).contains(v));
        let cpu_profile = clean(&merged.cpu_profile)
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| cpu_profile::is_supported(s));

        let mut cfg = Self {
            force_cellular: false,
            mobile_network: MobileNetwork::from_config(merged.mobile_network.as_deref()),
            carrier: Carrier::from_config(merged.carrier.as_deref()),
            serial,
            android_id,
            imei,
            bluetooth_mac,
            wifi_mac,
            ip_address,
            oaid: clean(&merged.oaid),
            build_date_utc: merged.build_date_utc,
            timezone,
            latitude: if location_ok { latitude } else { None },
            longitude: if location_ok { longitude } else { None },
            ram_gb: merged.ram_gb.filter(|v| *v > 0 && *v <= 64),
            storage_gb,
            cpu_profile,
            display,
            gpu_vendor: clean(&merged.gpu_vendor),
            gpu_renderer: clean(&merged.gpu_renderer),
            gpu_gl_version: clean(&merged.gpu_gl_version),
            soc_model: clean(&merged.soc_model),
            marketname: clean(&merged.marketname),
            uname_release: clean_uname(&merged.uname_release, false),
            uname_version: clean_uname(&merged.uname_version, true),
            power: power::PowerSpoof::from_fields(
                &merged.battery_level,
                &merged.battery_temp_c,
                &merged.charging,
                &merged.headset,
            ),
            fake_buildprops: build_fake_buildprops(merged),
            fake_prop_areas: crate::cow_props::patched_area_files(),
            prop_values: {
                let (map, _) =
                    crate::config::Config::build_merged_property_map_with_explicit(merged);
                let mut values: Vec<(String, String)> = map.into_iter().collect();
                values.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                values
            },
            rom_hide: false,
        };
        // 网络伪装与身份伪装解耦：只有显式配了 mobile_network = "4g"/"5g" 才强制蜂窝。
        // 身份字段（imei/oaid/android_id/mac/serial/gpu/location/power…）只改身份，不动网络，
        // 否则 App 会看到「系统说 5G 移动数据、实际是 WiFi 且无 SIM」的自相矛盾状态而判成断网。
        cfg.force_cellular = matches!(
            cfg.mobile_network,
            MobileNetwork::FourG | MobileNetwork::FiveG
        );
        cfg.rom_hide = true;
        cfg
    }

    pub(super) fn rom_hide_only() -> Self {
        Self {
            rom_hide: true,
            ..Self::default()
        }
    }

    pub(super) fn has_any(&self) -> bool {
        self.rom_hide
            || self.serial.is_some()
            || self.android_id.is_some()
            || self.imei.is_some()
            || self.bluetooth_mac.is_some()
            || self.wifi_mac.is_some()
            || self.ip_address.is_some()
            || self.oaid.is_some()
            || self.timezone.is_some()
            || (self.latitude.is_some() && self.longitude.is_some())
            || self.ram_gb.is_some()
            || self.storage_gb.is_some()
            || self.cpu_profile.is_some()
            || self.display.is_some()
            || self.gpu_vendor.is_some()
            || self.gpu_renderer.is_some()
            || self.gpu_gl_version.is_some()
            || self.uname_release.is_some()
            || self.uname_version.is_some()
            || self.power.any()
    }
}

/// 在 pre_app_specialize 调用：安装所有原生 hook 并按需伪装时区。
/// 返回 true 表示模块需要保持常驻（不能 DlCloseModuleLibrary）。
pub(crate) fn install(
    api: &mut ZygiskApi<V4>,
    env: &mut EnvUnowned,
    merged: &MergedAppConfig,
) -> bool {
    let cfg = HookConfig::from_merged(merged);
    if !cfg.has_any() {
        return false;
    }

    let mut active = false;
    if binder::install(api, env, &cfg) {
        active = true;
    }
    if native::install(api, env, &cfg) {
        active = true;
    }
    if display::install(cfg.display.as_ref()) {
        active = true;
    }
    if msa_oaid::install(env, cfg.oaid.as_deref()) {
        active = true;
    }
    if let Some(ref tz) = cfg.timezone {
        timezone::set_pending(tz);
        timezone::apply(env);
        active = true;
    }

    if active {
        info!(
            "Hooks active: serial={} aid={} imei={} bt_mac={} wifi_mac={} net={}/{} ip={} tz={} loc={} ram={:?} storage={:?} cpu={} display={} gpu={} uname={} power={}",
            cfg.serial.as_deref().unwrap_or("-"),
            cfg.android_id.as_deref().unwrap_or("-"),
            cfg.imei.as_deref().unwrap_or("-"),
            cfg.bluetooth_mac.as_deref().unwrap_or("-"),
            cfg.wifi_mac.as_deref().unwrap_or("-"),
            cfg.mobile_network.short_name(),
            cfg.carrier.key(),
            cfg.ip_address.as_deref().unwrap_or("-"),
            cfg.timezone.as_deref().unwrap_or("-"),
            cfg.latitude.is_some(),
            cfg.ram_gb,
            cfg.storage_gb,
            cfg.cpu_profile.as_deref().unwrap_or("-"),
            cfg.display.is_some(),
            cfg.gpu_renderer.as_deref().unwrap_or("-"),
            cfg.uname_release.as_deref().unwrap_or("-"),
            cfg.power.any()
        );
    } else {
        warn!("Hook config present but no hook was installed");
    }
    active
}

/// 未配置改参的普通第三方 App：只安装 ROM 痕迹隐藏的 Binder 服务名过滤。
/// 文件隐藏交给 SuSFS；不再挂全局 PLT/JNI 文件 hook，避免内存页重映射和 zygote fork 崩溃。
/// 返回 true 表示模块需要保持常驻。
pub(crate) fn install_rom_hide(api: &mut ZygiskApi<V4>, env: &mut EnvUnowned) -> bool {
    let cfg = HookConfig::rom_hide_only();
    let active = binder::install(api, env, &cfg);
    if active {
        info!("ROM hide hooks active (binder service filter only)");
    } else {
        warn!("ROM hide hooks requested but none installed");
    }
    active
}

/// 在 post_app_specialize 调用：补扫后加载的 .so，再次应用时区；
/// 对配置了 oaid 的 App，此时才真正启动 MSA OAID 兜底轮询线程（zygote 状态下 ART 拒绝 Attach）。
pub(crate) fn post_specialize(api: &mut ZygiskApi<V4>, env: &mut EnvUnowned) {
    msa_oaid::start(env);
    display::start(env);
    timezone::reapply(env);
    native::refresh_late_plt_hooks(api);
}