// SPDX-License-Identifier: GPL-3.0-or-later
// 自研 Zygisk 改参 hook 总入口（不使用 LSPosed / Xposed）

mod binder;
mod native;
mod power;
mod timezone;

use std::net::Ipv4Addr;

use jni::EnvUnowned;
use log::{info, warn};
use zygisk_api::api::{V4, ZygiskApi};

use crate::config::{MergedAppConfig, NumberSetting, field_str};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum MobileNetwork {
    FourG,
    #[default]
    FiveG,
}

impl MobileNetwork {
    fn from_config(value: Option<&str>) -> Self {
        match value.map(str::trim).map(str::to_ascii_lowercase) {
            Some(v) if v == "4g" || v == "lte" => Self::FourG,
            _ => Self::FiveG,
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
        if self.is_5g() { "5G" } else { "4G" }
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
            Self::Ctcc => "46003",
            Self::Cbn => "46015",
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
    pub gpu_vendor: Option<String>,
    pub gpu_renderer: Option<String>,
    pub gpu_gl_version: Option<String>,
    pub power: power::PowerSpoof,
    /// 按模板生成的假 build.prop 文件（虚拟路径 → 内容），只在当前 App 进程内重定向。
    pub fake_buildprops: Vec<(String, Vec<u8>)>,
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

fn push_prop(lines: &mut Vec<(String, String)>, key: &str, value: Option<&str>) {
    if let Some(value) = value {
        if !value.is_empty() && value != "__DELETE__" && value != "__EMPTY__" {
            lines.push((key.to_string(), value.to_string()));
        }
    }
}

/// 用与属性层完全同一份合并配置生成假 build.prop 内容，覆盖真机存在的三个分区
/// 以及产品/系统扩展分区的两个常见路径（真机没有也给出虚拟文件，避免被 ENOENT 识别）。
fn build_fake_buildprops(merged: &MergedAppConfig) -> Vec<(String, Vec<u8>)> {
    let model = field_str(&merged.model);
    let brand = field_str(&merged.brand);
    let manufacturer = field_str(&merged.manufacturer);
    let name = field_str(&merged.name);
    let product = field_str(&merged.product).or(name);
    let device = field_str(&merged.device);
    let board = field_str(&merged.board);
    let hardware = field_str(&merged.hardware);
    let soc_model = field_str(&merged.soc_model);
    let fingerprint = field_str(&merged.fingerprint);
    let build_id = field_str(&merged.build_id);
    let display_id = field_str(&merged.display_id);
    let incremental = field_str(&merged.incremental);
    let security_patch = field_str(&merged.security_patch);
    let characteristic = field_str(&merged.characteristics);
    let android_version = field_str(&merged.android_version);
    let sdk = merged.sdk_int.and_then(NumberSetting::value).map(|v| v.to_string());
    let first_api = merged.first_api_level.map(|v| v.to_string());
    let build_date = field_str(&merged.build_date);
    let build_date_utc = merged.build_date_utc.map(|v| v.to_string());

    let mut lines: Vec<(String, String)> = Vec::new();
    push_prop(&mut lines, "ro.product.model", model);
    push_prop(&mut lines, "ro.product.brand", brand);
    push_prop(&mut lines, "ro.product.manufacturer", manufacturer);
    push_prop(&mut lines, "ro.product.name", name);
    push_prop(&mut lines, "ro.build.product", product);
    push_prop(&mut lines, "ro.product.device", device);
    push_prop(&mut lines, "ro.product.board", board);
    push_prop(&mut lines, "ro.hardware", hardware);
    push_prop(&mut lines, "ro.soc.model", soc_model);
    push_prop(&mut lines, "ro.build.fingerprint", fingerprint);
    push_prop(&mut lines, "ro.build.id", build_id);
    push_prop(&mut lines, "ro.build.display.id", display_id);
    push_prop(&mut lines, "ro.build.version.incremental", incremental);
    push_prop(&mut lines, "ro.build.version.security_patch", security_patch);
    push_prop(&mut lines, "ro.build.version.release", android_version);
    push_prop(&mut lines, "ro.build.version.sdk", sdk.as_deref());
    push_prop(&mut lines, "ro.build.characteristics", characteristic);
    push_prop(&mut lines, "ro.build.date", build_date);
    push_prop(&mut lines, "ro.build.date.utc", build_date_utc.as_deref());
    push_prop(&mut lines, "ro.product.first_api_level", first_api.as_deref());
    push_prop(&mut lines, "ro.board.first_api_level", first_api.as_deref());
    push_prop(&mut lines, "ro.product.marketname", field_str(&merged.marketname));

    for part in ["system", "vendor", "odm", "product", "system_ext"] {
        let product_key = |suffix: &str| format!("ro.product.{part}.{suffix}");
        push_prop(&mut lines, &product_key("model"), model);
        push_prop(&mut lines, &product_key("brand"), brand);
        push_prop(&mut lines, &product_key("manufacturer"), manufacturer);
        push_prop(&mut lines, &product_key("name"), name);
        push_prop(&mut lines, &product_key("device"), device);
        push_prop(&mut lines, &product_key("first_api_level"), first_api.as_deref());
        let build_key = |suffix: &str| format!("ro.{part}.build.{suffix}");
        push_prop(&mut lines, &build_key("fingerprint"), fingerprint);
        push_prop(&mut lines, &build_key("id"), build_id);
        push_prop(&mut lines, &build_key("display.id"), display_id);
        push_prop(&mut lines, &build_key("version.incremental"), incremental);
        push_prop(&mut lines, &build_key("version.release"), android_version);
        push_prop(&mut lines, &build_key("version.sdk"), sdk.as_deref());
        push_prop(
            &mut lines,
            &build_key("version.security_patch"),
            security_patch,
        );
        push_prop(&mut lines, &build_key("date"), build_date);
        push_prop(&mut lines, &build_key("date.utc"), build_date_utc.as_deref());
    }
    if let Some(props) = &merged.custom_props {
        for (key, value) in props {
            push_prop(&mut lines, key, Some(value.as_str()));
        }
    }

    let mut content = String::from("# generated by z-for-m8 from active template\n");
    for (key, value) in &lines {
        content.push_str(key);
        content.push('=');
        content.push_str(value);
        content.push('\n');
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
            gpu_vendor: clean(&merged.gpu_vendor),
            gpu_renderer: clean(&merged.gpu_renderer),
            gpu_gl_version: clean(&merged.gpu_gl_version),
            power: power::PowerSpoof::from_fields(
                &merged.battery_level,
                &merged.battery_temp_c,
                &merged.charging,
                &merged.headset,
            ),
            fake_buildprops: build_fake_buildprops(merged),
            rom_hide: false,
        };
        // 工作室机器无 SIM、通过网卡联网：只要该 App 有任意改参配置，就统一按 4G/5G 移动数据呈现。
        // 这里不能把 rom_hide 算进「有改参配置」，否则没配改参的 App 也会被强行改成蜂窝网络。
        cfg.force_cellular = cfg.has_any();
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
            || self.timezone.is_some()
            || (self.latitude.is_some() && self.longitude.is_some())
            || self.ram_gb.is_some()
            || self.gpu_vendor.is_some()
            || self.gpu_renderer.is_some()
            || self.gpu_gl_version.is_some()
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
    if let Some(ref tz) = cfg.timezone {
        timezone::set_pending(tz);
        timezone::apply(env);
        active = true;
    }

    if active {
        info!(
            "Hooks active: serial={} aid={} imei={} bt_mac={} wifi_mac={} net={}/{} ip={} tz={} loc={} ram={:?} gpu={} power={}",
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
            cfg.gpu_renderer.as_deref().unwrap_or("-"),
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

/// 在 post_app_specialize 调用：补扫后加载的 .so，并再次应用时区。
pub(crate) fn post_specialize(api: &mut ZygiskApi<V4>, env: &mut EnvUnowned) {
    timezone::reapply(env);
    native::refresh_late_plt_hooks(api);
}