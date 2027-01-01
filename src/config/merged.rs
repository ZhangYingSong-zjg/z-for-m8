// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2025-2026 Seyud
// Device Faker: https://github.com/Seyud/device_faker

//! 合并后的应用配置：模板/直配合并 + 指纹补全。

use crate::collections::{HashMap, HashSet};

use super::{
    fields::{
        NumberSetting, fill_profile_default, has_profile_value, valid_dpi, valid_ppi,
        valid_refresh_rate, valid_screen_dim, valid_storage_gb,
    },
    fingerprint::FingerprintParts,
    schema::{AppConfig, Config, DeviceTemplate},
};

/// 机型字段的来源：`[[apps]]` 直配（[`AppConfig`]）或 `[templates.*]` 模板（[`DeviceTemplate`]）。
///
/// 两者在 [`super::schema`] 里是各自独立的结构体——机型字段各声明一遍，**没有用
/// `serde(flatten)` 合并声明**：`flatten` 会让 serde 改走基于 `String` 分配的通用反序列化
/// 路径（没法用编译期生成的已知字段名匹配），而这份 TOML 每次 app 启动都要解析一遍；
/// 同时还会丢失精确到行列号的解析报错。本 trait 只把「按来源取字段」收敛成一处，
/// 合并逻辑只写一遍；字段全部按引用取出、随即克隆进 [`MergedAppConfig`]，没有中间副本。
///
/// 新增机型字段时要同步三处：两个结构体的字段、下面的 [`Profile`] 与两个
/// `profile()` 实现、以及 [`Config::merge_profile`]。任何一处漏写都编译不过。
trait ProfileSource {
    /// 逐字段的引用，字段名与 [`MergedAppConfig`] 一一对应。
    fn profile(&self) -> Profile<'_>;
}

/// 见 [`ProfileSource::profile`]：来源结构体里机型字段的借用视图。
struct Profile<'a> {
    manufacturer: &'a Option<String>,
    brand: &'a Option<String>,
    marketname: &'a Option<String>,
    model: &'a Option<String>,
    name: &'a Option<String>,
    device: &'a Option<String>,
    product: &'a Option<String>,
    hardware: &'a Option<String>,
    board: &'a Option<String>,
    soc_model: &'a Option<String>,
    fingerprint: &'a Option<String>,
    build_id: &'a Option<String>,
    display_id: &'a Option<String>,
    incremental: &'a Option<String>,
    security_patch: &'a Option<String>,
    characteristics: &'a Option<String>,
    android_version: &'a Option<String>,
    sdk_int: Option<NumberSetting>,
    first_api_level: Option<u32>,
    build_date: &'a Option<String>,
    build_date_utc: Option<i64>,
    dpi: Option<u32>,
    ram_gb: Option<u32>,
    screen_width: Option<u32>,
    screen_height: Option<u32>,
    refresh_rate: Option<f64>,
    screen_ppi: Option<f64>,
    cutout_left: Option<i32>,
    cutout_top: Option<i32>,
    cutout_right: Option<i32>,
    cutout_bottom: Option<i32>,
    storage_gb: Option<u32>,
    cpu_profile: &'a Option<String>,
    gpu_vendor: &'a Option<String>,
    gpu_renderer: &'a Option<String>,
    gpu_gl_version: &'a Option<String>,
    uname_release: &'a Option<String>,
    uname_version: &'a Option<String>,
    battery_level: &'a Option<String>,
    battery_temp_c: &'a Option<String>,
    charging: &'a Option<String>,
    headset: &'a Option<String>,
    serial: &'a Option<String>,
    android_id: &'a Option<String>,
    imei: &'a Option<String>,
    wifi_mac: &'a Option<String>,
    bluetooth_mac: &'a Option<String>,
    oaid: &'a Option<String>,
    mobile_network: &'a Option<String>,
    carrier: &'a Option<String>,
    ip_address: &'a Option<String>,
    timezone: &'a Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    custom_props: &'a Option<HashMap<String, String>>,
    force_denylist_unmount: Option<bool>,
    hide_maps: Option<&'a Vec<String>>,
    companion_resetprop: Option<bool>,
}

macro_rules! impl_profile_source {
    ($ty:ident, [$($extra:ident),*]) => {
        impl ProfileSource for $ty {
            fn profile(&self) -> Profile<'_> {
                // 解构 `&Self`：机型字段按引用绑定；来源特有的字段（如模板的
                // `packages`）在这里显式丢弃——结构体将来新增字段而这里没列出，
                // 解构即编译错误，不会悄悄漏掉。
                let Self {
                    $($extra: _,)*
                    manufacturer,
                    brand,
                    marketname,
                    model,
                    name,
                    device,
                    product,
                    hardware,
                    board,
                    soc_model,
                    fingerprint,
                    build_id,
                    display_id,
                    incremental,
                    security_patch,
                    characteristics,
                    android_version,
                    sdk_int,
                    first_api_level,
                    build_date,
                    build_date_utc,
                    dpi,
                    ram_gb,
                    screen_width,
                    screen_height,
                    refresh_rate,
                    screen_ppi,
                    cutout_left,
                    cutout_top,
                    cutout_right,
                    cutout_bottom,
                    storage_gb,
                    cpu_profile,
                    gpu_vendor,
                    gpu_renderer,
                    gpu_gl_version,
                    uname_release,
                    uname_version,
                    battery_level,
                    battery_temp_c,
                    charging,
                    headset,
                    serial,
                    android_id,
                    imei,
                    wifi_mac,
                    bluetooth_mac,
                    oaid,
                    mobile_network,
                    carrier,
                    ip_address,
                    timezone,
                    latitude,
                    longitude,
                    custom_props,
                    force_denylist_unmount,
                    hide_maps,
                    companion_resetprop,
                } = self;
                Profile {
                    manufacturer,
                    brand,
                    marketname,
                    model,
                    name,
                    device,
                    product,
                    hardware,
                    board,
                    soc_model,
                    fingerprint,
                    build_id,
                    display_id,
                    incremental,
                    security_patch,
                    characteristics,
                    android_version,
                    sdk_int: *sdk_int,
                    first_api_level: *first_api_level,
                    build_date,
                    build_date_utc: *build_date_utc,
                    dpi: *dpi,
                    ram_gb: *ram_gb,
                    screen_width: *screen_width,
                    screen_height: *screen_height,
                    refresh_rate: *refresh_rate,
                    screen_ppi: *screen_ppi,
                    cutout_left: *cutout_left,
                    cutout_top: *cutout_top,
                    cutout_right: *cutout_right,
                    cutout_bottom: *cutout_bottom,
                    storage_gb: *storage_gb,
                    cpu_profile,
                    gpu_vendor,
                    gpu_renderer,
                    gpu_gl_version,
                    uname_release,
                    uname_version,
                    battery_level,
                    battery_temp_c,
                    charging,
                    headset,
                    serial,
                    android_id,
                    imei,
                    wifi_mac,
                    bluetooth_mac,
                    oaid,
                    mobile_network,
                    carrier,
                    ip_address,
                    timezone,
                    latitude: *latitude,
                    longitude: *longitude,
                    custom_props,
                    force_denylist_unmount: *force_denylist_unmount,
                    hide_maps: hide_maps.as_ref(),
                    companion_resetprop: *companion_resetprop,
                }
            }
        }
    };
}

// AppConfig 没有来源特有字段；DeviceTemplate 多一个 `packages`。
impl_profile_source!(AppConfig, [package]);
impl_profile_source!(DeviceTemplate, [packages]);

impl Config {
    /// 获取应用的最终配置（优先查找直接配置，其次查找模板的 packages 列表）
    pub fn get_merged_config(&self, package_name: &str) -> Option<MergedAppConfig> {
        // 先选来源再构造：直配优先、模板次之，合并逻辑只写一遍。
        if let Some(app) = self.get_app_config(package_name) {
            return Some(self.merge_profile(app.profile()));
        }
        let template = self.find_template_for_package(package_name)?;
        Some(self.merge_profile(template.profile()))
    }

    /// 把来源的机型字段克隆进 [`MergedAppConfig`]，套上全局默认值，再补全指纹字段。
    fn merge_profile(&self, p: Profile<'_>) -> MergedAppConfig {
        let mut merged = MergedAppConfig {
            manufacturer: p.manufacturer.clone(),
            brand: p.brand.clone(),
            marketname: p.marketname.clone(),
            model: p.model.clone(),
            name: p.name.clone(),
            device: p.device.clone(),
            product: p.product.clone(),
            hardware: p.hardware.clone(),
            board: p.board.clone(),
            soc_model: p.soc_model.clone(),
            fingerprint: p.fingerprint.clone(),
            build_id: p.build_id.clone(),
            display_id: p.display_id.clone(),
            incremental: p.incremental.clone(),
            security_patch: p.security_patch.clone(),
            characteristics: p.characteristics.clone(),
            android_version: p.android_version.clone(),
            sdk_int: p.sdk_int,
            first_api_level: p.first_api_level,
            build_date: p.build_date.clone(),
            build_date_utc: p.build_date_utc,
            dpi: valid_dpi(p.dpi),
            ram_gb: p.ram_gb.filter(|v| *v > 0 && *v <= 64),
            screen_width: valid_screen_dim(p.screen_width),
            screen_height: valid_screen_dim(p.screen_height),
            refresh_rate: valid_refresh_rate(p.refresh_rate),
            screen_ppi: valid_ppi(p.screen_ppi),
            cutout_left: p.cutout_left,
            cutout_top: p.cutout_top,
            cutout_right: p.cutout_right,
            cutout_bottom: p.cutout_bottom,
            storage_gb: valid_storage_gb(p.storage_gb),
            cpu_profile: p.cpu_profile.clone(),
            gpu_vendor: p.gpu_vendor.clone(),
            gpu_renderer: p.gpu_renderer.clone(),
            gpu_gl_version: p.gpu_gl_version.clone(),
            uname_release: p.uname_release.clone(),
            uname_version: p.uname_version.clone(),
            battery_level: p.battery_level.clone(),
            battery_temp_c: p.battery_temp_c.clone(),
            charging: p.charging.clone(),
            headset: p.headset.clone(),
            serial: p.serial.clone(),
            android_id: p.android_id.clone(),
            imei: p.imei.clone(),
            wifi_mac: p.wifi_mac.clone(),
            bluetooth_mac: p.bluetooth_mac.clone(),
            oaid: p.oaid.clone(),
            mobile_network: p.mobile_network.clone(),
            carrier: p.carrier.clone(),
            ip_address: p.ip_address.clone(),
            timezone: p.timezone.clone(),
            latitude: p.latitude,
            longitude: p.longitude,
            custom_props: p.custom_props.clone(),
            force_denylist_unmount: p
                .force_denylist_unmount
                .unwrap_or(self.default_force_denylist_unmount),
            hide_maps: p
                .hide_maps
                .cloned()
                .unwrap_or_else(|| self.default_hide_maps.clone()),
            companion_resetprop: p.companion_resetprop.unwrap_or(false),
            derived_props: HashSet::default(),
        };
        merged.complete_device_profile();
        merged
    }
}

/// 合并后的应用配置（模板 + 直接配置）
#[derive(Debug, Clone)]
pub struct MergedAppConfig {
    pub manufacturer: Option<String>,
    pub brand: Option<String>,
    pub marketname: Option<String>,
    pub model: Option<String>,
    pub name: Option<String>,
    pub device: Option<String>,
    pub product: Option<String>,
    pub hardware: Option<String>,
    pub board: Option<String>,
    pub soc_model: Option<String>,
    pub fingerprint: Option<String>,
    pub build_id: Option<String>,
    /// 系统版本号 → Build.DISPLAY + ro.build.display.id
    pub display_id: Option<String>,
    /// 构建增量号 → Build.VERSION.INCREMENTAL + ro.build.version.incremental 族
    pub incremental: Option<String>,
    /// 安全补丁日期 → Build.VERSION.SECURITY_PATCH + ro.build.version.security_patch 族
    pub security_patch: Option<String>,
    pub characteristics: Option<String>,
    pub android_version: Option<String>,
    pub sdk_int: Option<NumberSetting>,
    pub first_api_level: Option<u32>,
    pub build_date: Option<String>,
    pub build_date_utc: Option<i64>,
    /// 最终显示密度覆盖值，超出 120–640 的配置会被忽略
    pub dpi: Option<u32>,
    /// 模板硬件配置：物理内存（GB）
    pub ram_gb: Option<u32>,
    /// 模板屏幕：物理分辨率（竖屏原生方向，像素）
    pub screen_width: Option<u32>,
    pub screen_height: Option<u32>,
    /// 模板屏幕：主刷新率（Hz）与像素密度（ppi）
    pub refresh_rate: Option<f64>,
    pub screen_ppi: Option<f64>,
    /// 前摄挖孔安全区（物理像素，left/top/right/bottom）
    pub cutout_left: Option<i32>,
    pub cutout_top: Option<i32>,
    pub cutout_right: Option<i32>,
    pub cutout_bottom: Option<i32>,
    /// 模板存储容量（GB），用于 statfs/statvfs 伪造 /data
    pub storage_gb: Option<u32>,
    /// 模板 CPU 档位（"sm8650"）
    pub cpu_profile: Option<String>,
    /// 模板 GPU 厂商 / 渲染器 / OpenGL 版本
    pub gpu_vendor: Option<String>,
    pub gpu_renderer: Option<String>,
    pub gpu_gl_version: Option<String>,
    /// 模板内核版本串：uname().release / System.getProperty("os.version") / uname -r
    pub uname_release: Option<String>,
    /// 模板内核编译版本串：uname().version / uname -v
    pub uname_version: Option<String>,
    /// 电源与外设状态（电量 / 电池温度 / 充电 / 耳机）
    pub battery_level: Option<String>,
    pub battery_temp_c: Option<String>,
    pub charging: Option<String>,
    pub headset: Option<String>,
    /// 按 App 独立的身份、网络与地理位置配置
    pub serial: Option<String>,
    pub android_id: Option<String>,
    pub imei: Option<String>,
    pub wifi_mac: Option<String>,
    pub bluetooth_mac: Option<String>,
    pub oaid: Option<String>,
    pub mobile_network: Option<String>,
    pub carrier: Option<String>,
    pub ip_address: Option<String>,
    pub timezone: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub custom_props: Option<HashMap<String, String>>,
    pub force_denylist_unmount: bool,
    /// 要从 /proc/self/maps 中清除的属性映射模式列表
    pub hide_maps: Vec<String>,
    /// 是否跳过 COW，所有属性走 companion resetprop（默认 false）
    pub companion_resetprop: bool,
    /// 模块**自行注入** `custom_props` 的派生键（目前只有指纹解析出的
    /// `ro.build.type` / `ro.build.tags`，见 `complete_device_profile`）。
    /// 这些键不算「用户显式写出」，因此**不享受** patch-only 门控豁免
    /// （见 `build_merged_property_map_with_explicit` 的 `explicit` 集合）。
    pub derived_props: HashSet<String>,
}

impl MergedAppConfig {
    /// `Build.getSerial()` / `Build.SERIAL` 使用的最终序列号：优先显式 `serial`，
    /// 其次回落到 custom_props 里的 `ro.serialno`（兼容旧配置）。
    pub fn effective_serial(&self) -> Option<String> {
        if has_profile_value(&self.serial) {
            return self.serial.clone();
        }
        self.custom_props
            .as_ref()
            .and_then(|props| props.get("ro.serialno"))
            .filter(|value| !value.is_empty())
            .cloned()
    }

    /// 用构建指纹补齐未显式填写的标准字段，并同步指纹内携带的构建信息。
    ///
    /// 显式模板字段始终优先；指纹只负责补空，不会覆盖用户主动设置的
    /// 品牌、设备代号等。指纹携带的 incremental/type/tags 以 custom_props
    /// 条目形式补入（不覆盖用户显式配置），随后按属性族展开生效。
    fn complete_device_profile(&mut self) {
        let parsed = self
            .fingerprint
            .as_deref()
            .and_then(FingerprintParts::parse);

        if let Some(parts) = &parsed {
            fill_profile_default(&mut self.brand, parts.brand.clone());
            fill_profile_default(&mut self.product, parts.product.clone());
            fill_profile_default(&mut self.device, parts.device.clone());
            fill_profile_default(&mut self.android_version, parts.release.clone());
            fill_profile_default(&mut self.build_id, parts.build_id.clone());
            // 指纹 incremental 同步进专用字段，保证 Build.VERSION.INCREMENTAL 与
            // ro.build.version.incremental 一致（原先只进 custom_props 会漏掉伪装）
            fill_profile_default(&mut self.incremental, parts.incremental.clone());
        }

        // Build.PRODUCT 的属性来源是 ro.product.name，而本项目的 product 与
        // name 语义相同（产品代号）。两者必须同步，否则 JNI 字段与系统属性
        // 会分别显示新旧值。
        if !has_profile_value(&self.product)
            && let Some(name) = self.name.as_ref().filter(|value| !value.is_empty())
        {
            self.product = Some(name.clone());
        }
        if !has_profile_value(&self.name)
            && let Some(product) = self.product.as_ref().filter(|value| !value.is_empty())
        {
            self.name = Some(product.clone());
        }
        if !has_profile_value(&self.device)
            && let Some(product) = self.product.as_ref().filter(|value| !value.is_empty())
        {
            self.device = Some(product.clone());
        }

        if let Some(parts) = parsed {
            let product = if has_profile_value(&self.product) {
                self.product.clone().unwrap_or_default()
            } else if has_profile_value(&self.name) {
                self.name.clone().unwrap_or_default()
            } else {
                parts.product.clone()
            };
            let release = if has_profile_value(&self.android_version) {
                self.android_version.clone().unwrap_or_default()
            } else {
                parts.release.clone()
            };
            let build_id = if has_profile_value(&self.build_id) {
                self.build_id.clone().unwrap_or_default()
            } else {
                parts.build_id.clone()
            };
            let incremental = if has_profile_value(&self.incremental) {
                self.incremental.clone().unwrap_or_default()
            } else {
                parts.incremental.clone()
            };
            // stock 设备这两个属性都随模板指纹走：flavor = <product>-<type>，
            // description = "<flavor> <release> <id> <incremental> <tags>"。
            // 不派生的话会继续读出真机的 dipper-user / LINEAGE 值。
            let flavor = format!("{product}-{}", parts.build_type);
            let description = format!(
                "{product}-{} {release} {build_id} {incremental} {}",
                parts.build_type, parts.tags
            );
            let props = self.custom_props.get_or_insert_with(HashMap::default);
            // 指纹派生键：用户没显式写时才注入，并登记为「派生」（不受 patch-only
            // 门控豁免，理由见 MergedAppConfig::derived_props）。
            for (key, value) in [
                ("ro.build.type", parts.build_type),
                ("ro.build.tags", parts.tags),
                ("ro.build.flavor", flavor),
                ("ro.build.description", description),
            ] {
                if !props.contains_key(key) {
                    props.insert(key.to_string(), value);
                    self.derived_props.insert(key.to_string());
                }
            }
        }
    }
}
