// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2025-2026 Seyud
// Device Faker: https://github.com/Seyud/device_faker

//! config.toml 的 serde schema 与「包 → 模板」查找。

use anyhow::Result;
use serde::Deserialize;

use crate::collections::{HashMap, IndexMap};

use super::fields::NumberSetting;

/// 机型模板
#[derive(Debug, Clone, Deserialize)]
pub struct DeviceTemplate {
    /// 包名列表
    #[serde(default)]
    pub packages: Vec<String>,
    /// 设备信息
    #[serde(default)]
    pub manufacturer: Option<String>,
    #[serde(default)]
    pub brand: Option<String>,
    #[serde(default)]
    pub marketname: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub hardware: Option<String>,
    #[serde(default)]
    pub board: Option<String>,
    /// SoC 型号伪装（映射 Build.SOC_MODEL + ro.soc.model，单属性无分区副本）
    #[serde(default)]
    pub soc_model: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub build_id: Option<String>,
    /// 系统版本号（映射 Build.DISPLAY + ro.build.display.id，单属性无分区副本）
    #[serde(default)]
    pub display_id: Option<String>,
    /// 构建增量号（映射 Build.VERSION.INCREMENTAL + ro.build.version.incremental 族）
    #[serde(default)]
    pub incremental: Option<String>,
    /// 安全补丁日期（映射 Build.VERSION.SECURITY_PATCH + ro.build.version.security_patch 族）
    #[serde(default)]
    pub security_patch: Option<String>,
    #[serde(default)]
    pub characteristics: Option<String>,
    /// Android 版本伪装（如 "15", "14"）
    #[serde(default)]
    pub android_version: Option<String>,
    /// SDK 版本伪装（如 35, 34）；`"__DELETE__"` 删除 `ro.build.version.sdk` 整族
    #[serde(default)]
    pub sdk_int: Option<NumberSetting>,
    /// 模板机型首发 Android API（ro.product.first_api_level / ro.board.first_api_level）
    #[serde(default)]
    pub first_api_level: Option<u32>,
    /// 模板机型官方编译日期字符串（ro.build.date，如 "Thu Oct 30 22:02:27 CST 2025"）
    #[serde(default)]
    pub build_date: Option<String>,
    /// 模板机型官方编译时间戳（ro.build.date.utc，秒）
    #[serde(default)]
    pub build_date_utc: Option<i64>,
    /// 进程内显示密度伪装（dpi，120–640），仅作用于目标 App 进程（display.rs），不做全局 wm density
    #[serde(default)]
    pub dpi: Option<u32>,
    /// 模板硬件配置：物理内存（GB），用于 ActivityManager / /proc/meminfo / sysinfo 对齐
    #[serde(default)]
    pub ram_gb: Option<u32>,
    /// 模板屏幕物理分辨率宽（像素，240–10000，竖屏原生方向）
    #[serde(default)]
    pub screen_width: Option<u32>,
    /// 模板屏幕物理分辨率高（像素，240–10000，竖屏原生方向）
    #[serde(default)]
    pub screen_height: Option<u32>,
    /// 模板主刷新率（Hz，10–240），用于 Display.Mode 假刷新率
    #[serde(default)]
    pub refresh_rate: Option<f64>,
    /// 模板屏幕像素密度（ppi，50–2000），映射 DisplayInfo physicalXDpi/YDpi
    #[serde(default)]
    pub screen_ppi: Option<f64>,
    /// 前摄挖孔安全区（屏幕物理像素，left/top/right/bottom，需成套配置）
    #[serde(default)]
    pub cutout_left: Option<i32>,
    #[serde(default)]
    pub cutout_top: Option<i32>,
    #[serde(default)]
    pub cutout_right: Option<i32>,
    #[serde(default)]
    pub cutout_bottom: Option<i32>,
    /// 模板存储容量（GB，16–4096），用于 statfs/statvfs 伪造 /data 总容量
    #[serde(default)]
    pub storage_gb: Option<u32>,
    /// 模板 CPU 档位（目前仅 "sm8650"），生成 cpufreq sysfs 假文件与 /proc/cpuinfo
    #[serde(default)]
    pub cpu_profile: Option<String>,
    /// 模板 GPU 厂商（如 Qualcomm）
    #[serde(default)]
    pub gpu_vendor: Option<String>,
    /// 模板 GPU 渲染器（如 Adreno (TM) 750）
    #[serde(default)]
    pub gpu_renderer: Option<String>,
    /// 模板 OpenGL ES 版本串
    #[serde(default)]
    pub gpu_gl_version: Option<String>,
    /// 模板内核版本串：`uname().release` / `System.getProperty("os.version")` / `uname -r`
    #[serde(default)]
    pub uname_release: Option<String>,
    /// 模板内核编译版本串：`uname().version` / `uname -v`
    #[serde(default)]
    pub uname_version: Option<String>,
    /// 电源与外设状态（默认跟真实）：电量 real / 固定值 "80" / 范围随机 "60-90"
    #[serde(default)]
    pub battery_level: Option<String>,
    /// 电池温度（摄氏度）：real / "32.5" / "28-36"
    #[serde(default)]
    pub battery_temp_c: Option<String>,
    /// 充电状态：real / charging / discharging / full / not_charging
    #[serde(default)]
    pub charging: Option<String>,
    /// 耳机状态：real / plugged / unplugged
    #[serde(default)]
    pub headset: Option<String>,
    /// 按 App 独立的身份标识（由 spoofctl 从 profile 写入）
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub android_id: Option<String>,
    #[serde(default)]
    pub imei: Option<String>,
    #[serde(default)]
    pub wifi_mac: Option<String>,
    #[serde(default)]
    pub bluetooth_mac: Option<String>,
    #[serde(default)]
    pub oaid: Option<String>,
    /// 按 App 独立的移动网络与地理位置配置（与身份参数配套）
    #[serde(default)]
    pub mobile_network: Option<String>,
    #[serde(default)]
    pub carrier: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub latitude: Option<f64>,
    #[serde(default)]
    pub longitude: Option<f64>,
    /// 自定义属性映射表
    #[serde(default)]
    pub custom_props: Option<HashMap<String, String>>,
    /// 是否为匹配的应用强制执行 FORCE_DENYLIST_UNMOUNT（默认继承全局设置）
    #[serde(default)]
    pub force_denylist_unmount: Option<bool>,
    /// 要从 /proc/self/maps 中清除的属性映射模式列表（默认继承全局设置）
    #[serde(default)]
    pub hide_maps: Option<Vec<String>>,
    /// 是否跳过 COW 属性伪造，所有属性直接交给 companion resetprop 处理
    /// true 时 getprop（独立进程）和进程内读取一致，适用于属性一致性对比检测
    #[serde(default)]
    pub companion_resetprop: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    pub package: String,
    /// 直接指定设备信息
    #[serde(default)]
    pub manufacturer: Option<String>,
    #[serde(default)]
    pub brand: Option<String>,
    #[serde(default)]
    pub marketname: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub hardware: Option<String>,
    #[serde(default)]
    pub board: Option<String>,
    /// SoC 型号伪装（映射 Build.SOC_MODEL + ro.soc.model，单属性无分区副本）
    #[serde(default)]
    pub soc_model: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub build_id: Option<String>,
    /// 系统版本号（映射 Build.DISPLAY + ro.build.display.id，单属性无分区副本）
    #[serde(default)]
    pub display_id: Option<String>,
    /// 构建增量号（映射 Build.VERSION.INCREMENTAL + ro.build.version.incremental 族）
    #[serde(default)]
    pub incremental: Option<String>,
    /// 安全补丁日期（映射 Build.VERSION.SECURITY_PATCH + ro.build.version.security_patch 族）
    #[serde(default)]
    pub security_patch: Option<String>,
    #[serde(default)]
    pub characteristics: Option<String>,
    /// Android 版本伪装（如 "15", "14"）
    #[serde(default)]
    pub android_version: Option<String>,
    /// SDK 版本伪装（如 35, 34）；`"__DELETE__"` 删除 `ro.build.version.sdk` 整族
    #[serde(default)]
    pub sdk_int: Option<NumberSetting>,
    /// 模板机型首发 Android API（ro.product.first_api_level / ro.board.first_api_level）
    #[serde(default)]
    pub first_api_level: Option<u32>,
    /// 模板机型官方编译日期字符串（ro.build.date，如 "Thu Oct 30 22:02:27 CST 2025"）
    #[serde(default)]
    pub build_date: Option<String>,
    /// 模板机型官方编译时间戳（ro.build.date.utc，秒）
    #[serde(default)]
    pub build_date_utc: Option<i64>,
    /// 进程内显示密度伪装（dpi，120–640），仅作用于目标 App 进程（display.rs），不做全局 wm density
    #[serde(default)]
    pub dpi: Option<u32>,
    /// 模板硬件配置：物理内存（GB），用于 ActivityManager / /proc/meminfo / sysinfo 对齐
    #[serde(default)]
    pub ram_gb: Option<u32>,
    /// 模板屏幕物理分辨率宽（像素，240–10000，竖屏原生方向）
    #[serde(default)]
    pub screen_width: Option<u32>,
    /// 模板屏幕物理分辨率高（像素，240–10000，竖屏原生方向）
    #[serde(default)]
    pub screen_height: Option<u32>,
    /// 模板主刷新率（Hz，10–240），用于 Display.Mode 假刷新率
    #[serde(default)]
    pub refresh_rate: Option<f64>,
    /// 模板屏幕像素密度（ppi，50–2000），映射 DisplayInfo physicalXDpi/YDpi
    #[serde(default)]
    pub screen_ppi: Option<f64>,
    /// 前摄挖孔安全区（屏幕物理像素，left/top/right/bottom，需成套配置）
    #[serde(default)]
    pub cutout_left: Option<i32>,
    #[serde(default)]
    pub cutout_top: Option<i32>,
    #[serde(default)]
    pub cutout_right: Option<i32>,
    #[serde(default)]
    pub cutout_bottom: Option<i32>,
    /// 模板存储容量（GB，16–4096），用于 statfs/statvfs 伪造 /data 总容量
    #[serde(default)]
    pub storage_gb: Option<u32>,
    /// 模板 CPU 档位（目前仅 "sm8650"），生成 cpufreq sysfs 假文件与 /proc/cpuinfo
    #[serde(default)]
    pub cpu_profile: Option<String>,
    /// 模板 GPU 厂商（如 Qualcomm）
    #[serde(default)]
    pub gpu_vendor: Option<String>,
    /// 模板 GPU 渲染器（如 Adreno (TM) 750）
    #[serde(default)]
    pub gpu_renderer: Option<String>,
    /// 模板 OpenGL ES 版本串
    #[serde(default)]
    pub gpu_gl_version: Option<String>,
    /// 模板内核版本串：`uname().release` / `System.getProperty("os.version")` / `uname -r`
    #[serde(default)]
    pub uname_release: Option<String>,
    /// 模板内核编译版本串：`uname().version` / `uname -v`
    #[serde(default)]
    pub uname_version: Option<String>,
    /// 电源与外设状态（默认跟真实）：电量 real / 固定值 "80" / 范围随机 "60-90"
    #[serde(default)]
    pub battery_level: Option<String>,
    /// 电池温度（摄氏度）：real / "32.5" / "28-36"
    #[serde(default)]
    pub battery_temp_c: Option<String>,
    /// 充电状态：real / charging / discharging / full / not_charging
    #[serde(default)]
    pub charging: Option<String>,
    /// 耳机状态：real / plugged / unplugged
    #[serde(default)]
    pub headset: Option<String>,
    /// 按 App 独立的身份标识（由 spoofctl 从 profile 写入）
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub android_id: Option<String>,
    #[serde(default)]
    pub imei: Option<String>,
    #[serde(default)]
    pub wifi_mac: Option<String>,
    #[serde(default)]
    pub bluetooth_mac: Option<String>,
    #[serde(default)]
    pub oaid: Option<String>,
    /// 按 App 独立的移动网络与地理位置配置（与身份参数配套）
    #[serde(default)]
    pub mobile_network: Option<String>,
    #[serde(default)]
    pub carrier: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub latitude: Option<f64>,
    #[serde(default)]
    pub longitude: Option<f64>,
    /// 自定义属性映射表
    #[serde(default)]
    pub custom_props: Option<HashMap<String, String>>,
    /// 是否为该应用强制执行 FORCE_DENYLIST_UNMOUNT（默认继承全局设置）
    #[serde(default)]
    pub force_denylist_unmount: Option<bool>,
    /// 要从 /proc/self/maps 中清除的属性映射模式列表（默认继承全局设置）
    #[serde(default)]
    pub hide_maps: Option<Vec<String>>,
    /// 是否跳过 COW 属性伪造，所有属性直接交给 companion resetprop 处理
    /// true 时 getprop（独立进程）和进程内读取一致，适用于属性一致性对比检测
    #[serde(default)]
    pub companion_resetprop: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct Config {
    /// 是否默认启用 FORCE_DENYLIST_UNMOUNT（避免模块挂载痕迹）
    #[serde(default)]
    pub default_force_denylist_unmount: bool,
    /// 是否启用调试日志（默认关闭以提高隐蔽性）
    #[serde(default)]
    pub debug: bool,
    /// 机型设备模板定义
    ///
    /// 用 IndexMap 而非 HashMap：保留 config.toml 中的书写顺序，使
    /// find_template_for_package 在「同一包名被多个模板声明」时命中确定的
    /// 那一个（书写顺序靠前者），而不是 HashMap 的进程级随机迭代顺序。
    #[serde(default)]
    pub templates: IndexMap<String, DeviceTemplate>,
    /// 应用配置
    #[serde(default)]
    pub apps: Vec<AppConfig>,
    /// 要从 /proc/self/maps 中清除的属性映射模式列表（默认不启用）
    #[serde(default)]
    pub default_hide_maps: Vec<String>,
}

impl Config {
    pub fn from_toml(content: &str) -> Result<Self> {
        Ok(toml::from_str(content)?)
    }

    /// 查找包名对应的应用配置（优先）或模板配置
    pub fn get_app_config(&self, package_name: &str) -> Option<&AppConfig> {
        self.apps.iter().find(|app| app.package == package_name)
    }

    /// 查找包名对应的模板（从模板的 packages 列表中查找）
    ///
    /// 多个模板声明同一包名时命中**书写顺序最先**的那一个。Config.templates 是
    /// IndexMap（配合 toml 的 preserve_order），顺序即 config.toml 中的出现顺序，
    /// 因此结果是确定的、跨进程一致的——不依赖 HashMap 的随机迭代顺序。
    pub fn find_template_for_package(&self, package_name: &str) -> Option<&DeviceTemplate> {
        self.templates
            .iter()
            .find(|(_, template)| template.packages.iter().any(|pkg| pkg == package_name))
            .map(|(_, template)| template)
    }

    /// 找出所有声明了该包名的模板名（按书写顺序）。
    ///
    /// 长度 > 1 表示配置存在歧义：只有第一个会真正生效，其余被静默丢弃。
    /// 用于诊断日志/告警，调用方可据此提示用户「一个包只应挂一个模板」。
    pub fn conflicting_templates_for_package(&self, package_name: &str) -> Vec<&str> {
        self.templates
            .iter()
            .filter(|(_, template)| template.packages.iter().any(|pkg| pkg == package_name))
            .map(|(name, _)| name.as_str())
            .collect()
    }
}
