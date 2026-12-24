// SPDX-License-Identifier: GPL-3.0-or-later
// 电源与外设状态改参：电量 / 电池温度 / 充电状态 / 耳机状态。
//
// 配置项都支持三种写法：
// - real（或省略）：跟真实值，不拦截；
// - 固定值：如 "80"、"32.5"、"charging"、"plugged"；
// - 范围随机：如 "60-90"、"28-36"，每个 App 进程启动时随机取一次，
//   之后 Java 层、native 层和 Binder 回包读到的都是同一个值。

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use log::warn;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ChargingMode {
    Charging,
    Discharging,
    Full,
    NotCharging,
}

impl ChargingMode {
    /// BatteryManager.BATTERY_STATUS_*
    pub(super) fn status(self) -> i32 {
        match self {
            Self::Charging => 2,
            Self::Discharging => 3,
            Self::NotCharging => 4,
            Self::Full => 5,
        }
    }

    /// BatteryManager.BATTERY_PLUGGED_* 的简化值：充电/满电视为插电，其他视为未插电。
    pub(super) fn plugged(self) -> i32 {
        match self {
            Self::Charging | Self::Full => 1,
            Self::Discharging | Self::NotCharging => 0,
        }
    }

    /// BatteryManager.isCharging() 的语义：充电中或已充满都属于“已接电”。
    pub(super) fn is_charging(self) -> bool {
        matches!(self, Self::Charging | Self::Full)
    }

    pub(super) fn sysfs_status(self) -> &'static str {
        match self {
            Self::Charging => "Charging\n",
            Self::Discharging => "Discharging\n",
            Self::NotCharging => "Not charging\n",
            Self::Full => "Full\n",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HeadsetMode {
    Plugged,
    Unplugged,
}

#[derive(Debug, Clone, Default)]
pub(super) struct PowerSpoof {
    pub battery_level: Option<u8>,
    /// 十分之一摄氏度（Android 电池 Intent/sysfs 的通用单位）
    pub battery_temp_decic: Option<i32>,
    pub charging: Option<ChargingMode>,
    pub headset: Option<HeadsetMode>,
}

impl PowerSpoof {
    pub(super) fn from_fields(
        battery_level: &Option<String>,
        battery_temp_c: &Option<String>,
        charging: &Option<String>,
        headset: &Option<String>,
    ) -> Self {
        Self {
            battery_level: parse_level(battery_level),
            battery_temp_decic: parse_temp(battery_temp_c),
            charging: parse_charging(charging),
            headset: parse_headset(headset),
        }
    }

    pub(super) fn any(&self) -> bool {
        self.battery_level.is_some()
            || self.battery_temp_decic.is_some()
            || self.charging.is_some()
            || self.headset.is_some()
    }

    pub(super) fn has_battery_or_headset(&self) -> bool {
        self.any()
    }
}

static RNG_COUNTER: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

fn rand_u64() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let counter = RNG_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut x = now ^ (u64::from(std::process::id()) << 32) ^ counter;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    x
}

fn rand_inclusive(lo: i64, hi: i64) -> i64 {
    if hi <= lo {
        return lo;
    }
    let span = (hi - lo + 1) as u64;
    lo + (rand_u64() % span) as i64
}

fn normalized(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
}

fn split_range(s: &str) -> Option<(&str, &str)> {
    if s.len() < 3 {
        return None;
    }
    let idx = s[1..].find('-')? + 1;
    Some((&s[..idx], &s[idx + 1..]))
}

fn parse_level(value: &Option<String>) -> Option<u8> {
    let s = normalized(value)?;
    if matches!(s.as_str(), "real" | "真实" | "真实值") {
        return None;
    }
    if let Some((a, b)) = split_range(&s) {
        let lo = a.trim().parse::<i64>().ok();
        let hi = b.trim().parse::<i64>().ok();
        if let (Some(lo), Some(hi)) = (lo, hi)
            && lo <= hi
            && lo >= 0
            && hi <= 100
        {
            return Some(rand_inclusive(lo, hi) as u8);
        }
    } else if let Ok(v) = s.parse::<i64>()
        && (0..=100).contains(&v)
    {
        return Some(v as u8);
    }
    warn!("Invalid battery_level value: {s}");
    None
}

fn parse_temp_decic(raw: &str) -> Option<i32> {
    let v = raw.trim().parse::<f64>().ok()?;
    if !v.is_finite() {
        return None;
    }
    let decic = (v * 10.0).round() as i32;
    (decic >= -200 && decic <= 600).then_some(decic)
}

fn parse_temp(value: &Option<String>) -> Option<i32> {
    let s = normalized(value)?;
    if matches!(s.as_str(), "real" | "真实" | "真实值") {
        return None;
    }
    if let Some((a, b)) = split_range(&s) {
        if let (Some(lo), Some(hi)) = (parse_temp_decic(a), parse_temp_decic(b))
            && lo <= hi
        {
            return Some(rand_inclusive(i64::from(lo), i64::from(hi)) as i32);
        }
    } else if let Some(v) = parse_temp_decic(&s) {
        return Some(v);
    }
    warn!("Invalid battery_temp_c value: {s}");
    None
}

fn parse_charging(value: &Option<String>) -> Option<ChargingMode> {
    let s = normalized(value)?;
    match s.as_str() {
        "real" | "真实" | "真实值" => None,
        "charging" | "charge" | "plugged" => Some(ChargingMode::Charging),
        "discharging" | "discharge" | "unplugged" => Some(ChargingMode::Discharging),
        "full" => Some(ChargingMode::Full),
        "not_charging" | "not-charging" | "idle" => Some(ChargingMode::NotCharging),
        _ => {
            warn!("Invalid charging value: {s}");
            None
        }
    }
}

fn parse_headset(value: &Option<String>) -> Option<HeadsetMode> {
    let s = normalized(value)?;
    match s.as_str() {
        "real" | "真实" | "真实值" => None,
        "plugged" | "connected" | "on" => Some(HeadsetMode::Plugged),
        "unplugged" | "disconnected" | "off" => Some(HeadsetMode::Unplugged),
        _ => {
            warn!("Invalid headset value: {s}");
            None
        }
    }
}