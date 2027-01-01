// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2025-2026 Seyud
// Device Faker: https://github.com/Seyud/device_faker

use std::ffi::CStr;

use anyhow::Context;
use jni::{EnvUnowned, sys as jni_sys};
use log::debug;

use crate::config::{MergedAppConfig, NumberSetting, field_str};
use crate::jni_raw::RawEnv;

/// 根据合并配置伪装 android.os.Build 的静态字段。
///
/// 全程走裸 JNI（见 [`crate::jni_raw`]）：不创建 `jni` crate 的 `AttachGuard`，不访问
/// `thread_local!`，避免模块 `DlCloseModuleLibrary` 卸载后留下悬空的 pthread_key 析构。
pub fn fake_build_fields(
    env: &mut EnvUnowned,
    merged_config: &MergedAppConfig,
) -> anyhow::Result<()> {
    let jenv = RawEnv::new(env);
    let build_class = jenv
        .find_class(c"android/os/Build")
        .context("Failed to find android.os.Build class")?;

    let result = (|| -> anyhow::Result<()> {
        // 字段取值走 `config::field_str`：与属性表生成同一份归一化
        // （未设置 / 空串 / `__DELETE__` 跳过，`__EMPTY__` 归一化为空串），
        // 保证 `Build.*` 与对应系统属性看到同一个值。
        let serial = merged_config.effective_serial();
        // Build.SOC_MANUFACTURER 的运行时来源是 ro.soc.manufacturer（模板在
        // custom_props 里给出，如小米 15 的 QTI）；必须和 libc/getprop/属性区
        // 返回的值同源，不能留真机旧值。
        let soc_manufacturer = merged_config
            .custom_props
            .as_ref()
            .and_then(|props| props.get("ro.soc.manufacturer"))
            .cloned();
        let soc_manufacturer = field_str(&soc_manufacturer);
        // 下面这 4 个 Build 常量的属性来源是模板 custom_props 里显式给出的值
        // （USER ← ro.build.user、HOST ← ro.build.host、
        //   SKU ← ro.boot.hardware.sku、ODM_SKU ← ro.boot.product.hardware.sku）：
        // 属性侧已按模板改写，Java 层常量必须取同一份 custom_props 的值，
        // 否则检测器会拿 Build 常量与 libc/getprop/属性区比对出不一致。
        // 模板未配置时跳过，与属性侧（同样不改写）保持一致；换模板自动跟随。
        let custom_prop = |key: &str| -> Option<String> {
            merged_config
                .custom_props
                .as_ref()
                .and_then(|props| props.get(key))
                .cloned()
        };
        let build_user = custom_prop("ro.build.user");
        let build_host = custom_prop("ro.build.host");
        let hardware_sku = custom_prop("ro.boot.hardware.sku");
        let odm_sku = custom_prop("ro.boot.product.hardware.sku");
        // Build.* 的这几个静态字段在 zygote 启动时就从真实系统属性初始化，只改
        // getprop/属性区不会改变 Java 常量；必须按模板 custom_props 里的真实值同步覆写，
        // 否则 Build.TYPE/TAGS/BOOTLOADER/RADIO/CHARACTERISTICS 会残留 LineageOS 真机值。
        let build_type = custom_prop("ro.build.type");
        let build_tags = custom_prop("ro.build.tags");
        let build_bootloader = custom_prop("ro.bootloader");
        let build_radio = custom_prop("gsm.version.baseband");
        let build_characteristics = merged_config
            .characteristics
            .clone()
            .or_else(|| custom_prop("ro.build.characteristics"));
        set_string_fields(
            &jenv,
            build_class,
            &[
                (c"MANUFACTURER", field_str(&merged_config.manufacturer)),
                (c"BRAND", field_str(&merged_config.brand)),
                (c"MODEL", field_str(&merged_config.model)),
                (c"DEVICE", field_str(&merged_config.device)),
                (c"PRODUCT", field_str(&merged_config.product)),
                (c"HARDWARE", field_str(&merged_config.hardware)),
                (c"BOARD", field_str(&merged_config.board)),
                // API 29+ 存在；Build.SOC_MODEL 的属性来源是 ro.soc.model
                (c"SOC_MODEL", field_str(&merged_config.soc_model)),
                // API 31+ 存在；Build.SOC_MANUFACTURER 的属性来源是 ro.soc.manufacturer
                (c"SOC_MANUFACTURER", soc_manufacturer),
                (c"FINGERPRINT", field_str(&merged_config.fingerprint)),
                (c"ID", field_str(&merged_config.build_id)),
                // Build.DISPLAY 的属性来源是 ro.build.display.id（单一属性，无分区副本）
                (c"DISPLAY", field_str(&merged_config.display_id)),
                // 兼容旧版字段读取（Android 8+ getSerial() 走 binder 服务，见 hooks/binder.rs）
                (c"SERIAL", serial.as_deref()),
            ],
        )?;
        // 这 4 个字段按可选字段写入：个别 ROM/API 级别可能不存在（如较老的
        // Android 没有 ODM_SKU），字段缺失时静默跳过，不留挂起异常。
        set_optional_string_fields(
            &jenv,
            build_class,
            &[
                (c"USER", field_str(&build_user)),
                (c"HOST", field_str(&build_host)),
                (c"SKU", field_str(&hardware_sku)),
                (c"ODM_SKU", field_str(&odm_sku)),
                (c"TYPE", field_str(&build_type)),
                (c"TAGS", field_str(&build_tags)),
                (c"BOOTLOADER", field_str(&build_bootloader)),
                (c"RADIO", field_str(&build_radio)),
                (c"CHARACTERISTICS", field_str(&build_characteristics)),
            ],
        )?;

        fake_attestation_fields(&jenv, build_class, merged_config)?;
        fake_version_fields(&jenv, merged_config)?;
        fake_abi_fields(&jenv, build_class, merged_config)?;
        if let Some(utc) = merged_config.build_date_utc {
            set_build_long_field(&jenv, build_class, c"TIME", utc.saturating_mul(1000))?;
        }

        Ok(())
    })();

    // 无论成败都回收局部引用（Build 类只在这里用一次）。
    jenv.delete_local_ref(build_class);
    result
}

/// 写入一组静态字符串字段；未配置（`None`）的字段跳过。
fn set_string_fields(
    env: &RawEnv,
    class: jni_sys::jclass,
    fields: &[(&CStr, Option<&str>)],
) -> anyhow::Result<()> {
    for (name, value) in fields {
        if let Some(value) = value {
            set_build_field(env, class, name, value)?;
        }
    }
    Ok(())
}

/// 写入一组「本 ROM 可能不存在」的可选静态字符串字段：未配置值或字段缺失时跳过。
///
/// `get_static_field_id` 在字段缺失时会清掉挂起的 `NoSuchFieldError`，
/// 因此探测失败不会给后续 JNI 调用留下挂起异常。
fn set_optional_string_fields(
    env: &RawEnv,
    class: jni_sys::jclass,
    fields: &[(&CStr, Option<&str>)],
) -> anyhow::Result<()> {
    for (field_name, value) in fields {
        let Some(value) = value else {
            continue;
        };

        if env
            .get_static_field_id(class, field_name, c"Ljava/lang/String;")
            .is_none()
        {
            debug!(
                "Build.{} absent on this ROM, fake skipped",
                field_name.to_string_lossy()
            );
            continue;
        }

        set_build_field(env, class, field_name, value)?;
    }

    Ok(())
}

/// 伪装 Android 15+ 的 attestation 身份字段（`Build.*_FOR_ATTESTATION`）。
///
/// 这组字段由 zygote 预初始化 `android.os.Build` 时按 `ro.product.*_for_attestation`
/// （缺失时回落 `ro.product.vendor.*`）算好、fork 后继承；而该属性落在
/// `build_attestation_prop` 上下文——app 域连 area 都不映射，属性侧 COW 改不动 app 看到的
/// 字段值，因此只能在 Java 层改写。字段在本 ROM 上不存在（Android < 15 或 ROM 未导出）
/// 时静默跳过。
///
/// 值与公开身份字段同源：`MANUFACTURER` ← manufacturer、`BRAND` ← brand、
/// `DEVICE` ← device、`MODEL` ← model、`PRODUCT` ← product（回落 name）。
fn fake_attestation_fields(
    env: &RawEnv,
    build_class: jni_sys::jclass,
    merged_config: &MergedAppConfig,
) -> anyhow::Result<()> {
    set_attestation_field(
        env,
        build_class,
        &[
            (
                c"MANUFACTURER_FOR_ATTESTATION",
                field_str(&merged_config.manufacturer),
            ),
            (c"BRAND_FOR_ATTESTATION", field_str(&merged_config.brand)),
            (c"DEVICE_FOR_ATTESTATION", field_str(&merged_config.device)),
            (c"MODEL_FOR_ATTESTATION", field_str(&merged_config.model)),
            (
                c"PRODUCT_FOR_ATTESTATION",
                field_str(&merged_config.product).or_else(|| field_str(&merged_config.name)),
            ),
        ],
    )
}

/// 写入「本 ROM 可能不存在」的 attestation 字段：未配置值或字段缺失时只记 debug 日志并跳过。
///
/// `get_static_field_id` 在字段缺失时会清掉挂起的 `NoSuchFieldError`，
/// 因此探测失败不会给后续 JNI 调用留下挂起异常。
fn set_attestation_field(
    env: &RawEnv,
    build_class: jni_sys::jclass,
    fields: &[(&CStr, Option<&str>)],
) -> anyhow::Result<()> {
    for (field_name, value) in fields {
        let Some(value) = value else {
            continue;
        };

        if env
            .get_static_field_id(build_class, field_name, c"Ljava/lang/String;")
            .is_none()
        {
            debug!(
                "Build.{} absent on this ROM, attestation fake skipped",
                field_name.to_string_lossy()
            );
            continue;
        }

        set_build_field(env, build_class, field_name, value)?;
    }

    Ok(())
}

/// 伪装 ABI 字段：小米 8 支持 32 位，而小米 13/14/15 模板是纯 64 位。
/// 属性里的 `ro.product.cpu.abilist` 只影响后续 getprop，不会改掉 zygote 预初始化的
/// Build.SUPPORTED_ABIS / CPU_ABI 等静态字段，所以这里按模板显式重写。
fn fake_abi_fields(
    env: &RawEnv,
    build_class: jni_sys::jclass,
    merged_config: &MergedAppConfig,
) -> anyhow::Result<()> {
    let Some(props) = &merged_config.custom_props else {
        return Ok(());
    };
    let Some(raw) = props.get("ro.product.cpu.abilist") else {
        return Ok(());
    };
    if raw.as_str() == "__DELETE__" || raw.as_str() == "__EMPTY__" {
        return Ok(());
    }
    let abis: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .collect();
    if abis.is_empty() {
        return Ok(());
    }

    if let Some(first) = abis.first() {
        set_build_field(env, build_class, c"CPU_ABI", first)?;
    }
    set_build_field(
        env,
        build_class,
        c"CPU_ABI2",
        abis.get(1).copied().unwrap_or(""),
    )?;

    let abis32: Vec<&str> = abis
        .iter()
        .copied()
        .filter(|abi| !abi.contains("64"))
        .collect();
    let abis64: Vec<&str> = abis
        .iter()
        .copied()
        .filter(|abi| abi.contains("64"))
        .collect();
    let _ = env.set_static_string_array_field(build_class, c"SUPPORTED_ABIS", &abis);
    let _ = env.set_static_string_array_field(build_class, c"SUPPORTED_32_BIT_ABIS", &abis32);
    let _ = env.set_static_string_array_field(build_class, c"SUPPORTED_64_BIT_ABIS", &abis64);
    Ok(())
}

fn fake_version_fields(env: &RawEnv, merged_config: &MergedAppConfig) -> anyhow::Result<()> {
    let version_class = env
        .find_class(c"android/os/Build$VERSION")
        .context("Failed to find Build.VERSION class")?;

    let result = (|| -> anyhow::Result<()> {
        set_string_fields(
            env,
            version_class,
            &[(c"RELEASE", field_str(&merged_config.android_version))],
        )?;

        // `__DELETE__`（NumberSetting::Delete）不伪装该字段：与字符串字段的
        // `__DELETE__` 语义一致——只由 delete_props 列表在 companion 侧删除属性，
        // Java 层字段保持系统原值。
        if let Some(sdk_int) = merged_config.sdk_int.and_then(NumberSetting::value) {
            set_build_int_field(env, version_class, c"SDK_INT", sdk_int as i32)?;
        }
        if let Some(first_api_level) = merged_config.first_api_level {
            set_optional_build_int_field(
                env,
                version_class,
                c"FIRST_API_LEVEL",
                first_api_level as i32,
            )?;
            // API 31+ 的公开字段；Duck 等检测器会拿它和 ro.product.first_api_level
            // 对照，不一起改就会留真机旧值（如小米 8 的 27）。
            set_optional_build_int_field(
                env,
                version_class,
                c"DEVICE_INITIAL_SDK_INT",
                first_api_level as i32,
            )?;
        }

        set_string_fields(
            env,
            version_class,
            &[
                // Build.VERSION.INCREMENTAL 的属性来源是 ro.build.version.incremental
                (c"INCREMENTAL", field_str(&merged_config.incremental)),
                // Build.VERSION.SECURITY_PATCH 的属性来源是 ro.build.version.security_patch
                (c"SECURITY_PATCH", field_str(&merged_config.security_patch)),
            ],
        )?;
        // 正式版 Android 的 codename 恒为 REL（真机固件 build.prop 已核对）；
        // BASE_OS 只有模板显式给了 ro.build.version.base_os 时才改，避免凭空造值。
        let base_os = merged_config
            .custom_props
            .as_ref()
            .and_then(|props| props.get("ro.build.version.base_os"))
            .cloned();
        set_optional_string_fields(
            env,
            version_class,
            &[
                (c"CODENAME", Some("REL")),
                (c"BASE_OS", field_str(&base_os)),
            ],
        )?;

        Ok(())
    })();

    env.delete_local_ref(version_class);
    result
}

fn set_build_field(
    env: &RawEnv,
    build_class: jni_sys::jclass,
    field_name: &CStr,
    value: &str,
) -> anyhow::Result<()> {
    let field_id = env
        .get_static_field_id(build_class, field_name, c"Ljava/lang/String;")
        .with_context(|| {
            format!(
                "Failed to get field ID for Build.{}",
                field_name.to_string_lossy()
            )
        })?;

    let new_value = env
        .new_string(value)
        .with_context(|| format!("Failed to create string for {value}"))?;

    env.set_static_object_field(build_class, field_id, new_value);
    // 局部引用用完即释，避免字段多时堆积。
    env.delete_local_ref(new_value);

    Ok(())
}

fn set_build_int_field(
    env: &RawEnv,
    build_class: jni_sys::jclass,
    field_name: &CStr,
    value: i32,
) -> anyhow::Result<()> {
    let field_id = env
        .get_static_field_id(build_class, field_name, c"I")
        .with_context(|| {
            format!(
                "Failed to get field ID for Build.{}",
                field_name.to_string_lossy()
            )
        })?;

    env.set_static_int_field(build_class, field_id, value);

    Ok(())
}

fn set_optional_build_int_field(
    env: &RawEnv,
    build_class: jni_sys::jclass,
    field_name: &CStr,
    value: i32,
) -> anyhow::Result<()> {
    let Some(field_id) = env.get_static_field_id(build_class, field_name, c"I") else {
        return Ok(());
    };
    env.set_static_int_field(build_class, field_id, value);
    Ok(())
}

fn set_build_long_field(
    env: &RawEnv,
    build_class: jni_sys::jclass,
    field_name: &CStr,
    value: i64,
) -> anyhow::Result<()> {
    let field_id = env
        .get_static_field_id(build_class, field_name, c"J")
        .with_context(|| {
            format!(
                "Failed to get field ID for Build.{}",
                field_name.to_string_lossy()
            )
        })?;
    env.set_static_long_field(build_class, field_id, value);
    Ok(())
}
