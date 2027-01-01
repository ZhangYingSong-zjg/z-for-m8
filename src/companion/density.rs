// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2025-2026 Seyud
// Device Faker: https://github.com/Seyud/device_faker

//! 密度（`wm density`）与分辨率（`wm size`）读写与恢复。

use crate::config::{SCREEN_DIM_MAX, SCREEN_DIM_MIN};

pub(super) fn run_wm(subcommand: &str, args: &[&str]) -> anyhow::Result<String> {
    let mut command = std::process::Command::new("/system/bin/wm");
    command.arg(subcommand).args(args);

    let output =
        match command.output() {
            Ok(output) => output,
            Err(first_error) => {
                // Some root environments expose Android tools through PATH only.
                let mut fallback = std::process::Command::new("wm");
                fallback.arg(subcommand).args(args).output().map_err(|second_error| {
                anyhow::anyhow!(
                    "failed to execute /system/bin/wm ({first_error}) or wm ({second_error})"
                )
            })?
            }
        };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        anyhow::bail!(
            "wm {subcommand} {:?} failed with status {}: {}",
            args,
            output.status,
            stderr.trim()
        );
    }

    let mut text = stdout.into_owned();
    if !stderr.trim().is_empty() {
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&stderr);
    }
    Ok(text)
}

pub(super) fn run_wm_density(args: &[&str]) -> anyhow::Result<String> {
    run_wm("density", args)
}

pub(super) fn query_density_override() -> anyhow::Result<Option<u32>> {
    let output = run_wm_density(&[])?;
    for line in output.lines() {
        let Some((label, value)) = line.split_once(':') else {
            continue;
        };
        if !label.trim().eq_ignore_ascii_case("override density") {
            continue;
        }

        let value = value.trim();
        if value.is_empty() || value.eq_ignore_ascii_case("reset") || value == "0" {
            return Ok(None);
        }

        let density = value
            .parse::<u32>()
            .map_err(|e| anyhow::anyhow!("invalid Override density value '{value}': {e}"))?;
        return Ok(Some(density));
    }

    // AOSP omits the Override density line when no override is active.
    Ok(None)
}

pub(super) fn set_density(density: Option<u32>) -> anyhow::Result<()> {
    let density_string;
    let args = if let Some(density) = density {
        density_string = density.to_string();
        vec![density_string.as_str()]
    } else {
        vec!["reset"]
    };
    run_wm_density(&args).map(|_| ())
}

pub(super) fn restore_density(original_density: Option<u32>) -> anyhow::Result<()> {
    set_density(original_density)
}

/// 归一化 `宽x高`（兼容大写 X），两端都必须落在 240–10000 像素内。
pub(super) fn normalize_wm_size(value: &str) -> anyhow::Result<String> {
    let trimmed = value.trim();
    let Some((width_text, height_text)) = trimmed.split_once(['x', 'X']) else {
        anyhow::bail!("invalid wm size '{value}' (expected WxH)");
    };
    let width = width_text
        .trim()
        .parse::<u32>()
        .map_err(|e| anyhow::anyhow!("invalid wm size width in '{value}': {e}"))?;
    let height = height_text
        .trim()
        .parse::<u32>()
        .map_err(|e| anyhow::anyhow!("invalid wm size height in '{value}': {e}"))?;
    if !(SCREEN_DIM_MIN..=SCREEN_DIM_MAX).contains(&width)
        || !(SCREEN_DIM_MIN..=SCREEN_DIM_MAX).contains(&height)
    {
        anyhow::bail!(
            "wm size {width}x{height} is outside the supported range {SCREEN_DIM_MIN}..={SCREEN_DIM_MAX}"
        );
    }
    Ok(format!("{width}x{height}"))
}

/// 读当前 `wm size` 的 Override size；无覆盖（或 reset）时返回 None。
pub(super) fn query_size_override() -> anyhow::Result<Option<String>> {
    let output = run_wm("size", &[])?;
    for line in output.lines() {
        let Some((label, value)) = line.split_once(':') else {
            continue;
        };
        if !label.trim().eq_ignore_ascii_case("override size") {
            continue;
        }
        let value = value.trim();
        if value.is_empty() || value.eq_ignore_ascii_case("reset") || value == "0x0" {
            return Ok(None);
        }
        return Ok(Some(normalize_wm_size(value)?));
    }
    Ok(None)
}

pub(super) fn set_size(size: Option<&str>) -> anyhow::Result<()> {
    match size {
        Some(size) => {
            let normalized = normalize_wm_size(size)?;
            run_wm("size", &[normalized.as_str()]).map(|_| ())
        }
        None => run_wm("size", &["reset"]).map(|_| ()),
    }
}

pub(super) fn restore_size(original_size: Option<&str>) -> anyhow::Result<()> {
    set_size(original_size)
}
