// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2025-2026 Seyud
// Device Faker: https://github.com/Seyud/device_faker

//! 构建期用 rsbinder-aidl 把前台观察相关的 AIDL 编译成 Rust 绑定。
//!
//! - `IUidObserver`：系统侧回调我们的接口（onUidStateChanged 等），事务码与
//!   真实 AOSP `android.app.IUidObserver` 一致（1..=6）。
//! - `IActivityManager`：最小代理，`registerUidObserver` 必须保持在接口第 2 位
//!   （code=2），与真实 IActivityManager 的 native 侧稳定区段一致。

use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    println!("cargo:rerun-if-changed=aidl/android/app/IUidObserver.aidl");
    println!("cargo:rerun-if-changed=aidl/android/app/IActivityManager.aidl");
    // 版本 banner 要嵌短 git hash + 构建时间：切 commit / 打 tag / 改源码后必须
    // 重跑本脚本，否则 banner 里的 hash 与时间会停留在上一次构建（实测：只改
    // src/ 时 build.rs 不会重跑，时间戳不更新）。
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=third_party");

    emit_build_ident();
    build_native_hook_libs();

    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR must be set by cargo");

    // 两个接口同属 android.app 包，一次生成避免重复 pub mod android::app。
    // 必须 async support（rsbinder 0.5.3 的 declare_binder_interface! 在 async
    // feature 下才生成 BnX::new_binder 同步服务；见 Cargo.toml 注释）。
    rsbinder_aidl::Builder::new()
        .include_dir(PathBuf::from("aidl"))
        .set_async_support(true)
        .source(PathBuf::from("aidl/android/app/IUidObserver.aidl"))
        .source(PathBuf::from("aidl/android/app/IActivityManager.aidl"))
        .output(PathBuf::from(&out_dir).join("fg_binder.rs"))
        .generate()
        .expect("failed to generate fg binder bindings");
}

/// 注入构建标识：短 git hash（工作区脏则加 `-dirty`）+ 构建时间（epoch 秒）。
fn emit_build_ident() {
    let hash =
        git_output(&["rev-parse", "--short", "HEAD"]).unwrap_or_else(|| "unknown".to_string());
    let dirty = git_output(&["status", "--porcelain", "--untracked-files=no"])
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let ident = if dirty { format!("{hash}-dirty") } else { hash };
    println!("cargo:rustc-env=DF_GIT_HASH={ident}");

    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    println!("cargo:rustc-env=DF_BUILD_EPOCH={epoch}");
}

/// 跑 git 并取 stdout（trim 后）。git 不可用 / 非 git 源码树时返回 `None`。
fn git_output(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// 静态编译 ShadowHook v2.0.1 + ByteHook v1.1.2（均为字节跳动开源、MIT），
/// 由模块 .so 自带，供后加载 App 私有 .so 的 GOT hook 使用。
///
/// 注意：两个库各带一份逐字相同的 `bytesig.c`（全局符号 `bytesig_init` 等），
/// 静态打进同一个 .so 会符号冲突，所以只编译 ByteHook 的 `bytesig.c`，
/// ShadowHook 侧直接复用同一实现。
fn build_native_hook_libs() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("android") {
        return;
    }
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let (sh_arch, sh_arch_files): (&str, &[&str]) = match arch.as_str() {
        "aarch64" => ("arm64", &["sh_a64.c", "sh_inst.c", "sh_glue.S"]),
        "arm" => (
            "arm",
            &[
                "sh_a32.c", "sh_inst.c", "sh_t16.c", "sh_t32.c", "sh_txx.c", "sh_glue.S",
            ],
        ),
        _ => return,
    };

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let sh_root = manifest_dir.join("third_party/shadowhook/src/main/cpp");
    let bh_root = manifest_dir.join("third_party/bytehook/src/main/cpp");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    let common_flags = |build: &mut cc::Build| {
        build
            .cargo_metadata(false)
            .flag("-std=c11")
            .flag("-O2")
            .flag("-fPIC")
            .flag("-ffunction-sections")
            .flag("-fdata-sections")
            .flag("-fvisibility=hidden");
    };

    // ShadowHook：编译除 common/bytesig.c 外的全部平台无关源 + 当前架构汇编。
    let mut sh = cc::Build::new();
    common_flags(&mut sh);
    for dir in [
        sh_root.clone(),
        sh_root.join("include"),
        sh_root.join("arch").join(sh_arch),
        sh_root.join("common"),
        sh_root.join("third_party/xdl"),
        sh_root.join("third_party/bsd"),
        sh_root.join("third_party/lss"),
    ] {
        sh.include(dir);
    }
    for file in [
        "shadowhook.c",
        "sh_elf.c",
        "sh_enter.c",
        "sh_hub.c",
        "sh_island.c",
        "sh_jni.c",
        "sh_linker.c",
        "sh_recorder.c",
        "sh_safe.c",
        "sh_switch.c",
        "sh_task.c",
        "sh_xdl.c",
    ] {
        sh.file(sh_root.join(file));
    }
    for file in sh_arch_files {
        sh.file(sh_root.join("arch").join(sh_arch).join(file));
    }
    for file in ["sh_errno.c", "sh_log.c", "sh_ref.c", "sh_trampo.c", "sh_util.c"] {
        sh.file(sh_root.join("common").join(file));
    }
    for file in ["xdl.c", "xdl_iterate.c", "xdl_linker.c", "xdl_lzma.c", "xdl_util.c"] {
        sh.file(sh_root.join("third_party/xdl").join(file));
    }
    sh.compile("shadowhook");

    // ByteHook：全部 *.c（含 bytesig.c）与头文件。
    let mut bh = cc::Build::new();
    common_flags(&mut bh);
    for dir in [
        bh_root.clone(),
        bh_root.join("include"),
        bh_root.join("third_party/bsd"),
        bh_root.join("third_party/lss"),
        sh_root.join("include"),
    ] {
        bh.include(dir);
    }
    for file in [
        "bh_array.c",
        "bh_cfi.c",
        "bh_dl.c",
        "bh_dl_iterate.c",
        "bh_dl_monitor.c",
        "bh_elf.c",
        "bh_elf_manager.c",
        "bh_elf_relocator.c",
        "bh_hub.c",
        "bh_jni.c",
        "bh_linker.c",
        "bh_linker_mutex.c",
        "bh_log.c",
        "bh_recorder.c",
        "bh_safe.c",
        "bh_sleb128.c",
        "bh_switch.c",
        "bh_task.c",
        "bh_task_manager.c",
        "bh_trampo.c",
        "bh_util.c",
        "bytehook.c",
        "bytesig.c",
    ] {
        bh.file(bh_root.join(file));
    }
    bh.compile("bytehook");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    // GNU ld 按顺序扫描静态库：ByteHook 在前（引用 shadowhook_* / 提供 bytesig_*），
    // ShadowHook 在后解析这些符号。
    println!("cargo:rustc-link-lib=static=bytehook");
    println!("cargo:rustc-link-lib=static=shadowhook");
    println!("cargo:rustc-link-lib=log");
}
