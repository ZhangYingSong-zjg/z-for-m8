// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2025-2026 Seyud
// Device Faker: https://github.com/Seyud/device_faker

#[cfg(target_os = "android")]
mod atexit;
mod collections;
mod companion;
mod config;
mod cow_props;
mod fake;
#[cfg(target_os = "android")]
mod fg_observer;
#[cfg(target_os = "android")]
mod file_logger;
mod hooks;
mod jni_raw;
mod procmaps;
mod prop_backend;
mod spec;
mod sys;
mod system_pkgs;

use crate::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

use companion::{CompanionRequest, WriteSelfcheckRequest, handle_companion_request, spoof_system_props_via_companion};
use config::{Config, MergedAppConfig, NumberSetting, SCREEN_DIM_MAX, SCREEN_DIM_MIN};
use fake::fake_build_fields;
use jni::EnvUnowned;
use jni_raw::RawEnv;
use log::{LevelFilter, error, info, warn};
use zygisk_api::{
    ZygiskModule,
    api::{V4, ZygiskApi, v4::ZygiskOption},
    raw::ZygiskRaw,
};

pub(crate) const CONFIG_PATH: &str = "/data/adb/z-for-m8/config/config.toml";

/// 版本 banner 用的构建标识，格式为
/// `v<版本> (<git hash>, built <YYYY-MM-DD HH:MM:SS ±HH:MM>) <仓库地址>`，例如
/// `v0.1.0 (16e269f, built 2026-12-24 04:28:53 +08:00) <https://github.com/ZhangYingSong-zjg/z-for-m8>`。
///
/// - `DF_GIT_HASH` / `DF_BUILD_EPOCH` 由 `build.rs` 在编译期注入（工作区脏会带 `-dirty`）；
/// - 时间按**设备本地时区**渲染并附 UTC 偏移——真机上排查「时钟/时区」相关问题时，
///   能一眼看出这份日志是哪个构建、在什么本地时间编出来的；
/// - 用 `localtime_r` 而不是引 `chrono`：这里只需要一个时间点，不值得为它加依赖。
pub(crate) fn build_ident() -> String {
    let version = env!("CARGO_PKG_VERSION");
    let hash = option_env!("DF_GIT_HASH").unwrap_or("unknown");
    let built = option_env!("DF_BUILD_EPOCH")
        .and_then(format_epoch_local)
        .unwrap_or_else(|| "unknown".to_string());

    format!("v{version} ({hash}, built {built}) <https://github.com/ZhangYingSong-zjg/z-for-m8>")
}

/// epoch 秒 → 设备本地时间字符串（`YYYY-MM-DD HH:MM:SS ±HH:MM`），失败返回 `None`。
///
/// 只在 android/linux 目标上可用（`localtime_r` 是 bionic/libc 符号，见 [`sys`]）；
/// 其它目标（本地 `cargo check` 主机侧）不做本地时间格式化。
#[cfg(any(target_os = "android", target_os = "linux"))]
fn format_epoch_local(epoch: &str) -> Option<String> {
    let secs = epoch.trim().parse::<i64>().ok()?;
    sys::local_time(secs).map(|tm| sys::format_local_offset(&tm))
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
fn format_epoch_local(_epoch: &str) -> Option<String> {
    None
}

#[derive(Default)]
struct MyModule;

/// 当前 App 进程是否安装了需要常驻的 hook（Binder/PLT/JNI/时区）。
/// Zygisk Next 的 pre_app_specialize 在独立 app 子进程里执行，静态量不会污染其他 App。
static KEEP_RESIDENT: AtomicBool = AtomicBool::new(false);

impl ZygiskModule for MyModule {
    type Api = V4;

    fn on_load(&self, mut api: ZygiskApi<V4>, _env: EnvUnowned) {
        #[cfg(target_os = "android")]
        file_logger::init_buffer_only();
        // 尽早拉起 companion：它负责把用户配置预渲染成 per-package spec，
        // 这样第一批 app 启动时 spec 已经就绪。
        let _ = companion::send_companion_command(&mut api, &companion::CompanionRequest::Ping);
    }

    fn pre_app_specialize(
        &self,
        mut api: ZygiskApi<V4>,
        mut env: EnvUnowned,
        args: &mut <V4 as ZygiskRaw>::AppSpecializeArgs,
    ) {
        if let Err(err) = self.handle_app_specialize(&mut api, &mut env, args) {
            error!("pre_app_specialize failed: {err:?}");
        }
    }

    fn post_app_specialize(
        &self,
        mut api: ZygiskApi<V4>,
        mut env: EnvUnowned,
        _args: &<V4 as ZygiskRaw>::AppSpecializeArgs,
    ) {
        if KEEP_RESIDENT.load(Ordering::Acquire) {
            hooks::post_specialize(&mut api, &mut env);
            // 安装了 Binder / PLT / JNI hook 的进程必须保留模块 .so，否则 hook 回调会跳空。
        } else {
            api.set_option(ZygiskOption::DlCloseModuleLibrary);
        }
    }

    fn pre_server_specialize(
        &self,
        mut api: ZygiskApi<V4>,
        _env: EnvUnowned,
        _args: &mut <V4 as ZygiskRaw>::ServerSpecializeArgs,
    ) {
        api.set_option(ZygiskOption::DlCloseModuleLibrary);
    }
}

impl MyModule {
    fn handle_app_specialize(
        &self,
        api: &mut ZygiskApi<V4>,
        env: &mut EnvUnowned,
        args: &mut <V4 as ZygiskRaw>::AppSpecializeArgs,
    ) -> anyhow::Result<()> {
        let result = self.do_handle_app_specialize(api, env, args);

        // 在 pre_app_specialize 退出前统一 flush，确保 on_load + specialize 期间
        // 产生的所有日志都能发给 companion 落盘。
        if let Err(e) = flush_log_buffer_to_companion(api) {
            // 这里不能用 error!，否则会产生新的日志又无法 flush。
            // 静默失败，日志将丢失。
            let _ = e;
        }

        result
    }

    fn do_handle_app_specialize(
        &self,
        api: &mut ZygiskApi<V4>,
        env: &mut EnvUnowned,
        args: &mut <V4 as ZygiskRaw>::AppSpecializeArgs,
    ) -> anyhow::Result<()> {
        let package_name = Self::extract_package_name(env, args)?;
        let user_id = Self::extract_android_user_id(args);
        let package_with_user = format!("{package_name}@{user_id}");
        let uid = *args.uid as u32;

        // AppZygote 辅助进程（如 xxx_zygote）会保留 zygote 继承下来的资源 fd，
        // 并在 fork 后按路径重开；这类进程不装文件隐藏 hook，避免我们自己把重开路径藏掉。
        if is_zygote_helper_process() {
            api.set_option(ZygiskOption::DlCloseModuleLibrary);
            return Ok(());
        }
        // 系统 App（SystemUI / 桌面 / 设置等）虽然也常用 >=10000 的 appId，
        // 但它们依赖框架资源与 overlay，不能装「隐藏 ROM 路径」的全局 hook，否则可能起不来或崩溃。
        let ordinary_app = is_ordinary_app_uid(uid) && !system_pkgs::is_system_package(&package_name);

        // companion 侧现在自己管理会话状态和恢复逻辑；
        // Zygisk 模块侧不再需要跨应用恢复（ACTIVE_RESET_SESSION 已移除）。

        let config = match load_config_for(api, &package_with_user, &package_name) {
            Ok(Some(cfg)) => cfg,
            Ok(None) => {
                if ordinary_app && hooks::install_rom_hide(api, env) {
                    KEEP_RESIDENT.store(true, Ordering::Release);
                } else {
                    api.set_option(ZygiskOption::DlCloseModuleLibrary);
                }
                return Ok(());
            }
            Err(err) => {
                error!("Failed to load config: {err:#}");
                if ordinary_app && hooks::install_rom_hide(api, env) {
                    KEEP_RESIDENT.store(true, Ordering::Release);
                } else {
                    api.set_option(ZygiskOption::DlCloseModuleLibrary);
                }
                return Ok(());
            }
        };

        configure_log_level(config.debug);

        if config.debug {
            info!(
                "Config loaded with {} apps and {} templates",
                config.apps.len(),
                config.templates.len()
            );
        }

        // 同一包名被多个模板声明时，只有书写顺序最先的那个生效，其余被静默丢弃。
        // 这是最常见的「配了 A 机型却生效了 B 机型」成因，必须留痕。
        // 注意：非 debug 下日志级别为 Off，此告警只在 debug = true 时落盘；
        // 用户侧的主要提示在 WebUI（保存/列表处）。
        if config.debug {
            for key in [package_with_user.as_str(), package_name.as_str()] {
                let claimants = config.conflicting_templates_for_package(key);
                if claimants.len() > 1 {
                    warn!(
                        "Package {key} is claimed by {} templates [{}]; only '{}' takes effect, \
                         the rest are silently ignored. Assign a package to at most one template.",
                        claimants.len(),
                        claimants.join(", "),
                        claimants[0]
                    );
                }
            }
        }

        let merged = config
            .get_merged_config(&package_with_user)
            .or_else(|| config.get_merged_config(&package_name));

        let Some(merged) = merged else {
            if config.debug {
                info!("App {package_name} (user {user_id}) not in config, unloading module");
            }
            if ordinary_app && hooks::install_rom_hide(api, env) {
                KEEP_RESIDENT.store(true, Ordering::Release);
            } else {
                api.set_option(ZygiskOption::DlCloseModuleLibrary);
            }
            return Ok(());
        };

        if merged.force_denylist_unmount {
            api.set_option(ZygiskOption::ForceDenylistUnmount);
            if config.debug {
                info!("Force denylist unmount enabled for {package_name}");
            }
        }

        // ── 统一执行流（按需调度）──────────────────────────────────────────
        // ① JNI 字段覆写（始终执行；失败只记日志，不影响后续 COW）
        if let Err(err) = fake_build_fields(env, &merged) {
            error!("Build field faking failed: {err:#}");
        }
        if config.debug {
            info!("Build fields faked successfully");
        }

        // ①-bis 清除 /proc/self/maps 中匹配模式的属性映射（anti-detection）
        if !merged.hide_maps.is_empty() {
            cow_props::unmap_prop_areas(&merged.hide_maps);
        }

        // ② 属性伪装：进程内 COW（per-process，覆盖 native 读取，零模块驻留）。
        //    companion_resetprop = true 时并不跳过 COW，而是 hybrid——COW 之后再让
        //    companion 做全局 resetprop（getprop 与进程内读取一致），见分支内说明。
        let (prop_map, explicit_props) = Config::build_merged_property_map_with_explicit(&merged);
        if config.debug {
            info!(
                "Property map: {} entries ({} explicit custom_props)",
                prop_map.len(),
                explicit_props.len()
            );
        }

        // 屏幕分辨率会话参数：宽高都合法（240–10000）才随前台会话覆盖 wm size。
        let wm_size: Option<String> = match (merged.screen_width, merged.screen_height) {
            (Some(w), Some(h))
                if (SCREEN_DIM_MIN..=SCREEN_DIM_MAX).contains(&w)
                    && (SCREEN_DIM_MIN..=SCREEN_DIM_MAX).contains(&h) =>
            {
                Some(format!("{w}x{h}"))
            }
            _ => None,
        };

        if merged.companion_resetprop {
            // 全属性走 companion resetprop（getprop 和进程内读取一致）。
            //
            // 同时在进程内做一遍 COW（hybrid）：
            //   1. 消除 D1 冷启动窗口 —— 全局 properties 要等 `FG == 包名` 事件才 apply，
            //      在这之前 app 早期读取会看到真值；进程内 patch 发生在
            //      `pre_app_specialize`，早于任何 app 代码。
            //   2. 修复「app 域不可读的属性区」（如 HyperOS 的 vendor_default_prop）：
            //      companion 写得进文件但 app 读不到，只有进程内私有副本可见。
            //   3. COW 克隆会把被克隆节点的 `context_` 改写成 app 可读 context
            //      （见 `PropBackend::repoint_area_and_relabel`），否则 bionic 在
            //      specialize 后的 SELinux 复查会 munmap 掉克隆（真机实测）。
            // 全局与进程内写的是同一批值，getprop 与进程内读取仍然一致。
            let _ = cow_props::apply_cow_spoof(&prop_map, &explicit_props);

            let delete_props = Config::build_delete_props_list(&merged);
            if !prop_map.is_empty()
                || !delete_props.is_empty()
                || merged.dpi.is_some()
                || wm_size.is_some()
            {
                if let Err(e) = spoof_system_props_via_companion(
                    api,
                    &prop_map,
                    &explicit_props,
                    &delete_props,
                    &package_name,
                    merged.dpi,
                    wm_size.as_deref(),
                    config.debug,
                ) {
                    error!("Companion resetprop/dpi/size (full) failed: {e:?}");
                } else if config.debug {
                    info!(
                        "Companion resetprop/dpi/size (full): {} set + {} delete, dpi={:?}, wm_size={:?} for {package_name}",
                        prop_map.len(),
                        delete_props.len(),
                        merged.dpi,
                        wm_size
                    );
                }
            }
        } else {
            // 严格 COW：COW 无法处理的属性不再降级为全局 resetprop——
            // 自动 fallback 会修改全局属性（getprop/其他 app 可见），破坏
            // COW 模式的 per-process 隔离承诺。需要全局生效（getprop 子进程
            // 可见、__DELETE__ 删除属性）时显式开启 companion_resetprop。
            let unfound_props = match cow_props::apply_cow_spoof(&prop_map, &explicit_props) {
                Ok(unfound) => unfound,
                Err(e) => {
                    error!("COW spoof failed: {e:?}");
                    Vec::new()
                }
            };

            for (key, value) in &unfound_props {
                warn!(
                    "Strict COW cannot apply '{key}' ({} bytes) for {package_name}; \
                     enable companion_resetprop for global fallback",
                    value.len()
                );
            }

            let delete_props = Config::build_delete_props_list(&merged);
            for key in &delete_props {
                warn!(
                    "Strict COW cannot delete '{key}' for {package_name}; \
                     enable companion_resetprop to use __DELETE__"
                );
            }

            // dpi / wm size 与属性伪装无关（companion 经 wm density/size 修改全局设置），
            // 配置了仍走 companion。
            if merged.dpi.is_some() || wm_size.is_some() {
                let empty: HashMap<String, String> = HashMap::default();
                let no_explicit: HashSet<String> = HashSet::default();
                if let Err(e) = spoof_system_props_via_companion(
                    api,
                    &empty,
                    &no_explicit,
                    &[],
                    &package_name,
                    merged.dpi,
                    wm_size.as_deref(),
                    config.debug,
                ) {
                    error!("Companion dpi/size failed: {e:?}");
                } else if config.debug {
                    info!("Companion dpi/size applied for {package_name} (dpi={:?}, wm_size={:?})", merged.dpi, wm_size);
                }
            }
        }

        // ②-bis 不可读 context 的进程内合成（S4）
        //   有些属性区对 app 域不可读（如 HyperOS 的 vendor_default_prop）：companion
        //   全局 resetprop 写得进文件但 app 读不到，严格 COW 也会因「路由区未映射」
        //   跳过。这里对 custom_props 里**显式**写出的这类 key，在进程内合成匿名
        //   属性区并挂到对应 context 节点，使 SystemProperties.get 在本进程可见。
        //   两种模式都执行：它只补「本进程永远读不到」的缺口，不改任何真实映射。
        if let Err(e) =
            cow_props::apply_unreadable_ctx_synth(&prop_map, &explicit_props, &merged.hide_maps)
        {
            warn!("Unreadable-context property synth failed: {e:#}");
        }

        // ③ 自研 Zygisk 原生 hook：身份/网络/位置/内存/GPU/时区
        //    有 hook 的 App 必须保留模块 .so；没有 hook 才按原逻辑 DlClose。
        if hooks::install(api, env, &merged) {
            KEEP_RESIDENT.store(true, Ordering::Release);
        } else {
            api.set_option(ZygiskOption::DlCloseModuleLibrary);
        }
        if let Err(err) =
            write_selfcheck_via_companion(api, &package_name, &build_selfcheck_json(&package_name, &merged))
        {
            warn!("Selfcheck output failed for {package_name}: {err}");
        }
        Ok(())
    }

    fn extract_android_user_id(args: &<V4 as ZygiskRaw>::AppSpecializeArgs) -> u32 {
        // Android 的 app UID = userId * 100000 + appId
        // 这里的 userId 对应 /data/user/<userId>/... 里的数字
        const AID_USER_OFFSET: u32 = 100_000;
        let uid = *args.uid;
        if uid <= 0 {
            return 0;
        }
        (uid as u32) / AID_USER_OFFSET
    }

    fn extract_package_name(
        env: &mut EnvUnowned,
        args: &<V4 as ZygiskRaw>::AppSpecializeArgs,
    ) -> anyhow::Result<String> {
        // 用裸 JNI 读 `JString`（不经过 jni crate 的 AttachGuard / JavaVM 单例，避免注册
        // thread_local）。
        let jenv = RawEnv::new(env);
        let app_data_dir = jenv.get_string(args.app_data_dir).unwrap_or_default();

        if let Some(package) = app_data_dir.rsplit('/').next()
            && !package.is_empty()
        {
            return Ok(package.to_string());
        }

        let mut nice_name = jenv.get_string(args.nice_name).unwrap_or_default();
        if let Some(idx) = nice_name.find(':') {
            nice_name.truncate(idx);
        }

        Ok(nice_name)
    }
}

/// 普通第三方 App 的 UID（含工作资料/多用户；排除 system 和 isolated 进程）。
fn is_ordinary_app_uid(uid: u32) -> bool {
    let app_id = uid % 100_000;
    uid >= 10_000 && (10_000..90_000).contains(&app_id)
}

/// 判断当前进程是否是 AppZygote 辅助进程（进程名以 `_zygote` 结尾）。
fn is_zygote_helper_process() -> bool {
    let Ok(data) = std::fs::read("/proc/self/cmdline") else {
        return false;
    };
    let name = data.split(|&b| b == 0).next().unwrap_or(&[]);
    String::from_utf8_lossy(name).ends_with("_zygote")
}

/// 从 companion 取某个包的预渲染 spec（内存，不落盘），按 `pkg@uid` → 裸包名顺序尝试。
fn load_config_for(
    api: &mut ZygiskApi<V4>,
    package_with_user: &str,
    package: &str,
) -> anyhow::Result<Option<Config>> {
    let request = companion::CompanionRequest::GetSpec(companion::SpecRequest {
        keys: vec![package_with_user.to_string(), package.to_string()],
    });
    let response = companion::send_companion_command(api, &request)?;
    if response.status != 0 {
        return Ok(None);
    }
    let Some(text) = response.spec else {
        return Ok(None);
    };
    Ok(Some(Config::from_toml(&text)?))
}

fn build_selfcheck_json(package: &str, merged: &MergedAppConfig) -> String {
    let text = |value: &Option<String>| value.clone().unwrap_or_default();
    let release = text(&merged.android_version);
    let model = text(&merged.model);
    let build_id = text(&merged.build_id);
    let sdk = merged.sdk_int.and_then(NumberSetting::value);
    let http_agent = format!(
        "Dalvik/2.1.0 (Linux; U; Android {release}; {model} Build/{build_id})"
    );
    // 本机 WebView 内核版本不随模板改；自检里留出模板化结果，实际 WebView UA 以进程内
    // WebSettings.getDefaultUserAgent 的实测值为准（Chrome 版本由真实内核决定）。
    let webview_ua = format!(
        "Mozilla/5.0 (Linux; Android {release}; {model} Build/{build_id}; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/159.0.8154.80 Mobile Safari/537.36"
    );
    let generated_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let payload = serde_json::json!({
        "package": package,
        "generated_at": generated_at,
        "build": {
            "MODEL": model,
            "BRAND": text(&merged.brand),
            "MANUFACTURER": text(&merged.manufacturer),
            "DEVICE": text(&merged.device),
            "PRODUCT": text(&merged.product),
            "NAME": text(&merged.name),
            "FINGERPRINT": text(&merged.fingerprint),
            "ID": build_id,
            "DISPLAY": text(&merged.display_id),
            "INCREMENTAL": text(&merged.incremental),
            "SDK_INT": sdk,
            "RELEASE": release,
            "SECURITY_PATCH": text(&merged.security_patch),
            "FIRST_API_LEVEL": merged.first_api_level,
            "BUILD_DATE": text(&merged.build_date),
            "BUILD_DATE_UTC": merged.build_date_utc,
            "SOC_MODEL": text(&merged.soc_model),
            "BOARD": text(&merged.board),
            "HARDWARE": text(&merged.hardware)
        },
        "ua": {
            "http_agent": http_agent,
            "webview_ua": webview_ua
        },
        "identity": {
            "IMEI": text(&merged.imei),
            "OAID": text(&merged.oaid),
            "ANDROID_ID": text(&merged.android_id),
            "WIFI_MAC": text(&merged.wifi_mac),
            "BLUETOOTH_MAC": text(&merged.bluetooth_mac),
            "SERIAL": merged.effective_serial().unwrap_or_default()
        },
        "network": {
            "TIMEZONE": text(&merged.timezone),
            "IP_ADDRESS": text(&merged.ip_address),
            "CARRIER": text(&merged.carrier),
            "MOBILE_NETWORK": text(&merged.mobile_network)
        },
        "power": {
            "BATTERY_LEVEL": text(&merged.battery_level),
            "CHARGING": text(&merged.charging),
            "BATTERY_TEMP_C": text(&merged.battery_temp_c),
            "HEADSET": text(&merged.headset)
        },
        "hardware": {
            "RAM_GB": merged.ram_gb,
            "STORAGE_GB": merged.storage_gb,
            "SCREEN_WIDTH": merged.screen_width,
            "SCREEN_HEIGHT": merged.screen_height,
            "REFRESH_RATE": merged.refresh_rate,
            "SCREEN_PPI": merged.screen_ppi,
            "CPU_PROFILE": text(&merged.cpu_profile)
        },
        "build_prop_paths": [
            "/system/build.prop",
            "/vendor/build.prop",
            "/odm/etc/build.prop",
            "/product/build.prop",
            "/system_ext/build.prop"
        ]
    });
    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
}

fn write_selfcheck_via_companion(
    api: &mut ZygiskApi<V4>,
    package_name: &str,
    content: &str,
) -> anyhow::Result<()> {
    let request = CompanionRequest::WriteSelfcheck(WriteSelfcheckRequest {
        package_name: package_name.to_string(),
        content: content.to_string(),
    });
    let response = companion::send_companion_command(api, &request)?;
    if response.status != 0 {
        anyhow::bail!(
            response
                .message
                .unwrap_or_else(|| "companion write selfcheck failed".to_string())
        );
    }
    Ok(())
}

fn configure_log_level(debug_enabled: bool) {
    let level = if debug_enabled {
        LevelFilter::Info
    } else {
        // 非 debug 不打印任何日志（Error 也不落盘）。
        LevelFilter::Off
    };
    log::set_max_level(level);
}

fn flush_log_buffer_to_companion(api: &mut ZygiskApi<V4>) -> anyhow::Result<()> {
    let lines = file_logger::drain_lines();
    if lines.is_empty() {
        return Ok(());
    }

    let request = companion::CompanionRequest::WriteLog(companion::WriteLogRequest { lines });
    let response = companion::send_companion_command(api, &request)?;
    if response.status != 0 {
        anyhow::bail!(
            response
                .message
                .unwrap_or_else(|| "companion write log failed".to_string())
        );
    }
    Ok(())
}

// Note: The register_module macro should handle the EnvUnowned properly
// The unwrap_unchecked issue is a macro expansion problem in jni 0.22
// We'll let the macro handle this internally
zygisk_api::register_module!(MyModule);
zygisk_api::register_companion!(handle_companion_request);
