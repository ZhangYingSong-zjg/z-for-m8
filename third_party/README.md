# 第三方原生 hook 库

本目录只包含静态编译进 `zygisk/arm64-v8a.so` / `zygisk/armeabi-v7a.so` 的源码副本，均使用 MIT 许可证，许可证原文保留在各子目录的 `LICENSE` 中。

| 目录 | 上游项目 | 版本 | 许可证 | 用途 |
| --- | --- | --- | --- | --- |
| `bytehook/` | https://github.com/bytedance/bhook | v1.1.2 | MIT | PLT/GOT hook，覆盖已加载与运行中后加载的 App 私有 `.so` |
| `shadowhook/` | https://github.com/bytedance/android-inline-hook | v2.0.1 | MIT | ByteHook 的编译期依赖符号；本模块不初始化它 |

说明：

- 两个库都由 `build.rs` 用 NDK clang 直接交叉编译为静态库，再和模块 Rust 代码链接进同一个 Zygisk `.so`，不额外分发 `.so` 文件。
- 两个库各自带一份内容相同的 `bytesig.c`（全局符号 `bytesig_init` 等），静态链接进同一个 `.so` 会符号冲突；`build.rs` 只编译 ByteHook 的 `bytesig.c`，ShadowHook 复用同一实现。

## 对 ByteHook 的本地修改（ZFM）

上游 ByteHook 在 arm64/arm32 上只走 ShadowHook 的 `dl_init`/`dl_fini` 回调监控新加载的 `.so`；而 ShadowHook 初始化和扫描 `soinfo` 时要求 `dlopen("libshadowhook_nothing.so")`。本模块是 Zygisk 注入到任意 App 的静态库，App 的 linker 命名空间里没有这个库，`shadowhook_init()` 必然失败。

因此在 `bytehook/src/main/cpp/` 做了四处最小修改（均为 MIT 许可允许，版权声明保留）：

- `bh_linker.h`：arm64/arm32 同时编译 `BH_LINKER_MAYBE_SUPPORT_*` 和 `BH_LINKER_MAYBE_NOT_SUPPORT_*` 两条分支。
- `bh_linker.c`：
  - `bh_linker_is_support_dl_init_fini_monitor()` 固定返回 `false`，统一走 ByteHook 自带的 `bh_dl_monitor`：GOT hook `libdl.so` 的 `__loader_dlopen` / `__loader_android_dlopen_ext`，dlopen 返回后刷新 ELF 缓存并给新库补挂 hook；
  - `bh_linker_init()` 在 Android 8.0+ 直接返回成功，不读取 linker 内部符号或 `g_dl_mutex`；
  - arm64 的 `bh_linker_is_mutex_compatible()` 返回 `true`、`bh_linker_is_in_lock()` 返回 `false`，不再按 arm32 的 `pthread_mutex_t` 内部布局读取 `g_dl_mutex`。
- `bh_cfi.c`：`bh_cfi_disable_slowpath()` 在符号未取到时先主动调一次 `bh_cfi_ctor()`，不依赖静态库 `.init_array` 构造函数的执行时机；写完 `ret` 指令后把 `libdl.so` 对应页从 `RWX` 恢复为 `R-X`，避免留下可写可执行映射（Duck 会报高危）。

升级 ByteHook 时需要重新应用上述修改，或改为上游已支持的静态注入监控方案。