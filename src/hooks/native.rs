// SPDX-License-Identifier: GPL-3.0-or-later
// 自研 Zygisk 原生层 hook：VFS / PLT / getifaddrs / sysinfo / GLES20
//
// 与 Java 层 Binder 拦截配合，保证 Java 和 native 两条路读到的值一致：
// - /proc/meminfo、sysinfo → 模板内存
// - /sys/class/net/*/address、getifaddrs → 假 Wi-Fi MAC
// - GLES20.glGetString / glGetString → 模板 GPU 厂商、渲染器、版本

use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Mutex, OnceLock};

use jni::errors::ThrowRuntimeExAndDefault;
use jni::sys::{JNIEnv, JNINativeMethod, jint, jobject, jstring};
use jni::{EnvUnowned, jni_str};
use log::{debug, info, warn};
use zygisk_api::api::{V4, ZygiskApi};

use crate::procmaps;
use crate::sys;

use super::{Carrier, HookConfig, MobileNetwork};
use super::power::{HeadsetMode, PowerSpoof};

const GL_VENDOR: u32 = 0x1F00;
const GL_RENDERER: u32 = 0x1F01;
const GL_VERSION: u32 = 0x1F02;

fn parse_ipv4_octets(text: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut parts = text.split('.');
    for slot in &mut octets {
        *slot = parts.next()?.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(octets)
}

struct GpuConfig {
    vendor: CString,
    renderer: CString,
    gl_version: CString,
}

struct FakeBuildProp {
    path: Vec<u8>,
    data: Vec<u8>,
    mtime: i64,
    mode: u32,
}

struct NativeConfig {
    wifi_mac_bytes: Option<Vec<u8>>,
    meminfo_bytes: Option<Vec<u8>>,
    power_files: Vec<(&'static [u8], Vec<u8>)>,
    buildprops: Vec<FakeBuildProp>,
    /// 当前 App 属性表的最终值（key, value）：拦截 getprop 子进程时按 key 返回。
    getprop_values: Vec<(String, String)>,
    /// 完整 `getprop` dump（已合并真机其它属性与模板假值）：`getprop` 无参调用返回。
    getprop_dump: Vec<u8>,
    ram_gb: Option<u32>,
    gpu: Option<GpuConfig>,
    need_vfs: bool,
    need_exec_hook: bool,
    need_sysinfo: bool,
    need_getifaddrs: bool,
    need_platform_gl: bool,
    need_system_properties: bool,
    force_cellular: bool,
    mobile_ip: Option<[u8; 4]>,
    mobile_network: MobileNetwork,
    carrier: Carrier,
}

static NATIVE_CFG: OnceLock<NativeConfig> = OnceLock::new();
static SEEN_PLT_FILES: OnceLock<Mutex<HashSet<(u64, u64)>>> = OnceLock::new();

static ORIG_OPEN: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_OPEN64: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_OPEN_2: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_OPENAT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_OPENAT64: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_OPENAT_2: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_FOPEN: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_FOPEN64: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_OPENAT2: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_STAT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_STAT64: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_LSTAT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_LSTAT64: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_FSTATAT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_FSTATAT64: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_ACCESS: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_FACCESSAT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_GETIFADDRS: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_SYSINFO: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_GL_GET_STRING: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_GLES20_GLGETSTRING: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_SYSPROP_GET_STRING: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_EXECV: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_EXECVE: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_EXECVP: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_EXECVPE: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

thread_local! {
    static IN_FS_HOOK: Cell<bool> = const { Cell::new(false) };
}

struct FsGuard;
impl FsGuard {
    fn enter() -> Option<Self> {
        if IN_FS_HOOK.with(|c| c.get()) {
            return None;
        }
        IN_FS_HOOK.with(|c| c.set(true));
        Some(Self)
    }
}
impl Drop for FsGuard {
    fn drop(&mut self) {
        IN_FS_HOOK.with(|c| c.set(false));
    }
}

fn build_meminfo(ram_gb: u32) -> Vec<u8> {
    let total_kb = u64::from(ram_gb) * 1024 * 1024;
    let free_kb = total_kb * 18 / 100;
    let avail_kb = total_kb * 44 / 100;
    let buffers_kb = total_kb * 3 / 100;
    let cached_kb = total_kb * 22 / 100;
    let active_kb = total_kb * 28 / 100;
    let inactive_kb = total_kb * 19 / 100;
    let swap_total_kb = if ram_gb >= 12 {
        4 * 1024 * 1024
    } else {
        2 * 1024 * 1024
    };
    format!(
        "MemTotal:       {total_kb:8} kB\n\
         MemFree:        {free_kb:8} kB\n\
         MemAvailable:   {avail_kb:8} kB\n\
         Buffers:        {buffers_kb:8} kB\n\
         Cached:         {cached_kb:8} kB\n\
         SwapCached:            0 kB\n\
         Active:         {active_kb:8} kB\n\
         Inactive:       {inactive_kb:8} kB\n\
         SwapTotal:      {swap_total_kb:8} kB\n\
         SwapFree:       {swap_total_kb:8} kB\n"
    )
    .into_bytes()
}

fn resolve_relative_dirfd(dirfd: c_int, rel_path: &[u8]) -> Option<Vec<u8>> {
    if dirfd < 0 || dirfd == libc::AT_FDCWD || rel_path.is_empty() || rel_path.starts_with(b"/") {
        return None;
    }
    let link_path = format!("/proc/self/fd/{dirfd}\0");
    let mut buf = [0u8; 512];
    let n = unsafe {
        libc::readlink(
            link_path.as_ptr().cast::<c_char>(),
            buf.as_mut_ptr().cast::<c_char>(),
            buf.len(),
        )
    };
    if n <= 0 || (n as usize) >= buf.len() {
        return None;
    }
    let base = &buf[..n as usize];
    if !base.starts_with(b"/proc")
        && !base.starts_with(b"/sys")
        && !base.starts_with(b"/system")
        && !base.starts_with(b"/vendor")
        && !base.starts_with(b"/product")
        && !base.starts_with(b"/system_ext")
        && !base.starts_with(b"/odm")
        && !base.starts_with(b"/dev/__properties__")
    {
        return None;
    }
    let mut joined = Vec::with_capacity(base.len() + 1 + rel_path.len());
    joined.extend_from_slice(base);
    if !base.ends_with(b"/") {
        joined.push(b'/');
    }
    let rel_trimmed = rel_path.strip_prefix(b"./").unwrap_or(rel_path);
    joined.extend_from_slice(rel_trimmed);
    Some(joined)
}

fn lookup_buildprop_index(cfg: &NativeConfig, dirfd: c_int, path_bytes: &[u8]) -> Option<usize> {
    if cfg.buildprops.is_empty() {
        return None;
    }
    let resolved_buf;
    let effective_path: &[u8] = if path_bytes.starts_with(b"/") {
        path_bytes
    } else if let Some(joined) = resolve_relative_dirfd(dirfd, path_bytes) {
        resolved_buf = joined;
        &resolved_buf
    } else {
        return None;
    };
    cfg.buildprops
        .iter()
        .position(|item| item.path.as_slice() == effective_path)
}

fn maybe_virtual_fs_fd(dirfd: c_int, path_bytes: &[u8], flags: c_int) -> Option<c_int> {
    let cfg = NATIVE_CFG.get()?;
    if (flags & libc::O_ACCMODE) != libc::O_RDONLY {
        return None;
    }
    if let Some(idx) = lookup_buildprop_index(cfg, dirfd, path_bytes) {
        return sys::memfd_create_bytes(c"", &cfg.buildprops[idx].data);
    }
    let resolved_buf;
    let effective_path: &[u8] = if path_bytes.starts_with(b"/") {
        path_bytes
    } else if let Some(joined) = resolve_relative_dirfd(dirfd, path_bytes) {
        resolved_buf = joined;
        &resolved_buf
    } else {
        return None;
    };
    if !effective_path.starts_with(b"/proc/") && !effective_path.starts_with(b"/sys/") {
        return None;
    }

    if let Some(ref meminfo) = cfg.meminfo_bytes
        && effective_path == b"/proc/meminfo"
    {
        return sys::memfd_create_bytes(c"", meminfo);
    }
    if let Some(ref mac) = cfg.wifi_mac_bytes
        && matches!(
            effective_path,
            b"/sys/class/net/wlan0/address"
                | b"/sys/class/net/wlan1/address"
                | b"/sys/class/net/eth0/address"
                | b"/sys/class/net/p2p0/address"
        )
    {
        return sys::memfd_create_bytes(c"", mac);
    }
    for (path, data) in &cfg.power_files {
        if effective_path == *path {
            return sys::memfd_create_bytes(c"", data);
        }
    }
    None
}

/// 生成 getprop 子进程拦截用的完整属性表与 dump：
/// 直接在进程内用 bionic 的 `__system_property_foreach` 遍历（此时 COW 已把模板
/// 属性写进私有副本），得到“假 build 属性 + 其它真机属性”的完整清单，再用当前
/// App 的属性表覆盖一遍兜底。不 spawn 子进程，避免在 pre_app_specialize 阶段阻塞。
fn build_getprop_state(overrides: &[(String, String)]) -> (Vec<(String, String)>, Vec<u8>) {
    if overrides.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    unsafe {
        if let (Some(foreach_ptr), Some(read_ptr)) = (
            crate::sys::dlsym_default(c"__system_property_foreach"),
            crate::sys::dlsym_default(c"__system_property_read_callback"),
        ) {
            let foreach_fn: FnPropForeach = core::mem::transmute(foreach_ptr);
            let read_fn: FnPropRead = core::mem::transmute(read_ptr);
            let _ = PROP_READ_FN.set(Some(read_fn));
            foreach_fn(collect_prop_visit, (&mut map as *mut BTreeMap<String, String>).cast());
        }
    }
    for (key, value) in overrides {
        map.insert(key.clone(), value.clone());
    }
    let values: Vec<(String, String)> = map.into_iter().collect();
    let mut dump = String::new();
    for (key, value) in &values {
        dump.push('[');
        dump.push_str(key);
        dump.push_str("]: [");
        dump.push_str(value);
        dump.push_str("]\n");
    }
    (values, dump.into_bytes())
}

type FnPropReadCallback =
    unsafe extern "C" fn(cookie: *mut c_void, name: *const c_char, value: *const c_char, serial: u32);
type FnPropRead = unsafe extern "C" fn(
    prop_info: *const c_void,
    callback: FnPropReadCallback,
    cookie: *mut c_void,
);
type FnPropForeach = unsafe extern "C" fn(
    callback: unsafe extern "C" fn(prop_info: *const c_void, cookie: *mut c_void),
    cookie: *mut c_void,
) -> c_int;

static PROP_READ_FN: OnceLock<Option<FnPropRead>> = OnceLock::new();

unsafe extern "C" fn collect_prop_callback(
    cookie: *mut c_void,
    name: *const c_char,
    value: *const c_char,
    _serial: u32,
) {
    if cookie.is_null() || name.is_null() || value.is_null() {
        return;
    }
    let map = unsafe { &mut *(cookie as *mut BTreeMap<String, String>) };
    let Ok(key) = unsafe { CStr::from_ptr(name) }.to_str() else {
        return;
    };
    let Ok(val) = unsafe { CStr::from_ptr(value) }.to_str() else {
        return;
    };
    map.insert(key.to_string(), val.to_string());
}

unsafe extern "C" fn collect_prop_visit(prop_info: *const c_void, cookie: *mut c_void) {
    if prop_info.is_null() || cookie.is_null() {
        return;
    }
    let Some(read_fn) = PROP_READ_FN.get().copied().flatten() else {
        return;
    };
    unsafe { read_fn(prop_info, collect_prop_callback, cookie) };
}

/// 把电源与外设状态映射成 sysfs 假文件；只提供状态快照，不模拟充放电曲线。
fn build_power_files(power: &PowerSpoof) -> Vec<(&'static [u8], Vec<u8>)> {
    let mut files = Vec::new();
    if let Some(level) = power.battery_level {
        files.push((
            &b"/sys/class/power_supply/battery/capacity"[..],
            format!("{level}\n").into_bytes(),
        ));
    }
    if let Some(temp) = power.battery_temp_decic {
        files.push((
            &b"/sys/class/power_supply/battery/temp"[..],
            format!("{temp}\n").into_bytes(),
        ));
    }
    if let Some(charging) = power.charging {
        files.push((
            &b"/sys/class/power_supply/battery/status"[..],
            charging.sysfs_status().as_bytes().to_vec(),
        ));
        let online = if charging.plugged() != 0 { "1\n" } else { "0\n" };
        files.push((
            &b"/sys/class/power_supply/usb/online"[..],
            online.as_bytes().to_vec(),
        ));
        files.push((
            &b"/sys/class/power_supply/ac/online"[..],
            online.as_bytes().to_vec(),
        ));
    }
    if let Some(headset) = power.headset {
        let state = match headset {
            HeadsetMode::Plugged => "1\n",
            HeadsetMode::Unplugged => "0\n",
        };
        files.push((
            &b"/sys/class/switch/h2w/state"[..],
            state.as_bytes().to_vec(),
        ));
    }
    files
}

unsafe fn openat_impl(
    orig_atomic: &AtomicPtr<c_void>,
    dirfd: c_int,
    pathname: *const c_char,
    flags: c_int,
    mode: c_uint,
) -> c_int {
    let orig_ptr = orig_atomic.load(Ordering::Acquire);
    let call_orig = |d: c_int, p: *const c_char, f: c_int, m: c_uint| -> c_int {
        if !orig_ptr.is_null() {
            let orig: unsafe extern "C" fn(c_int, *const c_char, c_int, c_uint) -> c_int =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(d, p, f, m) }
        } else {
            unsafe { libc::openat(d, p, f, m) }
        }
    };
    if pathname.is_null() {
        return call_orig(dirfd, pathname, flags, mode);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(dirfd, pathname, flags, mode);
    };
    let bytes = unsafe { CStr::from_ptr(pathname) }.to_bytes();
    if let Some(vfd) = maybe_virtual_fs_fd(dirfd, bytes, flags) {
        return vfd;
    }
    call_orig(dirfd, pathname, flags, mode)
}

unsafe extern "C" fn hooked_openat(
    dirfd: c_int,
    pathname: *const c_char,
    flags: c_int,
    mode: c_uint,
) -> c_int {
    unsafe { openat_impl(&ORIG_OPENAT, dirfd, pathname, flags, mode) }
}

unsafe extern "C" fn hooked_openat64(
    dirfd: c_int,
    pathname: *const c_char,
    flags: c_int,
    mode: c_uint,
) -> c_int {
    unsafe { openat_impl(&ORIG_OPENAT64, dirfd, pathname, flags, mode) }
}

unsafe extern "C" fn hooked_openat_2(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int {
    let orig_ptr = ORIG_OPENAT_2.load(Ordering::Acquire);
    let call_orig = |d: c_int, p: *const c_char, f: c_int| -> c_int {
        if !orig_ptr.is_null() {
            let orig: unsafe extern "C" fn(c_int, *const c_char, c_int) -> c_int =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(d, p, f) }
        } else {
            unsafe { libc::openat(d, p, f, 0 as c_uint) }
        }
    };
    if pathname.is_null() {
        return call_orig(dirfd, pathname, flags);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(dirfd, pathname, flags);
    };
    let bytes = unsafe { CStr::from_ptr(pathname) }.to_bytes();
    if let Some(vfd) = maybe_virtual_fs_fd(dirfd, bytes, flags) {
        return vfd;
    }
    call_orig(dirfd, pathname, flags)
}

unsafe fn open_impl(
    orig_atomic: &AtomicPtr<c_void>,
    pathname: *const c_char,
    flags: c_int,
    mode: c_uint,
) -> c_int {
    let orig_ptr = orig_atomic.load(Ordering::Acquire);
    let call_orig = |p: *const c_char, f: c_int, m: c_uint| -> c_int {
        if !orig_ptr.is_null() {
            let orig: unsafe extern "C" fn(*const c_char, c_int, c_uint) -> c_int =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(p, f, m) }
        } else {
            unsafe { libc::open(p, f, m) }
        }
    };
    if pathname.is_null() {
        return call_orig(pathname, flags, mode);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(pathname, flags, mode);
    };
    let bytes = unsafe { CStr::from_ptr(pathname) }.to_bytes();
    if let Some(vfd) = maybe_virtual_fs_fd(libc::AT_FDCWD, bytes, flags) {
        return vfd;
    }
    call_orig(pathname, flags, mode)
}

unsafe extern "C" fn hooked_open(pathname: *const c_char, flags: c_int, mode: c_uint) -> c_int {
    unsafe { open_impl(&ORIG_OPEN, pathname, flags, mode) }
}

unsafe extern "C" fn hooked_open64(pathname: *const c_char, flags: c_int, mode: c_uint) -> c_int {
    unsafe { open_impl(&ORIG_OPEN64, pathname, flags, mode) }
}

unsafe extern "C" fn hooked_open_2(pathname: *const c_char, flags: c_int) -> c_int {
    let orig_ptr = ORIG_OPEN_2.load(Ordering::Acquire);
    let call_orig = |p: *const c_char, f: c_int| -> c_int {
        if !orig_ptr.is_null() {
            let orig: unsafe extern "C" fn(*const c_char, c_int) -> c_int =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(p, f) }
        } else {
            unsafe { libc::open(p, f, 0 as c_uint) }
        }
    };
    if pathname.is_null() {
        return call_orig(pathname, flags);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(pathname, flags);
    };
    let bytes = unsafe { CStr::from_ptr(pathname) }.to_bytes();
    if let Some(vfd) = maybe_virtual_fs_fd(libc::AT_FDCWD, bytes, flags) {
        return vfd;
    }
    call_orig(pathname, flags)
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

unsafe extern "C" fn hooked_openat2(
    dirfd: c_int,
    pathname: *const c_char,
    how: *const OpenHow,
    size: usize,
) -> c_int {
    let orig_ptr = ORIG_OPENAT2.load(Ordering::Acquire);
    let call_orig = |d: c_int, p: *const c_char, h: *const OpenHow, s: usize| -> c_int {
        if !orig_ptr.is_null() {
            let orig: unsafe extern "C" fn(c_int, *const c_char, *const OpenHow, usize) -> c_int =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(d, p, h, s) }
        } else {
            unsafe { libc::openat(d, p, libc::O_RDONLY, 0 as c_uint) }
        }
    };
    if pathname.is_null() || how.is_null() {
        return call_orig(dirfd, pathname, how, size);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(dirfd, pathname, how, size);
    };
    let bytes = unsafe { CStr::from_ptr(pathname) }.to_bytes();
    let flags = unsafe { (*how).flags as c_int };
    if let Some(vfd) = maybe_virtual_fs_fd(dirfd, bytes, flags) {
        return vfd;
    }
    call_orig(dirfd, pathname, how, size)
}

// ── getprop 子进程拦截 ─────────────────────────────────────────────────────
//
// App 用 Runtime.exec / ProcessBuilder 跑 `getprop` 时，子进程 exec 后会重新映射
// 真实的 /dev/__properties__，进程内 COW 管不到它。这里在 fork 出来的子进程里
// 拦截 execv/execve/...：目标若是 getprop，就直接把同一套假属性写到 stdout 后退出，
// 不真正 exec 真 getprop。这样 getprop 子进程与 libc/反射看到的完全同源，且不影响
// 其他 App（hook 只装在当前目标 App 进程里）。

unsafe fn is_getprop_name(name: *const c_char) -> bool {
    if name.is_null() {
        return false;
    }
    let bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
    let base = bytes.rsplit(|c| *c == b'/').next().unwrap_or(bytes);
    base == b"getprop"
}

unsafe fn write_all_fd(fd: c_int, mut data: &[u8]) {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr().cast::<c_void>(), data.len()) };
        if n > 0 {
            data = &data[n as usize..];
        } else {
            break;
        }
    }
}

/// 命中 getprop 时在子进程里输出假属性并 `_exit`，永远不返回；未命中返回 None。
unsafe fn intercept_getprop(
    path: *const c_char,
    argv: *const *const c_char,
) -> Option<c_int> {
    let cfg = NATIVE_CFG.get()?;
    if !cfg.need_exec_hook {
        return None;
    }
    let argv0_getprop = if argv.is_null() {
        false
    } else {
        let a0 = unsafe { *argv };
        !a0.is_null() && unsafe { is_getprop_name(a0) }
    };
    if !unsafe { is_getprop_name(path) } && !argv0_getprop {
        return None;
    }

    let mut argc = 0usize;
    if !argv.is_null() {
        while argc < 64 && !unsafe { *argv.add(argc) }.is_null() {
            argc += 1;
        }
    }
    if argc <= 1 {
        unsafe { write_all_fd(1, &cfg.getprop_dump) };
    } else {
        for i in 1..argc {
            let arg = unsafe { *argv.add(i) };
            if arg.is_null() {
                break;
            }
            let key = unsafe { CStr::from_ptr(arg) }.to_bytes();
            if key.starts_with(b"-") {
                continue;
            }
            if let Some((_, value)) = cfg
                .getprop_values
                .iter()
                .find(|(k, _)| k.as_bytes() == key)
            {
                unsafe {
                    write_all_fd(1, value.as_bytes());
                    write_all_fd(1, b"\n");
                }
            } else {
                unsafe { write_all_fd(1, b"\n") };
            }
        }
    }
    unsafe { libc::_exit(0) };
}

unsafe extern "C" fn hooked_execv(
    path: *const c_char,
    argv: *const *const c_char,
) -> c_int {
    if let Some(code) = unsafe { intercept_getprop(path, argv) } {
        return code;
    }
    let orig_ptr = ORIG_EXECV.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(*const c_char, *const *const c_char) -> c_int =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(path, argv) };
    }
    unsafe { libc::execv(path, argv) }
}

unsafe extern "C" fn hooked_execve(
    path: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
) -> c_int {
    if let Some(code) = unsafe { intercept_getprop(path, argv) } {
        return code;
    }
    let orig_ptr = ORIG_EXECVE.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(
            *const c_char,
            *const *const c_char,
            *const *const c_char,
        ) -> c_int = unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(path, argv, envp) };
    }
    unsafe { libc::execve(path, argv, envp) }
}

unsafe extern "C" fn hooked_execvp(
    file: *const c_char,
    argv: *const *const c_char,
) -> c_int {
    if let Some(code) = unsafe { intercept_getprop(file, argv) } {
        return code;
    }
    let orig_ptr = ORIG_EXECVP.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(*const c_char, *const *const c_char) -> c_int =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(file, argv) };
    }
    unsafe { libc::execvp(file, argv) }
}

unsafe extern "C" fn hooked_execvpe(
    file: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
) -> c_int {
    if let Some(code) = unsafe { intercept_getprop(file, argv) } {
        return code;
    }
    let orig_ptr = ORIG_EXECVPE.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(
            *const c_char,
            *const *const c_char,
            *const *const c_char,
        ) -> c_int = unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(file, argv, envp) };
    }
    unsafe { libc::execvp(file, argv) }
}

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
unsafe fn patch_fake_stat(buf: *mut libc::stat, bp: &FakeBuildProp, orig_ok: bool) {
    let base = buf.cast::<u8>();
    let size = bp.data.len() as u64;
    if !orig_ok {
            unsafe {
                core::ptr::write_bytes(base, 0, 128);
                core::ptr::write_unaligned(base.add(16) as *mut u32, (libc::S_IFREG | bp.mode) as u32);
                core::ptr::write_unaligned(base.add(20) as *mut u32, 1);
            }
        } else {
            // 原始 stat 的属主/组保持 root:root；权限统一成假文件的权限。
            unsafe {
                core::ptr::write_unaligned(base.add(16) as *mut u32, (libc::S_IFREG | bp.mode) as u32);
            }
        }
        unsafe {
            core::ptr::write_unaligned(base.add(48) as *mut u64, size);
        core::ptr::write_unaligned(base.add(56) as *mut u32, 4096);
        core::ptr::write_unaligned(base.add(64) as *mut u64, size.div_ceil(512));
        let mtime = bp.mtime.max(0) as u64;
        core::ptr::write_unaligned(base.add(72) as *mut u64, mtime);
        core::ptr::write_unaligned(base.add(80) as *mut u64, 0);
        core::ptr::write_unaligned(base.add(88) as *mut u64, mtime);
        core::ptr::write_unaligned(base.add(96) as *mut u64, 0);
        core::ptr::write_unaligned(base.add(104) as *mut u64, mtime);
        core::ptr::write_unaligned(base.add(112) as *mut u64, 0);
    }
}

#[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
unsafe fn patch_fake_stat(_buf: *mut libc::stat, _bp: &FakeBuildProp, _orig_ok: bool) {}

unsafe fn finalize_stat(
    dirfd: c_int,
    pathname: *const c_char,
    buf: *mut libc::stat,
    ret: c_int,
) -> c_int {
    if pathname.is_null() || buf.is_null() {
        return ret;
    }
    let bytes = unsafe { CStr::from_ptr(pathname) }.to_bytes();
    let idx = NATIVE_CFG
        .get()
        .and_then(|cfg| lookup_buildprop_index(cfg, dirfd, bytes));
    let Some(idx) = idx else {
        return ret;
    };
    let Some(cfg) = NATIVE_CFG.get() else {
        return ret;
    };
    let bp = &cfg.buildprops[idx];
    if ret == 0 {
        unsafe { patch_fake_stat(buf, bp, true) };
        return 0;
    }
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    {
        unsafe { patch_fake_stat(buf, bp, false) };
        return 0;
    }
    #[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
    {
        ret
    }
}

unsafe extern "C" fn hooked_stat(pathname: *const c_char, buf: *mut libc::stat) -> c_int {
    if pathname.is_null() || buf.is_null() {
        let orig_ptr = ORIG_STAT.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return unsafe { libc::stat(pathname, buf) };
        }
        let orig: unsafe extern "C" fn(*const c_char, *mut libc::stat) -> c_int =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(pathname, buf) };
    }
    let Some(_guard) = FsGuard::enter() else {
        let orig_ptr = ORIG_STAT.load(Ordering::Acquire);
        let orig: unsafe extern "C" fn(*const c_char, *mut libc::stat) -> c_int =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(pathname, buf) };
    };
    let ret = {
        let orig_ptr = ORIG_STAT.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            unsafe { libc::stat(pathname, buf) }
        } else {
            let orig: unsafe extern "C" fn(*const c_char, *mut libc::stat) -> c_int =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(pathname, buf) }
        }
    };
    unsafe { finalize_stat(libc::AT_FDCWD, pathname, buf, ret) }
}

unsafe extern "C" fn hooked_lstat(pathname: *const c_char, buf: *mut libc::stat) -> c_int {
    if pathname.is_null() || buf.is_null() {
        let orig_ptr = ORIG_LSTAT.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return unsafe { libc::lstat(pathname, buf) };
        }
        let orig: unsafe extern "C" fn(*const c_char, *mut libc::stat) -> c_int =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(pathname, buf) };
    }
    let Some(_guard) = FsGuard::enter() else {
        let orig_ptr = ORIG_LSTAT.load(Ordering::Acquire);
        let orig: unsafe extern "C" fn(*const c_char, *mut libc::stat) -> c_int =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(pathname, buf) };
    };
    let ret = {
        let orig_ptr = ORIG_LSTAT.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            unsafe { libc::lstat(pathname, buf) }
        } else {
            let orig: unsafe extern "C" fn(*const c_char, *mut libc::stat) -> c_int =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(pathname, buf) }
        }
    };
    unsafe { finalize_stat(libc::AT_FDCWD, pathname, buf, ret) }
}

unsafe extern "C" fn hooked_fstatat(
    dirfd: c_int,
    pathname: *const c_char,
    buf: *mut libc::stat,
    flags: c_int,
) -> c_int {
    if pathname.is_null() || buf.is_null() {
        let orig_ptr = ORIG_FSTATAT.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            return unsafe { libc::fstatat(dirfd, pathname, buf, flags) };
        }
        let orig: unsafe extern "C" fn(
            c_int,
            *const c_char,
            *mut libc::stat,
            c_int,
        ) -> c_int = unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(dirfd, pathname, buf, flags) };
    }
    let Some(_guard) = FsGuard::enter() else {
        let orig_ptr = ORIG_FSTATAT.load(Ordering::Acquire);
        let orig: unsafe extern "C" fn(
            c_int,
            *const c_char,
            *mut libc::stat,
            c_int,
        ) -> c_int = unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(dirfd, pathname, buf, flags) };
    };
    let ret = {
        let orig_ptr = ORIG_FSTATAT.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            unsafe { libc::fstatat(dirfd, pathname, buf, flags) }
        } else {
            let orig: unsafe extern "C" fn(
                c_int,
                *const c_char,
                *mut libc::stat,
                c_int,
            ) -> c_int = unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(dirfd, pathname, buf, flags) }
        }
    };
    unsafe { finalize_stat(dirfd, pathname, buf, ret) }
}

/// libcore 在 64 位 Android 上走的是 `stat64` / `lstat64` / `fstatat64`，
/// 这几个入口和 `stat` 是各自独立的 PLT 槽位，必须一起拦，否则 Java 的
/// File.length()/lastModified() 还是读到真文件大小和时间。
unsafe extern "C" fn hooked_stat64(pathname: *const c_char, buf: *mut libc::stat) -> c_int {
    let call_orig = |p: *const c_char, b: *mut libc::stat| -> c_int {
        let orig_ptr = ORIG_STAT64.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            unsafe { libc::stat(p, b) }
        } else {
            let orig: unsafe extern "C" fn(*const c_char, *mut libc::stat) -> c_int =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(p, b) }
        }
    };
    if pathname.is_null() || buf.is_null() {
        return call_orig(pathname, buf);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(pathname, buf);
    };
    let ret = call_orig(pathname, buf);
    unsafe { finalize_stat(libc::AT_FDCWD, pathname, buf, ret) }
}

unsafe extern "C" fn hooked_lstat64(pathname: *const c_char, buf: *mut libc::stat) -> c_int {
    let call_orig = |p: *const c_char, b: *mut libc::stat| -> c_int {
        let orig_ptr = ORIG_LSTAT64.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            unsafe { libc::lstat(p, b) }
        } else {
            let orig: unsafe extern "C" fn(*const c_char, *mut libc::stat) -> c_int =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(p, b) }
        }
    };
    if pathname.is_null() || buf.is_null() {
        return call_orig(pathname, buf);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(pathname, buf);
    };
    let ret = call_orig(pathname, buf);
    unsafe { finalize_stat(libc::AT_FDCWD, pathname, buf, ret) }
}

unsafe extern "C" fn hooked_fstatat64(
    dirfd: c_int,
    pathname: *const c_char,
    buf: *mut libc::stat,
    flags: c_int,
) -> c_int {
    let call_orig = |d: c_int, p: *const c_char, b: *mut libc::stat, f: c_int| -> c_int {
        let orig_ptr = ORIG_FSTATAT64.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            unsafe { libc::fstatat(d, p, b, f) }
        } else {
            let orig: unsafe extern "C" fn(
                c_int,
                *const c_char,
                *mut libc::stat,
                c_int,
            ) -> c_int = unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(d, p, b, f) }
        }
    };
    if pathname.is_null() || buf.is_null() {
        return call_orig(dirfd, pathname, buf, flags);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(dirfd, pathname, buf, flags);
    };
    let ret = call_orig(dirfd, pathname, buf, flags);
    unsafe { finalize_stat(dirfd, pathname, buf, ret) }
}

unsafe fn access_decision(dirfd: c_int, pathname: *const c_char, mode: c_int) -> Option<c_int> {
    if pathname.is_null() {
        return None;
    }
    let bytes = unsafe { CStr::from_ptr(pathname) }.to_bytes();
    let cfg = NATIVE_CFG.get()?;
    lookup_buildprop_index(cfg, dirfd, bytes)?;
    if mode == libc::F_OK || (mode & libc::R_OK) != 0 && (mode & (libc::W_OK | libc::X_OK)) == 0 {
        Some(0)
    } else {
        None
    }
}

unsafe extern "C" fn hooked_access(pathname: *const c_char, mode: c_int) -> c_int {
    let call_orig = |p: *const c_char, m: c_int| -> c_int {
        let orig_ptr = ORIG_ACCESS.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            unsafe { libc::access(p, m) }
        } else {
            let orig: unsafe extern "C" fn(*const c_char, c_int) -> c_int =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(p, m) }
        }
    };
    if pathname.is_null() {
        return call_orig(pathname, mode);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(pathname, mode);
    };
    if let Some(code) = unsafe { access_decision(libc::AT_FDCWD, pathname, mode) } {
        return code;
    }
    call_orig(pathname, mode)
}

unsafe extern "C" fn hooked_faccessat(
    dirfd: c_int,
    pathname: *const c_char,
    mode: c_int,
    flags: c_int,
) -> c_int {
    let call_orig = |d: c_int, p: *const c_char, m: c_int, f: c_int| -> c_int {
        let orig_ptr = ORIG_FACCESSAT.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            unsafe { libc::faccessat(d, p, m, f) }
        } else {
            let orig: unsafe extern "C" fn(c_int, *const c_char, c_int, c_int) -> c_int =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(d, p, m, f) }
        }
    };
    if pathname.is_null() {
        return call_orig(dirfd, pathname, mode, flags);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(dirfd, pathname, mode, flags);
    };
    if let Some(code) = unsafe { access_decision(dirfd, pathname, mode) } {
        return code;
    }
    call_orig(dirfd, pathname, mode, flags)
}

unsafe fn fopen_impl(
    orig_atomic: &AtomicPtr<c_void>,
    pathname: *const c_char,
    mode: *const c_char,
) -> *mut libc::FILE {
    let orig_ptr = orig_atomic.load(Ordering::Acquire);
    let call_orig = |p: *const c_char, m: *const c_char| -> *mut libc::FILE {
        if !orig_ptr.is_null() {
            let orig: unsafe extern "C" fn(*const c_char, *const c_char) -> *mut libc::FILE =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(p, m) }
        } else {
            unsafe { libc::fopen(p, m) }
        }
    };
    if pathname.is_null() || mode.is_null() {
        return call_orig(pathname, mode);
    }
    let mode_bytes = unsafe { CStr::from_ptr(mode) }.to_bytes();
    if !mode_bytes.starts_with(b"r") || mode_bytes.contains(&b'+') {
        return call_orig(pathname, mode);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(pathname, mode);
    };
    let bytes = unsafe { CStr::from_ptr(pathname) }.to_bytes();
    if let Some(vfd) = maybe_virtual_fs_fd(libc::AT_FDCWD, bytes, libc::O_RDONLY) {
        let file = unsafe { libc::fdopen(vfd, mode) };
        if !file.is_null() {
            return file;
        }
        unsafe { libc::close(vfd) };
    }
    call_orig(pathname, mode)
}

unsafe extern "C" fn hooked_fopen(
    pathname: *const c_char,
    mode: *const c_char,
) -> *mut libc::FILE {
    unsafe { fopen_impl(&ORIG_FOPEN, pathname, mode) }
}

unsafe extern "C" fn hooked_fopen64(
    pathname: *const c_char,
    mode: *const c_char,
) -> *mut libc::FILE {
    unsafe { fopen_impl(&ORIG_FOPEN64, pathname, mode) }
}

fn mac_bytes_from_str(mac: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(out)
}

unsafe extern "C" fn hooked_getifaddrs(ifap: *mut *mut libc::ifaddrs) -> c_int {
    let orig_ptr = ORIG_GETIFADDRS.load(Ordering::Acquire);
    if orig_ptr.is_null() {
        return -1;
    }
    let orig: unsafe extern "C" fn(*mut *mut libc::ifaddrs) -> c_int =
        unsafe { core::mem::transmute(orig_ptr) };
    let ret = unsafe { orig(ifap) };
    if ret != 0 || ifap.is_null() {
        return ret;
    }
    let Some(cfg) = NATIVE_CFG.get() else {
        return ret;
    };
    let mac = cfg
        .wifi_mac_bytes
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(str::trim)
        .and_then(mac_bytes_from_str);

    if cfg.force_cellular {
        // 先记下真实 rmnet_data0 的 flags，作为伪装网卡的标志位参照。
        let mut rmnet_flags: Option<c_uint> = None;
        let mut cur = unsafe { *ifap };
        while !cur.is_null() {
            let node = unsafe { &*cur };
            if !node.ifa_name.is_null() {
                let name = unsafe { CStr::from_ptr(node.ifa_name) }.to_string_lossy();
                if name == "rmnet_data0" && rmnet_flags.is_none() {
                    rmnet_flags = Some(node.ifa_flags);
                }
            }
            cur = node.ifa_next;
        }

        // WiFi/网卡接口全部改名成 rmnet_data0，并把 IPv4 换成本次改参的蜂窝内网 IP，
        // 避免 App 通过 NetworkInterface 枚举还能看到 wlan0 和真实 192.168.x.x。
        let fake_ip = cfg.mobile_ip.unwrap_or([10, 0, 0, 2]);
        let fake_mask = [255u8, 255, 255, 0];
        let mut cur = unsafe { *ifap };
        while !cur.is_null() {
            let node = unsafe { &mut *cur };
            let next = node.ifa_next;
            if !node.ifa_name.is_null() {
                let name = unsafe { CStr::from_ptr(node.ifa_name) }.to_string_lossy();
                if matches!(name.as_ref(), "wlan0" | "wlan1" | "eth0" | "p2p0") {
                    node.ifa_name = c"rmnet_data0".as_ptr() as *mut c_char;
                    if let Some(flags) = rmnet_flags {
                        node.ifa_flags = flags;
                    } else {
                        node.ifa_flags &= !(libc::IFF_BROADCAST as c_uint);
                        node.ifa_flags |=
                            (libc::IFF_UP | libc::IFF_RUNNING | libc::IFF_POINTOPOINT | libc::IFF_NOARP)
                                as c_uint;
                    }
                    if !node.ifa_addr.is_null() {
                        let family = unsafe { i32::from((*node.ifa_addr).sa_family) };
                        if family == libc::AF_INET {
                            let sin = unsafe { &mut *(node.ifa_addr.cast::<libc::sockaddr_in>()) };
                            unsafe {
                                std::ptr::copy_nonoverlapping(
                                    fake_ip.as_ptr(),
                                    std::ptr::addr_of_mut!(sin.sin_addr) as *mut u8,
                                    4,
                                );
                            }
                            if !node.ifa_netmask.is_null() {
                                let nm =
                                    unsafe { &mut *(node.ifa_netmask.cast::<libc::sockaddr_in>()) };
                                unsafe {
                                    std::ptr::copy_nonoverlapping(
                                        fake_mask.as_ptr(),
                                        std::ptr::addr_of_mut!(nm.sin_addr) as *mut u8,
                                        4,
                                    );
                                }
                            }
                        } else {
                            // AF_INET6 / AF_PACKET 节点都不保留：wlan0 的 IPv6 链路本地地址和
                            // 网卡 MAC 节点标成 AF_UNSPEC，Java 枚举接口时会自动跳过。
                            unsafe {
                                (*node.ifa_addr).sa_family = libc::AF_UNSPEC as libc::sa_family_t;
                            }
                        }
                    }
                }
            }
            cur = next;
        }
        return ret;
    }

    let Some(mac) = mac else {
        return ret;
    };

    let mut cur = unsafe { *ifap };
    while !cur.is_null() {
        let node = unsafe { &*cur };
        if !node.ifa_addr.is_null() {
            let family = unsafe { i32::from((*node.ifa_addr).sa_family) };
            if family == libc::AF_PACKET && !node.ifa_name.is_null() {
                let name = unsafe { CStr::from_ptr(node.ifa_name) }.to_string_lossy();
                if matches!(name.as_ref(), "wlan0" | "wlan1" | "eth0" | "p2p0") {
                    let sll = node.ifa_addr.cast::<libc::sockaddr_ll>();
                    unsafe {
                        (*sll).sll_halen = 6;
                        let dst = std::ptr::addr_of_mut!((*sll).sll_addr) as *mut u8;
                        std::ptr::copy_nonoverlapping(mac.as_ptr(), dst, mac.len().min(8));
                    }
                }
            }
        }
        cur = node.ifa_next;
    }
    ret
}

unsafe extern "C" fn hooked_sysinfo(info: *mut libc::sysinfo) -> c_int {
    let orig_ptr = ORIG_SYSINFO.load(Ordering::Acquire);
    let ret = if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(*mut libc::sysinfo) -> c_int =
            unsafe { core::mem::transmute(orig_ptr) };
        unsafe { orig(info) }
    } else {
        unsafe { libc::sysinfo(info) }
    };
    if ret == 0
        && !info.is_null()
        && let Some(ram_gb) = NATIVE_CFG.get().and_then(|cfg| cfg.ram_gb)
    {
        let total = u64::from(ram_gb) * 1024 * 1024 * 1024;
        unsafe {
            let unit = (*info).mem_unit.max(1) as u64;
            (*info).totalram = ((total / unit) as libc::c_ulong).max(1);
            (*info).freeram = ((total * 42 / 100 / unit) as libc::c_ulong).max(1);
        }
    }
    ret
}

unsafe extern "C" fn hooked_gl_get_string(name: u32) -> *const u8 {
    if let Some(cfg) = NATIVE_CFG.get()
        && let Some(ref gpu) = cfg.gpu
    {
        let ptr = match name {
            GL_VENDOR => gpu.vendor.as_ptr(),
            GL_RENDERER => gpu.renderer.as_ptr(),
            GL_VERSION => gpu.gl_version.as_ptr(),
            _ => core::ptr::null(),
        };
        if !ptr.is_null() {
            return ptr.cast::<u8>();
        }
    }
    let orig_ptr = ORIG_GL_GET_STRING.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(u32) -> *const u8 =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(name) };
    }
    core::ptr::null()
}

unsafe extern "C" fn hooked_jni_gl_get_string(
    raw_env: *mut JNIEnv,
    _clazz: jobject,
    name: jint,
) -> jstring {
    if !raw_env.is_null()
        && let Some(cfg) = NATIVE_CFG.get()
        && let Some(ref gpu) = cfg.gpu
        && matches!(name as u32, GL_VENDOR | GL_RENDERER | GL_VERSION)
    {
        let text = match name as u32 {
            GL_VENDOR => gpu.vendor.to_str().ok(),
            GL_RENDERER => gpu.renderer.to_str().ok(),
            _ => gpu.gl_version.to_str().ok(),
        };
        if let Some(text) = text {
            let mut out: Option<jstring> = None;
            let mut unowned = unsafe { EnvUnowned::from_raw(raw_env) };
            unowned
                .with_env(|jenv| -> Result<(), jni::errors::Error> {
                    if let Ok(js) = jenv.new_string(text) {
                        out = Some(js.into_raw());
                    }
                    Ok(())
                })
                .resolve::<ThrowRuntimeExAndDefault>();
            if let Some(js) = out {
                return js;
            }
        }
    }
    let orig_ptr = ORIG_GLES20_GLGETSTRING.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(*mut JNIEnv, jobject, jint) -> jstring =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(raw_env, _clazz, name) };
    }
    core::ptr::null_mut()
}

fn spoof_system_property(key: &str, cfg: &NativeConfig) -> Option<String> {
    let mobile = cfg.mobile_network;
    let carrier = cfg.carrier;
    let value = match key {
        "gsm.sim.operator.numeric" | "gsm.operator.numeric" => carrier.numeric().to_string(),
        "gsm.sim.operator.alpha" | "gsm.operator.alpha" => carrier.name_cn().to_string(),
        "gsm.sim.operator.iso-country" | "gsm.operator.iso-country" => "cn".to_string(),
        "gsm.network.type" | "gsm.data.network.type" => mobile.type_name().to_string(),
        "gsm.sim.state" => "READY".to_string(),
        "gsm.current.phone-type" => "1".to_string(),
        "gsm.operator.isroaming" | "gsm.operator.ismanual" => "false".to_string(),
        "gsm.operator.isneeded" | "gsm.operator.is_available" => "1".to_string(),
        "gsm.radio.state" => "on".to_string(),
        _ => return None,
    };
    Some(value)
}

unsafe extern "C" fn hooked_jni_sysprop_get_string(
    raw_env: *mut JNIEnv,
    _clazz: jobject,
    key: jstring,
    def: jstring,
) -> jstring {
    if !raw_env.is_null() {
        let mut out: Option<jstring> = None;
        let mut unowned = unsafe { EnvUnowned::from_raw(raw_env) };
        unowned
            .with_env(|jenv| -> Result<(), jni::errors::Error> {
                if key.is_null() {
                    return Ok(());
                }
                let key_obj = unsafe { jni::objects::JString::from_raw(jenv, key) };
                let key_text = key_obj.try_to_string(jenv).unwrap_or_default();
                if let Some(cfg) = NATIVE_CFG.get()
                    && let Some(value) = spoof_system_property(&key_text, cfg)
                    && let Ok(js) = jenv.new_string(&value)
                {
                    out = Some(js.into_raw());
                }
                Ok(())
            })
            .resolve::<ThrowRuntimeExAndDefault>();
        if out.is_some() {
            return out.unwrap_or(core::ptr::null_mut());
        }
    }
    let orig_ptr = ORIG_SYSPROP_GET_STRING.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(*mut JNIEnv, jobject, jstring, jstring) -> jstring =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(raw_env, _clazz, key, def) };
    }
    def
}

fn encode_dev(dev_str: &str) -> Option<u64> {
    let (maj_s, min_s) = dev_str.split_once(':')?;
    let maj = u64::from_str_radix(maj_s, 16).ok()?;
    let min = u64::from_str_radix(min_s, 16).ok()?;
    Some(((maj & 0xfff) << 8) | (min & 0xff) | ((maj & !0xfff) << 32) | ((min & !0xff) << 12))
}

fn register_plt_hooks_for_unseen(api: &mut ZygiskApi<V4>) -> usize {
    let Some(cfg) = NATIVE_CFG.get() else {
        return 0;
    };
    let Ok(maps_text) = std::fs::read_to_string(procmaps::SELF_MAPS) else {
        warn!("native hook: unable to read /proc/self/maps for PLT registration");
        return 0;
    };
    let self_addr = register_plt_hooks_for_unseen as *const () as usize;
    let parsed: Vec<procmaps::Region<'_>> = procmaps::regions(&maps_text).collect();
    let self_file = parsed.iter().copied().find(|r| r.contains(self_addr));

    let seen_lock = SEEN_PLT_FILES.get_or_init(|| Mutex::new(HashSet::new()));
    let mut seen_guard = seen_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut slots: Vec<(&'static AtomicPtr<c_void>, *const (), Box<*const ()>)> = Vec::new();

    for region in &parsed {
        if region.inode == 0 || !region.exec() {
            continue;
        }
        if let Some(sf) = self_file
            && region.same_file(&sf)
        {
            continue;
        }
        let path = region.path;
        if path.is_empty()
            || path.starts_with('[')
            || path.starts_with("/data/local/z-for-m8/")
            || path.starts_with("/data/adb/")
            || path.contains("/mods/z-for-m8/")
            || (!path.ends_with(".so") && !path.contains(".so "))
        {
            continue;
        }
        let file_name = path.rsplit('/').next().unwrap_or(path);
        if file_name.starts_with("linker")
            || file_name.starts_with("libc.so")
            || file_name.starts_with("libdl.so")
            || file_name.starts_with("libm.so")
        {
            continue;
        }
        let Some(dev) = encode_dev(region.dev) else {
            continue;
        };
        if !seen_guard.insert((dev, region.inode)) {
            continue;
        }
        let dev_t_val = dev as _;
        let ino_t_val = region.inode as _;

        if cfg.need_vfs {
            for (sym, atomic, hook_fn) in [
                (c"openat", &ORIG_OPENAT, hooked_openat as *const ()),
                (c"openat64", &ORIG_OPENAT64, hooked_openat64 as *const ()),
                (c"__openat_2", &ORIG_OPENAT_2, hooked_openat_2 as *const ()),
                (c"open", &ORIG_OPEN, hooked_open as *const ()),
                (c"open64", &ORIG_OPEN64, hooked_open64 as *const ()),
                (c"__open_2", &ORIG_OPEN_2, hooked_open_2 as *const ()),
                (c"fopen", &ORIG_FOPEN, hooked_fopen as *const ()),
                (c"fopen64", &ORIG_FOPEN64, hooked_fopen64 as *const ()),
                (c"openat2", &ORIG_OPENAT2, hooked_openat2 as *const ()),
                (c"stat", &ORIG_STAT, hooked_stat as *const ()),
                (c"stat64", &ORIG_STAT64, hooked_stat64 as *const ()),
                (c"lstat", &ORIG_LSTAT, hooked_lstat as *const ()),
                (c"lstat64", &ORIG_LSTAT64, hooked_lstat64 as *const ()),
                (c"fstatat", &ORIG_FSTATAT, hooked_fstatat as *const ()),
                (c"fstatat64", &ORIG_FSTATAT64, hooked_fstatat64 as *const ()),
                (c"access", &ORIG_ACCESS, hooked_access as *const ()),
                (c"faccessat", &ORIG_FACCESSAT, hooked_faccessat as *const ()),
            ] {
                let mut slot = Box::new(core::ptr::null::<()>());
                unsafe {
                    api.plt_hook_register(dev_t_val, ino_t_val, sym, hook_fn, slot.as_mut());
                }
                slots.push((atomic, hook_fn, slot));
            }
        }
        if cfg.need_exec_hook {
            for (sym, atomic, hook_fn) in [
                (c"execv", &ORIG_EXECV, hooked_execv as *const ()),
                (c"execve", &ORIG_EXECVE, hooked_execve as *const ()),
                (c"execvp", &ORIG_EXECVP, hooked_execvp as *const ()),
                (c"execvpe", &ORIG_EXECVPE, hooked_execvpe as *const ()),
            ] {
                let mut slot = Box::new(core::ptr::null::<()>());
                unsafe {
                    api.plt_hook_register(dev_t_val, ino_t_val, sym, hook_fn, slot.as_mut());
                }
                slots.push((atomic, hook_fn, slot));
            }
        }
        if cfg.need_getifaddrs {
            let mut slot = Box::new(core::ptr::null::<()>());
            unsafe {
                api.plt_hook_register(
                    dev_t_val,
                    ino_t_val,
                    c"getifaddrs",
                    hooked_getifaddrs as *const (),
                    slot.as_mut(),
                );
            }
            slots.push((&ORIG_GETIFADDRS, hooked_getifaddrs as *const (), slot));
        }
        if cfg.need_sysinfo {
            let mut slot = Box::new(core::ptr::null::<()>());
            unsafe {
                api.plt_hook_register(
                    dev_t_val,
                    ino_t_val,
                    c"sysinfo",
                    hooked_sysinfo as *const (),
                    slot.as_mut(),
                );
            }
            slots.push((&ORIG_SYSINFO, hooked_sysinfo as *const (), slot));
        }
        if cfg.need_platform_gl {
            let mut slot = Box::new(core::ptr::null::<()>());
            unsafe {
                api.plt_hook_register(
                    dev_t_val,
                    ino_t_val,
                    c"glGetString",
                    hooked_gl_get_string as *const (),
                    slot.as_mut(),
                );
            }
            slots.push((&ORIG_GL_GET_STRING, hooked_gl_get_string as *const (), slot));
        }
    }

    drop(seen_guard);
    if slots.is_empty() {
        return 0;
    }

    // Zygisk Next 的 plt_hook_commit 有时会返回 Err（部分库/符号提交失败），
    // 但前面已成功打上的 PLT 桩仍然生效、slot 里也会填好原函数指针。
    // 因此无论 commit 返回什么都必须回收 orig 指针，否则 hook 被调用时拿不到原函数
    // （getifaddrs 会直接返回 -1 且 errno 残留 ENOTSOCK，sysinfo/glGetString 退化）。
    let mut plt_hooked = 0usize;
    if let Err(err) = api.plt_hook_commit() {
        warn!("native hook plt_hook_commit returned error (continuing with populated slots): {err:?}");
    }
    for (atomic, hook_fn, slot) in slots {
        let orig = *slot;
        if !orig.is_null() && orig != hook_fn {
            plt_hooked += 1;
            let _ = atomic.compare_exchange(
                core::ptr::null_mut(),
                orig as *mut c_void,
                Ordering::Release,
                Ordering::Acquire,
            );
        }
    }
    debug!("native hook PLT pass collected {plt_hooked} original pointers");
    plt_hooked
}

/// 进程启动阶段安装原生 hook；返回是否至少安装了一项。
pub(super) fn install(
    api: &mut ZygiskApi<V4>,
    env: &mut EnvUnowned,
    hook_cfg: &HookConfig,
) -> bool {
    let wifi_mac_bytes = hook_cfg
        .wifi_mac
        .as_deref()
        .map(|m| format!("{m}\n").into_bytes());
    let meminfo_bytes = hook_cfg.ram_gb.map(build_meminfo);
    let power_files = build_power_files(&hook_cfg.power);
    let mut buildprops: Vec<FakeBuildProp> = hook_cfg
        .fake_buildprops
        .iter()
        .map(|(path, data)| FakeBuildProp {
            path: path.as_bytes().to_vec(),
            data: data.clone(),
            mtime: hook_cfg.build_date_utc.unwrap_or(0),
            mode: 0o644,
        })
        .collect();
    // 已 patch 的属性区私有副本：以虚拟文件形式承接 `/dev/__properties__/<ctx>` 的
    // open/stat/access。mtime 沿用真机属性区文件的时间，权限沿用 0444，避免
    // Duck 这类直接扫属性区文件的检测器看到“文件被换过”。
    for (path, data) in &hook_cfg.fake_prop_areas {
        let mtime = std::fs::metadata(path)
            .ok()
            .and_then(|meta| {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    Some(meta.mtime())
                }
                #[cfg(not(unix))]
                {
                    let _ = meta;
                    None
                }
            })
            .unwrap_or(0);
        buildprops.push(FakeBuildProp {
            path: path.as_bytes().to_vec(),
            data: data.clone(),
            mtime,
            mode: 0o444,
        });
    }
    let (getprop_values, getprop_dump) = build_getprop_state(&hook_cfg.prop_values);
    let need_exec_hook = !getprop_values.is_empty();
    debug!(
        "native install: fake files={} (buildprops={}, prop_areas={}) getprop_values={} exec_hook={}",
        buildprops.len(),
        hook_cfg.fake_buildprops.len(),
        hook_cfg.fake_prop_areas.len(),
        getprop_values.len(),
        need_exec_hook
    );

    let gpu = if hook_cfg.gpu_renderer.is_some()
        || hook_cfg.gpu_vendor.is_some()
        || hook_cfg.gpu_gl_version.is_some()
    {
        let vendor = hook_cfg
            .gpu_vendor
            .as_deref()
            .unwrap_or("Qualcomm")
            .to_string();
        let renderer = hook_cfg
            .gpu_renderer
            .as_deref()
            .unwrap_or("Adreno (TM) 750")
            .to_string();
        let gl_version = hook_cfg
            .gpu_gl_version
            .as_deref()
            .unwrap_or("OpenGL ES 3.2 V@0615.0")
            .to_string();
        Some(GpuConfig {
            vendor: CString::new(vendor).unwrap_or_else(|_| c"Qualcomm".into()),
            renderer: CString::new(renderer).unwrap_or_else(|_| c"Adreno (TM) 750".into()),
            gl_version: CString::new(gl_version)
                .unwrap_or_else(|_| c"OpenGL ES 3.2 V@0615.0".into()),
        })
    } else {
        None
    };

    let mobile_ip = hook_cfg.force_cellular.then(|| {
        hook_cfg
            .ip_address
            .as_deref()
            .and_then(parse_ipv4_octets)
            .unwrap_or([10, 0, 0, 2])
    });
    let need_vfs = wifi_mac_bytes.is_some()
        || meminfo_bytes.is_some()
        || !power_files.is_empty()
        || !buildprops.is_empty();
    let need_getifaddrs = wifi_mac_bytes.is_some() || hook_cfg.force_cellular;
    let need_sysinfo = hook_cfg.ram_gb.is_some();
    let need_platform_gl = gpu.is_some();
    let need_system_properties = hook_cfg.force_cellular;
    if !need_vfs && !need_exec_hook && !need_sysinfo && gpu.is_none() && !need_system_properties {
        return false;
    }

    let _ = NATIVE_CFG.set(NativeConfig {
        wifi_mac_bytes,
        meminfo_bytes,
        power_files,
        buildprops,
        getprop_values,
        getprop_dump,
        ram_gb: hook_cfg.ram_gb,
        gpu,
        need_vfs,
        need_exec_hook,
        need_sysinfo,
        need_getifaddrs,
        need_platform_gl,
        need_system_properties,
        force_cellular: hook_cfg.force_cellular,
        mobile_ip,
        mobile_network: hook_cfg.mobile_network,
        carrier: hook_cfg.carrier,
    });

    let mut sysprop_hooked = false;
    if need_system_properties {
        let mut methods = [JNINativeMethod {
            name: c"native_get".as_ptr() as *mut c_char,
            signature: c"(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"
                .as_ptr() as *mut c_char,
            fnPtr: hooked_jni_sysprop_get_string as *mut c_void,
        }];
        let env_copy = unsafe { EnvUnowned::from_raw(env.as_raw()) };
        unsafe {
            api.hook_jni_native_methods(
                env_copy,
                jni_str!("android/os/SystemProperties"),
                &mut methods,
            );
        }
        if !methods[0].fnPtr.is_null()
            && methods[0].fnPtr != (hooked_jni_sysprop_get_string as *mut c_void)
        {
            ORIG_SYSPROP_GET_STRING.store(methods[0].fnPtr, Ordering::Release);
            sysprop_hooked = true;
        }
    }

    let mut gles_hooked = false;
    if need_platform_gl {
        let mut methods = [JNINativeMethod {
            name: c"glGetString".as_ptr() as *mut c_char,
            signature: c"(I)Ljava/lang/String;".as_ptr() as *mut c_char,
            fnPtr: hooked_jni_gl_get_string as *mut c_void,
        }];
        let env_copy = unsafe { EnvUnowned::from_raw(env.as_raw()) };
        unsafe {
            api.hook_jni_native_methods(env_copy, jni_str!("android/opengl/GLES20"), &mut methods);
        }
        if !methods[0].fnPtr.is_null()
            && methods[0].fnPtr != (hooked_jni_gl_get_string as *mut c_void)
        {
            ORIG_GLES20_GLGETSTRING.store(methods[0].fnPtr, Ordering::Release);
            gles_hooked = true;
        }
    }

    let plt_hooked = register_plt_hooks_for_unseen(api);
    let any = gles_hooked || sysprop_hooked || plt_hooked > 0;
    if any {
        info!(
            "Installed Zygisk native hooks: vfs={} getifaddrs={} sysinfo={} gles={} gpu={} sysprop={} net={} carrier={} plt={}",
            need_vfs,
            need_getifaddrs,
            need_sysinfo,
            gles_hooked,
            need_platform_gl,
            sysprop_hooked,
            hook_cfg.mobile_network.short_name(),
            hook_cfg.carrier.key(),
            plt_hooked
        );
    }
    any
}

/// Android 进程在 specialize 之后还会加载新的 .so；post 阶段补扫一次。
pub(super) fn refresh_late_plt_hooks(api: &mut ZygiskApi<V4>) {
    if NATIVE_CFG.get().is_some() {
        let extra = register_plt_hooks_for_unseen(api);
        if extra > 0 {
            debug!("native hook late PLT pass hooked {extra} additional symbols");
        }
    }
}