// SPDX-License-Identifier: GPL-3.0-or-later
// 自研 Zygisk 原生层 hook：VFS / PLT / getifaddrs / sysinfo / GLES20
//
// 与 Java 层 Binder 拦截配合，保证 Java 和 native 两条路读到的值一致：
// - /proc/meminfo、sysinfo → 模板内存
// - /sys/class/net/*/address、getifaddrs → 假 Wi-Fi MAC
// - GLES20.glGetString / glGetString → 模板 GPU 厂商、渲染器、版本

use std::cell::Cell;
use std::collections::HashSet;
use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Mutex, OnceLock};

use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JObject, JString, JThrowable, JValue};
use jni::sys::{JNIEnv, JNINativeMethod, jboolean, jint, jobject, jstring};
use jni::{EnvUnowned, jni_sig, jni_str};
use log::{debug, info, warn};
use zygisk_api::api::{V4, ZygiskApi};

use crate::procmaps;
use crate::sys;

use super::HookConfig;
use super::power::{HeadsetMode, PowerSpoof};

const GL_VENDOR: u32 = 0x1F00;
const GL_RENDERER: u32 = 0x1F01;
const GL_VERSION: u32 = 0x1F02;

struct GpuConfig {
    vendor: CString,
    renderer: CString,
    gl_version: CString,
}

struct NativeConfig {
    wifi_mac_bytes: Option<Vec<u8>>,
    meminfo_bytes: Option<Vec<u8>>,
    power_files: Vec<(&'static [u8], Vec<u8>)>,
    ram_gb: Option<u32>,
    gpu: Option<GpuConfig>,
    need_vfs: bool,
    need_sysinfo: bool,
    need_getifaddrs: bool,
    need_platform_gl: bool,
    rom_hide: bool,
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
static ORIG_GETIFADDRS: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_SYSINFO: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_GL_GET_STRING: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_GLES20_GLGETSTRING: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_LINUX_ACCESS: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_LINUX_OPEN: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_LINUX_STAT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_LINUX_LSTAT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_LINUX_READLINK: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_LINUX_REALPATH: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_ACCESS: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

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
    if !base.starts_with(b"/proc") && !base.starts_with(b"/sys") {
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

fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

/// 需要在 App 进程层额外隐藏的 ROM 路径：这些路径包含 zygote 已打开的 fd，
/// 不能交给 SuSFS 全局隐藏（否则 AppZygote fork 重开 fd 会失败崩溃），改由本模块在 App 进程内拦截。
pub(super) fn is_hidden_rom_path(path: &[u8]) -> bool {
    let framework_dir = path.starts_with(b"/system/framework/")
        || path.starts_with(b"/system_ext/framework/")
        || path.starts_with(b"/product/framework/");
    if framework_dir && contains_ignore_ascii_case(path, b"lineage") {
        return true;
    }
    if (path.starts_with(b"/vendor/overlay/")
        || path.starts_with(b"/product/overlay/")
        || path.starts_with(b"/system/product/overlay/")
        || path.starts_with(b"/data/resource-cache/"))
        && contains_ignore_ascii_case(path, b"lineage")
    {
        return true;
    }
    false
}

pub(super) fn is_hidden_rom_path_str(path: &str) -> bool {
    is_hidden_rom_path(path.as_bytes())
}

fn set_enoent() {
    unsafe {
        *libc::__errno() = libc::ENOENT;
    }
}

fn maybe_virtual_fs_fd(dirfd: c_int, path_bytes: &[u8], flags: c_int) -> Option<c_int> {
    let cfg = NATIVE_CFG.get()?;
    let resolved_buf;
    let effective_path: &[u8] = if path_bytes.starts_with(b"/") {
        path_bytes
    } else if let Some(joined) = resolve_relative_dirfd(dirfd, path_bytes) {
        resolved_buf = joined;
        &resolved_buf
    } else {
        return None;
    };
    if cfg.rom_hide && is_hidden_rom_path(effective_path) {
        set_enoent();
        return Some(-1);
    }
    if (flags & libc::O_ACCMODE) != libc::O_RDONLY {
        return None;
    }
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
    let Some(mac) = cfg
        .wifi_mac_bytes
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(str::trim)
        .and_then(mac_bytes_from_str)
    else {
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

unsafe fn jstring_to_rust(raw_env: *mut JNIEnv, value: jstring) -> Option<String> {
    if raw_env.is_null() || value.is_null() {
        return None;
    }
    let mut out = None;
    let mut unowned = unsafe { EnvUnowned::from_raw(raw_env) };
    unowned
        .with_env(|jenv| -> Result<(), jni::errors::Error> {
            let jstr = unsafe { JString::from_raw(jenv, value) };
            match jstr.try_to_string(jenv) {
                Ok(text) => out = Some(text),
                Err(_) => jenv.exception_clear(),
            }
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
    out
}

unsafe fn jni_path_hidden(raw_env: *mut JNIEnv, path: jstring) -> bool {
    if !NATIVE_CFG.get().is_some_and(|cfg| cfg.rom_hide) {
        return false;
    }
    unsafe { jstring_to_rust(raw_env, path) }
        .is_some_and(|text| is_hidden_rom_path_str(text.as_str()))
}

/// 给 libcore.io.Linux 的 Java 调用方抛 ErrnoException(ENOENT)。
/// Android 15 中 ErrnoException 在 android.system 包，构造签名 (String, int)。
unsafe fn throw_enoent(raw_env: *mut JNIEnv, function: &str) {
    if raw_env.is_null() {
        return;
    }
    let mut unowned = unsafe { EnvUnowned::from_raw(raw_env) };
    unowned
        .with_env(|jenv| -> Result<(), jni::errors::Error> {
            let cls = jenv.find_class(jni_str!("android/system/ErrnoException"))?;
            let msg = jenv.new_string(function)?;
            let obj = jenv.new_object(
                &cls,
                jni_sig!("(Ljava/lang/String;I)V"),
                &[JValue::Object(&msg), JValue::Int(libc::ENOENT)],
            )?;
            let throwable = JThrowable::cast_local(jenv, obj)?;
            jenv.throw(throwable)?;
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
}

/// 把 memfd 包装成 java.io.FileDescriptor，供 libcore.io.Linux.open 返回。
unsafe fn new_file_descriptor(raw_env: *mut JNIEnv, fd: c_int) -> jobject {
    if raw_env.is_null() {
        return core::ptr::null_mut();
    }
    let mut out: jobject = core::ptr::null_mut();
    let mut unowned = unsafe { EnvUnowned::from_raw(raw_env) };
    unowned
        .with_env(|jenv| -> Result<(), jni::errors::Error> {
            let cls = jenv.find_class(jni_str!("java/io/FileDescriptor"))?;
            let obj: JObject = jenv.new_object(&cls, jni_sig!("(I)V"), &[JValue::Int(fd)])?;
            out = obj.into_raw();
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
    out
}

unsafe extern "C" fn hooked_jni_linux_access(
    raw_env: *mut JNIEnv,
    _thiz: jobject,
    path: jstring,
    mode: jint,
) -> jboolean {
    if !raw_env.is_null() && !path.is_null() && unsafe { jni_path_hidden(raw_env, path) } {
        return false;
    }
    let orig_ptr = ORIG_LINUX_ACCESS.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(*mut JNIEnv, jobject, jstring, jint) -> jboolean =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(raw_env, _thiz, path, mode) };
    }
    false
}

unsafe extern "C" fn hooked_jni_linux_open(
    raw_env: *mut JNIEnv,
    _thiz: jobject,
    path: jstring,
    flags: jint,
    mode: jint,
) -> jobject {
    if !raw_env.is_null() && !path.is_null() {
        if let Some(text) = unsafe { jstring_to_rust(raw_env, path) } {
            if NATIVE_CFG.get().is_some_and(|cfg| cfg.rom_hide)
                && is_hidden_rom_path_str(text.as_str())
            {
                unsafe { throw_enoent(raw_env, "open") };
                return core::ptr::null_mut();
            }
            if let Some(fd) = maybe_virtual_fs_fd(libc::AT_FDCWD, text.as_bytes(), flags) {
                let obj = unsafe { new_file_descriptor(raw_env, fd) };
                if obj.is_null() {
                    unsafe { libc::close(fd) };
                    return core::ptr::null_mut();
                }
                return obj;
            }
        }
    }
    let orig_ptr = ORIG_LINUX_OPEN.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(*mut JNIEnv, jobject, jstring, jint, jint) -> jobject =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(raw_env, _thiz, path, flags, mode) };
    }
    core::ptr::null_mut()
}

unsafe extern "C" fn hooked_jni_linux_stat(
    raw_env: *mut JNIEnv,
    _thiz: jobject,
    path: jstring,
) -> jobject {
    if !raw_env.is_null() && !path.is_null() && unsafe { jni_path_hidden(raw_env, path) } {
        unsafe { throw_enoent(raw_env, "stat") };
        return core::ptr::null_mut();
    }
    let orig_ptr = ORIG_LINUX_STAT.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(*mut JNIEnv, jobject, jstring) -> jobject =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(raw_env, _thiz, path) };
    }
    core::ptr::null_mut()
}

unsafe extern "C" fn hooked_jni_linux_lstat(
    raw_env: *mut JNIEnv,
    _thiz: jobject,
    path: jstring,
) -> jobject {
    if !raw_env.is_null() && !path.is_null() && unsafe { jni_path_hidden(raw_env, path) } {
        unsafe { throw_enoent(raw_env, "lstat") };
        return core::ptr::null_mut();
    }
    let orig_ptr = ORIG_LINUX_LSTAT.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(*mut JNIEnv, jobject, jstring) -> jobject =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(raw_env, _thiz, path) };
    }
    core::ptr::null_mut()
}

unsafe extern "C" fn hooked_jni_linux_readlink(
    raw_env: *mut JNIEnv,
    _thiz: jobject,
    path: jstring,
) -> jstring {
    if !raw_env.is_null() && !path.is_null() && unsafe { jni_path_hidden(raw_env, path) } {
        unsafe { throw_enoent(raw_env, "readlink") };
        return core::ptr::null_mut();
    }
    let orig_ptr = ORIG_LINUX_READLINK.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(*mut JNIEnv, jobject, jstring) -> jstring =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(raw_env, _thiz, path) };
    }
    core::ptr::null_mut()
}

unsafe extern "C" fn hooked_jni_linux_realpath(
    raw_env: *mut JNIEnv,
    _thiz: jobject,
    path: jstring,
) -> jstring {
    if !raw_env.is_null() && !path.is_null() && unsafe { jni_path_hidden(raw_env, path) } {
        unsafe { throw_enoent(raw_env, "realpath") };
        return core::ptr::null_mut();
    }
    let orig_ptr = ORIG_LINUX_REALPATH.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(*mut JNIEnv, jobject, jstring) -> jstring =
            unsafe { core::mem::transmute(orig_ptr) };
        return unsafe { orig(raw_env, _thiz, path) };
    }
    core::ptr::null_mut()
}

unsafe extern "C" fn hooked_access(pathname: *const c_char, mode: c_int) -> c_int {
    if !pathname.is_null() && NATIVE_CFG.get().is_some_and(|cfg| cfg.rom_hide) {
        let bytes = unsafe { CStr::from_ptr(pathname) }.to_bytes();
        if is_hidden_rom_path(bytes) {
            set_enoent();
            return -1;
        }
    }
    let orig_ptr = ORIG_ACCESS.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(*const c_char, c_int) -> c_int =
            unsafe { core::mem::transmute(orig_ptr) };
        unsafe { orig(pathname, mode) }
    } else {
        unsafe { libc::access(pathname, mode) }
    }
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
            || (!path.ends_with(".so") && !path.contains(".so "))
        {
            continue;
        }
        // 只处理 App 自己安装目录下的 native 库。系统/APEX/厂商库和 Zygisk 子模块库
        // 不再逐个注册 PLT：缺少对应 PLT 入口时 PLTI 会刷大量失败日志，而且 Java 层
        // 的文件检查已经由 libcore.io.Linux 的 JNI hook 统一覆盖。
        if !path.starts_with("/data/app/") {
            continue;
        }
        let file_name = path.rsplit('/').next().unwrap_or(path);
        if path.starts_with("/data/local/z-for-m8/")
            || path.starts_with("/data/adb/")
            || path.contains("/mods/")
            || path.contains("/submods/")
            || file_name.starts_with("linker")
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
        if cfg.rom_hide {
            let mut slot = Box::new(core::ptr::null::<()>());
            unsafe {
                api.plt_hook_register(
                    dev_t_val,
                    ino_t_val,
                    c"access",
                    hooked_access as *const (),
                    slot.as_mut(),
                );
            }
            slots.push((&ORIG_ACCESS, hooked_access as *const (), slot));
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

    let need_vfs =
        wifi_mac_bytes.is_some() || meminfo_bytes.is_some() || !power_files.is_empty() || hook_cfg.rom_hide;
    let need_getifaddrs = wifi_mac_bytes.is_some();
    let need_sysinfo = hook_cfg.ram_gb.is_some();
    let need_platform_gl = gpu.is_some();
    let need_rom_hide = hook_cfg.rom_hide;
    if !need_vfs && !need_sysinfo && gpu.is_none() && !need_rom_hide {
        return false;
    }

    let _ = NATIVE_CFG.set(NativeConfig {
        wifi_mac_bytes,
        meminfo_bytes,
        power_files,
        ram_gb: hook_cfg.ram_gb,
        gpu,
        need_vfs,
        need_sysinfo,
        need_getifaddrs,
        need_platform_gl,
        rom_hide: need_rom_hide,
    });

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

    let mut linux_hooked = 0usize;
    if need_rom_hide || need_vfs {
        let mut methods = [
            JNINativeMethod {
                name: c"access".as_ptr() as *mut c_char,
                signature: c"(Ljava/lang/String;I)Z".as_ptr() as *mut c_char,
                fnPtr: hooked_jni_linux_access as *mut c_void,
            },
            JNINativeMethod {
                name: c"open".as_ptr() as *mut c_char,
                signature: c"(Ljava/lang/String;II)Ljava/io/FileDescriptor;".as_ptr()
                    as *mut c_char,
                fnPtr: hooked_jni_linux_open as *mut c_void,
            },
            JNINativeMethod {
                name: c"stat".as_ptr() as *mut c_char,
                signature: c"(Ljava/lang/String;)Landroid/system/StructStat;".as_ptr()
                    as *mut c_char,
                fnPtr: hooked_jni_linux_stat as *mut c_void,
            },
            JNINativeMethod {
                name: c"lstat".as_ptr() as *mut c_char,
                signature: c"(Ljava/lang/String;)Landroid/system/StructStat;".as_ptr()
                    as *mut c_char,
                fnPtr: hooked_jni_linux_lstat as *mut c_void,
            },
            JNINativeMethod {
                name: c"readlink".as_ptr() as *mut c_char,
                signature: c"(Ljava/lang/String;)Ljava/lang/String;".as_ptr() as *mut c_char,
                fnPtr: hooked_jni_linux_readlink as *mut c_void,
            },
            JNINativeMethod {
                name: c"realpath".as_ptr() as *mut c_char,
                signature: c"(Ljava/lang/String;)Ljava/lang/String;".as_ptr() as *mut c_char,
                fnPtr: hooked_jni_linux_realpath as *mut c_void,
            },
        ];
        let env_copy = unsafe { EnvUnowned::from_raw(env.as_raw()) };
        unsafe {
            api.hook_jni_native_methods(env_copy, jni_str!("libcore/io/Linux"), &mut methods);
        }
        let hooked_specs: [(&AtomicPtr<c_void>, *mut c_void, *mut c_void); 6] = [
            (
                &ORIG_LINUX_ACCESS,
                methods[0].fnPtr,
                hooked_jni_linux_access as *mut c_void,
            ),
            (
                &ORIG_LINUX_OPEN,
                methods[1].fnPtr,
                hooked_jni_linux_open as *mut c_void,
            ),
            (
                &ORIG_LINUX_STAT,
                methods[2].fnPtr,
                hooked_jni_linux_stat as *mut c_void,
            ),
            (
                &ORIG_LINUX_LSTAT,
                methods[3].fnPtr,
                hooked_jni_linux_lstat as *mut c_void,
            ),
            (
                &ORIG_LINUX_READLINK,
                methods[4].fnPtr,
                hooked_jni_linux_readlink as *mut c_void,
            ),
            (
                &ORIG_LINUX_REALPATH,
                methods[5].fnPtr,
                hooked_jni_linux_realpath as *mut c_void,
            ),
        ];
        for (atomic, got, ours) in hooked_specs {
            if !got.is_null() && got != ours {
                atomic.store(got, Ordering::Release);
                linux_hooked += 1;
            }
        }
    }

    let plt_hooked = register_plt_hooks_for_unseen(api);
    let any = gles_hooked || linux_hooked > 0 || plt_hooked > 0;
    if any {
        info!(
            "Installed Zygisk native hooks: vfs={} getifaddrs={} sysinfo={} gles={} gpu={} rom_hide={} linux_jni={} plt={}",
            need_vfs,
            need_getifaddrs,
            need_sysinfo,
            gles_hooked,
            need_platform_gl,
            need_rom_hide,
            linux_hooked,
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