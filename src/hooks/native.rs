// SPDX-License-Identifier: GPL-3.0-or-later
// 自研 Zygisk 原生层 hook：VFS / PLT / getifaddrs / sysinfo / GLES20
//
// 与 Java 层 Binder 拦截配合，保证 Java 和 native 两条路读到的值一致：
// - /proc/meminfo、sysinfo → 模板内存
// - /sys/class/net/*/address、getifaddrs → 假 Wi-Fi MAC
// - GLES20.glGetString / glGetString → 模板 GPU 厂商、渲染器、版本

use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, CString, c_char, c_int, c_long, c_uint, c_void};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Mutex, OnceLock};

use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::JValue;
use jni::sys::{JNIEnv, JNINativeMethod, jint, jobject, jstring, jvalue};
use jni::{EnvUnowned, jni_sig, jni_str};
use log::{debug, info, warn};
use zygisk_api::api::{V4, ZygiskApi};

use crate::jni_raw::RawEnv;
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

struct FakeFile {
    path: Vec<u8>,
    data: Vec<u8>,
    mtime: i64,
    mode: u32,
    /// memfd 名，`/proc/self/fd/N` readlink 会显示 `/memfd:zfm-<idx> (deleted)`，
    /// fstat/readlink hook 通过它识别本模块创建的假文件 fd，dup 后也仍然有效。
    memfd_name: String,
    // 真机原文件 stat 模板（dev/ino/uid/gid/rdev），让 stat(path) 与 fstat(fd) 完全一致。
    stat_dev: u64,
    stat_ino: u64,
    stat_uid: u32,
    stat_gid: u32,
    stat_rdev: u64,
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash | 1
}

/// 读取真机原文件的 stat 模板字段。arm64 上 `struct stat` 布局固定，直接按已知偏移读取，
/// 与下面 `patch_fake_stat` 写入的偏移保持一致。
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
fn capture_stat_template(path: &[u8]) -> Option<(u64, u64, u32, u32, u64, i64)> {
    let cpath = CString::new(path).ok()?;
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    if unsafe { libc::stat(cpath.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let base = (&st as *const libc::stat).cast::<u8>();
    unsafe {
        Some((
            core::ptr::read_unaligned(base.add(0) as *const u64),
            core::ptr::read_unaligned(base.add(8) as *const u64),
            core::ptr::read_unaligned(base.add(24) as *const u32),
            core::ptr::read_unaligned(base.add(28) as *const u32),
            core::ptr::read_unaligned(base.add(32) as *const u64),
            core::ptr::read_unaligned(base.add(88) as *const i64),
        ))
    }
}

#[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
fn capture_stat_template(_path: &[u8]) -> Option<(u64, u64, u32, u32, u64, i64)> {
    None
}

fn make_fake_file(
    idx: usize,
    path: &str,
    data: Vec<u8>,
    mtime_override: Option<i64>,
    mode: u32,
) -> FakeFile {
    let path_bytes = path.as_bytes().to_vec();
    let template = capture_stat_template(&path_bytes);
    let stat_ino = template
        .map(|(_, ino, _, _, _, _)| ino)
        .unwrap_or_else(|| fnv1a(&path_bytes));
    FakeFile {
        path: path_bytes,
        data,
        mtime: mtime_override.unwrap_or_else(|| template.map(|t| t.5).unwrap_or(0)),
        mode,
        memfd_name: format!("zfm-{idx}"),
        stat_dev: template.map(|t| t.0).unwrap_or(0),
        stat_ino,
        stat_uid: template.map(|t| t.2).unwrap_or(0),
        stat_gid: template.map(|t| t.3).unwrap_or(0),
        stat_rdev: template.map(|t| t.4).unwrap_or(0),
    }
}

struct NativeConfig {
    wifi_mac_bytes: Option<Vec<u8>>,
    /// 所有虚拟文件：假 build.prop、已 patch 属性区副本、meminfo、网卡 MAC、电源 sysfs。
    fake_files: Vec<FakeFile>,
    /// 当前 App 属性表的最终值（key, value）：拦截 getprop 子进程时按 key 返回。
    getprop_values: Vec<(String, String)>,
    /// 完整 `getprop` dump（已合并真机其它属性与模板假值）：`getprop` 无参调用返回。
    getprop_dump: Vec<u8>,
    ram_gb: Option<u32>,
    /// 存储容量伪装：/data 分区总字节数（模板 GB × 1e9 × 914227 / 1e6，与 mi8 实测比例一致）
    storage_total_bytes: Option<u64>,
    gpu: Option<GpuConfig>,
    /// 内核版本伪装：写入 uname().release（字节串，≤64 字节，不含 NUL）
    uname_release: Option<Vec<u8>>,
    /// 内核编译版本伪装：写入 uname().version
    uname_version: Option<Vec<u8>>,
    need_uname: bool,
    need_vfs: bool,
    need_exec_hook: bool,
    need_sysinfo: bool,
    need_statfs: bool,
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
static BYTEHOOK_READY: AtomicBool = AtomicBool::new(false);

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
static ORIG_FSTAT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_FSTAT64: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_ACCESS: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_FACCESSAT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_READLINK: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_READLINK_CHK: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_READLINKAT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_GETIFADDRS: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_READDIR: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_READDIR64: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_SYSINFO: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_UNAME: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_SYSCALL: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_GL_GET_STRING: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_GLES20_GLGETSTRING: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_SYSPROP_GET_STRING: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_EXECV: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_EXECVE: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_EXECVP: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_EXECVPE: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_STATFS: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_STATFS64: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_STATVFS: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_STATVFS64: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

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

unsafe fn raw_readlink_bytes(path: &[u8], buf: &mut [u8]) -> isize {
    let Ok(cpath) = CString::new(path) else {
        return -1;
    };
    let orig = ORIG_READLINK.load(Ordering::Acquire);
    if !orig.is_null() {
        let func: unsafe extern "C" fn(*const c_char, *mut c_char, usize) -> isize =
            unsafe { core::mem::transmute(orig) };
        unsafe { func(cpath.as_ptr(), buf.as_mut_ptr().cast::<c_char>(), buf.len()) }
    } else {
        unsafe {
            libc::readlink(
                cpath.as_ptr(),
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len(),
            )
        }
    }
}

fn resolve_relative_dirfd(dirfd: c_int, rel_path: &[u8]) -> Option<Vec<u8>> {
    if dirfd < 0 || dirfd == libc::AT_FDCWD || rel_path.is_empty() || rel_path.starts_with(b"/") {
        return None;
    }
    let link_path = format!("/proc/self/fd/{dirfd}");
    let mut buf = [0u8; 512];
    let n = unsafe { raw_readlink_bytes(link_path.as_bytes(), &mut buf) };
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

fn resolve_effective_path(dirfd: c_int, path_bytes: &[u8]) -> Option<Vec<u8>> {
    if path_bytes.starts_with(b"/") {
        Some(path_bytes.to_vec())
    } else {
        resolve_relative_dirfd(dirfd, path_bytes)
    }
}

fn parse_digits(bytes: &[u8]) -> Option<c_int> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut value: c_int = 0;
    for &b in bytes {
        value = value.checked_mul(10)?.checked_add(c_int::from(b - b'0'))?;
    }
    Some(value)
}

/// 识别 `/proc/self/fd/N`（以及本进程 `/proc/<pid>/fd/N`）路径，返回 fd 号。
fn parse_proc_fd_path(path: &[u8]) -> Option<c_int> {
    if let Some(rest) = path.strip_prefix(b"/proc/self/fd/") {
        return parse_digits(rest);
    }
    let rest = path.strip_prefix(b"/proc/")?;
    let slash = rest.iter().position(|b| *b == b'/')?;
    let pid = parse_digits(&rest[..slash])?;
    if pid != unsafe { libc::getpid() } {
        return None;
    }
    let fd_part = rest[slash + 1..].strip_prefix(b"fd/")?;
    parse_digits(fd_part)
}

/// 通过 `/proc/self/fd/<fd>` 的链接判断 fd 是否由本模块的假文件 memfd 创建。
/// 不依赖 fd 表：close 后 fd 被复用不会误判，dup/dup2 后的新 fd 也能认出来。
fn fake_file_index_from_fd(cfg: &NativeConfig, fd: c_int) -> Option<usize> {
    if fd < 0 {
        return None;
    }
    let link_path = format!("/proc/self/fd/{fd}");
    let mut buf = [0u8; 128];
    let n = unsafe { raw_readlink_bytes(link_path.as_bytes(), &mut buf) };
    if n <= 0 || (n as usize) >= buf.len() {
        return None;
    }
    let link = &buf[..n as usize];
    let rest = link.strip_prefix(b"/memfd:zfm-")?;
    let end = rest
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    let idx: usize = core::str::from_utf8(&rest[..end]).ok()?.parse().ok()?;
    (idx < cfg.fake_files.len()).then_some(idx)
}

fn fake_file_for_fd(fd: c_int) -> Option<&'static FakeFile> {
    let cfg = NATIVE_CFG.get()?;
    let idx = fake_file_index_from_fd(cfg, fd)?;
    cfg.fake_files.get(idx)
}

/// 把 `dirfd + path` 归一化为假文件索引。
/// `follow` 为 true 时允许解析 `/proc/self/fd/N` 符号链接（stat/open/access）；
/// lstat 或 fstatat(AT_SYMLINK_NOFOLLOW) 传 false，保留符号链接本身的语义。
fn lookup_fake_file_index(
    cfg: &NativeConfig,
    dirfd: c_int,
    path_bytes: &[u8],
    follow: bool,
) -> Option<usize> {
    if path_bytes.is_empty() {
        // fstatat(fd, "", &st, AT_EMPTY_PATH) 直接按 fd 匹配。
        return (dirfd >= 0)
            .then(|| fake_file_index_from_fd(cfg, dirfd))
            .flatten();
    }
    let effective = resolve_effective_path(dirfd, path_bytes)?;
    if let Some(idx) = cfg
        .fake_files
        .iter()
        .position(|item| item.path.as_slice() == effective.as_slice())
    {
        return Some(idx);
    }
    if follow
        && let Some(fd) = parse_proc_fd_path(&effective)
    {
        return fake_file_index_from_fd(cfg, fd);
    }
    None
}

fn maybe_virtual_fs_fd(dirfd: c_int, path_bytes: &[u8], flags: c_int) -> Option<c_int> {
    let cfg = NATIVE_CFG.get()?;
    if (flags & libc::O_ACCMODE) != libc::O_RDONLY {
        return None;
    }
    let idx = lookup_fake_file_index(cfg, dirfd, path_bytes, true)?;
    let ff = cfg.fake_files.get(idx)?;
    let name = CString::new(ff.memfd_name.as_str()).ok()?;
    sys::memfd_create_bytes(&name, &ff.data)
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

// ── uname 子进程拦截 ───────────────────────────────────────────────────────
//
// App 用 Runtime.exec / ProcessBuilder 跑 `uname`（Duck 的 `uname -r`、`uname -a`
// 就是这种）时，子进程 exec 真 toybox uname 去读真内核，进程内 uname() PLT hook
// 管不到它。这里在 fork 出来的子进程 exec* 前拦截：目标是 uname（含
// `toybox uname`、`sh -c "uname ..."`）就把合成输出写到 stdout 后 _exit，
// 格式对齐本机 toybox uname 的真实行为。

/// 收集 argv（最多 `max` 项，遇到 NULL 为止）。
unsafe fn collect_argv(argv: *const *const c_char, max: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if argv.is_null() {
        return out;
    }
    for i in 0..max {
        let p = unsafe { *argv.add(i) };
        if p.is_null() {
            break;
        }
        out.push(unsafe { CStr::from_ptr(p) }.to_bytes().to_vec());
    }
    out
}

/// 判断一次 exec 是不是 uname 调用；是则返回它的参数（不含程序名）。
/// 支持：`uname ...`、`toybox uname ...`、`sh -c "uname ..."`（整条命令只有 uname）。
unsafe fn uname_exec_args(path: *const c_char, argv: *const *const c_char) -> Option<Vec<Vec<u8>>> {
    let args = unsafe { collect_argv(argv, 32) };
    let prog_from_path: Vec<u8> = if path.is_null() {
        Vec::new()
    } else {
        unsafe { CStr::from_ptr(path) }.to_bytes().to_vec()
    };
    let prog: Vec<u8> = if !prog_from_path.is_empty() {
        prog_from_path
    } else {
        args.first()?.clone()
    };
    let base: &[u8] = prog.rsplit(|c| *c == b'/').next().unwrap_or(&prog);

    if base == b"uname" {
        return Some(args.get(1..).map(|s| s.to_vec()).unwrap_or_default());
    }
    if (base == b"toybox" || base == b"busybox")
        && args.len() >= 2
        && args[1].as_slice() == b"uname"
    {
        return Some(args[2..].to_vec());
    }
    if base == b"sh" || base == b"bash" || base == b"mksh" {
        if args.len() >= 3 && args[1].as_slice() == b"-c" {
            let cmd = String::from_utf8_lossy(&args[2]);
            let toks: Vec<&str> = cmd.split_whitespace().collect();
            if toks.is_empty() {
                return None;
            }
            let first = toks[0].rsplit('/').next().unwrap_or(toks[0]);
            if first == "uname" {
                return Some(toks[1..].iter().map(|s| s.as_bytes().to_vec()).collect());
            }
            if (first == "toybox" || first == "busybox") && toks.len() >= 2 && toks[1] == "uname" {
                return Some(toks[2..].iter().map(|s| s.as_bytes().to_vec()).collect());
            }
        }
        return None;
    }
    None
}

/// 真机 sysname/nodename/release/version/machine：假串只替换 release/version，
/// 其余字段跟真机一致（Android 上都是 Linux / localhost / aarch64）。
fn real_uname_identity() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut uts: libc::utsname = unsafe { core::mem::zeroed() };
    let ok = unsafe { libc::uname(&mut uts) } == 0;
    let field = |arr: &[c_char; 65], fallback: &str| -> Vec<u8> {
        if !ok {
            return fallback.as_bytes().to_vec();
        }
        let bytes = unsafe { CStr::from_ptr(arr.as_ptr()) }.to_bytes();
        if bytes.is_empty() {
            fallback.as_bytes().to_vec()
        } else {
            bytes.to_vec()
        }
    };
    (
        field(&uts.sysname, "Linux"),
        field(&uts.nodename, "localhost"),
        field(&uts.release, ""),
        field(&uts.version, ""),
        field(&uts.machine, "aarch64"),
    )
}

/// 命中 uname 子进程时合成 toybox 兼容输出并 `_exit`，永远不返回；未命中返回 None。
unsafe fn intercept_uname(path: *const c_char, argv: *const *const c_char) -> Option<c_int> {
    let cfg = NATIVE_CFG.get()?;
    if !cfg.need_uname {
        return None;
    }
    let args = unsafe { uname_exec_args(path, argv) }?;

    // 解析选项：只支持 toybox uname 的 a/s/n/r/v/m/p/o；带别的选项
    // （如 -i / --help）就放行给真程序，避免行为对不上。
    let mut all = false;
    let (mut want_s, mut want_n, mut want_r, mut want_v, mut want_m, mut want_p, mut want_o) =
        (false, false, false, false, false, false, false);
    for arg in &args {
        if arg.is_empty() {
            continue;
        }
        if arg[0] != b'-' {
            return None;
        }
        if arg.len() == 1 {
            // 单独的 "-" 非 toybox 用法，放行
            return None;
        }
        for ch in &arg[1..] {
            match *ch {
                b'a' => all = true,
                b's' => want_s = true,
                b'n' => want_n = true,
                b'r' => want_r = true,
                b'v' => want_v = true,
                b'm' => want_m = true,
                b'p' => want_p = true,
                b'o' => want_o = true,
                _ => return None,
            }
        }
    }

    let (sysname, nodename, real_release, real_version, machine) = real_uname_identity();
    let release = cfg.uname_release.clone().unwrap_or(real_release);
    let version = cfg.uname_version.clone().unwrap_or(real_version);

    let mut parts: Vec<&[u8]> = Vec::new();
    if all {
        parts.push(&sysname);
        parts.push(&nodename);
        parts.push(&release);
        parts.push(&version);
        parts.push(&machine);
        parts.push(b"Toybox");
    } else {
        if want_s {
            parts.push(&sysname);
        }
        if want_n {
            parts.push(&nodename);
        }
        if want_r {
            parts.push(&release);
        }
        if want_v {
            parts.push(&version);
        }
        if want_m {
            parts.push(&machine);
        }
        if want_p {
            parts.push(b"unknown");
        }
        if want_o {
            parts.push(b"Toybox");
        }
        if parts.is_empty() {
            // 无参数 = 只打 sysname（toybox uname 默认行为）
            parts.push(&sysname);
        }
    }

    let mut out: Vec<u8> = Vec::with_capacity(128);
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(part);
    }
    out.push(b'\n');
    unsafe { write_all_fd(1, &out) };
    unsafe { libc::_exit(0) };
}

/// 拦截 `ip` / `ifconfig` / `netstat` / `ss` 子进程命令，输出不含 tun/tap/wg/ppp 的
/// 精简网络信息后 `_exit`，避免 Runtime.exec 路径暴露 VPN 接口或本地代理监听端口。
unsafe fn intercept_net_tool(
    path: *const c_char,
    argv: *const *const c_char,
) -> Option<c_int> {
    let args = unsafe { collect_argv(argv, 32) };
    if args.is_empty() {
        return None;
    }
    let prog = if !path.is_null() {
        unsafe { CStr::from_ptr(path) }.to_bytes().to_vec()
    } else {
        args[0].clone()
    };
    let base_bytes = prog.rsplit(|c| *c == b'/').next().unwrap_or(&prog);
    let base = String::from_utf8_lossy(base_bytes).to_ascii_lowercase();
    let is_tool = |name: &str| matches!(name, "ip" | "ifconfig" | "netstat" | "ss");
    let mut kind = 0u8;
    let mut toks: Vec<String> = Vec::new();
    if is_tool(&base) {
        kind = match base.as_str() {
            "ip" => 0,
            "ifconfig" => 1,
            _ => 2,
        };
        toks = args[1..]
            .iter()
            .map(|a| String::from_utf8_lossy(a).to_ascii_lowercase())
            .collect();
    } else if (base == "toybox" || base == "busybox") && args.len() >= 2 {
        let sub = String::from_utf8_lossy(&args[1]).to_ascii_lowercase();
        if is_tool(&sub) {
            kind = match sub.as_str() {
                "ip" => 0,
                "ifconfig" => 1,
                _ => 2,
            };
            toks = args[2..]
                .iter()
                .map(|a| String::from_utf8_lossy(a).to_ascii_lowercase())
                .collect();
        } else {
            return None;
        }
    } else if base == "sh" || base == "bash" || base == "mksh" {
        if args.len() < 3 || args[1] != b"-c" {
            return None;
        }
        let cmd = String::from_utf8_lossy(&args[2]);
        let parts: Vec<String> = cmd.split_whitespace().map(|s| s.to_ascii_lowercase()).collect();
        if parts.is_empty() {
            return None;
        }
        let first = parts[0].rsplit('/').next().unwrap_or(&parts[0]).to_string();
        let (tool, rest) = if is_tool(&first) {
            (first, parts[1..].to_vec())
        } else if (first == "toybox" || first == "busybox")
            && parts.len() >= 2
            && is_tool(&parts[1])
        {
            (parts[1].clone(), parts[2..].to_vec())
        } else {
            return None;
        };
        kind = match tool.as_str() {
            "ip" => 0,
            "ifconfig" => 1,
            _ => 2,
        };
        toks = rest;
    } else {
        return None;
    }

    // 明确查询隧道设备（如 `ip link show tun0`）时按不存在处理。
    for t in &toks {
        let tname = t.trim_end_matches(':');
        if is_tunnel_iface(tname) {
            unsafe { libc::_exit(1) };
        }
    }

    if kind == 2 {
        // netstat / ss：不输出任何监听/连接信息（本地代理端口探测也一并挡住）。
        unsafe { libc::_exit(0) };
    }
    let ip = NATIVE_CFG
        .get()
        .and_then(|c| c.mobile_ip)
        .map(|o| format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]))
        .unwrap_or_else(|| "10.0.0.2".to_string());
    let out = if kind == 0 {
        if toks.iter().any(|t| t == "route" || t == "r") {
            format!("default dev rmnet_data0 scope link\n{ip}/24 dev rmnet_data0 scope link src {ip}\n")
        } else {
            format!(
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n2: rmnet_data0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast state UNKNOWN group default qlen 1000\n    link/none\n    inet {ip}/24 scope global rmnet_data0\n       valid_lft forever preferred_lft forever\n"
            )
        }
    } else {
        format!(
            "lo: flags=73<UP,LOOPBACK,RUNNING> mtu 65536\n    inet 127.0.0.1 netmask 255.0.0.0\n\nrmnet_data0: flags=65<UP,POINTOPOINT,RUNNING,NOARP> mtu 1500\n    inet {ip} netmask 255.255.255.0 destination 10.0.0.1\n"
        )
    };
    unsafe {
        write_all_fd(1, out.as_bytes());
        libc::_exit(0);
    }
}

unsafe extern "C" fn hooked_execv(
    path: *const c_char,
    argv: *const *const c_char,
) -> c_int {
    if let Some(code) = unsafe { intercept_getprop(path, argv) } {
        return code;
    }
    if let Some(code) = unsafe { intercept_uname(path, argv) } {
        return code;
    }
    if let Some(code) = unsafe { intercept_net_tool(path, argv) } {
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
    if let Some(code) = unsafe { intercept_uname(path, argv) } {
        return code;
    }
    if let Some(code) = unsafe { intercept_net_tool(path, argv) } {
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
    if let Some(code) = unsafe { intercept_uname(file, argv) } {
        return code;
    }
    if let Some(code) = unsafe { intercept_net_tool(file, argv) } {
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
    if let Some(code) = unsafe { intercept_uname(file, argv) } {
        return code;
    }
    if let Some(code) = unsafe { intercept_net_tool(file, argv) } {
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
unsafe fn patch_fake_stat(buf: *mut libc::stat, ff: &FakeFile, orig_ok: bool) {
    let base = buf.cast::<u8>();
    let size = ff.data.len() as u64;
    if !orig_ok {
        unsafe { core::ptr::write_bytes(base, 0, 128) };
    }
    unsafe {
        // 与 stat(path) / fstat(fd) 两条路径写同一份模板字段，避免 inode、属主、
        // 设备号在 memfd 与真实属性区文件之间对不上。
        core::ptr::write_unaligned(base.add(0) as *mut u64, ff.stat_dev);
        core::ptr::write_unaligned(base.add(8) as *mut u64, ff.stat_ino);
        core::ptr::write_unaligned(base.add(16) as *mut u32, (libc::S_IFREG | ff.mode) as u32);
        core::ptr::write_unaligned(base.add(20) as *mut u32, 1);
        core::ptr::write_unaligned(base.add(24) as *mut u32, ff.stat_uid);
        core::ptr::write_unaligned(base.add(28) as *mut u32, ff.stat_gid);
        core::ptr::write_unaligned(base.add(32) as *mut u64, ff.stat_rdev);
        core::ptr::write_unaligned(base.add(40) as *mut u64, 0);
        core::ptr::write_unaligned(base.add(48) as *mut u64, size);
        core::ptr::write_unaligned(base.add(56) as *mut u32, 4096);
        core::ptr::write_unaligned(base.add(60) as *mut u32, 0);
        core::ptr::write_unaligned(base.add(64) as *mut u64, size.div_ceil(512));
        let mtime = ff.mtime.max(0) as u64;
        core::ptr::write_unaligned(base.add(72) as *mut u64, mtime);
        core::ptr::write_unaligned(base.add(80) as *mut u64, 0);
        core::ptr::write_unaligned(base.add(88) as *mut u64, mtime);
        core::ptr::write_unaligned(base.add(96) as *mut u64, 0);
        core::ptr::write_unaligned(base.add(104) as *mut u64, mtime);
        core::ptr::write_unaligned(base.add(112) as *mut u64, 0);
        core::ptr::write_unaligned(base.add(120) as *mut u32, 0);
        core::ptr::write_unaligned(base.add(124) as *mut u32, 0);
    }
}

#[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
unsafe fn patch_fake_stat(_buf: *mut libc::stat, _ff: &FakeFile, _orig_ok: bool) {}

unsafe fn finalize_stat(
    dirfd: c_int,
    pathname: *const c_char,
    buf: *mut libc::stat,
    ret: c_int,
    follow: bool,
) -> c_int {
    if pathname.is_null() || buf.is_null() {
        return ret;
    }
    let Some(cfg) = NATIVE_CFG.get() else {
        return ret;
    };
    let bytes = unsafe { CStr::from_ptr(pathname) }.to_bytes();
    let Some(idx) = lookup_fake_file_index(cfg, dirfd, bytes, follow) else {
        return ret;
    };
    let Some(ff) = cfg.fake_files.get(idx) else {
        return ret;
    };
    if ret == 0 {
        unsafe { patch_fake_stat(buf, ff, true) };
        return 0;
    }
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    {
        unsafe { patch_fake_stat(buf, ff, false) };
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
    unsafe { finalize_stat(libc::AT_FDCWD, pathname, buf, ret, true) }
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
    unsafe { finalize_stat(libc::AT_FDCWD, pathname, buf, ret, false) }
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
    let follow = (flags & libc::AT_SYMLINK_NOFOLLOW) == 0;
    unsafe { finalize_stat(dirfd, pathname, buf, ret, follow) }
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
    unsafe { finalize_stat(libc::AT_FDCWD, pathname, buf, ret, true) }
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
    unsafe { finalize_stat(libc::AT_FDCWD, pathname, buf, ret, false) }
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
    let follow = (flags & libc::AT_SYMLINK_NOFOLLOW) == 0;
    unsafe { finalize_stat(dirfd, pathname, buf, ret, follow) }
}

unsafe fn fstat_impl(
    orig_atomic: &AtomicPtr<c_void>,
    fd: c_int,
    buf: *mut libc::stat,
) -> c_int {
    let call_orig = |f: c_int, b: *mut libc::stat| -> c_int {
        let orig_ptr = orig_atomic.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            unsafe { libc::fstat(f, b) }
        } else {
            let orig: unsafe extern "C" fn(c_int, *mut libc::stat) -> c_int =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(f, b) }
        }
    };
    if buf.is_null() {
        return call_orig(fd, buf);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(fd, buf);
    };
    let ret = call_orig(fd, buf);
    if ret == 0
        && let Some(ff) = fake_file_for_fd(fd)
    {
        unsafe { patch_fake_stat(buf, ff, true) };
    }
    ret
}

unsafe extern "C" fn hooked_fstat(fd: c_int, buf: *mut libc::stat) -> c_int {
    unsafe { fstat_impl(&ORIG_FSTAT, fd, buf) }
}

unsafe extern "C" fn hooked_fstat64(fd: c_int, buf: *mut libc::stat) -> c_int {
    unsafe { fstat_impl(&ORIG_FSTAT64, fd, buf) }
}

unsafe fn copy_fake_link_target(ff: &FakeFile, buf: *mut c_char, bufsiz: usize) -> libc::ssize_t {
    if buf.is_null() {
        return -1;
    }
    let n = ff.path.len().min(bufsiz);
    unsafe { core::ptr::copy_nonoverlapping(ff.path.as_ptr(), buf.cast::<u8>(), n) };
    n as libc::ssize_t
}

unsafe fn readlink_impl(
    orig_atomic: &AtomicPtr<c_void>,
    path: *const c_char,
    buf: *mut c_char,
    bufsiz: usize,
) -> libc::ssize_t {
    let call_orig = |p: *const c_char, b: *mut c_char, n: usize| -> libc::ssize_t {
        let orig_ptr = orig_atomic.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            unsafe { libc::readlink(p, b, n) }
        } else {
            let orig: unsafe extern "C" fn(*const c_char, *mut c_char, usize) -> libc::ssize_t =
                unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(p, b, n) }
        }
    };
    if path.is_null() {
        return call_orig(path, buf, bufsiz);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(path, buf, bufsiz);
    };
    let bytes = unsafe { CStr::from_ptr(path) }.to_bytes();
    if bytes.starts_with(b"/")
        && let Some(fd) = parse_proc_fd_path(bytes)
        && let Some(ff) = fake_file_for_fd(fd)
    {
        return unsafe { copy_fake_link_target(ff, buf, bufsiz) };
    }
    call_orig(path, buf, bufsiz)
}

unsafe extern "C" fn hooked_readlink(
    path: *const c_char,
    buf: *mut c_char,
    bufsiz: usize,
) -> libc::ssize_t {
    unsafe { readlink_impl(&ORIG_READLINK, path, buf, bufsiz) }
}

unsafe extern "C" fn hooked_readlink_chk(
    path: *const c_char,
    buf: *mut c_char,
    len: usize,
    buflen: usize,
) -> libc::ssize_t {
    let call_orig = |p: *const c_char, b: *mut c_char, n: usize| -> libc::ssize_t {
        let orig_ptr = ORIG_READLINK_CHK.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            unsafe { libc::readlink(p, b, n) }
        } else {
            let orig: unsafe extern "C" fn(
                *const c_char,
                *mut c_char,
                usize,
                usize,
            ) -> libc::ssize_t = unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(p, b, n, buflen) }
        }
    };
    if path.is_null() {
        return call_orig(path, buf, len);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(path, buf, len);
    };
    let bytes = unsafe { CStr::from_ptr(path) }.to_bytes();
    if bytes.starts_with(b"/")
        && let Some(fd) = parse_proc_fd_path(bytes)
        && let Some(ff) = fake_file_for_fd(fd)
    {
        return unsafe { copy_fake_link_target(ff, buf, len) };
    }
    call_orig(path, buf, len)
}

unsafe extern "C" fn hooked_readlinkat(
    dirfd: c_int,
    path: *const c_char,
    buf: *mut c_char,
    bufsiz: usize,
) -> libc::ssize_t {
    let call_orig = |d: c_int, p: *const c_char, b: *mut c_char, n: usize| -> libc::ssize_t {
        let orig_ptr = ORIG_READLINKAT.load(Ordering::Acquire);
        if orig_ptr.is_null() {
            unsafe { libc::readlinkat(d, p, b, n) }
        } else {
            let orig: unsafe extern "C" fn(
                c_int,
                *const c_char,
                *mut c_char,
                usize,
            ) -> libc::ssize_t = unsafe { core::mem::transmute(orig_ptr) };
            unsafe { orig(d, p, b, n) }
        }
    };
    if path.is_null() {
        return call_orig(dirfd, path, buf, bufsiz);
    }
    let Some(_guard) = FsGuard::enter() else {
        return call_orig(dirfd, path, buf, bufsiz);
    };
    let bytes = unsafe { CStr::from_ptr(path) }.to_bytes();
    if let Some(effective) = resolve_effective_path(dirfd, bytes)
        && let Some(fd) = parse_proc_fd_path(&effective)
        && let Some(ff) = fake_file_for_fd(fd)
    {
        return unsafe { copy_fake_link_target(ff, buf, bufsiz) };
    }
    call_orig(dirfd, path, buf, bufsiz)
}

unsafe fn access_decision(dirfd: c_int, pathname: *const c_char, mode: c_int) -> Option<c_int> {
    if pathname.is_null() {
        return None;
    }
    let bytes = unsafe { CStr::from_ptr(pathname) }.to_bytes();
    let cfg = NATIVE_CFG.get()?;
    lookup_fake_file_index(cfg, dirfd, bytes, true)?;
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

/// 按模板 Wi-Fi MAC 生成 EUI-64 链路本地 IPv6（fe80::/64）。
/// 与模板 MAC 保持一致，避免 getifaddrs/NetworkInterface 枚举时把真机 wlan0 的 IPv6 漏出去。
fn link_local_from_mac(mac: &[u8; 6]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = 0xfe;
    out[1] = 0x80;
    out[8] = mac[0] ^ 0x02;
    out[9] = mac[1];
    out[10] = mac[2];
    out[11] = 0xff;
    out[12] = 0xfe;
    out[13] = mac[3];
    out[14] = mac[4];
    out[15] = mac[5];
    out
}

fn is_tunnel_iface(name: &str) -> bool {
    let name = name.trim();
    ["tun", "tap", "wg", "utun", "ppp"]
        .iter()
        .any(|p| name.starts_with(p))
}

/// 读真实 /proc/net 文件并去掉隧道接口相关行，生成进程内假文件内容。
/// kind: 0=/proc/net/route 1=/proc/net/ipv6_route 2=/proc/net/dev 3=/proc/net/if_inet6
fn filtered_net_file(path: &str, kind: u8) -> Option<Vec<u8>> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut out = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let keep = match kind {
            0 => trimmed.starts_with("Iface")
                || trimmed
                    .split_whitespace()
                    .next()
                    .map(|n| !is_tunnel_iface(n))
                    .unwrap_or(true),
            1 => {
                let toks: Vec<&str> = trimmed.split_whitespace().collect();
                toks.len() < 10 || !is_tunnel_iface(toks[9])
            }
            2 => {
                if let Some(pos) = trimmed.find(':') {
                    !is_tunnel_iface(trimmed[..pos].trim())
                } else {
                    true
                }
            }
            3 => {
                let toks: Vec<&str> = trimmed.split_whitespace().collect();
                toks.len() < 6 || !is_tunnel_iface(toks[5])
            }
            _ => true,
        };
        if keep {
            out.push_str(line);
            out.push('\n');
        }
    }
    if out.is_empty() {
        return None;
    }
    Some(out.into_bytes())
}

/// 判断 DIR* 是否指向 /sys/class/net（通过 /proc/self/fd/<dirfd> 反查）。
unsafe fn dir_is_sys_class_net(dirp: *mut libc::DIR) -> bool {
    let fd = unsafe { libc::dirfd(dirp) };
    if fd < 0 {
        return false;
    }
    let link = format!("/proc/self/fd/{fd}");
    let Ok(cpath) = std::ffi::CString::new(link) else {
        return false;
    };
    let mut buf = [0u8; 128];
    let n = unsafe { libc::readlink(cpath.as_ptr(), buf.as_mut_ptr() as *mut c_char, buf.len()) };
    if n <= 0 {
        return false;
    }
    let bytes = &buf[..n as usize];
    bytes == b"/sys/class/net" || bytes.ends_with(b"/sys/class/net")
}

unsafe extern "C" fn hooked_readdir(dirp: *mut libc::DIR) -> *mut libc::dirent {
    let orig_ptr = ORIG_READDIR.load(Ordering::Acquire);
    if orig_ptr.is_null() {
        return std::ptr::null_mut();
    }
    let orig: unsafe extern "C" fn(*mut libc::DIR) -> *mut libc::dirent =
        unsafe { core::mem::transmute(orig_ptr) };
    loop {
        let ent = unsafe { orig(dirp) };
        if ent.is_null() {
            return ent;
        }
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_string_lossy();
        if is_tunnel_iface(&name) && unsafe { dir_is_sys_class_net(dirp) } {
            continue;
        }
        return ent;
    }
}

unsafe extern "C" fn hooked_readdir64(dirp: *mut libc::DIR) -> *mut libc::dirent64 {
    let orig_ptr = ORIG_READDIR64.load(Ordering::Acquire);
    if orig_ptr.is_null() {
        return std::ptr::null_mut();
    }
    let orig: unsafe extern "C" fn(*mut libc::DIR) -> *mut libc::dirent64 =
        unsafe { core::mem::transmute(orig_ptr) };
    loop {
        let ent = unsafe { orig(dirp) };
        if ent.is_null() {
            return ent;
        }
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_string_lossy();
        if is_tunnel_iface(&name) && unsafe { dir_is_sys_class_net(dirp) } {
            continue;
        }
        return ent;
    }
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
    // VPN 隐藏：从 getifaddrs 链表里摘掉 tun*/tap*/wg*/utun*/ppp* 接口，
    // 这样 Java NetworkInterface 枚举和 native 遍历都看不到 VPN 虚拟网卡。
    {
        let mut prev: *mut libc::ifaddrs = std::ptr::null_mut();
        let mut cur = unsafe { *ifap };
        while !cur.is_null() {
            let node = unsafe { &mut *cur };
            let next = node.ifa_next;
            let is_tunnel = if !node.ifa_name.is_null() {
                let name = unsafe { CStr::from_ptr(node.ifa_name) }.to_string_lossy();
                is_tunnel_iface(&name)
            } else {
                false
            };
            if is_tunnel {
                if prev.is_null() {
                    unsafe { *ifap = next };
                } else {
                    unsafe { (*prev).ifa_next = next };
                }
            } else {
                prev = cur;
            }
            cur = next;
        }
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
                } else if name == "dummy0" && !node.ifa_addr.is_null() {
                    // dummy0 的 IPv6 链路本地地址按真机 MAC 生成，容易被当成 client_tun 上报；
                    // 蜂窝模式下同样不保留。
                    let family = unsafe { i32::from((*node.ifa_addr).sa_family) };
                    if family == libc::AF_INET6 {
                        unsafe {
                            (*node.ifa_addr).sa_family = libc::AF_UNSPEC as libc::sa_family_t;
                        }
                    }
                }
            }
            cur = next;
        }
        return ret;
    }

    // dummy0 的 IPv6 也是按真机 MAC 生成的链路本地地址，App 会把它归为 client_tun 上报；
    // 不管有没有配 Wi-Fi MAC，都标成 AF_UNSPEC 让 Java NetworkInterface 枚举时跳过。
    {
        let mut cur = unsafe { *ifap };
        while !cur.is_null() {
            let node = unsafe { &*cur };
            if !node.ifa_name.is_null()
                && !node.ifa_addr.is_null()
                && unsafe { CStr::from_ptr(node.ifa_name) }.to_bytes() == &b"dummy0"[..]
                && i32::from(unsafe { (*node.ifa_addr).sa_family }) == libc::AF_INET6
            {
                unsafe {
                    (*node.ifa_addr).sa_family = libc::AF_UNSPEC as libc::sa_family_t;
                }
            }
            cur = node.ifa_next;
        }
    }

    let Some(mac) = mac else {
        return ret;
    };

    let fake_link_local = link_local_from_mac(&mac);
    let mut cur = unsafe { *ifap };
    while !cur.is_null() {
        let node = unsafe { &*cur };
        if !node.ifa_addr.is_null() && !node.ifa_name.is_null() {
            let family = unsafe { i32::from((*node.ifa_addr).sa_family) };
            let name = unsafe { CStr::from_ptr(node.ifa_name) }.to_string_lossy();
            if matches!(name.as_ref(), "wlan0" | "wlan1" | "eth0" | "p2p0") {
                if family == libc::AF_PACKET {
                    let sll = node.ifa_addr.cast::<libc::sockaddr_ll>();
                    unsafe {
                        (*sll).sll_halen = 6;
                        let dst = std::ptr::addr_of_mut!((*sll).sll_addr) as *mut u8;
                        std::ptr::copy_nonoverlapping(mac.as_ptr(), dst, mac.len().min(8));
                    }
                } else if family == libc::AF_INET6 {
                    // 真机 wlan0 的链路本地 IPv6 是 EUI-64，直接由真实 Wi-Fi MAC 推导出来；
                    // 只改 /sys/class/net/*/address 和 AF_PACKET 不够，这里把地址本身也换成
                    // 模板 MAC 推导出的链路本地地址（非链路本地地址不动）。
                    let sin6 = node.ifa_addr.cast::<libc::sockaddr_in6>();
                    unsafe {
                        let addr = (*sin6).sin6_addr.s6_addr;
                        if addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80 {
                            (*sin6).sin6_addr.s6_addr = fake_link_local;
                        }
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

/// statfs/statvfs 只对数据分区路径生效：`/data`、`/data/...`、`/storage/emulated...`、
/// `/storage/self/...`、`/sdcard`、`/sdcard/...`、`/mnt/user...`。
unsafe fn is_data_fs_path(path: *const c_char) -> bool {
    if path.is_null() {
        return false;
    }
    let bytes = unsafe { CStr::from_ptr(path) }.to_bytes();
    bytes == b"/data"
        || bytes.starts_with(b"/data/")
        || bytes.starts_with(b"/storage/emulated")
        || bytes.starts_with(b"/storage/self/")
        || bytes == b"/sdcard"
        || bytes.starts_with(b"/sdcard/")
        || bytes.starts_with(b"/mnt/user")
}

/// 按「使用率不变」重写块数：总容量换成模板值，free/avail 等比例缩放（不超过总块数）。
fn rewrite_statfs_blocks(total_bytes: u64, frsize: u64, blocks: &mut u64, bfree: &mut u64, bavail: &mut u64) {
    let real_blocks = *blocks;
    if real_blocks == 0 || frsize == 0 || total_bytes == 0 {
        return;
    }
    let fake_blocks = (total_bytes / frsize).max(1);
    let scale = |value: u64| -> u64 {
        (u128::from(value) * u128::from(fake_blocks) / u128::from(real_blocks))
            .min(u128::from(fake_blocks)) as u64
    };
    let scaled_bfree = scale(*bfree);
    let scaled_bavail = scale(*bavail);
    *blocks = fake_blocks;
    *bfree = scaled_bfree;
    *bavail = scaled_bavail;
}

/// 各 ABI 的 statfs 结构体字段宽度不同（arm32 的 f_bsize/f_frsize 是 u32，arm64 是 u64），
/// 统一按 u64 计算再 `as _` 写回，同一份逻辑同时适配 arm64-v8a / armeabi-v7a。
unsafe fn apply_statfs(buf: &mut libc::statfs, total_bytes: u64) {
    let frsize = if buf.f_frsize != 0 {
        buf.f_frsize as u64
    } else {
        buf.f_bsize as u64
    };
    let mut blocks = buf.f_blocks as u64;
    let mut bfree = buf.f_bfree as u64;
    let mut bavail = buf.f_bavail as u64;
    rewrite_statfs_blocks(total_bytes, frsize, &mut blocks, &mut bfree, &mut bavail);
    buf.f_blocks = blocks as _;
    buf.f_bfree = bfree as _;
    buf.f_bavail = bavail as _;
}

unsafe fn apply_statfs64(buf: &mut libc::statfs64, total_bytes: u64) {
    let frsize = if buf.f_frsize != 0 {
        buf.f_frsize as u64
    } else {
        buf.f_bsize as u64
    };
    let mut blocks = buf.f_blocks as u64;
    let mut bfree = buf.f_bfree as u64;
    let mut bavail = buf.f_bavail as u64;
    rewrite_statfs_blocks(total_bytes, frsize, &mut blocks, &mut bfree, &mut bavail);
    buf.f_blocks = blocks as _;
    buf.f_bfree = bfree as _;
    buf.f_bavail = bavail as _;
}

unsafe fn apply_statvfs(buf: &mut libc::statvfs, total_bytes: u64) {
    let frsize = if buf.f_frsize != 0 {
        buf.f_frsize as u64
    } else {
        buf.f_bsize as u64
    };
    let mut blocks = buf.f_blocks as u64;
    let mut bfree = buf.f_bfree as u64;
    let mut bavail = buf.f_bavail as u64;
    rewrite_statfs_blocks(total_bytes, frsize, &mut blocks, &mut bfree, &mut bavail);
    buf.f_blocks = blocks as _;
    buf.f_bfree = bfree as _;
    buf.f_bavail = bavail as _;
}

unsafe fn apply_statvfs64(buf: &mut libc::statvfs64, total_bytes: u64) {
    let frsize = if buf.f_frsize != 0 {
        buf.f_frsize as u64
    } else {
        buf.f_bsize as u64
    };
    let mut blocks = buf.f_blocks as u64;
    let mut bfree = buf.f_bfree as u64;
    let mut bavail = buf.f_bavail as u64;
    rewrite_statfs_blocks(total_bytes, frsize, &mut blocks, &mut bfree, &mut bavail);
    buf.f_blocks = blocks as _;
    buf.f_bfree = bfree as _;
    buf.f_bavail = bavail as _;
}

macro_rules! define_statfs_hook {
    ($hook:ident, $orig:ident, $buf_ty:ty, $libc_fn:ident, $apply:ident) => {
        unsafe extern "C" fn $hook(path: *const c_char, buf: *mut $buf_ty) -> c_int {
            let orig_ptr = $orig.load(Ordering::Acquire);
            let ret = if !orig_ptr.is_null() {
                let orig: unsafe extern "C" fn(*const c_char, *mut $buf_ty) -> c_int =
                    unsafe { core::mem::transmute(orig_ptr) };
                unsafe { orig(path, buf) }
            } else {
                unsafe { libc::$libc_fn(path, buf) }
            };
            if ret == 0
                && !buf.is_null()
                && let Some(total_bytes) = NATIVE_CFG.get().and_then(|cfg| cfg.storage_total_bytes)
                && unsafe { is_data_fs_path(path) }
            {
                unsafe { $apply(&mut *buf, total_bytes) };
            }
            ret
        }
    };
}

define_statfs_hook!(hooked_statfs, ORIG_STATFS, libc::statfs, statfs, apply_statfs);
define_statfs_hook!(hooked_statfs64, ORIG_STATFS64, libc::statfs64, statfs64, apply_statfs64);
define_statfs_hook!(hooked_statvfs, ORIG_STATVFS, libc::statvfs, statvfs, apply_statvfs);
define_statfs_hook!(hooked_statvfs64, ORIG_STATVFS64, libc::statvfs64, statvfs64, apply_statvfs64);

/// 把假串写进 utsname 的定长字段（65 字节，含结尾 NUL）：先清零再拷 ≤64 字节。
unsafe fn write_uts_field(field: &mut [c_char; 65], value: &[u8]) {
    let dst = field.as_mut_ptr().cast::<u8>();
    unsafe {
        core::ptr::write_bytes(dst, 0, 65);
        let n = value.len().min(64);
        core::ptr::copy_nonoverlapping(value.as_ptr(), dst, n);
    }
}

/// 把模板的 release / version 写进一份 utsname（libc `uname()` 与 `syscall(SYS_uname)` 共用）。
unsafe fn write_fake_uname_fields(uts: &mut libc::utsname, cfg: &NativeConfig) {
    if let Some(ref release) = cfg.uname_release {
        unsafe { write_uts_field(&mut uts.release, release) };
    }
    if let Some(ref version) = cfg.uname_version {
        unsafe { write_uts_field(&mut uts.version, version) };
    }
}

/// libc `uname()` 代理：先调真 uname，再把 release / version 两个字段换成模板内核串。
/// 覆盖直接调 libc uname 的 App / SDK（含 android.system.Os.uname() 这类 JNI 封装）。
unsafe extern "C" fn hooked_uname(buf: *mut libc::utsname) -> c_int {
    let orig_ptr = ORIG_UNAME.load(Ordering::Acquire);
    let ret = if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(*mut libc::utsname) -> c_int =
            unsafe { core::mem::transmute(orig_ptr) };
        unsafe { orig(buf) }
    } else {
        unsafe { libc::uname(buf) }
    };
    if ret == 0
        && !buf.is_null()
        && let Some(cfg) = NATIVE_CFG.get()
        && cfg.need_uname
    {
        unsafe { write_fake_uname_fields(&mut *buf, cfg) };
    }
    ret
}

/// `uname` 的系统调用号：arm64 是 asm-generic 的 160，arm32（EABI）是 122。
#[cfg(target_arch = "aarch64")]
const SYS_UNAME: c_long = 160;
#[cfg(target_arch = "arm")]
const SYS_UNAME: c_long = 122;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const SYS_UNAME: c_long = libc::SYS_uname as c_long;

// bionic 自 API 1 起导出 `syscall(number, ...)`；代理转发时直接声明。
unsafe extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
}

/// libc `syscall()` 代理。部分检测器（Duck 的内核快照）不走 libc `uname()`，而是直接
/// `syscall(SYS_uname, &buf)`——GOT 上只挂 `uname` 拦不到它。这里对所有系统调用原样
/// 转发，只在 SYS_uname 成功返回时把 release / version 两个字段换成模板串。
unsafe extern "C" fn hooked_syscall(
    number: c_long,
    a1: c_long,
    a2: c_long,
    a3: c_long,
    a4: c_long,
    a5: c_long,
    a6: c_long,
) -> c_long {
    let orig_ptr = ORIG_SYSCALL.load(Ordering::Acquire);
    let ret = if !orig_ptr.is_null() {
        let orig: unsafe extern "C" fn(
            c_long,
            c_long,
            c_long,
            c_long,
            c_long,
            c_long,
            c_long,
        ) -> c_long = unsafe { core::mem::transmute(orig_ptr) };
        unsafe { orig(number, a1, a2, a3, a4, a5, a6) }
    } else {
        unsafe { syscall(number, a1, a2, a3, a4, a5, a6) }
    };
    if ret == 0
        && number == SYS_UNAME
        && a1 != 0
        && let Some(cfg) = NATIVE_CFG.get()
        && cfg.need_uname
    {
        unsafe { write_fake_uname_fields(&mut *(a1 as *mut libc::utsname), cfg) };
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

type PltHookEntry = (&'static CStr, *const (), &'static AtomicPtr<c_void>);

/// 当前进程需要挂上的原生 PLT 级 hook 清单。ByteHook 主路径与 Zygisk PLT 兜底路径
/// 共用这份清单，避免两条路径符号覆盖不一致。
fn active_plt_hook_entries(cfg: &NativeConfig) -> Vec<PltHookEntry> {
    let mut entries: Vec<PltHookEntry> = Vec::new();
    if cfg.need_vfs {
        entries.extend([
            (c"openat", hooked_openat as *const (), &ORIG_OPENAT),
            (c"openat64", hooked_openat64 as *const (), &ORIG_OPENAT64),
            (c"__openat_2", hooked_openat_2 as *const (), &ORIG_OPENAT_2),
            (c"open", hooked_open as *const (), &ORIG_OPEN),
            (c"open64", hooked_open64 as *const (), &ORIG_OPEN64),
            (c"__open_2", hooked_open_2 as *const (), &ORIG_OPEN_2),
            (c"fopen", hooked_fopen as *const (), &ORIG_FOPEN),
            (c"fopen64", hooked_fopen64 as *const (), &ORIG_FOPEN64),
            (c"openat2", hooked_openat2 as *const (), &ORIG_OPENAT2),
            (c"stat", hooked_stat as *const (), &ORIG_STAT),
            (c"stat64", hooked_stat64 as *const (), &ORIG_STAT64),
            (c"lstat", hooked_lstat as *const (), &ORIG_LSTAT),
            (c"lstat64", hooked_lstat64 as *const (), &ORIG_LSTAT64),
            (c"fstatat", hooked_fstatat as *const (), &ORIG_FSTATAT),
            (c"fstatat64", hooked_fstatat64 as *const (), &ORIG_FSTATAT64),
            (c"fstat", hooked_fstat as *const (), &ORIG_FSTAT),
            (c"fstat64", hooked_fstat64 as *const (), &ORIG_FSTAT64),
            (c"access", hooked_access as *const (), &ORIG_ACCESS),
            (c"faccessat", hooked_faccessat as *const (), &ORIG_FACCESSAT),
            (c"readlink", hooked_readlink as *const (), &ORIG_READLINK),
            (c"__readlink_chk", hooked_readlink_chk as *const (), &ORIG_READLINK_CHK),
            (c"readlinkat", hooked_readlinkat as *const (), &ORIG_READLINKAT),
            (c"readdir", hooked_readdir as *const (), &ORIG_READDIR),
            (c"readdir64", hooked_readdir64 as *const (), &ORIG_READDIR64),
        ]);
    }
    if cfg.need_statfs {
        entries.extend([
            (c"statfs", hooked_statfs as *const (), &ORIG_STATFS),
            (c"statfs64", hooked_statfs64 as *const (), &ORIG_STATFS64),
            (c"statvfs", hooked_statvfs as *const (), &ORIG_STATVFS),
            (c"statvfs64", hooked_statvfs64 as *const (), &ORIG_STATVFS64),
        ]);
    }
    if cfg.need_exec_hook {
        entries.extend([
            (c"execv", hooked_execv as *const (), &ORIG_EXECV),
            (c"execve", hooked_execve as *const (), &ORIG_EXECVE),
            (c"execvp", hooked_execvp as *const (), &ORIG_EXECVP),
            (c"execvpe", hooked_execvpe as *const (), &ORIG_EXECVPE),
        ]);
    }
    if cfg.need_getifaddrs {
        entries.push((
            c"getifaddrs",
            hooked_getifaddrs as *const (),
            &ORIG_GETIFADDRS,
        ));
    }
    if cfg.need_sysinfo {
        entries.push((c"sysinfo", hooked_sysinfo as *const (), &ORIG_SYSINFO));
    }
    if cfg.need_uname {
        entries.push((c"uname", hooked_uname as *const (), &ORIG_UNAME));
        // Duck 内核快照绕开 uname()，直接 syscall(SYS_uname, &buf)，见 hooked_syscall。
        entries.push((c"syscall", hooked_syscall as *const (), &ORIG_SYSCALL));
    }
    if cfg.need_platform_gl {
        entries.push((
            c"glGetString",
            hooked_gl_get_string as *const (),
            &ORIG_GL_GET_STRING,
        ));
    }
    entries
}

// ── ByteHook v1.1.2（静态链接，手动模式）──────────────────────────────────────
//
// 以前用 Zygisk Next 的 plt_hook_register：只在 specialize 阶段扫一遍已经加载的
// 库，App 启动后才加载的私有 .so（例如 Duck 的 libduckdetector.so、Flutter 的
// libapp.so）完全漏掉。这里换成 ByteHook 手动模式：
// - 进程内 dlopen 监控直接 hook libdl.so 的 __loader_dlopen /
//   __loader_android_dlopen_ext GOT 槽（不走 ShadowHook 的 dl_init 回调，因为
//   后者依赖 libshadowhook_nothing.so，Zygisk 注入的 App 命名空间加载不到）；
// - 新 .so dlopen 返回后，ByteHook 刷新 ELF 缓存并把所有任务补挂到新库；
// - ByteHook 把导入符号的 GOT 槽直接改到我们的 Rust 代理函数；
// - 回调提前把原函数地址写进各 ORIG_* 原子量，代理函数沿用现有实现不返工；
// - 不用自动模式的 trampoline/hub，也不需要 BYTEHOOK_CALL_PREV/STACK_SCOPE。
// 仅当前目标 App 进程中初始化，其他 App 不受影响；关闭模块后根本不会走到这里。

const BYTEHOOK_MODE_MANUAL: c_int = 1;
const BYTEHOOK_STATUS_CODE_OK: c_int = 0;
const BYTEHOOK_STATUS_CODE_ORIG_ADDR: c_int = 23;

type BytehookHookedCb = unsafe extern "C" fn(
    task_stub: *mut c_void,
    status_code: c_int,
    caller_path_name: *const c_char,
    sym_name: *const c_char,
    new_func: *mut c_void,
    prev_func: *mut c_void,
    arg: *mut c_void,
);
type BytehookCallerAllowFilter =
    unsafe extern "C" fn(caller_path_name: *const c_char, arg: *mut c_void) -> bool;

unsafe extern "C" {
    fn bytehook_init(mode: c_int, debug: bool) -> c_int;
    fn bytehook_get_version() -> *const c_char;
    fn bytehook_hook_partial(
        caller_allow_filter: BytehookCallerAllowFilter,
        caller_allow_filter_arg: *mut c_void,
        callee_path_name: *const c_char,
        sym_name: *const c_char,
        new_func: *mut c_void,
        hooked: BytehookHookedCb,
        hooked_arg: *mut c_void,
    ) -> *mut c_void;
}

/// 传给 ByteHook 的 caller 过滤：只 hook 第三方/系统 App 共享库，跳过模块自身、
/// linker/libc/libdl/libm 以及 Zygisk 区域，防止钩子代理自己调进自己的 GOT。
unsafe extern "C" fn bytehook_caller_allow(
    caller_path_name: *const c_char,
    _arg: *mut c_void,
) -> bool {
    if caller_path_name.is_null() {
        return false;
    }
    let path = unsafe { CStr::from_ptr(caller_path_name) }.to_bytes();
    if path.is_empty() || path[0] == b'[' {
        return false;
    }
    if path.starts_with(b"/data/local/z-for-m8/")
        || path.starts_with(b"/data/adb/")
        || path.starts_with(b"/memfd:")
        || path
            .windows(b"/mods/z-for-m8/".len())
            .any(|w| w == b"/mods/z-for-m8/")
    {
        return false;
    }
    let base = path.rsplit(|c| *c == b'/').next().unwrap_or(path);
    if !base.ends_with(b".so") && !base.windows(4).any(|w| w == b".so ") {
        return false;
    }
    if base == b"arm64-v8a.so"
        || base == b"armeabi-v7a.so"
        || base.starts_with(b"linker")
        || base.starts_with(b"libc.so")
        || base.starts_with(b"libdl.so")
        || base.starts_with(b"libm.so")
        || base.starts_with(b"libbytehook.so")
        || base.starts_with(b"libshadowhook.so")
        || base.starts_with(b"libzygisk")
    {
        return false;
    }
    true
}

/// uname / syscall 符号专用的 caller 过滤：在通用过滤基础上跳过 DProtect 加固壳 libdpsdk.so。
/// 作业帮的 libdpsdk.so 导入了 uname（.rel.plt 跳转槽 + .rel.dyn 数据指针），被 ByteHook
/// 改掉后 DpSdk.init 里一段混淆的间接调用会跳到算错的地址（落在 Java 堆、不可执行）直接
/// SIGSEGV，作业帮一启就崩；该库的导入表里同样有 syscall（Duck 内核快照的套路），一并豁免。
/// 其它符号的 hook 该库不受影响，所以只对 uname / syscall 单向豁免。
unsafe extern "C" fn bytehook_caller_allow_uname(
    caller_path_name: *const c_char,
    arg: *mut c_void,
) -> bool {
    if !unsafe { bytehook_caller_allow(caller_path_name, arg) } {
        return false;
    }
    let path = unsafe { CStr::from_ptr(caller_path_name) }.to_bytes();
    let base = path.rsplit(|c| *c == b'/').next().unwrap_or(path);
    base != b"libdpsdk.so"
}

/// ByteHook 在改写 GOT 前（ORIG_ADDR）及改写后（OK）都会回调；把原函数地址保存到
/// 对应 ORIG_* 原子量，代理函数即可直接调用真 libc。手动模式下 ByteHook 不做
/// trampoline，这里也不做任何日志/内存分配，避免在 dlopen 持锁路径里重入。
unsafe extern "C" fn bytehook_on_hooked(
    _task_stub: *mut c_void,
    status_code: c_int,
    _caller_path_name: *const c_char,
    _sym_name: *const c_char,
    _new_func: *mut c_void,
    prev_func: *mut c_void,
    arg: *mut c_void,
) {
    if status_code != BYTEHOOK_STATUS_CODE_OK && status_code != BYTEHOOK_STATUS_CODE_ORIG_ADDR {
        return;
    }
    if arg.is_null() || prev_func.is_null() {
        return;
    }
    let atomic = unsafe { &*(arg as *const AtomicPtr<c_void>) };
    let _ = atomic.compare_exchange(
        core::ptr::null_mut(),
        prev_func,
        Ordering::Release,
        Ordering::Acquire,
    );
}

fn register_bytehook_hooks(cfg: &NativeConfig) -> usize {
    let entries = active_plt_hook_entries(cfg);
    if entries.is_empty() {
        return 0;
    }
    let total = entries.len();
    unsafe {
        let bh_ret = bytehook_init(BYTEHOOK_MODE_MANUAL, false);
        if bh_ret != 0 {
            warn!("native hook: bytehook_init failed: {bh_ret}");
            return 0;
        }
    }
    let mut registered = 0usize;
    for (sym, hook_fn, orig_atomic) in entries {
        let arg = (orig_atomic as *const AtomicPtr<c_void>).cast_mut().cast::<c_void>();
        // uname / syscall 用豁免 libdpsdk.so 的过滤器，其余符号照旧用通用过滤器。
        let filter: BytehookCallerAllowFilter = if sym == c"uname" || sym == c"syscall" {
            bytehook_caller_allow_uname
        } else {
            bytehook_caller_allow
        };
        let stub = unsafe {
            bytehook_hook_partial(
                filter,
                core::ptr::null_mut(),
                core::ptr::null(),
                sym.as_ptr(),
                hook_fn as *mut c_void,
                bytehook_on_hooked,
                arg,
            )
        };
        if stub.is_null() {
            warn!(
                "native hook: bytehook_hook_partial failed for {}",
                sym.to_string_lossy()
            );
        } else {
            registered += 1;
        }
    }
    if registered > 0 {
        BYTEHOOK_READY.store(true, Ordering::Release);
        let version = unsafe {
            let ptr = bytehook_get_version();
            if ptr.is_null() {
                "unknown".to_string()
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        };
        info!("native hook: {version} ready (manual), tasks={registered}/{total}");
    }
    registered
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

        for (sym, hook_fn, atomic) in active_plt_hook_entries(cfg) {
            if (sym == c"uname" || sym == c"syscall") && file_name == "libdpsdk.so" {
                continue; // 同 ByteHook 路径：不给 DProtect 加固壳挂 uname / syscall hook
            }
            let mut slot = Box::new(core::ptr::null::<()>());
            unsafe {
                api.plt_hook_register(dev_t_val, ino_t_val, sym, hook_fn, slot.as_mut());
            }
            slots.push((atomic, hook_fn, slot));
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

/// 把 Java 层缓存的 `System.getProperty("os.version")` 改成模板内核 release。
/// ART 在 zygote 启动时把真 uname 的 release 写进 System.props，fork 出来的 App 进程
/// 继承的是那份旧值；libc uname / exec 拦截都碰不到它，只能从 Java 侧覆盖。
///
/// Android 15 的 `System.props` 是 `System$PropertiesWithNonOverrideableDefaults`：它
/// override 了 `put()`，对内置键（含 os.version）打一条 "Ignoring attempt to set property"
/// 后拒写——直接 `System.setProperty("os.version", ...)` 是空操作，Duck 读到的 os.version
/// 一直是真内核串。这里绕过那层壳：取 `System.props` 的 `defaults` 字段（真正的
/// `java.util.Properties`），直接对它 `setProperty`；拿不到 defaults 时退回老写法
/// （Android 14 及以下没有那层壳，老写法有效）。
fn apply_os_version_property(env: &mut EnvUnowned, release: &str) {
    let raw = RawEnv::new(env);
    if set_os_version_via_defaults(&raw, release) {
        debug!("Applied os.version system property (defaults): {release}");
        return;
    }
    let mut unowned = unsafe { EnvUnowned::from_raw(env.as_raw()) };
    unowned
        .with_env(|jenv| -> Result<(), jni::errors::Error> {
            let sys_cls = match jenv.find_class(jni_str!("java/lang/System")) {
                Ok(cls) => cls,
                Err(_) => {
                    jenv.exception_clear();
                    return Ok(());
                }
            };
            if let (Ok(k), Ok(v)) = (jenv.new_string("os.version"), jenv.new_string(release)) {
                let _ = jenv.call_static_method(
                    &sys_cls,
                    jni_str!("setProperty"),
                    jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"),
                    &[JValue::Object(&k), JValue::Object(&v)],
                );
            }
            jenv.exception_clear();
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
    debug!("Applied os.version system property (fallback setProperty): {release}");
}

/// 走 `System.props.defaults.setProperty("os.version", release)`；成功返回 true。
/// 全程裸 JNI 局部引用，本函数结束时统一删除。
fn set_os_version_via_defaults(raw: &RawEnv, release: &str) -> bool {
    let mut refs: Vec<jobject> = Vec::new();
    let mut ok = false;
    'run: {
        let Some(sys_cls) = raw.find_class(c"java/lang/System") else {
            break 'run;
        };
        refs.push(sys_cls);
        let Some(props_field) =
            raw.get_static_field_id(sys_cls, c"props", c"Ljava/util/Properties;")
        else {
            break 'run;
        };
        let Some(props) = raw.get_static_object_field(sys_cls, props_field) else {
            break 'run;
        };
        refs.push(props);
        let Some(prop_cls) = raw.find_class(c"java/util/Properties") else {
            break 'run;
        };
        let Some(defaults_field) =
            raw.get_field_id(prop_cls, c"defaults", c"Ljava/util/Properties;")
        else {
            break 'run;
        };
        let Some(defaults) = raw.get_object_field(props, defaults_field) else {
            break 'run;
        };
        refs.push(defaults);
        let Some(set_property) = raw.get_method_id(
            prop_cls,
            c"setProperty",
            c"(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/Object;",
        ) else {
            break 'run;
        };
        let Some(key) = raw.new_string("os.version") else {
            break 'run;
        };
        refs.push(key);
        let Some(value) = raw.new_string(release) else {
            break 'run;
        };
        refs.push(value);
        let mut args = [jvalue { l: key }, jvalue { l: value }];
        let Some(prev) = raw.call_object_method(defaults, set_property, &mut args) else {
            break 'run;
        };
        // setProperty 返回旧值，可能是空引用（键原先不在表里），只有非空才要回收局部引用。
        if !prev.is_null() {
            refs.push(prev);
        }
        ok = true;
    }
    for r in refs {
        raw.delete_local_ref(r);
    }
    ok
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
    let mut fake_files: Vec<FakeFile> = Vec::new();
    for (path, data) in &hook_cfg.fake_buildprops {
        let idx = fake_files.len();
        fake_files.push(make_fake_file(
            idx,
            path,
            data.clone(),
            Some(hook_cfg.build_date_utc.unwrap_or(0)),
            0o644,
        ));
    }
    // 已 patch 的属性区私有副本：以虚拟文件形式承接 `/dev/__properties__/<ctx>` 的
    // open/stat/fstat/access/readlink。mtime/inode/属主沿用真机属性区文件，权限 0444，
    // 避免 Duck 这类直接扫属性区文件的检测器看到“文件被换过”。
    for (path, data) in &hook_cfg.fake_prop_areas {
        let idx = fake_files.len();
        fake_files.push(make_fake_file(idx, path, data.clone(), None, 0o444));
    }
    if let Some(ref meminfo) = meminfo_bytes {
        let idx = fake_files.len();
        fake_files.push(make_fake_file(
            idx,
            "/proc/meminfo",
            meminfo.clone(),
            None,
            0o444,
        ));
    }
    if let Some(ref mac) = wifi_mac_bytes {
        for path in [
            "/sys/class/net/wlan0/address",
            "/sys/class/net/wlan1/address",
            "/sys/class/net/eth0/address",
            "/sys/class/net/p2p0/address",
        ] {
            let idx = fake_files.len();
            fake_files.push(make_fake_file(idx, path, mac.clone(), None, 0o444));
        }
    }
    for (path, data) in &power_files {
        let path_text = String::from_utf8_lossy(path);
        let idx = fake_files.len();
        fake_files.push(make_fake_file(
            idx,
            &path_text,
            data.clone(),
            None,
            0o444,
        ));
    }
    // CPU 资料伪装：cpufreq sysfs 假文件 + /proc/cpuinfo（模板 cpu_profile）。
    let cpu_files = hook_cfg
        .cpu_profile
        .as_deref()
        .map(super::cpu_profile::fake_cpu_files)
        .unwrap_or_default();
    for (path, data) in &cpu_files {
        let idx = fake_files.len();
        fake_files.push(make_fake_file(idx, path, data.clone(), None, 0o444));
    }
    // VPN 隐藏：/proc/net/{route,ipv6_route,dev,if_inet6} 去掉隧道接口行，
    // 同时覆盖 /proc/self/net/* 访问路径，避免 App 读默认路由/网卡列表发现 tun0。
    let mut net_file_count = 0usize;
    for (name, kind) in [
        ("route", 0u8),
        ("ipv6_route", 1),
        ("dev", 2),
        ("if_inet6", 3),
    ] {
        for prefix in ["/proc/net", "/proc/self/net"] {
            let real = format!("/proc/net/{name}");
            if let Some(data) = filtered_net_file(&real, kind) {
                let path = format!("{prefix}/{name}");
                let idx = fake_files.len();
                fake_files.push(make_fake_file(idx, &path, data, None, 0o444));
                net_file_count += 1;
            }
        }
    }
    // 存储容量伪装：模板 GB 折算成 /data 总字节数（保留 mi8 实测的 0.914227 可用比例）。
    let storage_total_bytes = hook_cfg
        .storage_gb
        .map(|gb| u64::from(gb) * 1_000_000_000 * 914_227 / 1_000_000);
    let need_statfs = storage_total_bytes.is_some();
    let (getprop_values, getprop_dump) = build_getprop_state(&hook_cfg.prop_values);
    let uname_release = hook_cfg.uname_release.as_deref().map(|s| s.as_bytes().to_vec());
    let uname_version = hook_cfg.uname_version.as_deref().map(|s| s.as_bytes().to_vec());
    // 内核文件：/proc/sys/kernel/{osrelease,version} 与 uname 保持一致。
    if let Some(ref rel) = uname_release {
        let mut data = rel.clone();
        data.push(b'\n');
        let idx = fake_files.len();
        fake_files.push(make_fake_file(idx, "/proc/sys/kernel/osrelease", data, None, 0o444));
    }
    if let Some(ref ver) = uname_version {
        let mut data = ver.clone();
        data.push(b'\n');
        let idx = fake_files.len();
        fake_files.push(make_fake_file(idx, "/proc/sys/kernel/version", data, None, 0o444));
    }
    // SoC / 设备树型号假文件（模板 soc_model / marketname）
    if let Some(ref soc) = hook_cfg.soc_model {
        for (path, data) in [
            ("/sys/devices/soc0/machine", soc.as_bytes().to_vec()),
            ("/sys/devices/soc0/family", b"Snapdragon".to_vec()),
        ] {
            let idx = fake_files.len();
            fake_files.push(make_fake_file(idx, path, data, None, 0o444));
        }
    }
    if let Some(ref market) = hook_cfg.marketname {
        let model_bytes = market.as_bytes().to_vec();
        for path in [
            "/proc/device-tree/model",
            "/sys/firmware/devicetree/base/model",
        ] {
            let idx = fake_files.len();
            fake_files.push(make_fake_file(idx, path, model_bytes.clone(), None, 0o444));
        }
    }
    let need_uname = uname_release.is_some() || uname_version.is_some();
    let need_exec_hook = !getprop_values.is_empty() || need_uname;
    debug!(
        "native install: fake files={} (buildprops={}, prop_areas={}, meminfo={}, wifi_mac={}, power={}, cpu={}) getprop_values={} exec_hook={} uname={} storage={:?}",
        fake_files.len(),
        hook_cfg.fake_buildprops.len(),
        hook_cfg.fake_prop_areas.len(),
        meminfo_bytes.is_some(),
        wifi_mac_bytes.is_some(),
        power_files.len(),
        cpu_files.len(),
        getprop_values.len(),
        need_exec_hook,
        need_uname,
        storage_total_bytes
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
    let need_vfs = !fake_files.is_empty();
    // getifaddrs 始终挂上：即使没配 Wi-Fi MAC/不强制蜂窝，也要过滤掉 VPN 隧道接口。
    let need_getifaddrs = true;
    let need_sysinfo = hook_cfg.ram_gb.is_some();
    let need_platform_gl = gpu.is_some();
    let need_system_properties = hook_cfg.force_cellular;
    if !need_vfs
        && !need_exec_hook
        && !need_sysinfo
        && gpu.is_none()
        && !need_system_properties
        && !need_statfs
    {
        return false;
    }

    // Java 层 os.version 是 zygote 启动时从真内核 uname 缓存的 Java 字符串，
    // 进程内 uname() hook 和 exec 拦截都改不到它，这里直接 setProperty 改掉。
    if let Some(ref release) = hook_cfg.uname_release {
        apply_os_version_property(env, release);
    }

    let _ = NATIVE_CFG.set(NativeConfig {
        wifi_mac_bytes,
        fake_files,
        getprop_values,
        getprop_dump,
        ram_gb: hook_cfg.ram_gb,
        storage_total_bytes,
        gpu,
        uname_release,
        uname_version,
        need_uname,
        need_vfs,
        need_exec_hook,
        need_sysinfo,
        need_statfs,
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

    let need_plt_hooks = need_vfs
        || need_exec_hook
        || need_getifaddrs
        || need_sysinfo
        || need_platform_gl
        || need_statfs;
    let mut plt_hooked = 0usize;
    let mut plt_backend = "none";
    if need_plt_hooks {
        if let Some(cfg) = NATIVE_CFG.get() {
            plt_hooked = register_bytehook_hooks(cfg);
        }
        if plt_hooked > 0 {
            plt_backend = "bytehook";
        } else {
            // 极端情况下 ShadowHook/ByteHook 初始化失败（比如 linker 结构不兼容），
            // 退回上一版 Zygisk PLT 兜底；它覆盖不了后加载 .so，但至少已有库还有 hook。
            warn!("native hook: ByteHook unavailable, falling back to Zygisk PLT hook");
            plt_hooked = register_plt_hooks_for_unseen(api);
            if plt_hooked > 0 {
                plt_backend = "zygisk-plt";
            }
        }
    }
    let any = gles_hooked || sysprop_hooked || plt_hooked > 0;
    if any {
        info!(
            "Installed Zygisk native hooks: vfs={} getifaddrs={} sysinfo={} statfs={} gles={} gpu={} sysprop={} uname={} net={} carrier={} plt={} backend={}",
            need_vfs,
            need_getifaddrs,
            need_sysinfo,
            need_statfs,
            gles_hooked,
            need_platform_gl,
            sysprop_hooked,
            need_uname,
            hook_cfg.mobile_network.short_name(),
            hook_cfg.carrier.key(),
            plt_hooked,
            plt_backend
        );
    }
    any
}

/// Android 进程在 specialize 之后还会加载新的 .so。ByteHook 已通过 ShadowHook 的
/// dl_init 回调自动覆盖后加载库，不再需要 post 阶段重扫；只有退回 Zygisk PLT 兜底
/// 时才补扫一次。
pub(super) fn refresh_late_plt_hooks(api: &mut ZygiskApi<V4>) {
    if BYTEHOOK_READY.load(Ordering::Acquire) {
        return;
    }
    if NATIVE_CFG.get().is_some() {
        let extra = register_plt_hooks_for_unseen(api);
        if extra > 0 {
            debug!("native hook late PLT pass hooked {extra} additional symbols");
        }
    }
}