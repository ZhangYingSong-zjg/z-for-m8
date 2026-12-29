// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2025-2026 Seyud
// Device Faker: https://github.com/Seyud/device_faker

//! 运行期定位 bionic 的属性后端结构，用于「私有副本」。
//!
//! 任一环节失败都返回 `Err`，由调用方降级回原地 COW（并打 WARN 说明原因）。

use crate::collections::HashSet;

use anyhow::{Context, bail};
use log::{info, warn};

use crate::procmaps::{self, PROP_AREA_PREFIX, Region};
use crate::sys::{FnSystemPropertyFind, system_property_find};

/// 在 `ContextsSerialized` 对象里搜索 context 数组字段的窗口大小。
/// 只用于限定扫描范围，具体字段偏移仍由扫描 + 校验得出。
const SCAN_WINDOW: usize = 0x400;

/// `ContextNode` 元素大小的候选值（随 libc 版本变，逐个验证）。
const STRIDE_CANDIDATES: &[usize] = &[0x28, 0x20, 0x30, 0x18, 0x38, 0x40, 0x48, 0x50];

/// 探测「某个 key 实际被路由到哪个区」用的 key（`ro.*` 一定存在）。
const PROBE_KEYS: &[&str] = &[
    "ro.build.id",
    "ro.product.model",
    "ro.hardware",
    "ro.build.version.sdk",
];

// ── /proc/self/maps ──────────────────────────────────────────────────────────

/// 本进程的 maps 快照；字段借用 maps 文本（[`crate::procmaps`]），解析零堆分配。
///
/// 区域按地址升序、互不重叠（内核在 mmap 读锁下顺序输出），地址查找走二分——
/// 解析后端结构要做几百次「这个地址落在哪个映射里」，原先每次都是全表线性扫描。
struct Maps<'a> {
    regions: Vec<Region<'a>>,
}

impl<'a> Maps<'a> {
    /// 解析 maps 文本。空表、乱序或相互重叠都返回 `None`（按「maps 不可用」处理）：
    /// 二分查找依赖「升序且互不重叠」，与其冒读错地址的风险，不如让调用方降级。
    fn parse(text: &'a str) -> Option<Self> {
        let regions: Vec<Region<'a>> = procmaps::regions(text).collect();
        if regions.is_empty() || !regions.windows(2).all(|w| w[0].end <= w[1].start) {
            return None;
        }
        Some(Self { regions })
    }

    /// `[addr, addr+len)` 是否完整落在某个**可读**映射内。
    ///
    /// 权限位必须一起看：`---p` 的 PROT_NONE 保留区（如 WebView 的
    /// `[anon:libwebview reservation]`）也在 maps 里，只查边界会把落进去的
    /// 垃圾候选指针当成可读。32 位 `find_context_array` 曾因此读禁区，
    /// 32 位 App 在 specialize 早期 SEGV_ACCERR 秒崩。
    fn readable(&self, addr: usize, len: usize) -> bool {
        if addr == 0 {
            return false;
        }
        let Some(end) = addr.checked_add(len) else {
            return false;
        };
        self.region_of(addr)
            .is_some_and(|r| r.readable() && end <= r.end)
    }

    /// 包含 `addr` 的映射（区间之间有空洞时为 `None`）。
    fn region_of(&self, addr: usize) -> Option<&Region<'a>> {
        // 第一个 `end > addr` 的区域；它包含 addr 当且仅当 start <= addr。
        let idx = self.regions.partition_point(|r| r.end <= addr);
        self.regions.get(idx).filter(|r| r.contains(addr))
    }

    /// 本进程所有 `/dev/__properties__/*` 映射的起始地址。
    /// bionic 的 `ContextNode::prop_area_` 就等于映射起始地址（file offset 0）。
    fn prop_area_starts(&self) -> HashSet<usize> {
        self.regions
            .iter()
            .filter(|r| r.path.starts_with(PROP_AREA_PREFIX) && r.offset == 0)
            .map(|r| r.start)
            .collect()
    }
}

// ── 裸内存读写 ───────────────────────────────────────────────────────────────

/// 指针宽度：64 位 8 字节、32 位 4 字节。
///
/// bionic 属性后端结构里到处都是本进程指针（`ContextNode::context_/pa_/filename_`、
/// `ContextsSerialized` 的数组基址与 `num_contexts_` 等）——指针槽的读写宽度、
/// 字段扫描步进、节点 stride 的候选都不能写死 8。
const PTR: usize = std::mem::size_of::<usize>();

/// # Safety
/// `addr` 必须落在可读映射内且长度足够（调用方用 `Maps::readable` 校验）。
unsafe fn read_u8(addr: usize) -> u8 {
    unsafe { (addr as *const u8).read() }
}

/// # Safety
/// 同 [`read_u8`]，另需 4 字节对齐或使用非对齐读。
unsafe fn read_u32(addr: usize) -> u32 {
    unsafe { (addr as *const u32).read_unaligned() }
}

/// 读一个指针槽（宽度 = `usize`）。
///
/// # Safety
/// 同 [`read_u8`]，另需指针宽度对齐或使用非对齐读。
unsafe fn read_usize(addr: usize) -> usize {
    unsafe { (addr as *const usize).read_unaligned() }
}

/// 写一个指针槽（宽度 = `usize`）。
///
/// # Safety
/// `addr` 必须落在**可写**映射内。
unsafe fn write_usize(addr: usize, value: usize) {
    unsafe { (addr as *mut usize).write_unaligned(value) }
}

/// 读 16 位半字（Thumb 指令按半字对齐）。仅 32 位 ARM 指令解码用。
///
/// # Safety
/// 同 [`read_u8`]。
#[cfg(target_arch = "arm")]
unsafe fn read_u16(addr: usize) -> u16 {
    unsafe { (addr as *const u16).read_unaligned() }
}

// ── AArch64 指令解码（只覆盖本方案需要的 4 种）──────────────────────────────

/// `ADR Xd, label`：`0b0xx10000 immlo(2) immhi(19) Rd(5)`，
/// 目标 = PC + 符号扩展的 21 位立即数。
#[cfg(target_arch = "aarch64")]
fn decode_adr(insn: u32, pc: usize) -> Option<usize> {
    if insn & 0x9f00_0000 != 0x1000_0000 {
        return None;
    }
    let immlo = ((insn >> 29) & 0x3) as i64;
    let immhi = ((insn >> 5) & 0x7_ffff) as i64;
    let imm = (((immhi << 2) | immlo) << 43) >> 43;
    Some(pc.wrapping_add(imm as usize))
}

/// `B label`：`0b000101 imm26`，目标 = PC + 符号扩展的 imm26 × 4。
#[cfg(target_arch = "aarch64")]
fn decode_b(insn: u32, pc: usize) -> Option<usize> {
    if insn & 0xfc00_0000 != 0x1400_0000 {
        return None;
    }
    let imm = (((insn & 0x03ff_ffff) as i32) << 6) >> 6;
    Some(pc.wrapping_add((imm as i64 * 4) as usize))
}

/// LDR/STR（unsigned offset 寻址）：返回 `(size, opc, imm12, rn, rt)`。
/// `size=0/opc=1` = LDRB，`size=3/opc=1` = LDR(64)。
#[cfg(target_arch = "aarch64")]
fn decode_ldst_imm(insn: u32) -> Option<(u32, u32, u32, u32, u32)> {
    if insn & 0x3f00_0000 != 0x3900_0000 {
        return None;
    }
    Some((
        insn >> 30,
        (insn >> 22) & 0x3,
        (insn >> 10) & 0xfff,
        (insn >> 5) & 0x1f,
        insn & 0x1f,
    ))
}

// ── ARM32（Thumb-2）指令解码（只覆盖本方案需要的 4 类）──────────────────────
//
// 32 位 bionic libc 的 `__system_property_find` 是 Thumb 函数（符号 bit0=1），
// 指令按 2 字节半字混排（16/32 位指令）。反汇编样例（Android 15，libc.so 32 位）：
//
//   __system_property_find:
//     0146          mov  r1, r0
//     0248          ldr  r0, [pc, #8]      ; 字面量
//     7844          add  r0, pc            ; 位置无关取址
//     ecf7ddbf      b.w  SystemProperties::Find
//
//   SystemProperties::Find:
//     90f84814      ldrb.w r1, [r0, #0x448]  ; inited_
//     ...
//     d0f84004      ldr.w  r0, [r0, #0x440]  ; backend_ 指针
//
// 32 位 `ContextNode` 实测布局（AOSP context_node.h + bionic_lock.h：Lock 8 字节）：
//   lock_(+0x00,8) / context_(+0x08) / pa_(+0x0c) / no_access_(+0x10) / filename_(+0x14)
//   → stride 0x18（已在 `STRIDE_CANDIDATES` 里），`pa_off` = 0x0c，`context_ = pa_off - 4`。

/// Thumb 指令长度：首半字高 5 位为 11101/11110/11111 的是 32 位指令，其余 16 位。
#[cfg(target_arch = "arm")]
fn thumb_insn_len(first: u16) -> usize {
    if matches!(first & 0xf800, 0xe800 | 0xf000 | 0xf800) {
        4
    } else {
        2
    }
}

/// `ldr Rt, [pc, #imm8*4]`（T1 字面量加载）：返回 `(Rt, 字面量地址)`。
/// 基址 = Align(PC, 4)（Thumb 的 PC 读值 = 指令地址 + 4）。
#[cfg(target_arch = "arm")]
fn decode_arm_ldr_literal(first: u16, pc: usize) -> Option<(u32, usize)> {
    if first & 0xf800 != 0x4800 {
        return None;
    }
    let rt = u32::from((first >> 8) & 0x7);
    let lit = ((pc + 4) & !3) + usize::from(first & 0xff) * 4;
    Some((rt, lit))
}

/// 高寄存器 `add Rdn, Rm`（T2）：`0100 0100 D Rm Rdn`。仅当 `Rm == pc` 且
/// `Rdn == rt` 时返回 PC 的读值（该指令地址 + 4）——`add rX, pc` 的位置无关取址基准。
#[cfg(target_arch = "arm")]
fn decode_arm_add_pc(first: u16, pc: usize, rt: u32) -> Option<usize> {
    if first & 0xff00 != 0x4400 {
        return None;
    }
    let d = u32::from((first >> 7) & 1);
    let rm = (first >> 3) & 0xf;
    let rdn = (d << 3) | u32::from(first & 0x7);
    (rm == 15 && rdn == rt).then_some(pc + 4)
}

/// 16 位无条件分支 `b`（T2：`11100 imm11`）；返回目标地址。
#[cfg(target_arch = "arm")]
fn decode_arm_b_t2(first: u16, pc: usize) -> Option<usize> {
    if first & 0xf800 != 0xe000 {
        return None;
    }
    // imm11 << 1 组成 12 位偏移；<<20 >>20 把 12 位符号扩展到 32 位
    let off = (i32::from(first & 0x7ff) << 1) << 20 >> 20;
    Some((pc + 4).wrapping_add(off as usize))
}

/// 32 位无条件分支 `b.w`（T4：`11110 S imm10 | 10 J1 1 J2 imm11`）；返回目标地址。
/// `bl`（低位半字 `11...`）与条件分支返回 `None`。
#[cfg(target_arch = "arm")]
fn decode_arm_bw_t4(first: u16, second: u16, pc: usize) -> Option<usize> {
    if first & 0xf800 != 0xf000 || second & 0xd000 != 0x9000 {
        return None;
    }
    let s = u32::from((first >> 10) & 1);
    let j1 = u32::from((second >> 13) & 1);
    let j2 = u32::from((second >> 11) & 1);
    let i1 = 1 - (j1 ^ s);
    let i2 = 1 - (j2 ^ s);
    let imm = (s << 24)
        | (i1 << 23)
        | (i2 << 22)
        | (u32::from(first & 0x03ff) << 12)
        | (u32::from(second & 0x07ff) << 1);
    let off = ((imm as i32) << 7) >> 7;
    Some((pc + 4).wrapping_add(off as usize))
}

/// 立即数加载（Thumb-2 T3/T4，12 位偏移）：返回 `(size, Rn, imm12)`。
/// `size == 0` 是 `ldrb.w`（`1111 1000 1001 Rn | Rt imm12`），
/// `size == 3` 是 `ldr.w`（`1111 1000 1101 Rn | Rt imm12`，字）。
/// 与 64 位不同，32 位 Thumb 的 `ldr.w` 立即数就是**字节偏移**（没有 8 倍缩放）。
#[cfg(target_arch = "arm")]
fn decode_arm_ldr_imm12(first: u16, second: u16) -> Option<(u16, u16, usize)> {
    let size = match first & 0xfff0 {
        0xf890 => 0u16,
        0xf8d0 => 3u16,
        _ => return None,
    };
    Some((size, first & 0xf, usize::from(second & 0x0fff)))
}

/// 16 位立即数加载（小偏移）：`ldr Rt, [r0, #imm5*4]`（`0110 1`）/
/// `ldrb Rt, [r0, #imm5]`（`0111 1`）。返回 `(size, 字节偏移)`，size 同上。
#[cfg(target_arch = "arm")]
fn decode_arm_ldr_imm5(first: u16) -> Option<(u16, usize)> {
    if (first >> 3) & 0x7 != 0 {
        return None; // 基址寄存器 Rn 不是 r0（入口 this）
    }
    match first & 0xf800 {
        0x6800 => Some((3, usize::from((first >> 6) & 0x1f) * 4)),
        0x7800 => Some((0, usize::from((first >> 6) & 0x1f))),
        _ => None,
    }
}

// ── 结构定位 ─────────────────────────────────────────────────────────────────

/// 已解析出的迁移点。
pub struct PropBackend {
    /// `ContextNode` 数组基址
    contexts: usize,
    /// 数组元素个数（`num_contexts_`）
    count: usize,
    /// 单个 `ContextNode` 的大小
    stride: usize,
    /// `ContextNode::prop_area_` 在元素内的偏移
    pa_off: usize,
}

/// 进程内缓存：属性后端结构解析一次即可。
///
/// 必须在第一次 COW 克隆**之前**解析——克隆会把 context 节点的 `prop_area_`
/// 改成匿名副本，之后 `find_context_array` 的「非零节点必须落在真实
/// `/dev/__properties__` 映射里」校验就会失败（真机实测报
/// `no self-consistent context array in backend`）。
static BACKEND: std::sync::OnceLock<PropBackend> = std::sync::OnceLock::new();

impl PropBackend {
    /// 带缓存的解析（成功结果在进程内复用）。
    pub fn resolve_cached() -> anyhow::Result<&'static Self> {
        if let Some(b) = BACKEND.get() {
            return Ok(b);
        }
        let b = Self::resolve()?;
        Ok(BACKEND.get_or_init(|| b))
    }

    /// 运行期解析 bionic 属性后端（AArch64 / ARM32 各一套指令解码；其它架构安全降级）。
    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
    pub fn resolve() -> anyhow::Result<Self> {
        bail!(
            "prop backend private-copy is only implemented for aarch64 and arm; using in-place COW"
        );
    }

    /// 运行期解析 bionic 属性后端。失败时返回 `Err`，调用方应降级。
    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    pub fn resolve() -> anyhow::Result<Self> {
        // maps 文本留在栈上，`maps` 里的所有字段都借用它。
        let maps_text = std::fs::read_to_string(procmaps::SELF_MAPS).unwrap_or_default();
        let Some(maps) = Maps::parse(&maps_text) else {
            bail!("/proc/self/maps unreadable");
        };

        let find_fn =
            system_property_find().with_context(|| "dlsym(__system_property_find) failed")?;
        // 32 位 ARM 的 Thumb 函数指针 bit0 是模式位：读指令前掩掉；调用探针仍用原指针。
        let raw_wrapper = find_fn as usize;
        let wrapper = raw_wrapper & !1;

        let singleton = find_singleton(wrapper, &maps)?;
        let (backend, backend_src) = find_backend(wrapper, singleton, &maps);
        info!("prop backend: singleton={singleton:#x} backend={backend:#x} ({backend_src})");

        let area_starts = maps.prop_area_starts();
        if area_starts.len() < 8 {
            bail!(
                "too few /dev/__properties__ mappings ({})",
                area_starts.len()
            );
        }
        let probe = probe_area_start(raw_wrapper, &maps);
        info!(
            "prop backend: {} prop areas, probe route = {:#x?}",
            area_starts.len(),
            probe
        );

        let array = find_context_array(backend, &maps, &area_starts, probe)?;
        info!(
            "prop backend: contexts={:#x} count={} stride={:#x} pa_off={:#x}",
            array.base, array.count, array.stride, array.pa_off
        );
        Ok(Self {
            contexts: array.base,
            count: array.count,
            stride: array.stride,
            pa_off: array.pa_off,
        })
    }

    /// 是否有 context 节点引用了这个属性区。
    ///
    /// 用来在建副本**之前**判断迁移是否有意义：同一个文件在本进程里可能被映射
    /// 多次（活跃/非活跃两套 `ContextsSerialized` 各自映射一遍），只有被节点
    /// 引用的那一份才值得克隆 —— 否则克隆出来也没有指针指向它，纯属浪费
    /// （还会白白 mmap/munmap 一轮，扰动地址空间）。
    pub fn references_area(&self, addr: usize) -> bool {
        (0..self.count).any(|i| {
            let slot = self.contexts + i * self.stride + self.pa_off;
            (unsafe { read_usize(slot) }) == addr
        })
    }

    /// `ContextNode::context_` 字段地址。
    ///
    /// bionic 布局（`system_properties/include/system_properties/context_node.h`）：
    /// `Lock lock_` / `const char* context_` / `prop_area* pa_` / `bool no_access_` /
    /// `const char* filename_`，`context_` 紧挨在 `pa_` 前面一个指针宽度。
    /// 64 位：lock 8 + 4 指针 + bool/pad = 0x28，`pa_off`=0x10；
    /// 32 位：lock 8 + 4 + 4 + 1+pad3 + 4 = 0x18，`pa_off`=0x0c。故 `context_ = pa_off - PTR`。
    fn context_slot(&self, idx: usize) -> usize {
        self.contexts + idx * self.stride + self.pa_off.saturating_sub(PTR)
    }

    /// 改装第 `idx` 个节点保存的 context 名指针。
    ///
    /// bionic specialize 之后会跑 `SystemProperties::Init()`（`initialized_` 已为 true
    /// 的分支）→ `ContextsSerialized::ResetAccess()` → 每个节点
    /// `ContextNode::ResetAccess()`：`access("<props_dir>/<context_>", R_OK)` 失败就
    /// `Unmap()` 掉 `prop_area_` 并把 `no_access_` 置真。
    ///
    /// 所以把不可读 context 的 `context_` 换成 app 域可读的 context 名（`default_prop`），
    /// 复查即可通过、我们挂上去的私有区/合成区不会被回收；属性**路由**由 property_info
    /// 的 entry 表决定（名字 → context 下标），本次改动不碰路由，因此读取路径不变。
    pub fn set_node_context(&self, idx: usize, ptr: usize) {
        if idx >= self.count {
            return;
        }
        unsafe { write_usize(self.context_slot(idx), ptr) };
    }

    /// 把所有 `prop_area_ == from` 的节点改指向 `to`，并把它们的 `context_`
    /// 改指向 `label`（app 可读的 context 名字符串，由调用方保证活到进程结束）。
    /// 返回改写个数。
    pub fn repoint_area_and_relabel(&self, from: usize, to: usize, label: usize) -> usize {
        let mut n = 0;
        for i in 0..self.count {
            let slot = self.contexts + i * self.stride + self.pa_off;
            if (unsafe { read_usize(slot) }) == from {
                unsafe { write_usize(slot, to) };
                self.set_node_context(i, label);
                n += 1;
            }
        }
        n
    }

    /// context 节点总数（`num_contexts_`）。
    pub fn node_count(&self) -> usize {
        self.count
    }

    /// 读取第 `idx` 个 context 节点的 `prop_area_`；0 表示该 context 的属性区
    /// **尚未映射进本进程**（惰性打开失败 / SELinux 拒绝 / 从未被查询）。
    pub fn node_area(&self, idx: usize) -> usize {
        if idx >= self.count {
            return 0;
        }
        let slot = self.contexts + idx * self.stride + self.pa_off;
        unsafe { read_usize(slot) }
    }

    /// 把第 `idx` 个 context 节点的 `prop_area_` 改成 `addr`（0 = 清空）。
    ///
    /// 用于给「永不映射」的 context（app 域被 SELinux 拒绝的属性区）挂上进程内
    /// 合成的匿名属性区：挂上之后该 context 的读取走合成区，真实区文件完全不碰。
    /// 调用方必须保证 `addr` 指向一个内容自洽且活到进程结束的 `prop_area`。
    pub fn set_node_area(&self, idx: usize, addr: usize) {
        if idx >= self.count {
            return;
        }
        let slot = self.contexts + idx * self.stride + self.pa_off;
        unsafe { write_usize(slot, addr) };
    }
}

/// 从 `__system_property_find` 的 `adr` 指令解码静态单例地址。
///
/// 校验两条（缺一不可，避免解码到无关地址）：
/// 1. 目标落在**可写**段 —— 单例是可变静态对象，必然在 `.bss`/`.data`
///    （字符串字面量在 `.rodata`，只读，可直接排除）；
/// 2. 目标首指针（vptr）指向**与包装同一个 so**的数据段（虚表在 `.data.rel.ro`）。
///
/// ⚠️ 注意不能拿 `maps` 里的**路径**做比较：单例所在的 `.bss` 在运行时是
/// 独立的匿名映射（`[anon:.bss]`），路径与 libc 的 `.text` 不同，
/// 但 vptr 所在的 `.data.rel.ro` 与 `.text` 同属 libc.so 文件 —— 故用 `dev:inode` 比对。
#[cfg(target_arch = "aarch64")]
fn find_singleton(wrapper: usize, maps: &Maps<'_>) -> anyhow::Result<usize> {
    let code = maps
        .region_of(wrapper)
        .ok_or_else(|| anyhow::anyhow!("__system_property_find not in any mapping"))?;

    for i in 0..32 {
        let pc = wrapper + i * 4;
        if !maps.readable(pc, 4) {
            break;
        }
        let insn = unsafe { read_u32(pc) };
        let Some(target) = decode_adr(insn, pc) else {
            continue;
        };
        let Some(region) = maps.region_of(target) else {
            continue;
        };
        if !region.writable() || !maps.readable(target, 16) {
            continue;
        }
        let vptr = unsafe { read_usize(target) };
        let Some(vptr_region) = maps.region_of(vptr) else {
            continue;
        };
        if !maps.readable(vptr, PTR) || !vptr_region.same_file(code) {
            continue;
        }
        return Ok(target);
    }
    bail!("no usable ADR target in __system_property_find")
}

/// 定位 `ContextsSerialized` 对象（`SystemProperties::Find` 里 `+backend_off` 处）。
///
/// 返回 `(对象地址, 来源说明)`。优先按指令解码；解码失败时退回「单例本体」
/// ——`SystemProperties::AreaInit` 会把该字段写成 `this`，所以正常进程里两者相同。
fn find_backend(wrapper: usize, singleton: usize, maps: &Maps<'_>) -> (usize, &'static str) {
    if let Some(find_fn) = find_tail_call(wrapper, maps)
        && let Some((inited_off, backend_off)) = decode_find_layout(find_fn, maps)
    {
        let inited = maps.readable(singleton + inited_off, 1)
            && unsafe { read_u8(singleton + inited_off) } == 1;
        if inited {
            let backend = unsafe { read_usize(singleton + backend_off) };
            if maps.readable(backend, 16) {
                return (backend, "decoded from SystemProperties::Find");
            }
        } else {
            warn!("prop backend: inited byte at +{inited_off:#x} is not 1, ignoring decode");
        }
    }
    (singleton, "fallback: backend == singleton")
}

/// 在导出包装里找尾部无条件跳转（`b SystemProperties::Find`）。
#[cfg(target_arch = "aarch64")]
fn find_tail_call(wrapper: usize, maps: &Maps<'_>) -> Option<usize> {
    let code = maps.region_of(wrapper)?;
    for i in 0..8 {
        let pc = wrapper + i * 4;
        if !maps.readable(pc, 4) {
            break;
        }
        let insn = unsafe { read_u32(pc) };
        let Some(target) = decode_b(insn, pc) else {
            continue;
        };
        let Some(region) = maps.region_of(target) else {
            continue;
        };
        if region.exec() && region.same_file(code) {
            return Some(target);
        }
    }
    None
}

/// 解码 `SystemProperties::Find` 序言，取 `(inited_off, backend_off)`。
///
/// 两者都是「以 `this`（入口参数 x0）为基址的 load」，且 `inited_` 是
/// 紧随其后的那个字节字段（`backend_off < inited_off`）。
#[cfg(target_arch = "aarch64")]
fn decode_find_layout(find_fn: usize, maps: &Maps<'_>) -> Option<(usize, usize)> {
    let mut inited_off = None;
    let mut backend_off = None;
    for i in 0..16 {
        let pc = find_fn + i * 4;
        if !maps.readable(pc, 4) {
            break;
        }
        let insn = unsafe { read_u32(pc) };
        let Some((size, opc, imm12, rn, _rt)) = decode_ldst_imm(insn) else {
            continue;
        };
        // 只要 load（opc=1），且基址寄存器就是入口的 this（x0）。
        if opc != 1 || rn != 0 {
            continue;
        }
        match size {
            0 => {
                inited_off.get_or_insert(imm12 as usize);
            }
            3 => {
                backend_off.get_or_insert(imm12 as usize * 8);
            }
            _ => {}
        }
    }
    let (inited_off, backend_off) = (inited_off?, backend_off?);
    if backend_off >= inited_off || inited_off == 0 {
        return None;
    }
    Some((inited_off, backend_off))
}

// ── ARM32：单例 / 尾调用 / Find 序言定位 ────────────────────────────────────

/// 32 位 ARM：从 `__system_property_find` 的 Thumb 入口解码单例地址。
///
/// 固定搭配是 `ldr rX, [pc, #imm]` + `add rX, pc`（位置无关取址）：
/// 字面量 + PC 读值 = 单例地址。校验与 64 位相同：目标可写、首字（vptr）
/// 指向与包装同一个 so 的数据段。
#[cfg(target_arch = "arm")]
fn find_singleton(wrapper: usize, maps: &Maps<'_>) -> anyhow::Result<usize> {
    let code = maps
        .region_of(wrapper)
        .ok_or_else(|| anyhow::anyhow!("__system_property_find not in any mapping"))?;

    let mut pc = wrapper;
    for _ in 0..32 {
        if !maps.readable(pc, 2) {
            break;
        }
        let first = unsafe { read_u16(pc) };
        let len = thumb_insn_len(first);
        if len == 2
            && let Some((rt, lit)) = decode_arm_ldr_literal(first, pc)
            && maps.readable(pc + 2, 2)
            && maps.readable(lit, 4)
        {
            let next = unsafe { read_u16(pc + 2) };
            if let Some(pc_value) = decode_arm_add_pc(next, pc + 2, rt) {
                let literal = unsafe { read_u32(lit) };
                let target = (literal as usize).wrapping_add(pc_value);
                if let Some(region) = maps.region_of(target)
                    && region.writable()
                    && maps.readable(target, 16)
                {
                    let vptr = unsafe { read_usize(target) };
                    if let Some(vptr_region) = maps.region_of(vptr)
                        && maps.readable(vptr, PTR)
                        && vptr_region.same_file(code)
                    {
                        return Ok(target);
                    }
                }
            }
        }
        pc = pc.wrapping_add(len);
    }
    bail!("no usable PC-relative literal in __system_property_find (arm32)")
}

/// 32 位 ARM：在导出包装里找尾部无条件分支（`b` / `b.w`）。
#[cfg(target_arch = "arm")]
fn find_tail_call(wrapper: usize, maps: &Maps<'_>) -> Option<usize> {
    let code = maps.region_of(wrapper)?;
    let mut pc = wrapper;
    for _ in 0..8 {
        if !maps.readable(pc, 2) {
            break;
        }
        let first = unsafe { read_u16(pc) };
        let len = thumb_insn_len(first);
        let target = if len == 2 {
            decode_arm_b_t2(first, pc)
        } else if maps.readable(pc + 2, 2) {
            decode_arm_bw_t4(first, unsafe { read_u16(pc + 2) }, pc)
        } else {
            None
        };
        if let Some(target) = target
            && let Some(region) = maps.region_of(target)
            && region.exec()
            && region.same_file(code)
        {
            return Some(target);
        }
        pc = pc.wrapping_add(len);
    }
    None
}

/// 32 位 ARM：解码 `SystemProperties::Find` 序言，取 `(inited_off, backend_off)`。
///
/// 实测（Android 15 bionic libc.so 32 位）：`ldrb.w r1, [r0, #0x448]`（inited_）
/// 与 `ldr.w r0, [r0, #0x440]`（backend_ 指针），二者都以入口 `this`(r0) 为基址。
#[cfg(target_arch = "arm")]
fn decode_find_layout(find_fn: usize, maps: &Maps<'_>) -> Option<(usize, usize)> {
    let mut inited_off = None;
    let mut backend_off = None;
    let mut pc = find_fn;
    for _ in 0..16 {
        if !maps.readable(pc, 2) {
            break;
        }
        let first = unsafe { read_u16(pc) };
        let len = thumb_insn_len(first);
        // 32 位立即数加载：只认基址寄存器 == r0（入口 this）的 ldrb.w / ldr.w。
        if len == 4 {
            if maps.readable(pc + 2, 2)
                && let Some((size, rn, imm)) =
                    decode_arm_ldr_imm12(first, unsafe { read_u16(pc + 2) })
                && rn == 0
            {
                match size {
                    0 => {
                        inited_off.get_or_insert(imm);
                    }
                    3 => {
                        backend_off.get_or_insert(imm);
                    }
                    _ => {}
                }
            }
        } else if let Some((size, imm)) = decode_arm_ldr_imm5(first) {
            match size {
                0 => {
                    inited_off.get_or_insert(imm);
                }
                3 => {
                    backend_off.get_or_insert(imm);
                }
                _ => {}
            }
        }
        pc = pc.wrapping_add(len);
    }
    let (inited_off, backend_off) = (inited_off?, backend_off?);
    if backend_off >= inited_off || inited_off == 0 {
        return None;
    }
    Some((inited_off, backend_off))
}

/// 调用 `__system_property_find` 探测某个 key 实际路由到哪个区。
fn probe_area_start(wrapper: usize, maps: &Maps<'_>) -> Option<usize> {
    let find: FnSystemPropertyFind = unsafe { std::mem::transmute(wrapper) };
    for key in PROBE_KEYS {
        let Ok(ckey) = std::ffi::CString::new(*key) else {
            continue;
        };
        let pi = unsafe { find(ckey.as_ptr()) };
        if pi.is_null() {
            continue;
        }
        let addr = pi as usize;
        if let Some(r) = maps.region_of(addr)
            && r.path.starts_with(PROP_AREA_PREFIX)
            && r.offset == 0
        {
            return Some(r.start);
        }
    }
    None
}

struct ContextArray {
    base: usize,
    count: usize,
    stride: usize,
    pa_off: usize,
}

/// 在 `backend` 对象里扫描 context 数组。
///
/// 校验条件（缺一不可）：
/// 1. `(base, count)` 相邻，`base` 可读，`count ∈ [8, 4096]`；
/// 2. 整个数组可读；
/// 3. 每个元素的 `prop_area_` 要么为 0（尚未惰性打开），要么**恰好**是本进程
///    某个真实 `/dev/__properties__` 映射的起点；
/// 4. 非零元素 ≥ 3 且至少分布在 2 个不同区；
/// 5. 若探针拿到了路由结果，数组里必须包含该区（行为锚点）。
fn find_context_array(
    backend: usize,
    maps: &Maps<'_>,
    area_starts: &HashSet<usize>,
    probe: Option<usize>,
) -> anyhow::Result<ContextArray> {
    let mut found: Option<ContextArray> = None;
    let mut tried = 0usize;

    for field_off in (0..SCAN_WINDOW).step_by(PTR) {
        if !maps.readable(backend + field_off, 2 * PTR) {
            break;
        }
        let base = unsafe { read_usize(backend + field_off) };
        let count = unsafe { read_usize(backend + field_off + PTR) };
        if !(8..=4096).contains(&count) || !maps.readable(base, PTR) {
            continue;
        }
        for &stride in STRIDE_CANDIDATES {
            let span = (count - 1) * stride + PTR;
            if !maps.readable(base, span) {
                continue;
            }
            for pa_off in (0..stride).step_by(PTR) {
                tried += 1;
                if validate_context_array(base, count, stride, pa_off, area_starts, probe) {
                    // 取字段偏移最小者：同一个对象里更靠前的就是活跃的那个
                    // ContextsSerialized（zygote reload 用的第二个实例在后面）。
                    found = Some(ContextArray {
                        base,
                        count,
                        stride,
                        pa_off,
                    });
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        if found.is_some() {
            break;
        }
    }

    found.with_context(|| format!("no self-consistent context array in backend (tried {tried})"))
}

fn validate_context_array(
    base: usize,
    count: usize,
    stride: usize,
    pa_off: usize,
    area_starts: &HashSet<usize>,
    probe: Option<usize>,
) -> bool {
    let mut nonzero = 0usize;
    let mut distinct = HashSet::default();
    let mut has_probe = probe.is_none();
    for i in 0..count {
        let v = unsafe { read_usize(base + i * stride + pa_off) };
        if v == 0 {
            continue;
        }
        if !area_starts.contains(&v) {
            return false;
        }
        nonzero += 1;
        distinct.insert(v);
        if Some(v) == probe {
            has_probe = true;
        }
    }
    nonzero >= 3 && distinct.len() >= 2 && has_probe
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── AArch64 指令解码（对照 docs/features/cow-props-area-exposure.md 里的真实反汇编）──

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn decode_adr_matches_bionic_wrapper() {
        // `__system_property_find` @0x8ef90 里的 `adr x0, 0x114a20 <system_properties>`
        assert_eq!(decode_adr(0x1042_d480, 0x8ef90), Some(0x114a20));
        // `adr x0, .+8`
        assert_eq!(decode_adr(0x1000_0040, 0x1000), Some(0x1008));
        // 负偏移：imm = -1 → pc - 1
        assert_eq!(decode_adr(0x70ff_ffe0, 0x1000), Some(0x0fff));
        // ADRP（bit31 = 1）、B、非跳转指令都不匹配
        assert_eq!(decode_adr(0x9000_0000, 0x1000), None);
        assert_eq!(decode_adr(0x1400_0000, 0x1000), None);
        assert_eq!(decode_adr(0xd503_201f, 0x1000), None);
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn decode_b_uses_word_offset() {
        // `b .+8`：imm26 = 2 → pc + 2 × 4
        assert_eq!(decode_b(0x1400_0002, 0x1000), Some(0x1008));
        // 负偏移：imm26 = -1 → pc - 4
        assert_eq!(decode_b(0x17ff_ffff, 0x1000), Some(0x0ffc));
        // BL / 条件跳转不是尾部无条件跳转
        assert_eq!(decode_b(0x9400_0002, 0x1000), None);
        assert_eq!(decode_b(0x5400_0002, 0x1000), None);
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn decode_ldst_imm_extracts_size_offset_and_registers() {
        // `SystemProperties::Find` 序言：`ldrb w8, [x0, #0x490]`（inited_）、`ldr x0, [x0, #0x480]`（backend）
        assert_eq!(decode_ldst_imm(0x3952_4008), Some((0, 1, 0x490, 0, 8)));
        assert_eq!(decode_ldst_imm(0xf952_0000), Some((3, 1, 0x480, 0, 0)));
        // STR（opc = 0）同样能解出字段，由调用方按 opc 过滤
        assert_eq!(decode_ldst_imm(0x3900_0000), Some((0, 0, 0, 0, 0)));
        assert_eq!(decode_ldst_imm(0x1400_0000), None);
    }

    // ── ARM32（Thumb-2）指令解码（对照真机 /apex/.../lib/bionic/libc.so 32 位反汇编）──

    /// `__system_property_find` 入口（0x4be28）：
    /// `mov r1,r0; ldr r0,[pc,#8]; add r0,pc; b.w SystemProperties::Find`
    #[cfg(target_arch = "arm")]
    #[test]
    fn arm32_decodes_pc_relative_literal() {
        assert_eq!(thumb_insn_len(0x4802), 2);
        assert_eq!(thumb_insn_len(0xf890), 4);
        // `ldr r0, [pc, #8]` @0x4be2a → 字面量在 0x4be34
        assert_eq!(decode_arm_ldr_literal(0x4802, 0x4be2a), Some((0, 0x4be34)));
        // `add r0, pc` @0x4be2c → PC 读值（指令地址 + 4）= 0x4be30
        assert_eq!(decode_arm_add_pc(0x4478, 0x4be2c, 0), Some(0x4be30));
        // 寄存器对不上不认
        assert_eq!(decode_arm_add_pc(0x4478, 0x4be2c, 1), None);
        // 真机字面量 0x6b70c + 0x4be30 = 0xb753c（SystemProperties 单例）
        assert_eq!(0x6b70c + 0x4be30, 0xb753c);
    }

    #[cfg(target_arch = "arm")]
    #[test]
    fn arm32_decodes_unconditional_branches() {
        // `b.w #0x38dec` @0x4be2e：半字 0xf7ec / 0xbfdd
        assert_eq!(decode_arm_bw_t4(0xf7ec, 0xbfdd, 0x4be2e), Some(0x38dec));
        // `b .+8`（T2）：imm11 = 2 → pc + 4 + 4
        assert_eq!(decode_arm_b_t2(0xe002, 0x1000), Some(0x1008));
        // `b .-4`：imm11 = 0x7fc → pc + 4 - 8
        assert_eq!(decode_arm_b_t2(0xe7fc, 0x1000), Some(0x0ffc));
        // BL（低位半字 11...）不是无条件尾跳
        assert_eq!(decode_arm_bw_t4(0xf7ec, 0xdfdd, 0x4be2e), None);
    }

    #[cfg(target_arch = "arm")]
    #[test]
    fn arm32_decodes_find_prologue_loads() {
        // `ldrb.w r1, [r0, #0x448]` @0x38df0：半字 0xf890 / 0x1448
        assert_eq!(decode_arm_ldr_imm12(0xf890, 0x1448), Some((0, 0, 0x448)));
        // `ldr.w r0, [r0, #0x440]` @0x38df8：半字 0xf8d0 / 0x0440（立即数是字节偏移）
        assert_eq!(decode_arm_ldr_imm12(0xf8d0, 0x0440), Some((3, 0, 0x440)));
        // 基址不是 r0 时由调用方按 rn 过滤
        assert_eq!(decode_arm_ldr_imm12(0xf891, 0x0440), Some((3, 1, 0x440)));
        // 不是 load 指令
        assert_eq!(decode_arm_ldr_imm12(0xbf00, 0x1448), None);
        // 16 位立即数形态：`ldr r1, [r0, #4]`（0x6841）→ (LDR, 4)
        assert_eq!(decode_arm_ldr_imm5(0x6841), Some((3, 4)));
    }

    // ── maps 查找 ──────────────────────────────────────────────────────────────

    const MAPS_TEXT: &str = "1000-2000 r--p 00000000 fd:01 7 /system/lib64/libc.so\n\
                             2000-3000 rw-p 00100000 fd:01 7 /system/lib64/libc.so\n\
                             4000-5000 r--p 00000000 00:00 0 [anon:.bss]\n";

    #[test]
    fn maps_lookup_uses_boundaries_and_holes() {
        let maps = Maps::parse(MAPS_TEXT).unwrap();
        assert_eq!(maps.regions.len(), 3);

        let start_of = |addr| maps.region_of(addr).map(|r| r.start);
        assert_eq!(start_of(0x1000), Some(0x1000));
        assert_eq!(start_of(0x1fff), Some(0x1000));
        assert_eq!(start_of(0x2000), Some(0x2000));
        assert_eq!(start_of(0x2abc), Some(0x2000));
        // 区间之间的空洞、首尾之外
        assert_eq!(start_of(0x0fff), None);
        assert_eq!(start_of(0x3000), None);
        assert_eq!(start_of(0x3fff), None);
        assert_eq!(start_of(0x5000), None);
        assert_eq!(start_of(usize::MAX), None);

        assert!(maps.region_of(0x2800).unwrap().writable());
        assert!(!maps.region_of(0x1800).unwrap().writable());
        assert!(!maps.region_of(0x4800).unwrap().exec());

        assert!(maps.readable(0x1000, 0x1000));
        assert!(maps.readable(0x1fff, 1));
        // 跨出映射尾部 / 落在空洞 / 空地址 / 溢出
        assert!(!maps.readable(0x1fff, 2));
        assert!(!maps.readable(0x3000, 0x100));
        assert!(!maps.readable(0, 16));
        assert!(!maps.readable(usize::MAX, 16));
        // 零长度：地址在映射内才算可读。空洞起点（上一区间的右端点）不算——
        // 旧的全表扫描用 `end <= r.end` 的闭区间比较，在这里会误判为 true；生产代码
        // 从不传 0，新语义更严格也更合理。
        assert!(maps.readable(0x2abc, 0));
        assert!(!maps.readable(0x3000, 0));

        assert_eq!(maps.prop_area_starts(), HashSet::default());
    }

    /// PROT_NONE 保留区（`---p`）也在 maps 里：边界内 ≠ 可读。
    ///
    /// 32 位 `find_context_array` 曾把垃圾候选指针（base=0xc3213a08, count=1024）
    /// 放进 `[anon:libwebview reservation]` 被 `readable` 放行，一读就
    /// SEGV_ACCERR，红果/作业帮等 32 位 App specialize 早期秒崩。
    #[test]
    fn readable_requires_read_permission() {
        let text = "be5ce000-c67ce000 ---p 00000000 00:00 0 [anon:libwebview reservation]\n\
                    c67ce000-c67d0000 r--p 00000000 fd:01 7 /system/lib/libc.so\n";
        let maps = Maps::parse(text).unwrap();
        assert_eq!(maps.region_of(0xc3213a08).unwrap().start, 0xbe5ce000);
        assert!(!maps.region_of(0xc3213a08).unwrap().readable());
        assert!(!maps.readable(0xc3213a08, 4));
        assert!(!maps.readable(0xc3213a08, 40924));
        assert!(!maps.readable(0xbe5ce000, 1));
        assert!(maps.readable(0xc67ce000, 1));
    }

    #[test]
    fn prop_area_starts_need_file_offset_zero() {
        let text = "7000-9000 r--s 00000000 00:18 3 /dev/__properties__/build_prop\n\
                    9000-b000 rw-p 00000000 00:18 4 /dev/__properties__/u:object_r:default_prop:s0\n\
                    b000-c000 r--s 00010000 00:18 3 /dev/__properties__/build_prop\n\
                    c000-d000 r--p 00000000 00:18 3 /dev/__properties__/build_prop (deleted)\n";
        let maps = Maps::parse(text).unwrap();
        let starts = maps.prop_area_starts();
        assert_eq!(starts, HashSet::from([0x7000usize, 0x9000, 0xc000]));
    }

    #[test]
    fn unordered_or_overlapping_maps_are_rejected() {
        assert!(Maps::parse("").is_none());
        assert!(
            Maps::parse(
                "1000-2000 r--p 0 00:00 0\n3000-4000 r--p 0 00:00 0\n2000-3000 r--p 0 00:00 0\n"
            )
            .is_none()
        );
        assert!(Maps::parse("1000-2000 r--p 0 00:00 0\n1001-3000 r--p 0 00:00 0\n").is_none());
    }

    /// 旧的线性扫描定义，作为二分查找的对照（与 `Maps::readable` 同口径：含权限位）。
    fn readable_linear(maps: &Maps<'_>, addr: usize, len: usize) -> bool {
        if addr == 0 {
            return false;
        }
        let Some(end) = addr.checked_add(len) else {
            return false;
        };
        maps.regions
            .iter()
            .any(|r| r.readable() && addr >= r.start && end <= r.end)
    }

    /// 在本进程的真实 maps 上，把二分查找与原来的线性扫描逐点对照
    /// （`readable` 只对照 `len ≥ 1`：零长度的空洞边界是旧实现的闭区间副作用，
    /// 见 `maps_lookup_uses_boundaries_and_holes`）。
    #[test]
    fn binary_search_matches_linear_scan_on_real_maps() {
        let text = std::fs::read_to_string(procmaps::SELF_MAPS).unwrap();
        let maps = Maps::parse(&text).expect("kernel emits sorted maps");
        assert!(!maps.regions.is_empty());

        let mut probes = vec![0, 1, usize::MAX];
        for r in &maps.regions {
            probes.extend([r.start, r.end, r.start + r.size() / 2]);
            probes.extend([r.start.saturating_sub(1), r.end.saturating_add(1)]);
        }

        let mut checked = 0;
        for &addr in &probes {
            let found = maps.region_of(addr).map(|r| r.start);
            let linear = maps
                .regions
                .iter()
                .find(|r| r.contains(addr))
                .map(|r| r.start);
            assert_eq!(found, linear, "region_of({addr:#x})");

            for len in [1, 4, 8, 16, 0x1000] {
                assert_eq!(
                    maps.readable(addr, len),
                    readable_linear(&maps, addr, len),
                    "readable({addr:#x}, {len})"
                );
                checked += 1;
            }
        }
        assert!(checked > 100);
    }

    /// 真机端到端：在一个普通进程里解析出 bionic 的 context 节点数组，
    /// 覆盖 maps 解析 → 二分查找 → ADR/B/LDRB 解码 → 结构扫描整条链路。
    #[cfg(target_os = "android")]
    #[test]
    fn resolves_backend_on_this_device() {
        let find = system_property_find().expect("__system_property_find resolves");

        // 预热：让 bionic 把各 context 的属性区映射进本进程（resolve 要求至少 8 个）。
        for key in [
            "ro.build.id",
            "ro.product.model",
            "ro.hardware",
            "ro.build.version.sdk",
            "ro.build.fingerprint",
            "ro.vendor.build.fingerprint",
            "ro.bootimage.build.fingerprint",
            "ro.product.odm.device",
            "ro.product.vendor.device",
            "persist.sys.timezone",
            "sys.boot_completed",
            "dalvik.vm.heapsize",
        ] {
            let ckey = std::ffi::CString::new(key).unwrap();
            unsafe { find(ckey.as_ptr()) };
        }

        let backend = PropBackend::resolve().expect("prop backend must resolve on a real device");
        assert!((8..=4096).contains(&backend.count));
        assert!(backend.stride >= 8 && backend.pa_off < backend.stride);
        assert!(backend.contexts % 8 == 0);
        assert_eq!(backend.node_count(), backend.count);
        // 至少探针路由到的那个区挂在某个节点上（find_context_array 的行为锚点）
        let mapped = (0..backend.count)
            .filter(|&i| backend.node_area(i) != 0)
            .count();
        assert!(mapped >= 3);
    }
}
