// SPDX-License-Identifier: GPL-3.0-or-later
// 自研 CPU 资料伪装：按 SoC 档位生成 cpufreq sysfs 假文件与 /proc/cpuinfo

//! CPU 假文件生成（模板字段 `cpu_profile`）。
//!
//! 数据来源与复核：
//! - sm8650：频率档位来自 mainline Linux `arch/arm64/boot/dts/qcom/sm8650.dtsi`
//!   的 4 张 opp 表（25/47/47/49 档）；真机 policy5 按官方规格截到 2956800（44 档）。
//!   sysfs 文件格式与 CPU part id 取自真机 SM8650 样本（A520=0xd80 / A720=0xd81 / X4=0xd82）。
//! - sm8550（小米 13 / 13 Pro，SM8550-AB）：真机 Android sysfs 完整 dump（util-linux issue #3062
//!   附件 sm8550.tar.gz，2024-05-29，含 /proc/cpuinfo 与 policy0/3/7 全部 cpufreq 文件）：
//!   policy0(A510 0-2, 16 档 307200~2016000)、policy3(A715 3-4/A710 5-6, 20 档 499200~2803200)、
//!   policy7(X3, 20 档 595200~2956800 + boost 3187200)，governors 含 walt；
//!   与 mainline `sm8550.dtsi` OPP 表一致。
//! - sm8475（小米 12S，SM8475）：/proc/cpuinfo 取自真机 SM8475 样本（hrw/arm-socs-table #125，
//!   Nothing Phone 2 Android 15）；各簇最大频率 3187200/2745600/2016000 由官方规格
//!   （X2 3.2GHz / A710 2.75GHz / A510 2.0GHz）与 OnePlus 10T 真机 Geekbench 簇频率
//!   （3.19 / 2.75 / 2.02 GHz）、CPU-Z 报告（3187/2745/2016 MHz，范围 300~3187 MHz）交叉确认。
//!   中间档位按高通同代平台频率网格补齐（公开渠道未找到 SM8475 完整 sysfs dump）。
//! - sm8750（小米 15，SM8750）：真机 OnePlus 13（同 SM8750）cpufreq 数据（wyl2607/
//!   oneplus13-performance-investigation README 与 issue #4，2026-08）：policy0(0-5) 16 档
//!   384000~3532800；policy6(6-7) 16 档 1017600~4320000（尾档 4204800/4320000，补全 mainline
//!   `sm8750.dtsi` 的 14 档表）；/proc/cpuinfo 取自真机 SM8750 样本（ARM-software/ComputeLibrary #1199：
//!   implementer 0x51、part 0x001、variant 0x4(0-5)/0x3(6-7)、revision 4）。

/// 模板里配置的 `cpu_profile` 是否支持。
pub(crate) fn is_supported(name: &str) -> bool {
    name.eq_ignore_ascii_case("sm8650")
        || name.eq_ignore_ascii_case("sm8550")
        || name.eq_ignore_ascii_case("sm8475")
        || name.eq_ignore_ascii_case("sm8750")
}

struct Policy {
    dir: &'static str,
    cpus: &'static [u8],
    freqs: &'static [u32],
    /// scaling_boost_frequencies（真机把扭矩档单独列出的情况；空表示全部列在 available 里）
    boost: &'static [u32],
    /// 运行态 scaling_cur_freq / cpuinfo_cur_freq（取自频率表内的典型档位）
    cur_khz: u32,
    /// 运行态 scaling_min_freq
    min_khz: u32,
}

const SM8650_DRIVER: &str = "qcom-cpufreq-hw";
/// 可用调频器列表：Android GKI 默认编入的 governor 集合，顺序同真机输出（每项后带空格）。
const SM8650_GOVERNORS: &str = "conservative ondemand userspace powersave performance schedutil ";

const SM8650_POLICIES: &[Policy] = &[
    Policy {
        dir: "policy0",
        cpus: &[0, 1],
        freqs: FREQS_SM8650_POLICY0,
        boost: &[],
        cur_khz: 1132800,
        min_khz: 460800,
    },
    Policy {
        dir: "policy2",
        cpus: &[2, 3, 4],
        freqs: FREQS_SM8650_POLICY2,
        boost: &[],
        cur_khz: 1824000,
        min_khz: 806400,
    },
    Policy {
        dir: "policy5",
        cpus: &[5, 6],
        freqs: FREQS_SM8650_POLICY5,
        boost: &[],
        cur_khz: 1920000,
        min_khz: 806400,
    },
    Policy {
        dir: "policy7",
        cpus: &[7],
        freqs: FREQS_SM8650_POLICY7,
        boost: &[],
        cur_khz: 2035200,
        min_khz: 844800,
    },
];

const FREQS_SM8650_POLICY0: &[u32] = &[
    307200, 364800, 460800, 556800, 672000, 787200, 902400, 1017600,
    1132800, 1248000, 1344000, 1440000, 1459200, 1536000, 1574400, 1651200,
    1689600, 1747200, 1804800, 1843200, 1920000, 1939200, 2035200, 2150400,
    2265600,
];
// count=25 min=307200 max=2265600

const FREQS_SM8650_POLICY2: &[u32] = &[
    460800, 499200, 576000, 614400, 691200, 729600, 806400, 844800,
    902400, 960000, 1036800, 1075200, 1152000, 1190400, 1267200, 1286400,
    1382400, 1401600, 1497600, 1612800, 1708800, 1728000, 1824000, 1843200,
    1920000, 1958400, 2035200, 2073600, 2131200, 2188800, 2246400, 2304000,
    2323200, 2380800, 2400000, 2438400, 2515200, 2572800, 2630400, 2707200,
    2764800, 2841600, 2899200, 2956800, 3014400, 3072000, 3148800,
];
// count=47 min=460800 max=3148800

const FREQS_SM8650_POLICY5: &[u32] = &[
    460800, 499200, 576000, 614400, 691200, 729600, 806400, 844800,
    902400, 960000, 1036800, 1075200, 1152000, 1190400, 1267200, 1286400,
    1382400, 1401600, 1497600, 1612800, 1708800, 1728000, 1824000, 1843200,
    1920000, 1958400, 2035200, 2073600, 2131200, 2188800, 2246400, 2304000,
    2323200, 2380800, 2400000, 2438400, 2515200, 2572800, 2630400, 2707200,
    2764800, 2841600, 2899200, 2956800,
];
// count=44 min=460800 max=2956800

const FREQS_SM8650_POLICY7: &[u32] = &[
    480000, 499200, 576000, 614400, 672000, 729600, 787200, 844800,
    902400, 940800, 1017600, 1075200, 1132800, 1190400, 1248000, 1305600,
    1363200, 1420800, 1478400, 1555200, 1593600, 1670400, 1708800, 1804800,
    1824000, 1939200, 2035200, 2073600, 2112000, 2169600, 2208000, 2246400,
    2304000, 2342400, 2380800, 2438400, 2457600, 2496000, 2553600, 2630400,
    2688000, 2745600, 2803200, 2880000, 2937600, 2995200, 3052800, 3187200,
    3302400,
];
// count=49 min=480000 max=3302400

const CPUINFO_SM8650: &str = concat!(
    "processor       : 0\n",
    "BogoMIPS        : 38.40\n",
    "Features        : fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bf16 dgh bti ecv afp\n",
    "CPU implementer : 0x41\n",
    "CPU architecture: 8\n",
    "CPU variant     : 0x0\n",
    "CPU part        : 0xd80\n",
    "CPU revision    : 1\n",
    "\n",
    "processor       : 1\n",
    "BogoMIPS        : 38.40\n",
    "Features        : fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bf16 dgh bti ecv afp\n",
    "CPU implementer : 0x41\n",
    "CPU architecture: 8\n",
    "CPU variant     : 0x0\n",
    "CPU part        : 0xd80\n",
    "CPU revision    : 1\n",
    "\n",
    "processor       : 2\n",
    "BogoMIPS        : 38.40\n",
    "Features        : fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bf16 dgh bti ecv afp\n",
    "CPU implementer : 0x41\n",
    "CPU architecture: 8\n",
    "CPU variant     : 0x0\n",
    "CPU part        : 0xd81\n",
    "CPU revision    : 1\n",
    "\n",
    "processor       : 3\n",
    "BogoMIPS        : 38.40\n",
    "Features        : fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bf16 dgh bti ecv afp\n",
    "CPU implementer : 0x41\n",
    "CPU architecture: 8\n",
    "CPU variant     : 0x0\n",
    "CPU part        : 0xd81\n",
    "CPU revision    : 1\n",
    "\n",
    "processor       : 4\n",
    "BogoMIPS        : 38.40\n",
    "Features        : fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bf16 dgh bti ecv afp\n",
    "CPU implementer : 0x41\n",
    "CPU architecture: 8\n",
    "CPU variant     : 0x0\n",
    "CPU part        : 0xd81\n",
    "CPU revision    : 1\n",
    "\n",
    "processor       : 5\n",
    "BogoMIPS        : 38.40\n",
    "Features        : fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bf16 dgh bti ecv afp\n",
    "CPU implementer : 0x41\n",
    "CPU architecture: 8\n",
    "CPU variant     : 0x0\n",
    "CPU part        : 0xd81\n",
    "CPU revision    : 1\n",
    "\n",
    "processor       : 6\n",
    "BogoMIPS        : 38.40\n",
    "Features        : fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bf16 dgh bti ecv afp\n",
    "CPU implementer : 0x41\n",
    "CPU architecture: 8\n",
    "CPU variant     : 0x0\n",
    "CPU part        : 0xd81\n",
    "CPU revision    : 1\n",
    "\n",
    "processor       : 7\n",
    "BogoMIPS        : 38.40\n",
    "Features        : fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bf16 dgh bti ecv afp\n",
    "CPU implementer : 0x41\n",
    "CPU architecture: 8\n",
    "CPU variant     : 0x0\n",
    "CPU part        : 0xd82\n",
    "CPU revision    : 1\n",
);

// ============================================================
// sm8550（小米 13 / 13 Pro）：真机 sysfs dump（util-linux #3062 sm8550.tar.gz）
// ============================================================

const SM8550_DRIVER: &str = "qcom-cpufreq-hw";
const SM8550_GOVERNOR: &str = "walt";
const SM8550_GOVERNORS: &str = "walt conservative powersave performance schedutil ";

const SM8550_POLICIES: &[Policy] = &[
    Policy {
        dir: "policy0",
        cpus: &[0, 1, 2],
        freqs: FREQS_SM8550_POLICY0,
        boost: &[],
        cur_khz: 1017600,
        min_khz: 556800,
    },
    Policy {
        dir: "policy3",
        cpus: &[3, 4, 5, 6],
        freqs: FREQS_SM8550_POLICY3,
        boost: &[],
        cur_khz: 1056000,
        min_khz: 614400,
    },
    Policy {
        dir: "policy7",
        cpus: &[7],
        freqs: FREQS_SM8550_POLICY7,
        boost: FREQS_SM8550_POLICY7_BOOST,
        cur_khz: 864000,
        min_khz: 864000,
    },
];

const FREQS_SM8550_POLICY0: &[u32] = &[
    307200, 441600, 556800, 672000, 787200, 902400, 1017600, 1113600,
    1228800, 1344000, 1459200, 1555200, 1670400, 1785600, 1900800, 2016000,
];
// count=16 min=307200 max=2016000

const FREQS_SM8550_POLICY3: &[u32] = &[
    499200, 614400, 729600, 844800, 940800, 1056000, 1171200, 1286400,
    1401600, 1536000, 1651200, 1785600, 1920000, 2054400, 2188800, 2323200,
    2457600, 2592000, 2707200, 2803200,
];
// count=20 min=499200 max=2803200

const FREQS_SM8550_POLICY7: &[u32] = &[
    595200, 729600, 864000, 998400, 1132800, 1248000, 1363200, 1478400,
    1593600, 1708800, 1843200, 1977600, 2092800, 2227200, 2342400, 2476800,
    2592000, 2726400, 2841600, 2956800,
];
// count=20 min=595200 max=2956800
const FREQS_SM8550_POLICY7_BOOST: &[u32] = &[3187200];

// ============================================================
// sm8475（小米 12S）：真机 cpuinfo（Nothing Phone 2）+ 实测最大值 + 同代网格补齐档位
// ============================================================

const SM8475_DRIVER: &str = "qcom-cpufreq-hw";
const SM8475_GOVERNOR: &str = "walt";
const SM8475_GOVERNORS: &str = "walt conservative powersave performance schedutil ";

const SM8475_POLICIES: &[Policy] = &[
    Policy {
        dir: "policy0",
        cpus: &[0, 1, 2, 3],
        freqs: FREQS_SM8475_POLICY0,
        boost: &[],
        cur_khz: 1209600,
        min_khz: 300000,
    },
    Policy {
        dir: "policy4",
        cpus: &[4, 5, 6],
        freqs: FREQS_SM8475_POLICY4,
        boost: &[],
        cur_khz: 1401600,
        min_khz: 710400,
    },
    Policy {
        dir: "policy7",
        cpus: &[7],
        freqs: FREQS_SM8475_POLICY7,
        boost: &[],
        cur_khz: 1747200,
        min_khz: 844800,
    },
];

const FREQS_SM8475_POLICY0: &[u32] = &[
    300000, 403200, 499200, 576000, 672000, 768000, 844800, 940800,
    1036800, 1113600, 1209600, 1305600, 1382400, 1478400, 1555200, 1632000,
    1708800, 1785600, 1900800, 2016000,
];
// count=20 min=300000 max=2016000

const FREQS_SM8475_POLICY4: &[u32] = &[
    710400, 825600, 940800, 1056000, 1171200, 1286400, 1401600, 1497600,
    1612800, 1708800, 1804800, 1920000, 2016000, 2131200, 2227200, 2323200,
    2419200, 2534400, 2649600, 2745600,
];
// count=20 min=710400 max=2745600

const FREQS_SM8475_POLICY7: &[u32] = &[
    844800, 960000, 1075200, 1190400, 1305600, 1401600, 1516800, 1632000,
    1747200, 1862400, 1977600, 2073600, 2169600, 2265600, 2361600, 2457600,
    2553600, 2649600, 2745600, 2841600, 2956800, 3072000, 3187200,
];
// count=23 min=844800 max=3187200

// ============================================================
// sm8750（小米 15）：OnePlus 13（同 SM8750）实测 OPP + mainline sm8750.dtsi 基础档位
// ============================================================

const SM8750_DRIVER: &str = "qcom-cpufreq-hw";
const SM8750_GOVERNOR: &str = "walt";
const SM8750_GOVERNORS: &str = "walt conservative powersave performance schedutil ";

const SM8750_POLICIES: &[Policy] = &[
    Policy {
        dir: "policy0",
        cpus: &[0, 1, 2, 3, 4, 5],
        freqs: FREQS_SM8750_POLICY0,
        boost: &[],
        cur_khz: 1785600,
        min_khz: 384000,
    },
    Policy {
        dir: "policy6",
        cpus: &[6, 7],
        freqs: FREQS_SM8750_POLICY6,
        boost: &[],
        cur_khz: 1958400,
        min_khz: 1017600,
    },
];

const FREQS_SM8750_POLICY0: &[u32] = &[
    384000, 556800, 748800, 960000, 1152000, 1363200, 1555200, 1785600,
    1996800, 2227200, 2400000, 2745600, 2918400, 3072000, 3321600, 3532800,
];
// count=16 min=384000 max=3532800

const FREQS_SM8750_POLICY6: &[u32] = &[
    1017600, 1209600, 1401600, 1689600, 1958400, 2246400, 2438400, 2649600,
    2841600, 3072000, 3283200, 3513600, 3801600, 4089600, 4204800, 4320000,
];
// count=16 min=1017600 max=4320000

const SM8475_FEATURES: &str = "fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bti";
const SM8750_FEATURES: &str = "fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bf16 rng bti ecv afp rpres";

struct CoreInfo {
    variant: &'static str,
    part: &'static str,
    revision: &'static str,
}

struct CpuInfoSpec {
    features: &'static str,
    implementer: &'static str,
    arch: &'static str,
    cores: [CoreInfo; 8],
}

const SM8550_CPUINFO: CpuInfoSpec = CpuInfoSpec {
    features: SM8475_FEATURES,
    implementer: "0x41",
    arch: "8",
    cores: [
        CoreInfo { variant: "0x1", part: "0xd46", revision: "1" },
        CoreInfo { variant: "0x1", part: "0xd46", revision: "1" },
        CoreInfo { variant: "0x1", part: "0xd46", revision: "1" },
        CoreInfo { variant: "0x1", part: "0xd4d", revision: "0" },
        CoreInfo { variant: "0x1", part: "0xd4d", revision: "0" },
        CoreInfo { variant: "0x2", part: "0xd47", revision: "0" },
        CoreInfo { variant: "0x2", part: "0xd47", revision: "0" },
        CoreInfo { variant: "0x1", part: "0xd4e", revision: "0" },
    ],
};

const SM8475_CPUINFO: CpuInfoSpec = CpuInfoSpec {
    features: SM8475_FEATURES,
    implementer: "0x41",
    arch: "8",
    cores: [
        CoreInfo { variant: "0x0", part: "0xd46", revision: "3" },
        CoreInfo { variant: "0x0", part: "0xd46", revision: "3" },
        CoreInfo { variant: "0x0", part: "0xd46", revision: "3" },
        CoreInfo { variant: "0x0", part: "0xd46", revision: "3" },
        CoreInfo { variant: "0x2", part: "0xd47", revision: "0" },
        CoreInfo { variant: "0x2", part: "0xd47", revision: "0" },
        CoreInfo { variant: "0x2", part: "0xd47", revision: "0" },
        CoreInfo { variant: "0x2", part: "0xd48", revision: "0" },
    ],
};

const SM8750_CPUINFO: CpuInfoSpec = CpuInfoSpec {
    features: SM8750_FEATURES,
    implementer: "0x51",
    arch: "8",
    cores: [
        CoreInfo { variant: "0x4", part: "0x001", revision: "4" },
        CoreInfo { variant: "0x4", part: "0x001", revision: "4" },
        CoreInfo { variant: "0x4", part: "0x001", revision: "4" },
        CoreInfo { variant: "0x4", part: "0x001", revision: "4" },
        CoreInfo { variant: "0x4", part: "0x001", revision: "4" },
        CoreInfo { variant: "0x4", part: "0x001", revision: "4" },
        CoreInfo { variant: "0x3", part: "0x001", revision: "4" },
        CoreInfo { variant: "0x3", part: "0x001", revision: "4" },
    ],
};

fn build_cpuinfo(spec: &CpuInfoSpec) -> String {
    let mut out = String::new();
    for (idx, core) in spec.cores.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&format!(
            "processor       : {idx}\nBogoMIPS        : 38.40\nFeatures        : {}\nCPU implementer : {}\nCPU architecture: {}\nCPU variant     : {}\nCPU part        : {}\nCPU revision    : {}\n",
            spec.features, spec.implementer, spec.arch, core.variant, core.part, core.revision
        ));
    }
    out
}

fn cpu_list_line(cpus: &[u8]) -> String {
    let mut out = String::new();
    for (idx, cpu) in cpus.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(&cpu.to_string());
    }
    out.push('\n');
    out
}

/// 真机 `scaling_available_frequencies` 的格式：每项后跟一个空格，最后再换行。
fn trailing_space_line(items: &[String]) -> String {
    let mut out = items.join(" ");
    out.push_str(" \n");
    out
}

fn policy_file_contents(
    p: &Policy,
    driver: &str,
    governor: &str,
    governors: &str,
) -> Vec<(&'static str, String)> {
    let cpu_line = cpu_list_line(p.cpus);
    let freq_items: Vec<String> = p.freqs.iter().map(u32::to_string).collect();
    let boost_items: Vec<String> = p.boost.iter().map(u32::to_string).collect();
    let max_khz = p
        .boost
        .last()
        .copied()
        .max(p.freqs.last().copied())
        .unwrap_or(p.cur_khz);
    let hw_min_khz = p.freqs.first().copied().unwrap_or(p.min_khz);
    let cur = p.cur_khz.to_string();
    let boost_line = if boost_items.is_empty() {
        "\n".to_string()
    } else {
        trailing_space_line(&boost_items)
    };
    vec![
        ("affected_cpus", cpu_line.clone()),
        ("related_cpus", cpu_line),
        ("cpuinfo_cur_freq", format!("{cur}\n")),
        ("scaling_cur_freq", format!("{cur}\n")),
        ("cpuinfo_min_freq", format!("{hw_min_khz}\n")),
        ("cpuinfo_max_freq", format!("{max_khz}\n")),
        ("scaling_min_freq", format!("{}\n", p.min_khz)),
        ("scaling_max_freq", format!("{max_khz}\n")),
        ("cpuinfo_transition_latency", "0\n".to_string()),
        ("scaling_driver", format!("{driver}\n")),
        ("scaling_governor", format!("{governor}\n")),
        ("scaling_available_governors", format!("{governors}\n")),
        ("scaling_available_frequencies", trailing_space_line(&freq_items)),
        ("scaling_boost_frequencies", boost_line),
        ("scaling_setspeed", "<unsupported>\n".to_string()),
    ]
}

/// 生成 CPU 伪装的全部虚拟文件：policy 目录 + 8 个 cpu 目录（每个 15 个 cpufreq
/// 文件）以及 `/proc/cpuinfo`。路径 → 内容，由 native 层登记为 VFS 假文件。
pub(crate) fn fake_cpu_files(name: &str) -> Vec<(String, Vec<u8>)> {
    struct Sel {
        policies: &'static [Policy],
        driver: &'static str,
        governor: &'static str,
        governors: &'static str,
        cpuinfo: String,
    }
    let sel = if name.eq_ignore_ascii_case("sm8650") {
        Sel {
            policies: SM8650_POLICIES,
            driver: SM8650_DRIVER,
            governor: "schedutil",
            governors: SM8650_GOVERNORS,
            cpuinfo: CPUINFO_SM8650.to_string(),
        }
    } else if name.eq_ignore_ascii_case("sm8550") {
        Sel {
            policies: SM8550_POLICIES,
            driver: SM8550_DRIVER,
            governor: SM8550_GOVERNOR,
            governors: SM8550_GOVERNORS,
            cpuinfo: build_cpuinfo(&SM8550_CPUINFO),
        }
    } else if name.eq_ignore_ascii_case("sm8475") {
        Sel {
            policies: SM8475_POLICIES,
            driver: SM8475_DRIVER,
            governor: SM8475_GOVERNOR,
            governors: SM8475_GOVERNORS,
            cpuinfo: build_cpuinfo(&SM8475_CPUINFO),
        }
    } else if name.eq_ignore_ascii_case("sm8750") {
        Sel {
            policies: SM8750_POLICIES,
            driver: SM8750_DRIVER,
            governor: SM8750_GOVERNOR,
            governors: SM8750_GOVERNORS,
            cpuinfo: build_cpuinfo(&SM8750_CPUINFO),
        }
    } else {
        return Vec::new();
    };

    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for policy in sel.policies {
        let contents = policy_file_contents(policy, sel.driver, sel.governor, sel.governors);
        for (file, data) in &contents {
            files.push((
                format!("/sys/devices/system/cpu/cpufreq/{}/{file}", policy.dir),
                data.as_bytes().to_vec(),
            ));
        }
        // cpuN/cpufreq/*：同一 policy 下的每个核共享同一份内容。
        for cpu in policy.cpus {
            for (file, data) in &contents {
                files.push((
                    format!("/sys/devices/system/cpu/cpu{cpu}/cpufreq/{file}"),
                    data.as_bytes().to_vec(),
                ));
            }
        }
    }
    files.push(("/proc/cpuinfo".to_string(), sel.cpuinfo.into_bytes()));
    files
}
