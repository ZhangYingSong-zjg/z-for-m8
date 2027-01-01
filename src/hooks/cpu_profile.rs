// SPDX-License-Identifier: GPL-3.0-or-later
// 自研 CPU 资料伪装：按 SoC 档位生成 cpufreq sysfs 假文件与 /proc/cpuinfo

//! CPU 假文件生成（模板字段 `cpu_profile`）。
//!
//! 数据来源与复核：
//! - 频率档位：mainline Linux `arch/arm64/boot/dts/qcom/sm8650.dtsi` 的 4 张 opp 表
//!   （cpu0/cpu2/cpu5/cpu7_opp_table，25/47/47/49 档）；官方规格 Snapdragon 8 Gen 3 =
//!   1×Cortex-X4 3.3GHz + 3×Cortex-A720 3.15GHz + 2×Cortex-A720 2.96GHz + 2×Cortex-A520 2.27GHz。
//!   mainline 的 cpu5 表与 cpu2 相同（到 3148800），真机 policy5 按官方规格截到 2956800（44 档）。
//! - sysfs 文件格式：小米 8 真机实测（`<unsupported>`、空 boost 表、可用项每项后带空格等），
//!   CPU part id 取自真机 SM8650 `/proc/cpuinfo` 样本（A520=0xd80 / A720=0xd81 / X4=0xd82）。
//! - `/proc/cpuinfo`：真机 SM8650 样本原文（3183 字节），8 核块间空行、末行 CPU revision。

/// 模板里配置的 `cpu_profile` 是否支持。
pub(crate) fn is_supported(name: &str) -> bool {
    name.eq_ignore_ascii_case("sm8650")
}

struct Policy {
    dir: &'static str,
    cpus: &'static [u8],
    freqs: &'static [u32],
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
        cur_khz: 1132800,
        min_khz: 460800,
    },
    Policy {
        dir: "policy2",
        cpus: &[2, 3, 4],
        freqs: FREQS_SM8650_POLICY2,
        cur_khz: 1824000,
        min_khz: 806400,
    },
    Policy {
        dir: "policy5",
        cpus: &[5, 6],
        freqs: FREQS_SM8650_POLICY5,
        cur_khz: 1920000,
        min_khz: 806400,
    },
    Policy {
        dir: "policy7",
        cpus: &[7],
        freqs: FREQS_SM8650_POLICY7,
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

fn policy_file_contents(p: &Policy) -> Vec<(&'static str, String)> {
    let cpu_line = cpu_list_line(p.cpus);
    let freqs: Vec<String> = p.freqs.iter().map(u32::to_string).collect();
    let max_khz = p.freqs.last().copied().unwrap_or(p.cur_khz);
    let hw_min_khz = p.freqs.first().copied().unwrap_or(p.min_khz);
    let cur = p.cur_khz.to_string();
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
        ("scaling_driver", format!("{SM8650_DRIVER}\n")),
        ("scaling_governor", "schedutil\n".to_string()),
        ("scaling_available_governors", format!("{SM8650_GOVERNORS}\n")),
        ("scaling_available_frequencies", trailing_space_line(&freqs)),
        ("scaling_boost_frequencies", "\n".to_string()),
        ("scaling_setspeed", "<unsupported>\n".to_string()),
    ]
}

/// 生成 CPU 伪装的全部虚拟文件：4 个 policy 目录 + 8 个 cpu 目录（每个 15 个 cpufreq
/// 文件）以及 `/proc/cpuinfo`。路径 → 内容，由 native 层登记为 VFS 假文件。
pub(crate) fn fake_cpu_files(name: &str) -> Vec<(String, Vec<u8>)> {
    if !is_supported(name) {
        return Vec::new();
    }
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for policy in SM8650_POLICIES {
        let contents = policy_file_contents(policy);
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
    files.push(("/proc/cpuinfo".to_string(), CPUINFO_SM8650.as_bytes().to_vec()));
    files
}
