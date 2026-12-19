//! QWGuard XP x64 —— Windows XP x64 纯 Rust 核心工具（控制台）
//!
//! 只依赖 XP x64 原生就有、且 patched std 动态解析的 Win32 API：
//! - 内核基线 `_WIN32_WINNT=0x0502`，禁止静态导入 Vista+ 符号
//! - 构建：nightly + build-std + 自定义 target JSON（见 native/patches/xp64/README.md）
//! - 子命令：info / scan <路径> / clean / optimize / volume <0-100> / version

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const VERSION: &str = "1.4.0";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");
    match cmd {
        "version" | "--version" | "-V" => println!("QWGuard XP x64 {VERSION} (pure Rust, WinXP x64 baseline 5.2)"),
        "help" | "--help" | "-h" => print_help(),
        "info" => cmd_info(),
        "scan" => {
            let p = args.get(2).cloned().unwrap_or_else(|| ".".into());
            cmd_scan(Path::new(&p));
        }
        "clean" => cmd_clean(),
        "optimize" => cmd_optimize(),
        "volume" => cmd_volume(args.get(2).map(|s| s.as_str())),
        "brightness" => println!("XP x64 无原生显示器亮度接口（需显卡驱动私有 API），已跳过"),
        other => {
            eprintln!("未知命令：{other}（用 help 查看）");
            std::process::exit(2);
        }
    }
}

fn print_help() {
    println!("QWGuard XP x64 {VERSION}\n\n用法：qw_xp64 <命令>\n  info              系统与内存概览\n  scan <路径>       纯 Rust 特征查杀（高熵/加壳/双扩展名/脚本关键字）\n  clean             清理 TEMP 中 7 天前旧文件\n  optimize          进程优先级调为 BelowNormal，提示系统缓存优化\n  volume <0-100>    设置系统主音量（winmm waveOutSetVolume）\n  version           版本\n\n说明：XP x64 无 Flutter/Impeller，本工具为纯 Rust 控制台核心；完整图形界面仅 Win10+/Linux/macOS 提供。");
}

fn cmd_info() {
    println!("== QWGuard XP x64 系统概览 ==");
    println!("版本：{VERSION}（纯 Rust / XP x64）");
    let os_arch = std::env::var("PROCESSOR_ARCHITECTURE").unwrap_or_else(|_| std::env::consts::ARCH.into());
    let cpus = std::env::var("NUMBER_OF_PROCESSORS").unwrap_or_else(|_| "?".into());
    println!("处理器架构：{os_arch}  逻辑核心：{cpus}");
    let os_ver = os_version();
    if !os_ver.is_empty() {
        println!("系统版本：{os_ver}");
    }
    #[cfg(windows)]
    {
        if let Some((total_mb, avail_mb)) = mem_status() {
            println!("物理内存：{} MB（可用 {} MB）", total_mb, avail_mb);
        }
    }
    println!("当前目录：{}", std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default());
}

fn os_version() -> String {
    #[cfg(windows)]
    {
        #[link(name = "ntdll")]
        extern "system" {
            fn RtlGetVersion(info: *mut OsVersionInfo) -> i32;
        }
        #[repr(C)]
        struct OsVersionInfo {
            size: u32,
            major: u32,
            minor: u32,
            build: u32,
            platform: u32,
            csd: [u16; 128],
        }
        let mut v = OsVersionInfo { size: std::mem::size_of::<OsVersionInfo>() as u32, major: 0, minor: 0, build: 0, platform: 0, csd: [0; 128] };
        let st = unsafe { RtlGetVersion(&mut v) };
        if st == 0 {
            let name = match (v.major, v.minor) {
                (5, 2) => "Windows XP x64 Edition / Server 2003",
                (5, 1) => "Windows XP",
                (6, 1) => "Windows 7",
                (10, 0) => "Windows 10/11",
                _ => "Windows",
            };
            return format!("{name} {}.{}.{}", v.major, v.minor, v.build);
        }
        String::new()
    }
    #[cfg(not(windows))]
    {
        String::new()
    }
}

#[cfg(windows)]
fn mem_status() -> Option<(u64, u64)> {
    #[repr(C)]
    struct MemStatus {
        len: u32,
        load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page: u64,
        avail_page: u64,
        total_virt: u64,
        avail_virt: u64,
        avail_ext: u64,
    }
    extern "system" {
        fn GlobalMemoryStatusEx(buf: *mut MemStatus) -> i32;
    }
    let mut m = MemStatus { len: std::mem::size_of::<MemStatus>() as u32, load: 0, total_phys: 0, avail_phys: 0, total_page: 0, avail_page: 0, total_virt: 0, avail_virt: 0, avail_ext: 0 };
    let ok = unsafe { GlobalMemoryStatusEx(&mut m) };
    if ok != 0 {
        Some((m.total_phys / 1024 / 1024, m.avail_phys / 1024 / 1024))
    } else {
        None
    }
}

fn cmd_scan(root: &Path) {
    if !root.exists() {
        eprintln!("路径不存在：{}", root.display());
        std::process::exit(1);
    }
    let mut files = Vec::new();
    collect(root, &mut files, 0);
    let mut scanned = 0u64;
    let mut bytes = 0u64;
    let mut hits: Vec<String> = Vec::new();
    for f in &files {
        scanned += 1;
        let (name_bad, name_reason) = name_rule(f);
        let mut data = Vec::new();
        let cap = 8 * 1024 * 1024usize;
        if let Ok(mut fh) = fs::File::open(f) {
            let _ = fh.by_ref().take(cap as u64).read_to_end(&mut data);
        }
        bytes += data.len() as u64;
        let ent = entropy(&data);
        let mut reasons = Vec::new();
        if name_bad {
            reasons.push(name_reason);
        }
        let upper = f.file_name().map(|n| n.to_string_lossy().to_uppercase()).unwrap_or_default();
        let exe_like = [".EXE", ".DLL", ".SYS", ".SCR", ".COM", ".BAT", ".VBS", ".JS", ".PS1"]
            .iter()
            .any(|e| upper.ends_with(e));
        if exe_like && data.len() >= 4096 && ent >= 7.2 {
            reasons.push(format!("高熵 {:.2}（疑似加壳/加密）", ent));
        }
        if let Some(kw) = script_keyword(&data, &upper) {
            reasons.push(format!("脚本关键字：{kw}"));
        }
        if !reasons.is_empty() {
            hits.push(format!("{}  [{}]", f.display(), reasons.join("；")));
        }
    }
    println!("扫描完成：{} 个文件，{:.1} MB", scanned, bytes as f64 / 1048576.0);
    if hits.is_empty() {
        println!("未发现可疑项");
    } else {
        println!("发现 {} 个可疑项：", hits.len());
        for h in hits {
            println!("  - {h}");
        }
    }
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if out.len() >= 5000 || depth > 8 {
        return;
    }
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return,
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect(&p, out, depth + 1);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

fn name_rule(p: &Path) -> (bool, String) {
    let n = p.file_name().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
    // 双扩展名伪装：invoice.pdf.exe
    let exe_tail = [".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".vbs", ".js"];
    for t in exe_tail {
        if let Some(stem) = n.strip_suffix(t) {
            for doc in [".pdf", ".doc", ".docx", ".xls", ".jpg", ".png", ".txt", ".zip"] {
                if stem.ends_with(doc) {
                    return (true, format!("双扩展名伪装：{n}"));
                }
            }
        }
    }
    for bad in ["mimikatz", "cobaltstrike", "xmrig", "keylogger"] {
        if n.contains(bad) {
            return (true, format!("文件名命中：{bad}"));
        }
    }
    (false, String::new())
}

fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut hist = [0u64; 256];
    for &b in data {
        hist[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut e = 0.0;
    for &c in hist.iter() {
        if c > 0 {
            let p = c as f64 / total;
            e -= p * p.log2();
        }
    }
    e
}

fn script_keyword(data: &[u8], upper_name: &str) -> Option<&'static str> {
    let is_script = [".BAT", ".CMD", ".VBS", ".JS", ".PS1", ".HTA"].iter().any(|e| upper_name.ends_with(e));
    if !is_script {
        return None;
    }
    let text = String::from_utf8_lossy(&data[..data.len().min(256 * 1024)]).to_lowercase();
    for (kw, label) in [
        ("powershell -enc", "PowerShell 编码命令"),
        ("-encodedcommand", "PowerShell 编码命令"),
        ("wscript.shell", "WScript 调用"),
        ("downloadstring", "远程下载执行"),
        ("urldownloadtofile", "远程下载执行"),
        ("vssadmin delete shadows", "删除卷影副本"),
        ("bcdedit /set", "篡改启动配置"),
        ("schtasks /create", "创建计划任务"),
    ] {
        if text.contains(kw) {
            return Some(label);
        }
    }
    None
}

fn cmd_clean() {
    let temp = std::env::var("TEMP").or_else(|_| std::env::var("TMP")).unwrap_or_else(|_| r"C:\Windows\Temp".into());
    let now = std::time::SystemTime::now();
    let mut removed = 0u64;
    let mut freed = 0u64;
    if let Ok(rd) = fs::read_dir(&temp) {
        for e in rd.flatten() {
            let p = e.path();
            if let Ok(meta) = fs::metadata(&p) {
                if meta.is_file() {
                    if let Ok(modified) = meta.modified() {
                        if let Ok(age) = now.duration_since(modified) {
                            if age.as_secs() > 7 * 86400 && fs::remove_file(&p).is_ok() {
                                removed += 1;
                                freed += meta.len();
                            }
                        }
                    }
                }
            }
        }
    }
    let _ = UNIX_EPOCH;
    println!("清理完成：删除 {removed} 个 TEMP 旧文件，释放 {:.1} MB", freed as f64 / 1048576.0);
}

fn cmd_optimize() {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> *mut std::ffi::c_void;
            fn SetPriorityClass(h: *mut std::ffi::c_void, class: u32) -> i32;
        }
        const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
        let r = unsafe { SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) };
        println!("{}", if r != 0 { "已把当前进程优先级设为 BelowNormal（XP 原生支持）" } else { "设置优先级失败" });
    }
    #[cfg(not(windows))]
    println!("optimize 仅在 Windows XP x64 目标生效");
}

fn cmd_volume(arg: Option<&str>) {
    let Some(a) = arg else {
        println!("用法：volume <0-100>");
        return;
    };
    let pct: u32 = match a.parse() {
        Ok(v) if v <= 100 => v,
        _ => {
            println!("音量必须是 0-100 的整数");
            return;
        }
    };
    #[cfg(windows)]
    {
        #[link(name = "winmm")]
        extern "system" {
            fn waveOutSetVolume(h: *mut std::ffi::c_void, vol: u32) -> u32;
            fn waveOutGetVolume(h: *mut std::ffi::c_void, vol: *mut u32) -> u32;
        }
        let v = (pct * 0xFFFF / 100) as u32;
        let stereo = v | (v << 16);
        let r = unsafe { waveOutSetVolume(std::ptr::null_mut(), stereo) };
        let mut cur: u32 = 0;
        unsafe { waveOutGetVolume(std::ptr::null_mut(), &mut cur) };
        let now = (cur & 0xFFFF) * 100 / 0xFFFF;
        if r == 0 {
            println!("系统音量已设为 {pct}%（回读：{now}%）");
        } else {
            println!("waveOutSetVolume 失败（错误码 {r}）");
        }
    }
    #[cfg(not(windows))]
    {
        let _ = pct;
        println!("volume 仅在 Windows XP x64 目标生效");
    }
}