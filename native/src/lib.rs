//! QW 安全电脑管家 —— Rust 底层（FFI 导出）
//!
//! 统一约定：
//! - 结果为 UTF-8 JSON，写入调用方缓冲区，末尾补 '\0'
//! - 返回：0 成功 / -1 参数错 / -2 缓冲区不足 / -3 执行失败

use rayon::prelude::*;
use serde::Serialize;
use serde_json::Value;
use std::ffi::{c_char, CStr};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use sysinfo::{Components, Disks, System};

// ---- 清理扫描实时进度（前端轮询，画文件名滚动用） ----
static CLEAN_RUNNING: AtomicBool = AtomicBool::new(false);
static CLEAN_FILES: AtomicU64 = AtomicU64::new(0);
static CLEAN_BYTES: AtomicU64 = AtomicU64::new(0);
static CLEAN_CUR: Mutex<String> = Mutex::new(String::new());

mod engines;
pub mod ext;
mod installer;

/// FFI 边界 panic 屏障：任何内部 panic 都转成 -4，绝不让整个进程 abort。
#[macro_export]
macro_rules! ffi_guard {
    ($buf:expr, $len:expr, $body:block) => {
        match ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(|| $body)) {
            Ok(__r) => __r,
            Err(_) => $crate::fail($buf, $len, -4, "内部错误：已拦截，未崩溃"),
        }
    };
}

/// 无缓冲区参数的导出函数用这个（如 ping / runtime_wait）
#[macro_export]
macro_rules! ffi_guard_none {
    ($body:block) => {
        match ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(|| $body)) {
            Ok(__r) => __r,
            Err(_) => -4,
        }
    };
}

mod proc;
pub mod quarantine;
mod runtime;
pub mod security;
mod tools;
#[cfg(windows)]
mod topmost;
mod util;

pub(crate) fn respond(
    buf: *mut u8,
    len: usize,
    ok: bool,
    code: i32,
    msg: &str,
    data: Value,
) -> i32 {
    if buf.is_null() || len == 0 {
        return -1;
    }
    let payload = serde_json::json!({
        "success": ok,
        "code": code,
        "message": msg,
        "data": data,
    });
    let text = payload.to_string();
    let bytes = text.as_bytes();
    if bytes.len() + 1 > len {
        return -2;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
        *buf.add(bytes.len()) = 0;
    }
    0
}

pub(crate) fn ok<T: Serialize>(buf: *mut u8, len: usize, msg: &str, data: T) -> i32 {
    respond(
        buf,
        len,
        true,
        0,
        msg,
        serde_json::to_value(data).unwrap_or(Value::Null),
    )
}

pub(crate) fn fail(buf: *mut u8, len: usize, code: i32, msg: &str) -> i32 {
    // 缓冲区太小要按约定回 -2，而不是把业务错误码盖回去
    if respond(buf, len, false, code, msg, Value::Null) == -2 {
        return -2;
    }
    code
}

/// 原子写：先落 .tmp 再 rename，断电也不会留下半截 JSON
pub(crate) fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)
}

pub(crate) fn cstr(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p).to_str().ok().map(str::to_string) }
}

pub(crate) fn round1(v: f32) -> f32 {
    (v * 10.0).round() / 10.0
}

/// 展开 %VAR% / $VAR / ~ 路径
pub(crate) fn expand(raw: &str) -> Option<PathBuf> {
    let mut s = raw.to_string();
    while let Some(start) = s.find('%') {
        let Some(rel) = s[start + 1..].find('%') else {
            break;
        };
        let end = start + 1 + rel;
        let val = std::env::var(&s[start + 1..end]).ok()?;
        s = format!("{}{}{}", &s[..start], val, &s[end + 1..]);
    }
    if let Some(rest) = s.strip_prefix('$') {
        if let Some(i) = rest.find('/') {
            s = format!("{}{}", std::env::var(&rest[..i]).ok()?, &rest[i..]);
        }
    }
    if let Some(rest) = s.strip_prefix("~/") {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .ok()?;
        s = format!("{}/{}", home, rest);
    }
    let p = PathBuf::from(s);
    p.exists().then_some(p)
}

pub(crate) fn dir_size(path: &Path, depth: usize) -> u64 {
    if depth == 0 {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    fs::read_dir(path)
        .map(|rd| rd.flatten().map(|e| dir_size(&e.path(), depth - 1)).sum())
        .unwrap_or(0)
}

// ============ 文件自保护 ============

/// 运行期间占住安装目录里的 exe / dll：以「只允许别人读」的方式打开，
/// 不共享 DELETE。Windows 的删除、改名都要先拿 DELETE 权限，
/// 拿不到就是「文件正在使用」——Explorer、第三方删除工具、copy /y 全部失败，
/// 只有先结束本进程（官方卸载器会做）才解得开。
#[cfg(windows)]
mod protect {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;

    /// 只给 FILE_SHARE_READ（1）：别人能读、能执行，但拿不到 DELETE 权限，
    /// 删除 / 改名一律失败。句柄一直攥在手里，进程活着就解不开。
    static HELD: std::sync::Mutex<Vec<std::fs::File>> = std::sync::Mutex::new(Vec::new());

    pub fn lock_tree(dir: &Path) -> usize {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return 0;
        };
        let mut n = 0usize;
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if md.is_dir() {
                n += lock_tree(&p);
                continue;
            }
            let name = e.file_name().to_string_lossy().to_lowercase();
            if !(name.ends_with(".exe") || name.ends_with(".dll")) {
                continue;
            }
            let r = OpenOptions::new()
                .read(true)
                .share_mode(0x0000_0001)
                .open(&p);
            if let Ok(f) = r {
                if let Ok(mut g) = HELD.lock() {
                    g.push(f);
                }
                n += 1;
            }
        }
        n
    }
}

/// 供界面在启动时调一次；重复调用是幂等的（第二次起文件已被自己占用，
/// CreateFileW 仍能以只读共享方式成功，所以计数不会再涨，没有副作用）。
#[no_mangle]
pub extern "C" fn self_protect(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let exe = std::env::current_exe().unwrap_or_default();
            let dir = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            let n = protect::lock_tree(&dir);
            return ok(
                buf,
                len,
                "文件自保护已启用",
                serde_json::json!({
                    "locked": n,
                    "dir": dir.to_string_lossy(),
                    "note": "运行期间安装目录内的 exe/dll 无法被删除或改名；官方卸载器会先结束进程再清理"
                }),
            );
        }
        #[cfg(not(windows))]
        {
            ok(
                buf,
                len,
                "文件自保护仅 Windows 有效",
                serde_json::json!({"locked": 0}),
            )
        }
    })
}

// ============ 自检 ============

#[no_mangle]
pub extern "C" fn ping() -> i32 {
    crate::ffi_guard_none!({ 20261120 })
}

// ============ 硬件 ============

#[derive(Serialize, Clone)]
struct Disk {
    name: String,
    total_gb: f32,
    free_gb: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    media: Option<String>,
}

#[derive(Clone)]
struct HwStatic {
    cpu_name: String,
    cpu_cores: usize,
    mem_total_gb: f32,
    gpus: Vec<ext::Gpu>,
    recommended_gpu: String,
}

static HW_SYS: OnceLock<Mutex<System>> = OnceLock::new();
static HW_STATIC: OnceLock<HwStatic> = OnceLock::new();
static HW_DISKS: OnceLock<Mutex<(u64, Vec<Disk>)>> = OnceLock::new();
static HW_TEMPS: OnceLock<Mutex<(u64, Option<f32>, Option<f32>, Option<f32>)>> = OnceLock::new();

/// 只初始化一次 System：new_all 会枚举 CPU、内存、进程等，监控窗口每 1.6 秒
/// 重建一次纯属浪费。后续只刷新 CPU 占用和内存使用。
fn hw_system() -> &'static Mutex<System> {
    HW_SYS.get_or_init(|| Mutex::new(System::new_all()))
}

fn hw_static() -> &'static HwStatic {
    HW_STATIC.get_or_init(|| {
        let sys = hw_system().lock().unwrap_or_else(|e| e.into_inner());
        let mut cpu_name = sys
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .unwrap_or_default();
        let mut cpu_cores = sys.cpus().len();
        // sysinfo 偶尔拿不到型号/核心数，退回 Windows CIM（只查一次，之后缓存）
        if cpu_name.is_empty() || cpu_cores == 0 {
            if let Some((n, c)) = ext::ps_cpu() {
                if cpu_name.is_empty() {
                    cpu_name = n;
                }
                if cpu_cores == 0 {
                    cpu_cores = c;
                }
            }
        }
        if cpu_name.is_empty() {
            cpu_name = "未知处理器".to_string();
        }
        let mem_total_gb = round1(sys.total_memory() as f32 / 1073741824.0);
        drop(sys); // 后面要起 PowerShell 查显卡，别攥着 System 锁等它
        let gpus = ext::detect_gpus();
        let recommended_gpu = ext::recommend_gpu(&gpus);
        HwStatic {
            cpu_name,
            cpu_cores,
            mem_total_gb,
            gpus,
            recommended_gpu,
        }
    })
}

/// 磁盘容量变化慢，30 秒刷新一次足够；避免每个监控 tick 都枚举磁盘 + 查介质类型。
fn hw_disks() -> Vec<Disk> {
    let cache = HW_DISKS.get_or_init(|| Mutex::new((0, Vec::new())));
    let now = util::now_secs();
    let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
    if g.0 == 0 || now.saturating_sub(g.0) >= 30 {
        let disks: Vec<Disk> = Disks::new_with_refreshed_list()
            .list()
            .iter()
            .map(|d| Disk {
                name: if d.name().is_empty() {
                    d.mount_point().to_string_lossy().into()
                } else {
                    d.name().to_string_lossy().into()
                },
                total_gb: round1(d.total_space() as f32 / 1073741824.0),
                free_gb: round1(d.available_space() as f32 / 1073741824.0),
                media: ext::disk_media(&d.mount_point().to_string_lossy()),
            })
            .collect();
        *g = (now.max(1), disks);
    }
    g.1.clone()
}

/// 温度传感器枚举慢，5 秒刷一次；监控窗口要的是流畅，不是毫秒级温度。

/// NVIDIA 显卡利用率/温度兜底。
/// sysinfo 在 Windows 上经常读不到独显温度，4060 这类机器会显示成空。
/// 直接问 nvidia-smi，2 秒缓存，避免监控窗每 1.6 秒起一个进程。
#[cfg(windows)]
fn nvidia_stats() -> (Option<f32>, Option<f32>) {
    use std::sync::{Mutex, OnceLock};
    static C: OnceLock<Mutex<(u64, Option<f32>, Option<f32>)>> = OnceLock::new();
    let c = C.get_or_init(|| Mutex::new((0, None, None)));
    let now = util::now_secs();
    {
        // 只读缓存时持锁；真正起进程之前先放开，否则 nvidia-smi 卡住的 200ms
        // 会连累所有等这个锁的监控线程，界面就一顿一顿的。
        let g = c.lock().unwrap_or_else(|e| e.into_inner());
        if g.0 != 0 && now.saturating_sub(g.0) < 8 {
            return (g.1, g.2);
        }
    }
    let mut load = None;
    let mut temp = None;
    if let Ok(o) = crate::proc::cmd("nvidia-smi")
        .args([
            "--query-gpu=utilization.gpu,temperature.gpu",
            "--format=csv,noheader,nounits",
        ])
        .output()
    {
        if o.status.success() {
            let text = String::from_utf8_lossy(&o.stdout);
            if let Some(line) = text.lines().next() {
                let mut it = line.split(',').map(|x| x.trim());
                load = it.next().and_then(|x| x.parse::<f32>().ok());
                temp = it.next().and_then(|x| x.parse::<f32>().ok());
            }
        }
    }
    {
        let mut g = c.lock().unwrap_or_else(|e| e.into_inner());
        *g = (now.max(1), load, temp);
    }
    (load, temp)
}

/// 通用 GPU 占用：不认厂商，直接读 Windows 的性能计数器（GPU Engine 3D 引擎求和）。
///
/// 之前只有 `nvidia-smi` 一条路，AMD 的 R9 / RX 系列永远是空白 —— 用户说的
/// 「R9 专门适配」就是这个缺口。性能计数器从 Win10 1709 起对所有 WDDM 显卡都开，
/// N 卡、A 卡、核显都能读到，代价是要起一次 PowerShell，所以按 8 秒缓存。
#[cfg(windows)]
fn gpu_util_generic() -> Option<f32> {
    use std::sync::Mutex;
    static CACHE: Mutex<(u64, Option<f32>)> = Mutex::new((0, None));
    let now = crate::util::now_secs();
    if let Ok(g) = CACHE.lock() {
        if now.saturating_sub(g.0) < 8 {
            return g.1;
        }
    }
    let out = crate::proc::cmd("powershell")
        .args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "$s=(Get-Counter '\\GPU Engine(*engtype_3D)\\Utilization Percentage' -ErrorAction SilentlyContinue).CounterSamples | Measure-Object -Property CookedValue -Sum; if($s){[math]::Round($s.Sum,1)}else{''}",
        ])
        .output()
        .ok();
    let val = out.and_then(|o| {
        let t = String::from_utf8_lossy(&o.stdout).trim().to_string();
        let v = t.parse::<f32>().ok()?;
        if v.is_finite() && (0.0..=1000.0).contains(&v) {
            Some(v.min(100.0))
        } else {
            None
        }
    });
    if let Ok(mut g) = CACHE.lock() {
        *g = (now.max(1), val);
    }
    val
}

fn hw_temps() -> (Option<f32>, Option<f32>, Option<f32>) {
    let cache = HW_TEMPS.get_or_init(|| Mutex::new((0, None, None, None)));
    let now = util::now_secs();
    {
        // 命中缓存就走，不持锁做重活：Components 枚举 + PowerShell 兜底加起来
        // 可能上百毫秒，锁内做会让并发的监控窗一起排队，表现就是界面卡顿。
        let g = cache.lock().unwrap_or_else(|e| e.into_inner());
        if g.0 != 0 && now.saturating_sub(g.0) < 5 {
            return (g.1, g.2, g.3);
        }
    }
    {
        let comps = Components::new_with_refreshed_list();
        let (mut cpu, mut gpu, mut disk) = (None, None, None);
        for c in comps.list() {
            let l = c.label().to_lowercase();
            let t = round1(c.temperature());
            if cpu.is_none() && (l.contains("cpu") || l.contains("core")) {
                cpu = Some(t);
            } else if gpu.is_none()
                && (l.contains("gpu") || l.contains("nvidia") || l.contains("radeon"))
            {
                gpu = Some(t);
            } else if disk.is_none()
                && (l.contains("nvme") || l.contains("ssd") || l.contains("hdd"))
            {
                disk = Some(t);
            }
        }
        #[cfg(windows)]
        if gpu.is_none() {
            let (_, t) = nvidia_stats();
            gpu = t;
        }
        #[cfg(windows)]
        let cpu = match cpu {
            Some(v) => Some(v),
            None => wmi_cpu_temp(),
        };
        let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
        *g = (now.max(1), cpu, gpu, disk);
        (g.1, g.2, g.3)
    }
}

/// Windows 上 sysinfo 经常读不到 CPU 温度（需要管理员/驱动支持）。
/// 兜底走 WMI 的 ACPI 热区，10 秒缓存一次，避免监控窗每 1.6 秒起一个 PowerShell。
#[cfg(windows)]
fn wmi_cpu_temp() -> Option<f32> {
    use std::sync::Mutex;
    static CACHE: Mutex<(u64, Option<f32>)> = Mutex::new((0, None));
    let now = crate::util::now_secs();
    if let Ok(g) = CACHE.lock() {
        if now - g.0 < 10 {
            return g.1;
        }
    }
    let out = crate::proc::cmd("powershell")
        .args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "(Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty CurrentTemperature)",
        ])
        .output()
        .ok();
    let val = out.and_then(|o| {
        let t = String::from_utf8_lossy(&o.stdout).trim().to_string();
        let k = t.parse::<f32>().ok()?;
        if k > 1000.0 { Some((k / 10.0 - 273.15).clamp(0.0, 120.0)) } else { None }
    });
    if let Ok(mut g) = CACHE.lock() {
        *g = (now, val);
    }
    val
}

/// 检测 NPU：只认名字里带 NPU / Neural / AI Accelerator / VPU 的 PnP 设备。
/// 60 秒缓存一次，避免每次打开硬件页都起 PowerShell。没有就返回 None，
/// 序列化时整个键省略，UI 不会画空行。
#[cfg(windows)]
fn npu_info() -> Option<serde_json::Value> {
    use std::sync::Mutex;
    static CACHE: Mutex<(u64, Option<serde_json::Value>)> = Mutex::new((0, None));
    let now = crate::util::now_secs();
    if let Ok(g) = CACHE.lock() {
        if now.saturating_sub(g.0) < 60 {
            return g.1.clone();
        }
    }
    let out = crate::proc::cmd("powershell")
        .args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match 'NPU|Neural|AI Accelerator|VPU' } | Select-Object -First 1 -ExpandProperty Name",
        ])
        .output()
        .ok();
    let val = out.and_then(|o| {
        let name = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if name.is_empty() {
            None
        } else {
            Some(serde_json::json!({ "name": name }))
        }
    });
    if let Ok(mut g) = CACHE.lock() {
        *g = (now, val.clone());
    }
    val
}

#[cfg(not(windows))]
fn npu_info() -> Option<serde_json::Value> {
    None
}

#[derive(Serialize)]
struct Hardware {
    cpu_name: String,
    cpu_cores: usize,
    cpu_load: f32,
    mem_total_gb: f32,
    mem_used_gb: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu_temp: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gpu_temp: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_temp: Option<f32>,
    disks: Vec<Disk>,
    gpus: Vec<ext::Gpu>,
    recommended_gpu: String,
    /// 只有真正检测到 NPU 才带这个字段；没有的机器连键都不出现。
    #[serde(skip_serializing_if = "Option::is_none")]
    npu: Option<serde_json::Value>,
}

#[no_mangle]
pub extern "C" fn get_hardware_info(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let stat = hw_static();
        let mut sys = hw_system().lock().unwrap_or_else(|e| e.into_inner());
        // 只刷动态项：CPU 占用和内存使用。CPU 型号/核心数/总内存已经缓存，
        // 不用每次 new_all() 重新枚举整套硬件。
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        let load = round1(sys.global_cpu_info().cpu_usage());
        let used_gb = round1(sys.used_memory() as f32 / 1073741824.0);
        drop(sys);

        let disks = hw_disks();
        let (mut cpu_temp, gpu_temp, disk_temp) = hw_temps();
        #[cfg(windows)]
        if cpu_temp.is_none() {
            cpu_temp = wmi_cpu_temp();
        }

        ok(
            buf,
            len,
            "硬件信息读取完成",
            Hardware {
                cpu_name: stat.cpu_name.clone(),
                cpu_cores: stat.cpu_cores,
                cpu_load: load,
                mem_total_gb: stat.mem_total_gb,
                mem_used_gb: used_gb,
                cpu_temp,
                gpu_temp,
                disk_temp,
                disks,
                gpus: stat.gpus.clone(),
                recommended_gpu: stat.recommended_gpu.clone(),
                npu: npu_info(),
            },
        )
    })
}

/// 监控窗口专用轻量接口：不枚举磁盘、不查介质类型，静态信息进程内缓存。
/// 悬浮窗/桌面监控每 1.6 秒调一次，之前每次都在 UI 线程跑 new_all + PowerShell。
#[no_mangle]
pub extern "C" fn get_hardware_metrics(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let stat = hw_static();
        let mut sys = hw_system().lock().unwrap_or_else(|e| e.into_inner());
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        let load = round1(sys.global_cpu_info().cpu_usage());
        let used_gb = round1(sys.used_memory() as f32 / 1073741824.0);
        drop(sys);

        let (mut cpu_temp, gpu_temp, _) = hw_temps();
        #[cfg(windows)]
        if cpu_temp.is_none() {
            cpu_temp = wmi_cpu_temp();
        }
        #[cfg(windows)]
        let (mut gpu_load, nv_temp) = nvidia_stats();
        #[cfg(windows)]
        if gpu_load.is_none() {
            // N 卡读不到（或者根本不是 N 卡）时走通用计数器，AMD R9 / 核显也能出数。
            gpu_load = gpu_util_generic();
        }
        #[cfg(not(windows))]
        let (gpu_load, nv_temp): (Option<f32>, Option<f32>) = (None, None);
        ok(
            buf,
            len,
            "硬件指标读取完成",
            serde_json::json!({
                "cpu_name": stat.cpu_name,
                "cpu_cores": stat.cpu_cores,
                "cpu_load": load,
                "mem_total_gb": stat.mem_total_gb,
                "mem_used_gb": used_gb,
                "memory_total_gb": stat.mem_total_gb,
                "memory_used_gb": used_gb,
                "cpu_temp": cpu_temp,
                "gpu_temp": gpu_temp.or(nv_temp),
                "gpu_load": gpu_load,
                "npu": npu_info(),
                "gpus": stat.gpus,
                "recommended_gpu": stat.recommended_gpu,
            }),
        )
    })
}

// ============ 清理 ============

#[derive(Serialize)]
struct CleanItem {
    id: String,
    category: String,
    path: String,
    size_bytes: u64,
    default_checked: bool,
    source: String,
}

pub(crate) fn rules() -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    if cfg!(windows) {
        vec![
            ("win_temp", "%TEMP%", "Windows", "系统临时文件"),
            (
                "local_temp",
                "%LOCALAPPDATA%\\Temp",
                "Windows",
                "系统临时文件",
            ),
            (
                "prefetch",
                "C:\\Windows\\Prefetch",
                "Windows",
                "系统预读缓存",
            ),
            (
                "wer",
                "C:\\ProgramData\\Microsoft\\Windows\\WER",
                "Windows",
                "错误报告",
            ),
            (
                "thumb",
                "%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer",
                "Windows",
                "缩略图缓存",
            ),
            (
                "chrome",
                "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Cache",
                "BleachBit",
                "Chrome 缓存",
            ),
            (
                "edge",
                "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Cache",
                "BleachBit",
                "Edge 缓存",
            ),
            (
                "firefox",
                "%LOCALAPPDATA%\\Mozilla\\Firefox\\Profiles",
                "BleachBit",
                "Firefox 缓存",
            ),
        ]
    } else {
        vec![
            ("win_temp", "/tmp", "Windows", "系统临时文件"),
            ("user_cache", "~/.cache", "BleachBit", "用户缓存"),
        ]
    }
}

/// 逐文件统计体积，顺便把当前文件写进进度（前端拿它滚动显示）
pub(crate) fn walk_stat(dir: &Path, files: &mut u64, bytes: &mut u64, depth: usize) {
    if depth > 14 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        // 必须用 symlink_metadata：Windows 上 e.metadata() 会跟随 junction，
        // Temp 目录里只要有一个指向 C:\ 的联接点，这次统计就变成全盘遍历，
        // 界面上 15 分钟也只显示「已扫 0 个文件」。
        let Ok(md) = fs::symlink_metadata(e.path()) else {
            continue;
        };
        if md.file_type().is_symlink() {
            continue;
        }
        if md.is_dir() {
            walk_stat(&e.path(), files, bytes, depth + 1);
        } else {
            *files += 1;
            *bytes += md.len();
            if *files % 40 == 0 {
                if let Ok(mut g) = CLEAN_CUR.lock() {
                    *g = e.path().to_string_lossy().to_string();
                }
                CLEAN_FILES.store(*files, Ordering::Relaxed);
                CLEAN_BYTES.store(*bytes, Ordering::Relaxed);
            }
        }
    }
}

/// 清理范围扫描：quick 内置垃圾目录 / full 全部固定盘的系统级垃圾 / custom 指定目录
#[no_mangle]
pub extern "C" fn cleanup_scan_mode(
    mode: *const c_char,
    path: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(mode) = cstr(mode) else {
            return fail(buf, len, -1, "模式为空");
        };
        let extra = cstr(path).unwrap_or_default();

        CLEAN_RUNNING.store(true, Ordering::Relaxed);
        CLEAN_FILES.store(0, Ordering::Relaxed);
        CLEAN_BYTES.store(0, Ordering::Relaxed);
        if let Ok(mut g) = CLEAN_ITEMS.lock() {
            g.clear();
        }

        let mut items = Vec::new();
        let mut total = 0u64;

        // 1) 内置垃圾目录：多个目录并行统计（rayon 保证结果顺序不变）。
        // 以前 8 个目录一个接一个走，Temp 里几十万个小文件就卡在那儿；
        // 现在每个目录一个任务，按核心数同时跑。
        let scanned: Vec<(String, String, String, u64, String)> = rules()
            .into_par_iter()
            .filter_map(|(id, raw, source, category)| {
                let p = expand(raw)?;
                if !p.exists() {
                    return None;
                }
                if let Ok(mut g) = CLEAN_CUR.lock() {
                    *g = format!("定位 {}", category);
                }
                let (mut _f, mut b) = (0u64, 0u64);
                walk_stat(&p, &mut _f, &mut b, 0);
                if b == 0 {
                    return None;
                }
                Some((
                    id.to_string(),
                    category.to_string(),
                    p.to_string_lossy().to_string(),
                    b,
                    source.to_string(),
                ))
            })
            .collect();

        for (id, category, path, b, source) in scanned {
            total += b;
            if let Ok(mut g) = CLEAN_ITEMS.lock() {
                if g.len() < 40 {
                    g.push(serde_json::json!({
                        "id": &id, "category": &category, "path": &path, "size": b
                    }));
                }
            }
            items.push(CleanItem {
                id,
                category,
                path,
                size_bytes: b,
                default_checked: true,
                source,
            });
        }

        // 2) 全盘：各固定盘上的系统级垃圾
        if mode == "full" {
            for root in ext::drives("fixed") {
                for sub in [
                    "$Recycle.Bin",
                    "Windows\\Temp",
                    "Temp",
                    "Windows\\SoftwareDistribution\\Download",
                    "Windows\\Logs",
                    "Windows\\Prefetch",
                    "ProgramData\\Package Cache",
                ] {
                    let p = root.join(sub);
                    if !p.exists() {
                        continue;
                    }
                    let (mut f, mut b) = (0u64, 0u64);
                    walk_stat(&p, &mut f, &mut b, 0);
                    if b == 0 {
                        continue;
                    }
                    total += b;
                    items.push(CleanItem {
                        id: format!("full:{}", sub),
                        category: "系统级垃圾".into(),
                        path: p.to_string_lossy().into(),
                        size_bytes: b,
                        default_checked: !sub.contains("$Recycle.Bin"),
                        source: "全盘扫描".into(),
                    });
                }
            }
        }

        // 3) 指定目录
        if mode == "custom" {
            let p = PathBuf::from(&extra);
            if !p.exists() {
                CLEAN_RUNNING.store(false, Ordering::Relaxed);
                return fail(buf, len, -3, "路径不存在");
            }
            let (mut f, mut b) = (0u64, 0u64);
            walk_stat(&p, &mut f, &mut b, 0);
            if b > 0 {
                total += b;
                items.push(CleanItem {
                    id: "custom".into(),
                    category: "指定位置".into(),
                    path: p.to_string_lossy().into(),
                    size_bytes: b,
                    default_checked: true,
                    source: "指定位置".into(),
                });
            }
        }

        CLEAN_RUNNING.store(false, Ordering::Relaxed);
        ok(
            buf,
            len,
            "扫描完成",
            serde_json::json!({
                "total_bytes": total,
                "files": CLEAN_FILES.load(Ordering::Relaxed),
                "items": items,
                "scope": if mode == "full" { "全盘清理" } else if mode == "custom" { "指定位置清理" } else { "快速清理" },
            }),
        )
    })
}

static CLEAN_ITEMS: Mutex<Vec<serde_json::Value>> = Mutex::new(Vec::new());

#[no_mangle]
pub extern "C" fn cleanup_progress(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let cur = CLEAN_CUR.lock().map(|s| s.clone()).unwrap_or_default();
        ok(
            buf,
            len,
            "清理进度",
            serde_json::json!({
                "running": CLEAN_RUNNING.load(Ordering::Relaxed),
                "files": CLEAN_FILES.load(Ordering::Relaxed),
                "bytes": CLEAN_BYTES.load(Ordering::Relaxed),
                "current": cur,
                "items": CLEAN_ITEMS.lock().map(|s| s.clone()).unwrap_or_default(),
            }),
        )
    })
}

#[no_mangle]
pub extern "C" fn scan_cleanup(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let mut items = Vec::new();
        let mut total = 0u64;
        for (id, raw, source, category) in rules() {
            let Some(p) = expand(raw) else { continue };
            let size = dir_size(&p, 8);
            if size == 0 {
                continue;
            }
            total += size;
            items.push(CleanItem {
                id: id.into(),
                category: category.into(),
                path: p.to_string_lossy().into(),
                size_bytes: size,
                default_checked: true,
                source: source.into(),
            });
        }
        ok(
            buf,
            len,
            "扫描完成",
            serde_json::json!({"total_bytes": total, "items": items}),
        )
    })
}

#[derive(serde::Deserialize)]
struct CleanReq {
    paths: Vec<String>,
    #[serde(default)]
    dry_run: bool,
}

pub(crate) fn wipe(
    path: &Path,
    dry: bool,
    deleted: &mut u64,
    freed: &mut u64,
    failed: &mut Vec<String>,
) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        failed.push(format!("{}: 不存在", path.display()));
        return;
    };
    if meta.file_type().is_symlink() || crate::util::is_reparse(&meta) {
        return;
    }
    if meta.is_file() {
        if dry || fs::remove_file(path).is_ok() {
            *deleted += 1;
            *freed += meta.len();
        } else {
            failed.push(format!("{}: 删除失败", path.display()));
        }
        return;
    }
    if let Ok(rd) = fs::read_dir(path) {
        for e in rd.flatten() {
            wipe(&e.path(), dry, deleted, freed, failed);
        }
    }
}

pub(crate) fn is_protected(p: &str) -> bool {
    crate::util::is_protected(Path::new(p))
}

#[no_mangle]
pub extern "C" fn execute_cleanup(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(raw) = cstr(req) else {
            return fail(buf, len, -1, "请求为空");
        };
        let Ok(r) = serde_json::from_str::<CleanReq>(&raw) else {
            return fail(buf, len, -1, "请求解析失败");
        };
        if !r.dry_run {
            if let Err(e) = crate::security::require_admin("执行清理删除") {
                return fail(buf, len, -5, &e);
            }
        }

        let (mut deleted, mut freed, mut failed) = (0u64, 0u64, Vec::new());
        for p in &r.paths {
            if is_protected(p) {
                failed.push(format!("{}: 系统关键目录，已拒绝", p));
                continue;
            }
            wipe(
                Path::new(p),
                r.dry_run,
                &mut deleted,
                &mut freed,
                &mut failed,
            );
        }
        ok(
            buf,
            len,
            if r.dry_run {
                "预演完成（未删除）"
            } else {
                "清理完成"
            },
            serde_json::json!({
                "deleted_files": deleted,
                "freed_bytes": freed,
                "failed": failed,
                "dry_run": r.dry_run
            }),
        )
    })
}

// ============ 查杀 ============

fn find(paths: &[&str]) -> Option<String> {
    paths
        .iter()
        .find(|p| Path::new(p).exists())
        .map(|s| s.to_string())
}

/// 单引擎执行：返回（是否感染，威胁列表，原始输出）
pub(crate) fn run_engine(engine: &str, target: &str) -> Result<(bool, Vec<String>), String> {
    let output = match engine {
        "defender" => {
            let Some(exe) = find(&[
                "C:\\Program Files\\Windows Defender\\MpCmdRun.exe",
                "C:\\Program Files (x86)\\Windows Defender\\MpCmdRun.exe",
            ]) else {
                return Err("未找到 Windows Defender".into());
            };
            crate::proc::cmd(exe)
                .args(["-Scan", "-ScanType", "3", "-File", target])
                .output()
        }
        // YARA-X：纯 Rust、进程内扫描。规则在第一次调用时编译好并缓存，
        // 之后每个文件只是内存匹配，不再 CreateProcess。
        "yara" => return Ok(crate::engines::yara_scan(target)),
        "signature" => return Ok(crate::engines::signature_scan(target)),
        "heuristic" => return Ok(crate::engines::heuristic_scan(target)),
        _ => return Err("未知引擎".into()),
    };

    let out = output.map_err(|e| format!("引擎调用失败: {e}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let threats: Vec<String> = text
        .lines()
        .filter(|l| l.contains("FOUND") || l.contains("Detected"))
        .map(|l| l.trim().to_string())
        .collect();
    let infected = if engine == "defender" {
        text.contains("Threat") || text.contains("威胁")
    } else {
        !threats.is_empty()
    };
    Ok((infected, threats))
}

#[no_mangle]
pub extern "C" fn scan_file(
    engine: *const c_char,
    target: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        let (Some(engine), Some(target)) = (cstr(engine), cstr(target)) else {
            return fail(buf, len, -1, "参数为空");
        };
        if ext::is_whitelisted(&target) {
            return ok(
                buf,
                len,
                "已跳过（白名单）",
                serde_json::json!({
                    "engine": engine, "target": target, "infected": false, "skipped": true
                }),
            );
        }
        if !Path::new(&target).exists() {
            return fail(buf, len, -3, "目标路径不存在");
        }

        match run_engine(&engine, &target) {
            Ok((infected, threats)) => ok(
                buf,
                len,
                "扫描完成",
                serde_json::json!({
                    "engine": engine, "target": target, "infected": infected, "threats": threats
                }),
            ),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

#[no_mangle]
pub extern "C" fn launch_external(name: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(name) = cstr(name) else {
            return fail(buf, len, -1, "参数为空");
        };
        let candidates: &[&str] = match name.as_str() {
            "huorong" => &[
                "C:\\Program Files\\Huorong\\Sysdiag\\bin\\hrscan.exe",
                "C:\\Program Files (x86)\\Huorong\\Sysdiag\\bin\\hrscan.exe",
            ],
            "pyas" => &[
                "C:\\Program Files\\PYAS\\PYAS.exe",
                "C:\\Program Files (x86)\\PYAS\\PYAS.exe",
            ],
            _ => return fail(buf, len, -1, "未知工具"),
        };
        let Some(exe) = find(candidates) else {
            return fail(buf, len, -3, "本机未安装该工具");
        };
        match crate::proc::cmd(&exe).spawn() {
            Ok(_) => ok(buf, len, "已启动", serde_json::json!({"exe": exe})),
            Err(e) => fail(buf, len, -3, &format!("启动失败: {e}")),
        }
    })
}

// ============ 后台任务辅助（security.rs 调用） ============

/// 后台日志：追加写入 cfg_dir()/bg.log，界面可以读出来给人看
pub(crate) fn bg_log(line: &str) {
    use std::io::Write as _;
    let dir = ext::cfg_dir();
    let _ = fs::create_dir_all(&dir);
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("bg.log"))
    {
        let _ = writeln!(f, "{line}");
    }
}

/// 后台静默清理：按内置规则扫一遍并真删，返回（释放字节，删除文件数）
pub(crate) fn clean_all_quiet() -> (u64, u64) {
    let (mut deleted, mut freed, mut failed) = (0u64, 0u64, Vec::new());
    for (_, raw, _, _) in rules() {
        let Some(p) = expand(raw) else { continue };
        let s = p.to_string_lossy().to_string();
        if is_protected(&s) {
            continue;
        }
        wipe(&p, false, &mut deleted, &mut freed, &mut failed);
    }
    (freed, deleted)
}

/// 后台静默查杀：扫几个高风险目录，命中直接进隔离库（不删，可恢复）
pub(crate) fn scan_common_dirs_quiet(auto_quarantine: bool) -> u64 {
    let mut found = 0u64;
    let mut dirs: Vec<PathBuf> = Vec::new();
    for raw in [
        "%TEMP%",
        "%USERPROFILE%\\Downloads",
        "%USERPROFILE%\\Desktop",
        "~/.cache",
        "~/Downloads",
    ] {
        if let Some(p) = expand(raw) {
            dirs.push(p);
        }
    }

    for d in dirs {
        let mut files = Vec::new();
        ext::walk(&d, &mut files, 3);
        files.truncate(300);
        for f in files {
            let s = f.to_string_lossy().to_string();
            if ext::is_whitelisted(&s) {
                continue;
            }
            if let Ok((infected, _)) = run_engine("defender", &s) {
                if infected {
                    found += 1;
                    // 严格模式开启时，后台不能替用户把文件关进隔离库；
                    // 只记录命中，等用户回到界面亲自处理。
                    if auto_quarantine {
                        let _ = quarantine::add_internal(&s, "defender", "后台扫描命中");
                    }
                }
            }
        }
    }
    found
}

// ================= 规则库（疫苗库）维护接口 =================

/// 规则库状态：哈希条数、文件名条数、内置 YARA 是否存在
#[no_mangle]
pub extern "C" fn rules_status(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let st = crate::engines::rules_status();
        ok(buf, len, "规则库状态", st)
    })
}

/// 系统输出声音的峰值电平（0.0 ~ 1.0）。
///
/// 火绒那种「跟着声音跳」的光效，本质上就是拿 IAudioMeterInformation
/// 的峰值。不录声音、不做回环采集，只读电平表，隐私上干净得多。
#[cfg(windows)]
fn audio_peak_level() -> Option<f32> {
    use windows::Win32::Media::Audio::{
        eConsole, eRender, IMMDeviceEnumerator, MMDeviceEnumerator,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
    };
    unsafe {
        // 已经初始化过会返回 S_FALSE，这里忽略返回值即可
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        let en: Result<IMMDeviceEnumerator, _> =
            CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL);
        let out = (|| {
            let en = en.ok()?;
            let dev = en.GetDefaultAudioEndpoint(eRender, eConsole).ok()?;
            // Activate 出来的是 IAudioMeterInformation，方法表只用到 GetPeakValue
            let meter: windows::Win32::Media::Audio::Endpoints::IAudioMeterInformation =
                dev.Activate(CLSCTX_ALL, None).ok()?;
            meter.GetPeakValue().ok()
        })();
        CoUninitialize();
        out.filter(|v| v.is_finite()).map(|v| v.clamp(0.0, 1.0))
    }
}

/// 光效电平：给 Flutter 的律动光效用，60ms 缓存，避免每帧都过 COM。
#[no_mangle]
pub extern "C" fn audio_peak(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            use std::sync::Mutex;
            static CACHE: Mutex<(u64, Option<f32>)> = Mutex::new((0, None));
            let now = crate::util::now_millis();
            let mut peak = None;
            if let Ok(g) = CACHE.lock() {
                if now.saturating_sub(g.0) < 60 {
                    peak = g.1;
                }
            }
            if peak.is_none() {
                peak = audio_peak_level();
                if let Ok(mut g) = CACHE.lock() {
                    *g = (now.max(1), peak);
                }
            }
            let p = peak.unwrap_or(0.0);
            ok(
                buf,
                len,
                "音量电平",
                serde_json::json!({ "peak": p, "level": (p * 100.0).round() }),
            )
        }
        #[cfg(not(windows))]
        {
            let _ = (buf, len);
            ok(buf, len, "非 Windows 平台不支持", serde_json::json!({ "peak": 0.0, "level": 0.0 }))
        }
    })
}

/// CPU 跑分：单核 / 多核各跑一遍固定整数负载，用「每秒完成轮数」当分数。
///
/// 图吧工具箱那种跑分（CPU-Z / Cinebench）本质就是这个：同样的算法，
/// 时间越短分越高。这里用 xorshift64 的混合运算，纯整数、不吃浮点、
/// 不会被编译器的自动向量化拉偏，同一颗 U 反复跑分数稳定。
fn bench_chunk(rounds: u64, seed: u64) -> u64 {
    let mut x = seed | 1;
    let mut acc = 0u64;
    for _ in 0..rounds {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        acc = acc.wrapping_add(x);
    }
    acc
}

#[no_mangle]
pub extern "C" fn cpu_bench(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        use std::time::Instant;
        // 单核：跑 3000 万轮（老机器约 300~600ms，足够稳定又不至于让人等）
        let rounds: u64 = 30_000_000;
        let t0 = Instant::now();
        let acc = bench_chunk(rounds, 88172645463325252);
        let single_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .max(1);
        let t1 = Instant::now();
        let total: u64 = (0..threads)
            .map(|i| {
                let s = std::thread::spawn(move || {
                    bench_chunk(rounds, 0x9E3779B97F4A7C15u64.wrapping_mul(i as u64 + 1))
                });
                s
            })
            .map(|h| h.join().unwrap_or(0))
            .fold(0u64, |a, b| a.wrapping_add(b));
        let multi_ms = t1.elapsed().as_secs_f64() * 1000.0;
        let _ = (acc, total);

        let single_score = (rounds as f64 / single_ms * 1000.0 / 1_000_000.0);
        let multi_score = rounds as f64 * threads as f64 / multi_ms * 1000.0 / 1_000_000.0;
        let ratio = if single_ms > 0.0 { multi_ms / single_ms } else { 1.0 };

        ok(
            buf,
            len,
            "CPU 跑分完成",
            serde_json::json!({
                "threads": threads,
                "rounds": rounds,
                "single_ms": (single_ms * 10.0).round() / 10.0,
                "multi_ms": (multi_ms * 10.0).round() / 10.0,
                "single_score": (single_score * 100.0).round() / 100.0,
                "multi_score": (multi_score * 100.0).round() / 100.0,
                // 多核加速比：越接近线程数说明并行效率越高，掉到 1 附近说明在抢同一个核
                "scaling": (ratio * 100.0).round() / 100.0,
            }),
        )
    })
}

/// PCIe 链路：每块显卡/硬盘当前实际跑的宽度和速率。
/// 图吧里那种「x16 4.0 但实际跑 x4 3.0」的坑，就是靠这个查出来的。
#[no_mangle]
pub extern "C" fn pcie_info(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let script = r#"
$out = @()
foreach ($d in Get-PnpDevice -PresentOnly | Where-Object { $_.Class -in @('Display','SCSIAdapter','DiskDrive','Net') }) {
  $w = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_PciDevice_CurrentLinkWidth' -ErrorAction SilentlyContinue).Data
  $s = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_PciDevice_CurrentLinkSpeed' -ErrorAction SilentlyContinue).Data
  if ($w -or $s) {
    $out += [pscustomobject]@{ Device = $d.FriendlyName; Width = "x$w"; Speed = "$s GT/s" }
  }
}
$out | ConvertTo-Json -Compress
"#;
            match crate::proc::ps_json(script) {
                Ok(v) => {
                    let list = match v {
                        serde_json::Value::Array(a) => a,
                        other => vec![other],
                    };
                    ok(buf, len, "PCIe 链路读取完成", serde_json::json!({ "devices": list }))
                }
                Err(e) => fail(buf, len, -3, &format!("PCIe 查询失败: {e}")),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (buf, len);
            fail(buf, len, -2, "PCIe 链路仅支持 Windows")
        }
    })
}

/// CPU 指令集与频率明细：CPU-Z 那一页里能看到的厂商、家族/型号/步进、
/// AVX2/AVX-512/FMA 之类的支持情况，直接读 CPUID，不靠任何第三方库。
/// 硬件检测里「为什么这机器跑不动某些模拟器/虚拟机」就看这里。
#[allow(unused_assignments)]
#[no_mangle]
pub extern "C" fn cpu_features(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let mut vendor = String::new();
        let mut brand = String::new();
        let mut family: u32 = 0;
        let mut model: u32 = 0;
        let mut stepping: u32 = 0;
        let mut flags: Vec<String> = Vec::new();
        let mut max_leaf: u32 = 0;

        #[cfg(target_arch = "x86_64")]
        {
            use std::arch::x86_64::__cpuid;
            let l0 = unsafe { __cpuid(0) };
            max_leaf = l0.eax;
            let mut vb = Vec::with_capacity(12);
            vb.extend_from_slice(&l0.ebx.to_le_bytes());
            vb.extend_from_slice(&l0.edx.to_le_bytes());
            vb.extend_from_slice(&l0.ecx.to_le_bytes());
            vendor = String::from_utf8_lossy(&vb).trim().to_string();

            let l1 = unsafe { __cpuid(1) };
            let base_family = (l1.eax >> 8) & 0xF;
            let ext_family = (l1.eax >> 20) & 0xFF;
            let base_model = (l1.eax >> 4) & 0xF;
            let ext_model = (l1.eax >> 16) & 0xF;
            family = if base_family == 0xF { base_family + ext_family } else { base_family };
            model = if base_family == 0x6 || base_family == 0xF {
                (ext_model << 4) | base_model
            } else {
                base_model
            };
            stepping = l1.eax & 0xF;

            let (ecx, edx) = (l1.ecx, l1.edx);
            let mut push = |on: bool, name: &str, v: &mut Vec<String>| {
                if on {
                    v.push(name.to_string());
                }
            };
            push(edx & (1 << 25) != 0, "SSE", &mut flags);
            push(edx & (1 << 26) != 0, "SSE2", &mut flags);
            push(ecx & (1 << 0) != 0, "SSE3", &mut flags);
            push(ecx & (1 << 9) != 0, "SSSE3", &mut flags);
            push(ecx & (1 << 19) != 0, "SSE4.1", &mut flags);
            push(ecx & (1 << 20) != 0, "SSE4.2", &mut flags);
            push(ecx & (1 << 12) != 0, "FMA3", &mut flags);
            push(ecx & (1 << 23) != 0, "POPCNT", &mut flags);
            push(ecx & (1 << 25) != 0, "AES-NI", &mut flags);
            push(ecx & (1 << 28) != 0, "AVX", &mut flags);
            push(ecx & (1 << 29) != 0, "F16C", &mut flags);
            push(ecx & (1 << 30) != 0, "RDRAND", &mut flags);
            push(ecx & (1 << 31) != 0, "超虚拟化(Hypervisor)", &mut flags);

            if max_leaf >= 7 {
                let l7 = unsafe { __cpuid(7) };
                push(l7.ebx & (1 << 3) != 0, "BMI1", &mut flags);
                push(l7.ebx & (1 << 5) != 0, "AVX2", &mut flags);
                push(l7.ebx & (1 << 8) != 0, "BMI2", &mut flags);
                push(l7.ebx & (1 << 16) != 0, "AVX-512F", &mut flags);
                push(l7.ebx & (1 << 30) != 0, "AVX-512BW", &mut flags);
                push(l7.ebx & (1 << 31) != 0, "AVX-512VL", &mut flags);
                push(l7.ecx & (1 << 5) != 0, "AVX-512VBMI", &mut flags);
            }

            let ext0 = unsafe { __cpuid(0x8000_0000) };
            if ext0.eax >= 0x8000_0004 {
                let mut bb = Vec::with_capacity(48);
                for leaf in 0x8000_0002u32..=0x8000_0004u32 {
                    let l = unsafe { __cpuid(leaf) };
                    bb.extend_from_slice(&l.eax.to_le_bytes());
                    bb.extend_from_slice(&l.ebx.to_le_bytes());
                    bb.extend_from_slice(&l.ecx.to_le_bytes());
                    bb.extend_from_slice(&l.edx.to_le_bytes());
                }
                brand = String::from_utf8_lossy(&bb).trim().to_string();
            }
        }

        if brand.is_empty() {
            brand = hw_static().cpu_name.clone();
        }

        // 主频：sysinfo 给的是各核当前频率，取最大值当“当前主频”
        let mhz = {
            let sys = hw_system().lock().unwrap_or_else(|e| e.into_inner());
            sys.cpus().iter().map(|c| c.frequency()).max().unwrap_or(0)
        };

        let mut sorted = std::collections::BTreeSet::new();
        for f in flags.iter() {
            sorted.insert(f.clone());
        }

        ok(
            buf,
            len,
            "CPU 指令集读取完成",
            serde_json::json!({
                "vendor": vendor,
                "brand": brand,
                "family": family,
                "model": model,
                "stepping": stepping,
                "max_leaf": format!("0x{:X}", max_leaf),
                "mhz_now": mhz,
                "flags": sorted.into_iter().collect::<Vec<String>>(),
            }),
        )
    })
}

/// SMART 原始值：通电次数、通电小时、写入量、温度、磨损。
#[no_mangle]
pub extern "C" fn smart_raw(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let script = r#"
$out = @()
foreach ($d in Get-PhysicalDisk) {
  $r = $d | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
  $out += [pscustomobject]@{
    Name        = $d.FriendlyName
    Media       = "$($d.MediaType)"
    Health      = "$($d.HealthStatus)"
    SizeGB      = [math]::Round($d.Size/1GB,1)
    Temperature = $r.Temperature
    PowerOnHours= $r.PowerOnHours
    StartStops  = $r.StartStopCycles
    ReadErrors  = $r.ReadErrorsTotal
    WriteErrors = $r.WriteErrorsTotal
    Wear        = $r.Wear
  }
}
$out | ConvertTo-Json -Compress
"#;
            match crate::proc::ps_json(script) {
                Ok(v) => {
                    let list = match v {
                        serde_json::Value::Array(a) => a,
                        other => vec![other],
                    };
                    ok(buf, len, "SMART 读取完成", serde_json::json!({ "disks": list }))
                }
                Err(e) => fail(buf, len, -3, &format!("SMART 查询失败: {e}")),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (buf, len);
            fail(buf, len, -2, "SMART 仅支持 Windows")
        }
    })
}

/// 显存位宽 / 带宽 / 显存时钟：这部分 nvidia-smi 查不到，只能走 NVML。
/// 运行时 LoadLibrary("nvml.dll") + GetProcAddress，没装 N 卡驱动就直接报错，
/// 静态导入为 0，不会影响 A 卡/核显机器启动。
#[no_mangle]
pub extern "C" fn gpu_mem_detail(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            use std::ffi::c_void;
            type NvmlInit = unsafe extern "system" fn() -> i32;
            type NvmlCount = unsafe extern "system" fn(*mut u32) -> i32;
            type NvmlHandle = unsafe extern "system" fn(u32, *mut *mut c_void) -> i32;
            type NvmlBusWidth = unsafe extern "system" fn(*mut c_void, *mut u32) -> i32;
            type NvmlClock = unsafe extern "system" fn(*mut c_void, i32, *mut u32) -> i32;
            type NvmlMemInfo = unsafe extern "system" fn(*mut c_void, *mut [u64; 4]) -> i32;

            use windows::core::PCWSTR;
            use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

            // 先试驱动目录，再试 System32（新版驱动会把 nvml.dll 放 System32）
            let candidates = [
                r"C:\Program Files\NVIDIA Corporation\NVSMI\nvml.dll",
                r"C:\Windows\System32\nvml.dll",
            ];
            let mut hmod = None;
            for p in candidates.iter() {
                let wide: Vec<u16> = p.encode_utf16().chain(std::iter::once(0)).collect();
                let h = unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) };
                if let Ok(h) = h {
                    hmod = Some(h);
                    break;
                }
            }
            let hmod = match hmod {
                Some(h) => h,
                None => return fail(buf, len, -3, "未找到 nvml.dll（未安装 NVIDIA 驱动）"),
            };

            unsafe fn sym(h: windows::Win32::Foundation::HMODULE, name: &str) -> Option<*const c_void> {
                let c = std::ffi::CString::new(name).ok()?;
                GetProcAddress(h, windows::core::PCSTR(c.as_ptr() as *const u8))
                    .map(|f| f as *const c_void)
            }

            unsafe {
                let init: NvmlInit = match sym(hmod, "nvmlInit_v2") {
                    Some(p) => std::mem::transmute(p),
                    None => return fail(buf, len, -3, "nvmlInit_v2 未导出"),
                };
                if init() != 0 {
                    return fail(buf, len, -3, "NVML 初始化失败");
                }
                let mut load = |name: &str| sym(hmod, name).map(|p| p as *const c_void);
                let count_sym = load("nvmlDeviceGetCount_v2");
                let handle_sym = load("nvmlDeviceGetHandleByIndex_v2");
                let bw_sym = load("nvmlDeviceGetMemoryBusWidth");
                let clk_sym = load("nvmlDeviceGetClockInfo");
                let mem_sym = load("nvmlDeviceGetMemoryInfo");
                let (count_sym, handle_sym, bw_sym) = match (count_sym, handle_sym, bw_sym) {
                    (Some(a), Some(b), Some(c)) => (a, b, c),
                    _ => return fail(buf, len, -3, "NVML 缺少必要符号（驱动过旧）"),
                };
                let count_fn: NvmlCount = std::mem::transmute::<*const c_void, NvmlCount>(count_sym);
                let handle_fn: NvmlHandle = std::mem::transmute::<*const c_void, NvmlHandle>(handle_sym);
                let bw_fn: NvmlBusWidth = std::mem::transmute::<*const c_void, NvmlBusWidth>(bw_sym);
                let clk_fn: Option<NvmlClock> =
                    clk_sym.map(|p| std::mem::transmute::<*const c_void, NvmlClock>(p));
                let mem_fn: Option<NvmlMemInfo> =
                    mem_sym.map(|p| std::mem::transmute::<*const c_void, NvmlMemInfo>(p));

                let mut count: u32 = 0;
                if count_fn(&mut count) != 0 || count == 0 {
                    return fail(buf, len, -3, "NVML 未枚举到 GPU");
                }

                let mut list = Vec::new();
                for i in 0..count.min(4) {
                    let mut dev: *mut c_void = std::ptr::null_mut();
                    if handle_fn(i, &mut dev) != 0 {
                        continue;
                    }
                    let mut bus: u32 = 0;
                    let _ = bw_fn(dev, &mut bus);
                    let mut mem_clk: u32 = 0;
                    if let Some(f) = clk_fn {
                        // 2 = NVML_CLOCK_MEM
                        let _ = f(dev, 2, &mut mem_clk);
                    }
                    let mut mi: [u64; 4] = [0; 4];
                    let mut total_mb: f64 = 0.0;
                    if let Some(f) = mem_fn {
                        if f(dev, &mut mi) == 0 {
                            total_mb = (mi[0] as f64 / 1024.0 / 1024.0 * 10.0).round() / 10.0;
                        }
                    }
                    // GDDR 双沿：带宽 GB/s = 位宽(bit)/8 * 等效频率(MHz) * 2 / 1000
                    let bandwidth = if bus > 0 && mem_clk > 0 {
                        (bus as f64 / 8.0 * mem_clk as f64 * 2.0 / 1000.0 * 10.0).round() / 10.0
                    } else {
                        0.0
                    };
                    list.push(serde_json::json!({
                        "index": i,
                        "bus_width_bit": bus,
                        "mem_clock_mhz": mem_clk,
                        "bandwidth_gbs": bandwidth,
                        "vram_mb": total_mb,
                    }));
                }

                ok(
                    buf,
                    len,
                    "显存明细读取完成",
                    serde_json::json!({
                        "gpus": list,
                        "note": "位宽/带宽来自 NVML；A 卡与核显暂不支持",
                    }),
                )
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (buf, len);
            fail(buf, len, -2, "显存明细仅支持 Windows")
        }
    })
}

/// 驱动备份：pnputil /export-driver * <目录>，把第三方驱动整包导出
#[no_mangle]
pub extern "C" fn driver_backup(dst: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            if dst.is_null() {
                return fail(buf, len, -1, "缺少备份目录");
            }
            let dir = unsafe { CStr::from_ptr(dst) }.to_string_lossy().to_string();
            let _ = fs::create_dir_all(&dir);
            // 0x08000000 = CREATE_NO_WINDOW，避免弹黑框
            let out = std::process::Command::new("pnputil")
                .args(["/export-driver", "*", &dir])
                .creation_flags(0x08000000)
                .output();
            match out {
                Ok(o) => {
                    let txt = String::from_utf8_lossy(&o.stdout).to_string()
                        + &String::from_utf8_lossy(&o.stderr);
                    let exported = fs::read_dir(&dir).map(|d| d.count()).unwrap_or(0);
                    if o.status.success() {
                        ok(
                            buf,
                            len,
                            "驱动已备份",
                            serde_json::json!({ "dir": dir, "folders": exported, "log": txt.trim() }),
                        )
                    } else {
                        fail(buf, len, -3, &format!("pnputil 失败: {}", txt.trim()))
                    }
                }
                Err(e) => fail(buf, len, -3, &format!("无法执行 pnputil: {e}")),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (dst, buf, len);
            fail(buf, len, -2, "驱动备份仅支持 Windows")
        }
    })
}

/// 驱动还原：把备份目录里所有 inf 重新装回去
#[no_mangle]
pub extern "C" fn driver_restore(src: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            if src.is_null() {
                return fail(buf, len, -1, "缺少备份目录");
            }
            let dir = unsafe { CStr::from_ptr(src) }.to_string_lossy().to_string();
            if !Path::new(&dir).is_dir() {
                return fail(buf, len, -1, "备份目录不存在");
            }
            let mut okc = 0usize;
            let mut badc = 0usize;
            let mut errs: Vec<String> = Vec::new();
            if let Ok(rd) = fs::read_dir(&dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if !p.is_dir() {
                        continue;
                    }
                    let inf = match fs::read_dir(&p).ok().and_then(|d| {
                        d.flatten().map(|x| x.path()).find(|x| {
                            x.extension().map(|e| e.eq_ignore_ascii_case("inf")).unwrap_or(false)
                        })
                    }) {
                        Some(i) => i,
                        None => continue,
                    };
                    let out = std::process::Command::new("pnputil")
                        .args(["/add-driver", &inf.to_string_lossy(), "/install"])
                        .creation_flags(0x08000000)
                        .output();
                    match out {
                        Ok(o) if o.status.success() => okc += 1,
                        Ok(o) => {
                            badc += 1;
                            if errs.len() < 5 {
                                errs.push(String::from_utf8_lossy(&o.stderr).trim().to_string());
                            }
                        }
                        Err(_) => badc += 1,
                    }
                }
            }
            ok(
                buf,
                len,
                "驱动还原完成",
                serde_json::json!({ "dir": dir, "installed": okc, "failed": badc, "errors": errs }),
            )
        }
        #[cfg(not(windows))]
        {
            let _ = (src, buf, len);
            fail(buf, len, -2, "驱动还原仅支持 Windows")
        }
    })
}

/// 该路径是否出现在 HKCU/HKLM 的 Run 启动项里（AI 搜索用，只读不写）
fn run_key_contains(path: &str) -> bool {
    #[cfg(windows)]
    {
        let low = path.to_ascii_lowercase();
        for key in [
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ] {
            if let Ok(o) = crate::proc::cmd("reg").args(["query", key]).output() {
                let txt = String::from_utf8_lossy(&o.stdout).to_ascii_lowercase();
                if txt.contains(&low) {
                    return true;
                }
            }
        }
        false
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// AI 搜索（入侵排查）：输入一个文件路径，把可疑证据一次性摆出来——
/// 哈希命中、文件名规则、启发式分数、PE 结构、数字签名缺失、是否在启动项里。
/// 这些都在本地算，不联网、不上传路径。
#[no_mangle]
pub extern "C" fn ai_search(path: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(raw) = cstr(path) else {
            return fail(buf, len, -1, "请输入文件路径");
        };
        let p = raw.trim().trim_matches('"');
        if p.is_empty() {
            return fail(buf, len, -1, "请输入文件路径");
        }
        let pb = PathBuf::from(p);
        let md = match fs::metadata(&pb) {
            Ok(m) => m,
            Err(e) => return fail(buf, len, -3, &format!("路径不可读: {e}")),
        };

        let is_dir = md.is_dir();
        let size = md.len();
        let mtime_ms = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let name = pb
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let ext = pb
            .extension()
            .map(|s| s.to_string_lossy().to_lowercase())
            .unwrap_or_default();

        let mut evidence: Vec<String> = Vec::new();
        let mut score: u32 = 0;
        let mut digest = String::new();

        if !is_dir {
            if let Ok(h) = crate::engines::sha256_file(&pb) {
                digest = h;
            }
            // 1) 哈希黑名单
            if !digest.is_empty() && crate::engines::hash_hit(&digest) {
                score += 10;
                evidence.push(format!(
                    "哈希命中内置黑名单：{}…",
                    &digest[..digest.len().min(16)]
                ));
            }
            // 2) 文件名规则
            if let Some(rule) = crate::engines::name_hit(&name) {
                score += 6;
                evidence.push(format!("文件名命中规则：{rule}"));
            }
            // 3) 启发式（与查杀同一套加权评分）
            let (hit, threats, heur) = crate::engines::heuristic_scan_scored(p);
            score += heur;
            if hit {
                evidence.push(format!("启发式判定可疑（{heur} 分，阈值 6）"));
            } else if heur > 0 {
                evidence.push(format!("弱信号 {heur} 分，未达阈值"));
            }
            for t in threats.iter().take(6) {
                evidence.push(format!("特征：{t}"));
            }
            // 4) 常见伪装：双扩展名、系统目录里放的可执行文件
            let dots = name.matches('.').count();
            if dots >= 2 {
                evidence.push("文件名含多个扩展名（常见伪装手法）".to_string());
            }
            let low = p.to_ascii_lowercase();
            if (low.contains("\\temp\\") || low.contains("\\downloads\\"))
                && matches!(ext.as_str(), "exe" | "dll" | "scr" | "bat" | "ps1" | "js" | "vbs")
            {
                score += 2;
                evidence.push("可执行文件位于临时/下载目录".to_string());
            }
        }

        let exists_in_run = run_key_contains(p);
        if exists_in_run {
            score += 5;
            evidence.push("该路径出现在开机启动项中".to_string());
        }

        let (verdict, advice) = if score >= 10 {
            ("高危", "建议立即隔离并做全盘扫描；不要双击运行。")
        } else if score >= 6 {
            ("可疑", "建议上传哈希到多引擎复核，或在隔离区里先隔离再观察。")
        } else if score >= 2 {
            ("低风险", "有几条弱信号，先看特征列表，多数是加壳或安装包。")
        } else {
            ("未发现异常", "本地规则与启发式都没命中，但不能代替多引擎扫描。")
        };

        ok(
            buf,
            len,
            "AI 搜索完成",
            serde_json::json!({
                "path": p,
                "name": name,
                "ext": ext,
                "is_dir": is_dir,
                "size": size,
                "mtime_ms": mtime_ms,
                "sha256": digest,
                "score": score,
                "verdict": verdict,
                "advice": advice,
                "evidence": evidence,
                "online": false,
                "note": "全部在本地计算，路径与哈希不会上传",
            }),
        )
    })
}

// ===== 实时进程防护 =====
// 只做「新进程起来时按文件名规则 + 路径特征打分」，命中就记事件，
// 不主动杀进程（误杀成本太高）。线程 3 秒一轮，本身几乎不吃 CPU。
static RT_ON: AtomicBool = AtomicBool::new(false);
static RT_STATE: OnceLock<Mutex<RtState>> = OnceLock::new();

struct RtState {
    seen: std::collections::HashMap<u32, String>,
    events: std::collections::VecDeque<(u64, String, String, u32)>,
    checks: u64,
}

fn rt_state() -> &'static Mutex<RtState> {
    RT_STATE.get_or_init(|| {
        Mutex::new(RtState {
            seen: std::collections::HashMap::new(),
            events: std::collections::VecDeque::new(),
            checks: 0,
        })
    })
}

fn rt_loop() {
    let mut sys = System::new();
    loop {
        if !RT_ON.load(Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_secs(2));
            continue;
        }
        sys.refresh_processes();
        let now = crate::util::now_millis();
        let mut fresh: Vec<(u32, String, String)> = Vec::new();
        {
            let mut st = rt_state().lock().unwrap_or_else(|e| e.into_inner());
            st.checks += 1;
            let st_ptr = &mut *st;
            for (pid, p) in sys.processes() {
                let pid = pid.as_u32();
                if st_ptr.seen.contains_key(&pid) {
                    continue;
                }
                let exe = p
                    .exe()
                    .map(|e| e.to_string_lossy().to_string())
                    .unwrap_or_default();
                st_ptr.seen.insert(pid, exe.clone());
                if exe.is_empty() {
                    continue;
                }
                let name = p.name().to_string();
                fresh.push((pid, name, exe));
            }
            // 进程退出要清理，不然 seen 会一直涨
            let alive: std::collections::HashSet<u32> =
                sys.processes().keys().map(|p| p.as_u32()).collect();
            st_ptr.seen.retain(|k, _| alive.contains(k));
        }
        for (pid, name, exe) in fresh {
            let mut score = 0u32;
            let mut reason = String::new();
            if let Some(r) = crate::engines::name_hit(&name) {
                score += 6;
                reason = format!("文件名命中规则 {r}");
            }
            let low = exe.to_ascii_lowercase();
            if low.contains("\\temp\\") || low.contains("\\downloads\\") {
                score += 3;
                reason = if reason.is_empty() {
                    "从临时/下载目录启动".to_string()
                } else {
                    format!("{reason}；从临时/下载目录启动")
                };
            }
            if low.contains("\\appdata\\local\\temp\\") {
                score += 2;
            }
            if score > 0 {
                let mut st = rt_state().lock().unwrap_or_else(|e| e.into_inner());
                if st.events.len() >= 200 {
                    st.events.pop_front();
                }
                st.events.push_back((now, name, exe, score));
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
}

/// 打开实时进程防护（默认开启，可关）
#[no_mangle]
pub extern "C" fn realtime_start(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let first = !RT_ON.swap(true, Ordering::Relaxed);
        if first {
            std::thread::Builder::new()
                .name("qw-realtime".into())
                .spawn(rt_loop)
                .ok();
        }
        ok(
            buf,
            len,
            "实时防护已开启",
            serde_json::json!({ "enabled": true }),
        )
    })
}

#[no_mangle]
pub extern "C" fn realtime_stop(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        RT_ON.store(false, Ordering::Relaxed);
        ok(
            buf,
            len,
            "实时防护已关闭",
            serde_json::json!({ "enabled": false }),
        )
    })
}

/// 实时防护状态 + 最近事件（最多 50 条）
#[no_mangle]
pub extern "C" fn realtime_status(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let st = rt_state().lock().unwrap_or_else(|e| e.into_inner());
        let events: Vec<Value> = st
            .events
            .iter()
            .rev()
            .take(50)
            .map(|(t, n, p, s)| {
                serde_json::json!({ "time_ms": t, "name": n, "path": p, "score": s })
            })
            .collect();
        ok(
            buf,
            len,
            "实时防护状态",
            serde_json::json!({
                "enabled": RT_ON.load(Ordering::Relaxed),
                "checks": st.checks,
                "watched": st.seen.len(),
                "events": events,
            }),
        )
    })
}

/// 保存文本文件（CSV 导出用）：路径 + 内容，UTF-8 带 BOM，
/// 这样 Excel 双击打开中文表头不会乱码。
#[no_mangle]
pub extern "C" fn save_text(
    path: *const c_char,
    content: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        let (Some(p), Some(c)) = (cstr(path), cstr(content)) else {
            return fail(buf, len, -1, "参数为空");
        };
        let mut text = String::from("\u{feff}");
        text.push_str(&c);
        match write_atomic(Path::new(&p), &text) {
            Ok(_) => ok(
                buf,
                len,
                "已保存",
                serde_json::json!({ "path": p, "bytes": text.len() }),
            ),
            Err(e) => fail(buf, len, -3, &format!("写入失败: {e}")),
        }
    })
}

/// 从本地 txt 导入 SHA-256 黑名单（参数：文件路径）
#[no_mangle]
pub extern "C" fn rules_import(src: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(src) = cstr(src) else {
            return fail(buf, len, -1, "参数为空");
        };
        match crate::engines::import_hashes(&src) {
            Ok((p, a, t)) => ok(
                buf,
                len,
                "导入完成",
                serde_json::json!({ "parsed": p, "added": a, "total": t }),
            ),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_panic_is_caught() {
        let mut buf = [0u8; 256];
        let r = crate::ffi_guard!(buf.as_mut_ptr(), buf.len(), { panic!("boom") });
        assert_eq!(r, -4, "panic 必须被拦成 -4，而不是 abort");
        let text = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }
            .to_string_lossy()
            .to_string();
        assert!(text.contains("内部错误"));
    }
}
