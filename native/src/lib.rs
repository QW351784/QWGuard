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
use std::time::Instant;
use sysinfo::{Components, Disks, System};

// ---- 清理扫描实时进度（前端轮询，画文件名滚动用） ----
static CLEAN_RUNNING: AtomicBool = AtomicBool::new(false);
static CLEAN_FILES: AtomicU64 = AtomicU64::new(0);
static CLEAN_BYTES: AtomicU64 = AtomicU64::new(0);
static CLEAN_CUR: Mutex<String> = Mutex::new(String::new());

mod adv;
mod cleanup_ext;
mod cloud;
mod config_backup;
mod netconn;
mod defense;
mod engines;
mod persistence;
mod plugins;
mod pyas_update;
mod pyas_ml;
mod popup;
pub mod ext;
#[cfg(all(feature = "gpu", not(feature = "win7-compat")))]
mod gpu;
#[cfg(not(all(feature = "gpu", not(feature = "win7-compat"))))]
#[path = "gpu_stub.rs"]
mod gpu;
mod hvm;
mod installer;
mod manage;
mod netdiag;
mod ohos;
mod registry;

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
mod system_check;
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
    risk: &'static str,
    reason: &'static str,
}

/// 清理项风险分级：safe 可默认清理，review 需要用户确认。
fn cleanup_risk_for(id: &str, default_checked: bool) -> (&'static str, &'static str) {
    if id.starts_with("proj:") {
        return ("review", "项目生成目录，删除后需重新安装依赖/构建");
    }
    if id.starts_with("dup:") {
        return ("review", "重复文件，确认保留副本后再删除");
    }
    if id.starts_with("big:") {
        return ("review", "大文件，删除前请确认用途");
    }
    if id.starts_with("dir:") {
        return ("review", "目录占用信息，清理前请进入目录确认内容");
    }
    if id.starts_with("empty:") {
        return ("review", "空目录，删除前请确认无需保留");
    }
    if id.starts_with("badlink:") {
        return ("review", "失效的符号链接，指向的目标不存在");
    }
    if id.starts_with("winapp2:") {
        return ("review", "导入规则，按规则匹配");
    }
    if id.starts_with("custom") {
        return ("review", "指定位置，删除前请确认内容");
    }
    if id.starts_with("full:") {
        return ("review", "全盘扫描项，删除前请确认内容");
    }
    if default_checked {
        ("safe", "系统/应用可再生成的缓存与日志")
    } else {
        ("review", "含用户可恢复内容或重建成本高，默认不勾选")
    }
}

fn macos_rules() -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    vec![
        ("mac_user_cache", "~/Library/Caches", "PureMac/Purge", "应用缓存"),
        ("mac_user_logs", "~/Library/Logs", "PureMac", "用户日志"),
        ("mac_tmp", "/private/tmp", "macOS", "系统临时文件"),
        ("mac_trash", "~/.Trash", "Mole/PureMac", "回收站"),
        (
            "mac_xcode_derived",
            "~/Library/Developer/Xcode/DerivedData",
            "Purge/PureMac",
            "开发工具缓存",
        ),
        (
            "mac_xcode_sim_cache",
            "~/Library/Developer/CoreSimulator/Caches",
            "Purge/PureMac",
            "开发工具缓存",
        ),
        (
            "mac_xcode_archives",
            "~/Library/Developer/Xcode/Archives",
            "xcode",
            "Xcode 归档",
        ),
        (
            "mac_xcode_device_support",
            "~/Library/Developer/Xcode/iOS DeviceSupport",
            "xcode",
            "Xcode 设备支持",
        ),
        (
            "mac_sim_devices",
            "~/Library/Developer/CoreSimulator/Devices",
            "xcode",
            "iOS 模拟器",
        ),
        ("mac_dev_cache", "~/.cache", "Purge/PureMac", "开发工具缓存"),
        (
            "mac_npm_cache",
            "~/.npm/_cacache",
            "Purge",
            "开发工具缓存",
        ),
        (
            "mac_cargo_cache",
            "~/.cargo/registry/cache",
            "Rust",
            "开发工具缓存",
        ),
        (
            "mac_gradle_cache",
            "~/.gradle/caches",
            "Gradle",
            "开发工具缓存",
        ),
        (
            "mac_ollama_models",
            "~/.ollama/models",
            "AI",
            "AI 模型缓存",
        ),
    ]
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
                "recent",
                "%APPDATA%\\Microsoft\\Windows\\Recent",
                "Windows",
                "最近使用痕迹",
            ),
            (
                "jump_lists",
                "%APPDATA%\\Microsoft\\Windows\\Recent\\AutomaticDestinations",
                "Windows",
                "跳转列表痕迹",
            ),
            (
                "jump_lists_custom",
                "%APPDATA%\\Microsoft\\Windows\\Recent\\CustomDestinations",
                "Windows",
                "跳转列表痕迹",
            ),
            (
                "ps_history",
                "%APPDATA%\\Microsoft\\Windows\\PowerShell\\PSReadLine",
                "Windows",
                "PowerShell 历史记录",
            ),
            (
                "office_recent",
                "%APPDATA%\\Microsoft\\Office\\Recent",
                "Windows",
                "Office 最近文档痕迹",
            ),
            (
                "wer",
                "C:\\ProgramData\\Microsoft\\Windows\\WER",
                "Windows",
                "错误报告",
            ),
            (
                "wer_local",
                "%LOCALAPPDATA%\\Microsoft\\Windows\\WER",
                "Windows",
                "用户错误报告",
            ),
            (
                "thumb",
                "%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer",
                "Windows",
                "缩略图缓存",
            ),
            (
                "crashdumps",
                "%LOCALAPPDATA%\\CrashDumps",
                "Windows",
                "崩溃转储",
            ),
            (
                "chrome_cache",
                "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Cache",
                "BleachBit",
                "Chrome 缓存",
            ),
            (
                "chrome_code",
                "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Code Cache",
                "BleachBit",
                "Chrome 代码缓存",
            ),
            (
                "chrome_gpu",
                "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\GPUCache",
                "BleachBit",
                "Chrome GPU 缓存",
            ),
            (
                "chrome_profile_cache",
                "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Profile *\\Cache",
                "BleachBit",
                "Chrome 多用户缓存",
            ),
            (
                "chrome_profile_code",
                "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Profile *\\Code Cache",
                "BleachBit",
                "Chrome 多用户代码缓存",
            ),
            (
                "edge_cache",
                "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Cache",
                "BleachBit",
                "Edge 缓存",
            ),
            (
                "edge_code",
                "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Code Cache",
                "BleachBit",
                "Edge 代码缓存",
            ),
            (
                "edge_gpu",
                "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\GPUCache",
                "BleachBit",
                "Edge GPU 缓存",
            ),
            (
                "edge_profile_cache",
                "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Profile *\\Cache",
                "BleachBit",
                "Edge 多用户缓存",
            ),
            (
                "firefox_cache",
                "%LOCALAPPDATA%\\Mozilla\\Firefox\\Profiles\\*\\cache2",
                "BleachBit",
                "Firefox 缓存",
            ),
            (
                "firefox_startup",
                "%LOCALAPPDATA%\\Mozilla\\Firefox\\Profiles\\*\\startupCache",
                "BleachBit",
                "Firefox 启动缓存",
            ),
            (
                "d3d_shader",
                "%LOCALAPPDATA%\\D3DSCache",
                "Windows",
                "DirectX 着色器缓存",
            ),
            (
                "nvidia_dx",
                "%LOCALAPPDATA%\\NVIDIA\\DXCache",
                "GPU",
                "NVIDIA DX 着色器缓存",
            ),
            (
                "nvidia_gl",
                "%LOCALAPPDATA%\\NVIDIA\\GLCache",
                "GPU",
                "NVIDIA OpenGL 缓存",
            ),
            (
                "amd_dx",
                "%LOCALAPPDATA%\\AMD\\DxcCache",
                "GPU",
                "AMD 着色器缓存",
            ),
            (
                "intel_shader",
                "%LOCALAPPDATA%\\Intel\\ShaderCache",
                "GPU",
                "Intel 着色器缓存",
            ),
            (
                "steam_html",
                "%LOCALAPPDATA%\\Steam\\htmlcache",
                "Steam",
                "Steam 内嵌浏览器缓存",
            ),
        ]
    } else if cfg!(target_os = "macos") {
        macos_rules()
    } else {
        vec![
            ("linux_tmp", "/tmp", "Linux", "系统临时文件"),
            ("user_cache", "~/.cache", "BleachBit", "用户缓存"),
            (
                "firefox_cache",
                "~/.cache/mozilla/firefox",
                "BleachBit",
                "Firefox 缓存",
            ),
            (
                "thumb_cache",
                "~/.cache/thumbnails",
                "BleachBit",
                "缩略图缓存",
            ),
        ]
    }
}

/// 这些清理项会删用户可恢复内容或重建成本高，默认不勾选，避免一键误删。
fn cleanup_optional_default_off(id: &str) -> bool {
    matches!(
        id,
        "recent"
            | "jump_lists"
            | "jump_lists_custom"
            | "ps_history"
            | "office_recent"
            | "mac_trash"
            | "mac_xcode_archives"
            | "mac_xcode_device_support"
            | "mac_sim_devices"
            | "mac_ollama_models"
    )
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

fn project_marker(parent: &Path, names: &[&str]) -> bool {
    names.iter().any(|name| parent.join(name).exists())
}

fn project_junk_category(name: &str, parent: &Path) -> Option<(&'static str, &'static str)> {
    let py_markers = [
        "pyproject.toml",
        "requirements.txt",
        "setup.py",
        "setup.cfg",
        "Pipfile",
        "poetry.lock",
        "uv.lock",
    ];
    match name {
        "node_modules"
            if project_marker(
                parent,
                &["package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"],
            ) =>
        {
            Some(("Node 依赖缓存", "项目缓存"))
        }
        ".dart_tool" if project_marker(parent, &["pubspec.yaml"]) => {
            Some(("Flutter 工具缓存", "项目缓存"))
        }
        "build" if project_marker(parent, &["pubspec.yaml"]) => {
            Some(("Flutter 构建缓存", "项目缓存"))
        }
        "target" if project_marker(parent, &["Cargo.toml", "pom.xml"]) => {
            Some(("Rust/Maven 构建缓存", "项目缓存"))
        }
        ".venv" | "venv" if project_marker(parent, &py_markers) => {
            Some(("Python 虚拟环境", "项目缓存"))
        }
        "__pycache__" => Some(("Python 字节码缓存", "项目缓存")),
        ".pytest_cache" | ".mypy_cache" | ".ruff_cache" | ".tox"
            if project_marker(parent, &py_markers) =>
        {
            Some(("Python 工具缓存", "项目缓存"))
        }
        ".next" | ".nuxt" if project_marker(parent, &["package.json"]) => {
            Some(("前端构建缓存", "项目缓存"))
        }
        ".gradle" if project_marker(parent, &["build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"]) => {
            Some(("Gradle 项目缓存", "项目缓存"))
        }
        "Pods" if project_marker(parent, &["Podfile"]) => {
            Some(("CocoaPods 依赖缓存", "项目缓存"))
        }
        _ => None,
    }
}

/// 扫描项目里可再生成的依赖/构建缓存；只在父目录有项目标记时命中，默认不勾选。
fn project_junk_items(
    root: &Path,
    max_depth: usize,
    max_items: usize,
) -> Vec<(String, String, String, u64, String)> {
    let skip_names = [
        ".git",
        "Library",
        "AppData",
        "Applications",
        "Windows",
        "Program Files",
        "Program Files (x86)",
        "System Volume Information",
        "$RECYCLE.BIN",
        "Downloads",
        "Movies",
        "Music",
        "Pictures",
        "Photos Library.photoslibrary",
    ];
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if out.len() >= max_items || depth > max_depth {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut children = Vec::new();
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else { continue };
            if md.file_type().is_symlink() || crate::util::is_reparse(&md) || !md.is_dir() {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            if let Some((category, source)) = project_junk_category(&name, &dir) {
                if !seen.insert(p.to_string_lossy().to_ascii_lowercase()) {
                    continue;
                }
                let (mut files, mut bytes) = (0u64, 0u64);
                walk_stat(&p, &mut files, &mut bytes, 0);
                if bytes > 0 {
                    CLEAN_FILES.fetch_add(files, Ordering::Relaxed);
                    CLEAN_BYTES.fetch_add(bytes, Ordering::Relaxed);
                    if let Ok(mut g) = CLEAN_CUR.lock() {
                        *g = format!("项目缓存 {}", category);
                    }
                    out.push((
                        format!("proj:{}:{}", category, p.display()),
                        category.to_string(),
                        p.to_string_lossy().to_string(),
                        bytes,
                        source.to_string(),
                    ));
                }
                continue; // 命中生成目录后不继续往里钻
            }
            if skip_names.contains(&name.as_str()) {
                continue;
            }
            if name.starts_with('.') {
                continue; // 隐藏目录里只接受上面明确列出的项目缓存名
            }
            if depth < max_depth {
                children.push(p);
            }
        }
        for c in children {
            stack.push((c, depth + 1));
        }
    }
    out
}

fn resolve_cleanup_root(extra: &str) -> Option<PathBuf> {
    let raw = extra.trim();
    let root_s = if raw.is_empty() {
        std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_default()
    } else {
        cleanup_ext::expand_vars(raw).unwrap_or_else(|| raw.to_string())
    };
    let root = PathBuf::from(root_s);
    root.is_dir().then_some(root)
}

fn fast_file_fingerprint(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let mut f = fs::File::open(path).ok()?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut h = Sha256::new();
    let mut total = 0usize;
    loop {
        let n = std::io::Read::read(&mut f, &mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        total += n;
        if total >= 64 * 1024 {
            break;
        }
    }
    Some(format!("{:x}", h.finalize()))
}

/// 重复文件扫描：先按大小分组，再按前 64KB 指纹过滤，最后完整 SHA-256 确认；
/// 每组保留路径排序最前的一份，其余返回并默认不勾选。
fn duplicate_file_items(
    root: &Path,
    max_depth: usize,
    max_files: usize,
    min_size: u64,
    max_items: usize,
) -> Vec<(String, String, String, u64, String)> {
    let skip_names = [
        ".git",
        "Library",
        "AppData",
        "Applications",
        "Windows",
        "Program Files",
        "Program Files (x86)",
        "System Volume Information",
        "$RECYCLE.BIN",
        "node_modules",
        ".venv",
        "venv",
        "target",
        ".dart_tool",
    ];
    let mut by_size: std::collections::HashMap<u64, Vec<PathBuf>> = std::collections::HashMap::new();
    let mut seen = 0usize;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if seen >= max_files || depth > max_depth {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut children = Vec::new();
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else { continue };
            if md.file_type().is_symlink() || crate::util::is_reparse(&md) {
                continue;
            }
            if md.is_dir() {
                let name = e.file_name().to_string_lossy().to_string();
                if !skip_names.contains(&name.as_str()) && !name.starts_with('.') && depth < max_depth {
                    children.push(p);
                }
                continue;
            }
            if md.is_file() && md.len() >= min_size && seen < max_files {
                by_size.entry(md.len()).or_default().push(p);
                seen += 1;
                if seen % 256 == 0 {
                    CLEAN_FILES.store(seen as u64, Ordering::Relaxed);
                    if let Ok(mut g) = CLEAN_CUR.lock() {
                        *g = "重复文件：按大小初筛".to_string();
                    }
                }
            }
        }
        for c in children {
            stack.push((c, depth + 1));
        }
    }

    let mut out = Vec::new();
    let mut size_groups: Vec<(u64, Vec<PathBuf>)> = by_size
        .into_iter()
        .filter(|(_, v)| v.len() >= 2)
        .collect();
    size_groups.sort_by(|a, b| b.0.cmp(&a.0));
    for (size, mut files) in size_groups {
        if out.len() >= max_items {
            break;
        }
        files.sort();
        let mut by_prefix: std::collections::HashMap<String, Vec<PathBuf>> =
            std::collections::HashMap::new();
        for p in files {
            if let Some(fp) = fast_file_fingerprint(&p) {
                by_prefix.entry(fp).or_default().push(p);
            }
        }
        for (_, candidates) in by_prefix {
            if candidates.len() < 2 || out.len() >= max_items {
                continue;
            }
            let mut by_hash: std::collections::BTreeMap<String, Vec<PathBuf>> =
                std::collections::BTreeMap::new();
            for p in candidates {
                if let Ok(h) = crate::engines::sha256_std(&p) {
                    by_hash.entry(h).or_default().push(p);
                }
            }
            for (hash, mut same) in by_hash {
                if same.len() < 2 {
                    continue;
                }
                same.sort();
                let keep = same[0].clone();
                for p in same.into_iter().skip(1) {
                    if out.len() >= max_items {
                        break;
                    }
                    out.push((
                        format!("dup:{}:{}", &hash[..16.min(hash.len())], p.display()),
                        "重复文件".to_string(),
                        p.to_string_lossy().to_string(),
                        size,
                        format!("保留同组: {}", keep.display()),
                    ));
                }
            }
        }
    }
    out
}

/// 清理范围扫描：quick 内置垃圾目录 / full 全部固定盘的系统级垃圾 / custom 指定目录
/// 目录占用扫描：统计一级子目录体积并排序，方便定位“空间去哪了”。
fn dir_usage_items(root: &Path, min_bytes: u64, limit: usize) -> Vec<(String, String, String, u64, String)> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(root) else { return out };
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
        if md.file_type().is_symlink() || !md.is_dir() {
            continue;
        }
        let mut files = 0u64;
        let mut bytes = 0u64;
        walk_stat(&p, &mut files, &mut bytes, 0);
        if bytes < min_bytes {
            continue;
        }
        let path = p.to_string_lossy().to_string();
        out.push((
            format!("dir:{}", path),
            "目录占用".to_string(),
            path.clone(),
            bytes,
            format!("{} 个文件，{:.1} MB", files, bytes as f64 / (1024.0 * 1024.0)),
        ));
    }
    out.sort_by(|a, b| b.3.cmp(&a.3));
    out.truncate(limit);
    out
}

/// 大文件扫描：列出目录内最大的文件（>= min_bytes），默认不勾选，只做定位参考。
fn big_file_items(root: &Path, min_bytes: u64, limit: usize) -> Vec<(String, String, String, u64, String)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let mut seen_files = 0usize;
    while let Some(dir) = stack.pop() {
        if seen_files > 60_000 || out.len() >= limit * 4 {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(ft) = ent.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.starts_with('.') || matches!(name.as_str(), "node_modules" | "target" | "AppData" | "Windows" | "System32") {
                    continue;
                }
                if stack.len() < 64 {
                    stack.push(p);
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            seen_files += 1;
            let Ok(md) = ent.metadata() else { continue };
            let b = md.len();
            if b >= min_bytes {
                let path = p.to_string_lossy().to_string();
                let mb = b as f64 / (1024.0 * 1024.0);
                out.push((
                    format!("big:{}", path),
                    "大文件".to_string(),
                    path.clone(),
                    b,
                    format!("体积 {:.1} MB，确认用途后再清理", mb),
                ));
            }
        }
    }
    out.sort_by(|a, b| b.3.cmp(&a.3));
    out.truncate(limit);
    out
}

/// 空目录扫描（Czkawka / rmlint 思路）：不跟随符号链接、不进入隐藏目录和系统/依赖目录。
fn empty_dir_items(root: &Path, max_depth: usize, max_items: usize) -> Vec<(String, String, String, u64, String)> {
    let skip_names = [
        ".git", "Library", "AppData", "Windows", "System32", "Program Files",
        "Program Files (x86)", "Applications", "System Volume Information",
        "$RECYCLE.BIN", "node_modules", "target", ".venv", "venv",
    ];
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > max_depth || out.len() >= max_items {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut entry_count = 0usize;
        let mut child_dirs = Vec::new();
        for e in rd.flatten() {
            entry_count += 1;
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else { continue };
            if md.file_type().is_symlink() || crate::util::is_reparse(&md) || !md.is_dir() {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            if skip_names.contains(&name.as_str()) || name.starts_with('.') {
                continue;
            }
            if depth < max_depth && child_dirs.len() < 2000 {
                child_dirs.push(p);
            }
        }
        if entry_count == 0 && dir != root {
            let path = dir.to_string_lossy().to_string();
            out.push((
                format!("empty:{}", path),
                "空目录".to_string(),
                path,
                0,
                "空目录，删除前请确认无需保留".to_string(),
            ));
            if out.len() >= max_items {
                break;
            }
        }
        for c in child_dirs {
            stack.push((c, depth + 1));
        }
    }
    out.sort_by(|a, b| a.2.cmp(&b.2));
    out
}

/// 失效符号链接扫描：只报告目标不存在的链接，不跟随、不进入链接指向的位置。
fn broken_link_items(root: &Path, max_depth: usize, max_items: usize) -> Vec<(String, String, String, u64, String)> {
    let skip_names = [
        ".git", "Library", "AppData", "Windows", "System32", "Program Files",
        "Program Files (x86)", "Applications", "System Volume Information",
        "$RECYCLE.BIN", "node_modules", "target", ".venv", "venv",
    ];
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > max_depth || out.len() >= max_items {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else { continue };
            if md.file_type().is_symlink() {
                if fs::metadata(&p).is_err() && out.len() < max_items {
                    let path = p.to_string_lossy().to_string();
                    let target = fs::read_link(&p)
                        .map(|t| t.to_string_lossy().to_string())
                        .unwrap_or_else(|_| "未知目标".to_string());
                    out.push((
                        format!("badlink:{}", path),
                        "失效链接".to_string(),
                        path,
                        0,
                        format!("指向的目标不存在: {}", target),
                    ));
                }
                continue;
            }
            if crate::util::is_reparse(&md) || !md.is_dir() || depth >= max_depth {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            if skip_names.contains(&name.as_str()) || name.starts_with('.') {
                continue;
            }
            if stack.len() < 2000 {
                stack.push((p, depth + 1));
            }
        }
    }
    out.sort_by(|a, b| a.2.cmp(&b.2));
    out
}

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

        // 项目缓存模式：只找带项目标记的生成目录，默认不勾选，避免误删源码。
        if mode.eq_ignore_ascii_case("projects") {
            let mut total = 0u64;
            let Some(root) = resolve_cleanup_root(extra.as_str()) else {
                CLEAN_RUNNING.store(false, Ordering::Relaxed);
                return fail(buf, len, -3, "目录不存在");
            };
            if let Ok(mut g) = CLEAN_CUR.lock() {
                *g = "扫描项目缓存".to_string();
            }
            let found = project_junk_items(&root, 5, 80);
            let mut api_items = Vec::new();
            for (id, category, path, bytes, source) in &found {
                total += *bytes;
                api_items.push(serde_json::json!({
                    "id": id,
                    "category": category,
                    "path": path,
                    "size_bytes": bytes,
                    "default_checked": false,
                    "source": source,
                    "risk": "review",
                    "reason": "项目生成目录，删除后需重新安装依赖/构建",
                }));
            }
            CLEAN_RUNNING.store(false, Ordering::Relaxed);
            return ok(
                buf,
                len,
                "项目缓存扫描完成",
                serde_json::json!({
                    "total_bytes": total,
                    "files": CLEAN_FILES.load(Ordering::Relaxed),
                    "items": api_items,
                    "busy_apps": cleanup_ext::running_busy_apps(),
                    "scope": "项目缓存",
                }),
            );
        }

        // 目录占用模式：列出指定目录下最占空间的一级子目录，默认不勾选。
        if mode.eq_ignore_ascii_case("tree") {
            let Some(root) = resolve_cleanup_root(extra.as_str()) else {
                CLEAN_RUNNING.store(false, Ordering::Relaxed);
                return fail(buf, len, -3, "目录不存在");
            };
            if let Ok(mut g) = CLEAN_CUR.lock() {
                *g = "统计目录占用".to_string();
            }
            let found = dir_usage_items(&root, 20 * 1024 * 1024, 30);
            let mut total = 0u64;
            let mut api_items = Vec::new();
            for (id, category, path, bytes, source) in &found {
                total += *bytes;
                api_items.push(serde_json::json!({
                    "id": id,
                    "category": category,
                    "path": path,
                    "size_bytes": bytes,
                    "default_checked": false,
                    "source": source,
                    "risk": "review",
                    "reason": "目录占用信息，清理前请进入目录确认内容",
                }));
            }
            CLEAN_RUNNING.store(false, Ordering::Relaxed);
            return ok(
                buf,
                len,
                "目录占用扫描完成",
                serde_json::json!({
                    "total_bytes": total,
                    "files": CLEAN_FILES.load(Ordering::Relaxed),
                    "items": api_items,
                    "busy_apps": cleanup_ext::running_busy_apps(),
                    "scope": "目录占用",
                }),
            );
        }

        // 空目录模式：列出真正的空目录，默认不勾选。
        if mode.eq_ignore_ascii_case("emptydirs") {
            let Some(root) = resolve_cleanup_root(extra.as_str()) else {
                CLEAN_RUNNING.store(false, Ordering::Relaxed);
                return fail(buf, len, -3, "目录不存在");
            };
            if let Ok(mut g) = CLEAN_CUR.lock() {
                *g = "扫描空目录".to_string();
            }
            let found = empty_dir_items(&root, 8, 200);
            let api_items: Vec<serde_json::Value> = found
                .iter()
                .map(|(id, category, path, bytes, source)| {
                    serde_json::json!({
                        "id": id,
                        "category": category,
                        "path": path,
                        "size_bytes": bytes,
                        "default_checked": false,
                        "source": source,
                        "risk": "review",
                        "reason": "空目录，删除前请确认无需保留",
                    })
                })
                .collect();
            CLEAN_RUNNING.store(false, Ordering::Relaxed);
            return ok(
                buf,
                len,
                "空目录扫描完成",
                serde_json::json!({
                    "total_bytes": 0,
                    "files": api_items.len(),
                    "items": api_items,
                    "busy_apps": cleanup_ext::running_busy_apps(),
                    "scope": "空目录",
                }),
            );
        }

        // 失效链接模式：只列出目标不存在的符号链接，默认不勾选。
        if mode.eq_ignore_ascii_case("badlinks") {
            let Some(root) = resolve_cleanup_root(extra.as_str()) else {
                CLEAN_RUNNING.store(false, Ordering::Relaxed);
                return fail(buf, len, -3, "目录不存在");
            };
            if let Ok(mut g) = CLEAN_CUR.lock() {
                *g = "扫描失效链接".to_string();
            }
            let found = broken_link_items(&root, 8, 200);
            let api_items: Vec<serde_json::Value> = found
                .iter()
                .map(|(id, category, path, bytes, source)| {
                    serde_json::json!({
                        "id": id,
                        "category": category,
                        "path": path,
                        "size_bytes": bytes,
                        "default_checked": false,
                        "source": source,
                        "risk": "review",
                        "reason": "失效的符号链接，指向的目标不存在",
                    })
                })
                .collect();
            CLEAN_RUNNING.store(false, Ordering::Relaxed);
            return ok(
                buf,
                len,
                "失效链接扫描完成",
                serde_json::json!({
                    "total_bytes": 0,
                    "files": api_items.len(),
                    "items": api_items,
                    "busy_apps": cleanup_ext::running_busy_apps(),
                    "scope": "失效链接",
                }),
            );
        }

        // 大文件模式：只列出最大的文件，默认不勾选，由用户确认用途。
        if mode.eq_ignore_ascii_case("bigfiles") {
            let Some(root) = resolve_cleanup_root(extra.as_str()) else {
                CLEAN_RUNNING.store(false, Ordering::Relaxed);
                return fail(buf, len, -3, "目录不存在");
            };
            if let Ok(mut g) = CLEAN_CUR.lock() {
                *g = "扫描大文件".to_string();
            }
            let found = big_file_items(&root, 50 * 1024 * 1024, 50);
            let mut total = 0u64;
            let mut api_items = Vec::new();
            for (id, category, path, bytes, source) in &found {
                total += *bytes;
                api_items.push(serde_json::json!({
                    "id": id,
                    "category": category,
                    "path": path,
                    "size_bytes": bytes,
                    "default_checked": false,
                    "source": source,
                    "risk": "review",
                    "reason": "大文件，删除前请确认用途",
                }));
            }
            CLEAN_RUNNING.store(false, Ordering::Relaxed);
            return ok(
                buf,
                len,
                "大文件扫描完成",
                serde_json::json!({
                    "total_bytes": total,
                    "files": api_items.len(),
                    "items": api_items,
                    "busy_apps": cleanup_ext::running_busy_apps(),
                    "scope": "大文件",
                }),
            );
        }

        // 重复文件模式：按大小+前 64KB+完整哈希确认，只返回可删副本，默认不勾选。
        if mode.eq_ignore_ascii_case("duplicates") {
            let Some(root) = resolve_cleanup_root(extra.as_str()) else {
                CLEAN_RUNNING.store(false, Ordering::Relaxed);
                return fail(buf, len, -3, "目录不存在");
            };
            if let Ok(mut g) = CLEAN_CUR.lock() {
                *g = "扫描重复文件".to_string();
            }
            let found = duplicate_file_items(&root, 6, 12_000, 1024 * 1024, 80);
            let mut total = 0u64;
            let mut api_items = Vec::new();
            for (id, category, path, bytes, source) in &found {
                total += *bytes;
                api_items.push(serde_json::json!({
                    "id": id,
                    "category": category,
                    "path": path,
                    "size_bytes": bytes,
                    "default_checked": false,
                    "source": source,
                    "risk": "review",
                    "reason": "重复文件，确认保留副本后再删除",
                }));
            }
            CLEAN_RUNNING.store(false, Ordering::Relaxed);
            return ok(
                buf,
                len,
                "重复文件扫描完成",
                serde_json::json!({
                    "total_bytes": total,
                    "files": CLEAN_FILES.load(Ordering::Relaxed),
                    "items": api_items,
                    "busy_apps": cleanup_ext::running_busy_apps(),
                    "scope": "重复文件",
                }),
            );
        }

        let mut items = Vec::new();
        let mut total = 0u64;

        // 1) 内置垃圾目录：多个目录并行统计（rayon 保证结果顺序不变）。
        // 以前 8 个目录一个接一个走，Temp 里几十万个小文件就卡在那儿；
        // 现在每个目录一个任务，按核心数同时跑。
        let scanned: Vec<(String, String, String, u64, String)> = rules()
            .into_par_iter()
            .flat_map(|(id, raw, source, category)| {
                cleanup_ext::expand_any(raw)
                    .into_iter()
                    .filter_map(|p| {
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
                            format!("{}:{}", id, p.display()),
                            category.to_string(),
                            p.to_string_lossy().to_string(),
                            b,
                            source.to_string(),
                        ))
                    })
                    .collect::<Vec<_>>()
            })
            .collect();

        let mut seen_clean_paths = std::collections::HashSet::new();
        for (id, category, path, b, source) in scanned {
            // %TEMP% 与 %LOCALAPPDATA%\Temp 在 Windows 上常是同一目录，按路径去重免得体积翻倍
            if !seen_clean_paths.insert(path.to_lowercase()) {
                continue;
            }
            total += b;
            if let Ok(mut g) = CLEAN_ITEMS.lock() {
                if g.len() < 40 {
                    g.push(serde_json::json!({
                        "id": &id, "category": &category, "path": &path, "size": b
                    }));
                }
            }
            let base_id = id.split(':').next().unwrap_or(&id);
            let is_optional_trace = cleanup_optional_default_off(base_id);
            let (risk, reason) = cleanup_risk_for(&id, !is_optional_trace);
            items.push(CleanItem {
                id,
                category,
                path,
                size_bytes: b,
                default_checked: !is_optional_trace,
                source,
                risk,
                reason,
            });
        }

        // 1.5) winapp2.ini 规则（用户/测试导入的清理库）：精确到文件条目
        if let Ok(mut g) = CLEAN_CUR.lock() {
            *g = "扫描 winapp2.ini 清理规则".to_string();
        }
        for (id, category, path, b, default_checked, source) in cleanup_ext::scan_winapp2(300) {
            total += b;
            let (risk, reason) = cleanup_risk_for(&id, default_checked);
            items.push(CleanItem {
                id: id.clone(),
                category: category.clone(),
                path: path.clone(),
                size_bytes: b,
                default_checked,
                source: source.clone(),
                risk,
                reason,
            });
            if let Ok(mut g) = CLEAN_ITEMS.lock() {
                if g.len() < 40 {
                    g.push(serde_json::json!({
                        "id": id, "category": category, "path": path, "size": b
                    }));
                }
            }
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
                    let checked = !sub.contains("$Recycle.Bin") && !sub.contains("Package Cache");
                    items.push(CleanItem {
                        id: format!("full:{}", sub),
                        category: "系统级垃圾".into(),
                        path: p.to_string_lossy().into(),
                        size_bytes: b,
                        default_checked: checked,
                        source: "全盘扫描".into(),
                        risk: "review",
                        reason: "全盘扫描项，删除前请确认内容",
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
                    risk: "review",
                    reason: "指定位置，删除前请确认内容",
                });
            }
        }

        // 清理加速：对本次发现的清理目录做 GPU/CPU 并行特征分析（全零空洞 / 低熵缓存 / 重复文件）
        let accel_roots: Vec<PathBuf> = items
            .iter()
            .map(|it| PathBuf::from(&it.path))
            .filter(|p| p.exists())
            .collect();
        if let Ok(mut g) = CLEAN_CUR.lock() {
            *g = "清理加速 · GPU/CPU 分析垃圾文件特征".to_string();
        }
        let accelerator = gpu_cleanup_accel_roots(&accel_roots);

        CLEAN_RUNNING.store(false, Ordering::Relaxed);
        ok(
            buf,
            len,
            "扫描完成",
            serde_json::json!({
                "total_bytes": total,
                "files": CLEAN_FILES.load(Ordering::Relaxed),
                "items": items,
                "accelerator": accelerator,
                "busy_apps": cleanup_ext::running_busy_apps(),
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
        let mut seen_paths = std::collections::HashSet::new();
        for (id, raw, source, category) in rules() {
            let trace = cleanup_optional_default_off(id);
            for p in cleanup_ext::expand_any(raw) {
                if !seen_paths.insert(p.to_string_lossy().to_ascii_lowercase()) {
                    continue;
                }
                let size = dir_size(&p, 8);
                if size == 0 {
                    continue;
                }
                total += size;
                let item_id = format!("{}:{}", id, p.display());
                let (risk, reason) = cleanup_risk_for(&item_id, !trace);
                items.push(CleanItem {
                    id: item_id,
                    category: category.into(),
                    path: p.to_string_lossy().into(),
                    size_bytes: size,
                    default_checked: !trace,
                    source: source.into(),
                    risk,
                    reason,
                });
            }
        }
        for (id, category, path, size, default_checked, source) in cleanup_ext::scan_winapp2(300) {
            total += size;
            let (risk, reason) = cleanup_risk_for(&id, default_checked);
            items.push(CleanItem {
                id,
                category,
                path,
                size_bytes: size,
                default_checked,
                source,
                risk,
                reason,
            });
        }
        ok(
            buf,
            len,
            "扫描完成",
            serde_json::json!({"total_bytes": total, "items": items, "busy_apps": cleanup_ext::running_busy_apps()}),
        )
    })
}

#[derive(serde::Deserialize)]
struct CleanReq {
    paths: Vec<String>,
    #[serde(default)]
    dry_run: bool,
    /// 默认优先移入回收站；显式传 false 才永久删除。
    #[serde(default = "default_true")]
    trash: bool,
}

fn default_true() -> bool {
    true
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
        // 只删除符号链接本身，绝不跟随到目标；Windows 目录符号链接要用 remove_dir。
        if crate::util::is_reparse(&meta) && !meta.file_type().is_symlink() {
            return;
        }
        if dry {
            *deleted += 1;
            return;
        }
        #[cfg(windows)]
        let ok = if fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false) {
            fs::remove_dir(path).is_ok()
        } else {
            fs::remove_file(path).is_ok()
        };
        #[cfg(not(windows))]
        let ok = fs::remove_file(path).is_ok();
        if ok {
            *deleted += 1;
        } else {
            failed.push(format!("{}: 删除链接失败", path.display()));
        }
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
    if meta.is_dir() {
        if let Ok(rd) = fs::read_dir(path) {
            for e in rd.flatten() {
                wipe(&e.path(), dry, deleted, freed, failed);
            }
        }
        if dry {
            return;
        }
        match fs::remove_dir(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                failed.push(format!("{}: 目录内仍有未删除项", path.display()));
            }
            Err(e) => failed.push(format!("{}: 删除目录失败: {e}", path.display())),
        }
    }
}

pub(crate) fn is_protected(p: &str) -> bool {
    crate::util::is_protected(Path::new(p))
}

/// 目录或文件的占用体积（只统计不修改）。
fn cleanup_path_bytes(path: &Path) -> u64 {
    let Ok(md) = fs::symlink_metadata(path) else { return 0 };
    if md.is_file() {
        md.len()
    } else if md.is_dir() {
        let (mut f, mut b) = (0u64, 0u64);
        walk_stat(path, &mut f, &mut b, 0);
        b
    } else {
        0
    }
}

fn unique_trash_name(dir: &Path, name: &std::ffi::OsStr) -> PathBuf {
    let base = name.to_string_lossy().to_string();
    let mut cand = dir.join(&base);
    let mut i = 1u32;
    while cand.exists() {
        cand = dir.join(format!("{base}.{i}"));
        i += 1;
    }
    cand
}

#[cfg(all(unix, not(target_os = "macos")))]
fn percent_encode_trash_path(p: &str) -> String {
    let mut out = String::new();
    for &b in p.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

#[cfg(all(unix, not(target_os = "macos")))]
fn format_utc_datetime(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Linux/XDG 回收站：先移动文件，再写 .trashinfo；失败时回滚移动。
#[cfg(all(unix, not(target_os = "macos")))]
fn move_to_trash_in(path: &Path, trash_root: &Path) -> Result<PathBuf, String> {
    let files = trash_root.join("files");
    let info = trash_root.join("info");
    fs::create_dir_all(&files).map_err(|e| format!("创建回收站失败: {e}"))?;
    fs::create_dir_all(&info).map_err(|e| format!("创建回收站失败: {e}"))?;
    let name = path.file_name().ok_or_else(|| "路径没有文件名".to_string())?;
    let dest = unique_trash_name(&files, name);
    let dest_name = dest.file_name().unwrap_or(name);
    let info_path = info.join(format!("{}.trashinfo", dest_name.to_string_lossy()));
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let body = format!(
        "[Trash Info]\nPath={}\nDeletionDate={}\n",
        percent_encode_trash_path(&abs.to_string_lossy()),
        format_utc_datetime(now)
    );
    fs::rename(path, &dest).map_err(|e| format!("移入回收站失败: {e}"))?;
    if let Err(e) = fs::write(&info_path, body) {
        let _ = fs::rename(&dest, path);
        return Err(format!("写回收站信息失败: {e}"));
    }
    Ok(dest)
}

/// 移入系统回收站（Windows 走 Shell，macOS 走 ~/.Trash，Linux 走 XDG Trash）。
/// 返回回收站内的目标路径；Windows Shell 不返回该路径，用空 PathBuf 表示。
fn move_to_trash(path: &Path) -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        let script = r#"$ErrorActionPreference='Stop'; Add-Type -AssemblyName Microsoft.VisualBasic; $p=$env:QW_TRASH_PATH; if([System.IO.Directory]::Exists($p)){[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($p,[Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,[Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin)}else{[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($p,[Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,[Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin)}"#;
        let out = crate::proc::ps(script)
            .env("QW_TRASH_PATH", path)
            .output()
            .map_err(|e| format!("调用回收站失败: {e}"))?;
        if out.status.success() {
            Ok(PathBuf::new())
        } else {
            Err(format!(
                "移入回收站失败: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").map_err(|_| "读取 HOME 失败".to_string())?;
        let trash = PathBuf::from(home).join(".Trash");
        fs::create_dir_all(&trash).map_err(|e| format!("创建回收站失败: {e}"))?;
        let name = path.file_name().ok_or_else(|| "路径没有文件名".to_string())?;
        let dest = unique_trash_name(&trash, name);
        fs::rename(path, &dest).map_err(|e| format!("移入回收站失败: {e}"))?;
        Ok(dest)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let trash_root = match std::env::var("XDG_DATA_HOME") {
            Ok(x) if !x.trim().is_empty() => PathBuf::from(x).join("Trash"),
            _ => {
                if let Some(dir) = state_dir_override() {
                    // 鸿蒙沙箱没有 HOME/XDG_DATA_HOME，回收站放到应用状态目录，保证可撤销清理可用。
                    dir.join("Trash")
                } else {
                    let home = std::env::var("HOME").map_err(|_| "读取 HOME 失败".to_string())?;
                    PathBuf::from(home).join(".local/share/Trash")
                }
            }
        };
        move_to_trash_in(path, &trash_root)
    }
}

/// 上一次“移入回收站”清理的撤销记录，用于 Tidymint/MangoDisk 式可撤销清理。
#[derive(Serialize, serde::Deserialize, Clone, Debug)]
struct TrashEntry {
    original: String,
    /// 回收站内的实际位置；Windows Shell 不暴露路径时为空。
    #[serde(default)]
    trashed: String,
}

#[derive(Serialize, serde::Deserialize, Default, Debug)]
struct UndoJournal {
    #[serde(default)]
    created_at: u64,
    #[serde(default)]
    entries: Vec<TrashEntry>,
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

static STATE_DIR_OVERRIDE: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);
#[cfg(test)]
pub(crate) static STATE_DIR_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 鸿蒙等沙箱平台可在启动时显式指定可写状态目录（filesDir 下），
/// 避免依赖宿主进程的 HOME/XDG 环境变量。
pub(crate) fn state_dir_override() -> Option<PathBuf> {
    STATE_DIR_OVERRIDE.lock().ok().and_then(|g| g.clone())
}

pub(crate) fn set_state_dir_override(path: PathBuf) {
    if let Ok(mut g) = STATE_DIR_OVERRIDE.lock() {
        *g = Some(path);
    }
}

#[cfg(test)]
pub(crate) fn clear_state_dir_override() {
    if let Ok(mut g) = STATE_DIR_OVERRIDE.lock() {
        *g = None;
    }
}

#[cfg(windows)]
pub(crate) fn qw_state_dir() -> Option<PathBuf> {
    if let Some(p) = state_dir_override() {
        return Some(p);
    }
    std::env::var("LOCALAPPDATA")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(|v| PathBuf::from(v).join("QWGuard"))
}

#[cfg(target_os = "macos")]
pub(crate) fn qw_state_dir() -> Option<PathBuf> {
    if let Some(p) = state_dir_override() {
        return Some(p);
    }
    std::env::var("HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(|v| PathBuf::from(v).join("Library/Application Support/QWGuard"))
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn qw_state_dir() -> Option<PathBuf> {
    if let Some(p) = state_dir_override() {
        return Some(p);
    }
    if let Ok(x) = std::env::var("XDG_DATA_HOME") {
        if !x.trim().is_empty() {
            return Some(PathBuf::from(x).join("qwguard"));
        }
    }
    std::env::var("HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(|v| PathBuf::from(v).join(".local/share/qwguard"))
}

fn undo_journal_path() -> Option<PathBuf> {
    qw_state_dir().map(|d| d.join("cleanup_undo.json"))
}

fn write_undo_journal(path: &Path, entries: &[TrashEntry]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建撤销记录目录失败: {e}"))?;
    }
    let journal = UndoJournal {
        created_at: now_unix_secs(),
        entries: entries.to_vec(),
    };
    let body = serde_json::to_string_pretty(&journal).map_err(|e| format!("序列化撤销记录失败: {e}"))?;
    fs::write(path, body).map_err(|e| format!("写撤销记录失败: {e}"))
}

/// 还原一项：同盘 rename 优先，跨盘（如回收站在 home、文件在挂载盘）时递归复制再删源。
#[cfg(not(windows))]
fn move_path_within_or_across_devices(src: &Path, dst: &Path) -> std::io::Result<()> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        #[cfg(unix)]
        {
            let target = fs::read_link(src)?;
            std::os::unix::fs::symlink(target, dst)?;
            fs::remove_file(src)?;
            return Ok(());
        }
        #[cfg(not(unix))]
        {
            return Err(std::io::Error::new(std::io::ErrorKind::Other, "不支持还原符号链接"));
        }
    }
    if meta.is_dir() {
        copy_dir_recursive(src, dst)?;
        fs::remove_dir_all(src)?;
    } else {
        fs::copy(src, dst)?;
        fs::remove_file(src)?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let ty = entry.file_type()?;
        if ty.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&from)?;
                std::os::unix::fs::symlink(target, &to)?;
            }
            #[cfg(not(unix))]
            {
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "不支持复制符号链接"));
            }
        } else if ty.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

#[cfg(windows)]
fn restore_windows_recycle(original: &str) -> Result<(), String> {
    let script = r#"$ErrorActionPreference='Stop'; $want=$env:QW_UNDO_PATH; $shell=New-Object -ComObject Shell.Application; $bin=$shell.Namespace(10); $hit=$null; foreach($it in $bin.Items()){ $from=$it.ExtendedProperty('System.Recycle.DeletedFrom'); if($from -and ([string]$from).TrimEnd('\') -ieq ([string]$want).TrimEnd('\')){ $hit=$it; break } }; if(-not $hit){ throw '回收站中未找到该项' }; $done=$false; try { $hit.InvokeVerb('undelete'); $done=$true } catch {}; if(-not $done){ foreach($v in $hit.Verbs()){ if($v.Name -match '还原|復原|Restore|복원'){ $v.DoIt(); $done=$true; break } } }; if(-not $done){ throw '系统未提供还原动作' }; Start-Sleep -Milliseconds 400; if(-not (Test-Path -LiteralPath $want)){ throw '还原未完成' }"#;
    let out = crate::proc::ps(script)
        .env("QW_UNDO_PATH", original)
        .output()
        .map_err(|e| format!("调用回收站还原失败: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "还原失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// 还原单条回收站记录；原位置已有同名项时绝不覆盖。
fn restore_trash_entry(entry: &TrashEntry) -> Result<(), String> {
    if is_protected(&entry.original) {
        return Err("系统关键目录，已拒绝".into());
    }
    let original = Path::new(&entry.original);
    if original.exists() {
        return Err("原位置已存在同名项，未覆盖".into());
    }
    #[cfg(windows)]
    {
        restore_windows_recycle(&entry.original)
    }
    #[cfg(not(windows))]
    {
        if entry.trashed.is_empty() {
            return Err("缺少回收站位置记录".into());
        }
        let trashed = Path::new(&entry.trashed);
        if !trashed.exists() && fs::symlink_metadata(trashed).is_err() {
            return Err("回收站中的文件已不存在".into());
        }
        if let Some(parent) = original.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("重建原目录失败: {e}"))?;
        }
        move_path_within_or_across_devices(trashed, original)
            .map_err(|e| format!("还原失败: {e}"))?;
        // XDG Trash：顺带删除对应的 .trashinfo；macOS 无元数据
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            if let (Some(files), Some(name)) = (trashed.parent(), trashed.file_name()) {
                if files.file_name().and_then(|s| s.to_str()) == Some("files") {
                    if let Some(root) = files.parent() {
                        let _ = fs::remove_file(
                            root.join("info")
                                .join(format!("{}.trashinfo", name.to_string_lossy())),
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

/// 撤销上一次移入回收站的清理。返回（成功数，逐项失败原因）；失败的条目留在记录里供重试。
fn undo_last_cleanup_at(journal_path: &Path) -> Result<(usize, Vec<String>), String> {
    let raw = fs::read_to_string(journal_path).map_err(|_| "没有可撤销的清理记录".to_string())?;
    let journal: UndoJournal =
        serde_json::from_str(&raw).map_err(|_| "清理撤销记录已损坏".to_string())?;
    if journal.entries.is_empty() {
        return Err("没有可撤销的清理记录".into());
    }
    let mut restored = 0usize;
    let mut failed = Vec::new();
    let mut remaining = Vec::new();
    for entry in journal.entries.into_iter().rev() {
        match restore_trash_entry(&entry) {
            Ok(()) => restored += 1,
            Err(e) => {
                failed.push(format!("{}: {}", entry.original, e));
                remaining.push(entry);
            }
        }
    }
    if remaining.is_empty() {
        let _ = fs::remove_file(journal_path);
    } else if let Err(e) = write_undo_journal(journal_path, &remaining) {
        failed.push(format!("更新撤销记录失败: {e}"));
    }
    Ok((restored, failed))
}

#[no_mangle]
pub extern "C" fn undo_last_cleanup(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("还原回收站文件") {
            return fail(buf, len, -5, &e);
        }
        let Some(path) = undo_journal_path() else {
            return fail(buf, len, -3, "无法定位用户数据目录");
        };
        match undo_last_cleanup_at(&path) {
            Ok((restored, failed)) => {
                let msg = if restored == 0 {
                    "还原失败"
                } else if failed.is_empty() {
                    "已还原上次清理"
                } else {
                    "部分还原完成"
                };
                ok(
                    buf,
                    len,
                    msg,
                    serde_json::json!({
                        "restored": restored,
                        "failed": failed,
                        "remaining": failed.len()
                    }),
                )
            }
            Err(e) => fail(buf, len, -3, &e),
        }
    })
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
        let use_trash = r.trash && !r.dry_run;
        let mut trash_entries: Vec<TrashEntry> = Vec::new();
        for p in &r.paths {
            if is_protected(p) {
                failed.push(format!("{}: 系统关键目录，已拒绝", p));
                continue;
            }
            let path = Path::new(p);
            if use_trash {
                if !path.exists() {
                    failed.push(format!("{}: 不存在", p));
                    continue;
                }
                let bytes = cleanup_path_bytes(path);
                let files = if path.is_dir() {
                    let mut f = 0u64;
                    let mut b = 0u64;
                    walk_stat(path, &mut f, &mut b, 0);
                    f
                } else {
                    1
                };
                match move_to_trash(path) {
                    Ok(dest) => {
                        deleted += 1;
                        freed += bytes;
                        CLEAN_FILES.fetch_add(files, Ordering::Relaxed);
                        trash_entries.push(TrashEntry {
                            original: p.clone(),
                            trashed: dest.to_string_lossy().to_string(),
                        });
                    }
                    Err(e) => failed.push(format!("{}: {}", p, e)),
                }
                continue;
            }
            wipe(path, r.dry_run, &mut deleted, &mut freed, &mut failed);
        }
        let mut undo_available = false;
        if use_trash && !trash_entries.is_empty() {
            if let Some(journal) = undo_journal_path() {
                undo_available = write_undo_journal(&journal, &trash_entries).is_ok();
            }
        }
        ok(
            buf,
            len,
            if r.dry_run {
                "预演完成（未删除）"
            } else if use_trash {
                "已移入回收站"
            } else {
                "清理完成"
            },
            serde_json::json!({
                "deleted_files": deleted,
                "freed_bytes": freed,
                "failed": failed,
                "dry_run": r.dry_run,
                "trash": use_trash,
                "undo_available": undo_available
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
        "pyas_ml" | "ml" => {
            return crate::pyas_ml::scan_file(target).map(|(bad, hits, _)| (bad, hits));
        }
        "cloud" => return crate::cloud::scan_single(Path::new(target)),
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
        for p in cleanup_ext::expand_any(raw) {
            let s = p.to_string_lossy().to_string();
            if is_protected(&s) {
                continue;
            }
            wipe(&p, false, &mut deleted, &mut freed, &mut failed);
        }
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

            let ext0_early = unsafe { __cpuid(0x8000_0000) }.eax;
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
            push(edx & (1 << 23) != 0, "MMX", &mut flags);
            push(edx & (1 << 25) != 0, "SSE", &mut flags);
            push(edx & (1 << 26) != 0, "SSE2", &mut flags);
            push(ecx & (1 << 0) != 0, "SSE3", &mut flags);
            push(ecx & (1 << 1) != 0, "PCLMULQDQ", &mut flags);
            push(ecx & (1 << 3) != 0, "MONITOR/MWAIT", &mut flags);
            push(ecx & (1 << 9) != 0, "SSSE3", &mut flags);
            push(ecx & (1 << 19) != 0, "SSE4.1", &mut flags);
            push(ecx & (1 << 20) != 0, "SSE4.2", &mut flags);
            push(ecx & (1 << 22) != 0, "MOVBE", &mut flags);
            push(ecx & (1 << 23) != 0, "POPCNT", &mut flags);
            push(ecx & (1 << 25) != 0, "AES-NI", &mut flags);
            push(ecx & (1 << 26) != 0, "XSAVE", &mut flags);
            push(ecx & (1 << 27) != 0, "OSXSAVE", &mut flags);
            push(ecx & (1 << 28) != 0, "AVX", &mut flags);
            push(ecx & (1 << 29) != 0, "F16C", &mut flags);
            push(ecx & (1 << 30) != 0, "RDRAND", &mut flags);
            push(ecx & (1 << 31) != 0, "超虚拟化(Hypervisor)", &mut flags);
            push(ecx & (1 << 12) != 0, "FMA3", &mut flags);

            if max_leaf >= 7 {
                let l7 = unsafe { std::arch::x86_64::__cpuid_count(7, 0) };
                push(l7.ebx & (1 << 3) != 0, "BMI1", &mut flags);
                push(l7.ebx & (1 << 5) != 0, "AVX2", &mut flags);
                push(l7.ebx & (1 << 8) != 0, "BMI2", &mut flags);
                push(l7.ebx & (1 << 18) != 0, "RDSEED", &mut flags);
                push(l7.ebx & (1 << 19) != 0, "ADX", &mut flags);
                push(l7.ebx & (1 << 29) != 0, "SHA", &mut flags);
                push(l7.ebx & (1 << 16) != 0, "AVX-512F", &mut flags);
                push(l7.ebx & (1 << 17) != 0, "AVX-512DQ", &mut flags);
                push(l7.ebx & (1 << 21) != 0, "AVX-512IFMA", &mut flags);
                push(l7.ebx & (1 << 26) != 0, "AVX-512PF", &mut flags);
                push(l7.ebx & (1 << 27) != 0, "AVX-512ER", &mut flags);
                push(l7.ebx & (1 << 28) != 0, "AVX-512CD", &mut flags);
                push(l7.ebx & (1 << 30) != 0, "AVX-512BW", &mut flags);
                push(l7.ebx & (1 << 31) != 0, "AVX-512VL", &mut flags);
                push(l7.ecx & (1 << 1) != 0, "AVX-512VBMI", &mut flags);
                push(l7.ecx & (1 << 6) != 0, "AVX-512VBMI2", &mut flags);
                push(l7.ecx & (1 << 8) != 0, "GFNI", &mut flags);
                push(l7.ecx & (1 << 9) != 0, "VAES", &mut flags);
                push(l7.ecx & (1 << 10) != 0, "VPCLMULQDQ", &mut flags);
                push(l7.ecx & (1 << 11) != 0, "AVX-512VNNI", &mut flags);
                push(l7.ecx & (1 << 12) != 0, "AVX-512BITALG", &mut flags);
                push(l7.ecx & (1 << 14) != 0, "AVX-512VPOPCNTDQ", &mut flags);
                push(l7.edx & (1 << 2) != 0, "AVX-5124VNNIW", &mut flags);
                push(l7.edx & (1 << 3) != 0, "AVX-5124FMAPS", &mut flags);
                push(l7.edx & (1 << 4) != 0, "FMA4(AMD)", &mut flags);
                push(l7.edx & (1 << 8) != 0, "AVX-VNNI", &mut flags);
                push(l7.edx & (1 << 22) != 0, "AMX-BF16", &mut flags);
                push(l7.edx & (1 << 24) != 0, "AMX-TILE", &mut flags);
                push(l7.edx & (1 << 25) != 0, "AMX-INT8", &mut flags);
                let l7a = unsafe { std::arch::x86_64::__cpuid_count(7, 1) };
                push(l7a.eax & (1 << 4) != 0, "AVX-VNNI-INT8", &mut flags);
                push(l7a.edx & (1 << 14) != 0, "AVX-VNNI-INT16", &mut flags);
                push(l7a.edx & (1 << 22) != 0, "AVX512-FP16", &mut flags);
                push(l7a.edx & (1 << 23) != 0, "AVX512-BF16", &mut flags);
            }
            if ext0_early >= 0x8000_0001 {
                let le = unsafe { __cpuid(0x8000_0001) };
                push(le.ecx & (1 << 5) != 0, "LZCNT", &mut flags);
                push(le.ecx & (1 << 6) != 0, "SSE4A", &mut flags);
                push(le.edx & (1 << 11) != 0, "SYSCALL", &mut flags);
                push(le.edx & (1 << 29) != 0, "LM(64位长模式)", &mut flags);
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
        let physical_cores = {
            let sys = hw_system().lock().unwrap_or_else(|e| e.into_inner());
            sys.physical_core_count().unwrap_or(0)
        };
        let logical_cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        // 运行时实际可用的 SIMD 指令集档位（由标准库 CPUID 探测，保证当前 CPU/OS 真能执行）
        let mut runtime_simd: Vec<&str> = Vec::new();
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("sse2") { runtime_simd.push("sse2"); }
            if std::arch::is_x86_feature_detected!("sse4.1") { runtime_simd.push("sse4.1"); }
            if std::arch::is_x86_feature_detected!("sse4.2") { runtime_simd.push("sse4.2"); }
            if std::arch::is_x86_feature_detected!("avx") { runtime_simd.push("avx"); }
            if std::arch::is_x86_feature_detected!("avx2") { runtime_simd.push("avx2"); }
            if std::arch::is_x86_feature_detected!("fma") { runtime_simd.push("fma"); }
            if std::arch::is_x86_feature_detected!("avx512f") { runtime_simd.push("avx512f"); }
            if std::arch::is_x86_feature_detected!("avx512bw") { runtime_simd.push("avx512bw"); }
            if std::arch::is_x86_feature_detected!("avx512vl") { runtime_simd.push("avx512vl"); }
            if std::arch::is_x86_feature_detected!("aes") { runtime_simd.push("aes"); }
            if std::arch::is_x86_feature_detected!("sha") { runtime_simd.push("sha"); }
            if std::arch::is_x86_feature_detected!("bmi2") { runtime_simd.push("bmi2"); }
        }
        let simd_tier = if runtime_simd.contains(&"avx512f") && runtime_simd.contains(&"avx512bw") {
            "AVX-512"
        } else if runtime_simd.contains(&"avx2") {
            "AVX2"
        } else if runtime_simd.contains(&"sse4.2") {
            "SSE4.2"
        } else if runtime_simd.contains(&"sse2") {
            "SSE2"
        } else {
            "基础/NEON"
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
                "logical_cpus": logical_cpus,
                "physical_cores": physical_cores,
                "simd_tier": simd_tier,
                "simd_runtime_flags": runtime_simd,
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

/// 程序自检：启动第一件事，确认自己没被改过。
/// 比对安装目录 manifest.json 里每个文件的 SHA-256，再读 Windows 数字签名状态。
/// 任何一项对不上就返回 ok=false + 可疑文件列表，前端直接拦在启动页。
#[no_mangle]
pub extern "C" fn self_check(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let exe = std::env::current_exe().unwrap_or_default();
        let dir = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let manifest = dir.join("manifest.json");
        let mut bad: Vec<String> = Vec::new();
        let mut checked = 0usize;
        let mut manifest_found = false;

        if manifest.exists() {
            manifest_found = true;
            if let Ok(text) = fs::read_to_string(&manifest) {
                if let Ok(v) = serde_json::from_str::<Value>(&text) {
                    if let Some(files) = v.get("files").and_then(|f| f.as_array()) {
                        // 以前：for 循环串行，一个文件算完再算下一个。
                        // 安装目录里 Flutter 运行时 + 资源有上百个文件、几百 MiB，
                        // 单线程 SHA-256 大约 500 MB/s，启动要白等 1 秒以上。
                        // 现在每个文件独立并行（rayon，线程数 = 逻辑核 - 1，
                        // 与查杀线程池同策略，留一核给 UI），结果按下标归位。
                        // 另外先用 size 预筛：大小不同直接判「不符」，不算哈希。
                        struct Entry {
                            rel: String,
                            full: PathBuf,
                            want: String,
                            size: Option<u64>,
                        }
                        let mut entries: Vec<Entry> = Vec::with_capacity(files.len());
                        for f in files {
                            let rel = f.get("path").and_then(|x| x.as_str()).unwrap_or("");
                            let want = f.get("sha256").and_then(|x| x.as_str()).unwrap_or("");
                            if rel.is_empty() || want.is_empty() {
                                continue;
                            }
                            // 清单里的相对路径不许逃出安装目录
                            let norm = rel.replace('\\', "/");
                            if norm.starts_with('/')
                                || norm.contains(':')
                                || norm.split('/').any(|s| s == ".." || s.is_empty())
                            {
                                bad.push(format!("{rel} 清单路径不合法"));
                                continue;
                            }
                            entries.push(Entry {
                                rel: rel.to_string(),
                                full: dir.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR)),
                                want: want.to_ascii_lowercase(),
                                size: f.get("size").and_then(|x| x.as_u64()),
                            });
                        }
                        let results: Vec<(usize, bool, bool)> = entries
                            .par_iter()
                            .enumerate()
                            .map(|(i, e)| {
                                let Ok(md) = fs::metadata(&e.full) else {
                                    return (i, false, false); // 缺失
                                };
                                // size 预筛：大小对不上就不必再花几百毫秒算哈希
                                if let Some(sz) = e.size {
                                    if md.len() != sz {
                                        return (i, false, true); // 存在但不符
                                    }
                                }
                                match crate::engines::sha256_std(&e.full) {
                                    Ok(h) => (i, true, h.eq_ignore_ascii_case(&e.want)),
                                    Err(_) => (i, false, true),
                                }
                            })
                            .collect();
                        // 按清单原顺序输出，方便和 manifest 对照
                        for (i, e) in entries.iter().enumerate() {
                            let (_, exists, matches) = results[i];
                            if !exists {
                                bad.push(format!("{} 缺失", e.rel));
                            } else if !matches {
                                bad.push(format!("{} 哈希不符", e.rel));
                            }
                        }
                        checked = entries.len();
                    }
                }
            }
        }

        // 签名状态：PowerShell 冷启动 1~2 秒，是自检里最慢的一步。
        // 签名只跟 exe 本身有关，用「exe 大小 + mtime」做键缓存：
        // exe 没变就用上次结果；被替换/覆盖（大小或时间变了）才重新查。
        let mut sig_status = String::from("未校验");
        #[cfg(windows)]
        {
            let exe_key = fs::metadata(&exe)
                .ok()
                .map(|m| {
                    (
                        m.len(),
                        m.modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs())
                            .unwrap_or(0),
                    )
                });
            static SIG_CACHE: std::sync::Mutex<Option<((u64, u64), String)>> =
                std::sync::Mutex::new(None);
            let mut cached: Option<String> = None;
            if let Some(k) = exe_key {
                if let Ok(g) = SIG_CACHE.lock() {
                    if let Some((ck, cv)) = g.as_ref() {
                        if *ck == k {
                            cached = Some(cv.clone());
                        }
                    }
                }
            }
            sig_status = match cached {
                Some(s) => s,
                None => {
                    let script = format!(
                        "try {{ $s = Get-AuthenticodeSignature -FilePath '{}';                  [pscustomobject]@{{ status = \"$($s.Status)\"; signer = \"$($s.SignerCertificate.Subject)\" }}                  | ConvertTo-Json -Compress }} catch {{ '{{}}' }}",
                        exe.to_string_lossy().replace('\'', "''")
                    );
                    let s = crate::proc::ps_json(&script)
                        .ok()
                        .and_then(|v| {
                            v.get("status")
                                .and_then(|x| x.as_str())
                                .map(|x| x.to_string())
                        })
                        .unwrap_or_else(|| "Unknown".to_string());
                    if let Some(k) = exe_key {
                        if let Ok(mut g) = SIG_CACHE.lock() {
                            *g = Some((k, s.clone()));
                        }
                    }
                    s
                }
            };
        }

        // 自身哈希用标准 SHA-256：这个值会显示给用户，可能被拿去 VirusTotal 比对
        let exe_sha = crate::engines::sha256_std(&exe).unwrap_or_default();
        let ok_flag = bad.is_empty();
        ok(
            buf,
            len,
            if ok_flag { "自检通过" } else { "自检发现文件被改动" },
            serde_json::json!({
                "ok": ok_flag,
                "exe": exe.to_string_lossy(),
                "sha256": exe_sha,
                "manifest": manifest_found,
                "files_checked": checked,
                "bad": bad,
                "signature": sig_status,
                "note": "哈希比对依赖安装目录的 manifest.json；源码版没有清单时只做签名与自身哈希显示",
            }),
        )
    })
}

/// 安全体检：系统自带防护有没有开、有没有报错、自动播放关没关。
/// Windows 看安全中心/Defender/防火墙/UAC/SmartScreen/自动播放；
/// Linux 看 ufw/firewalld/SELinux/AppArmor 与自动挂载；
/// macOS 看应用防火墙/Gatekeeper/SIP/FileVault/安全下载自动打开。
#[no_mangle]
pub extern "C" fn security_posture(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let mut issues: Vec<String> = Vec::new();

        #[cfg(windows)]
        {
            let script = r#"
$mp = $null
try { $mp = Get-MpComputerStatus } catch {}
$fw = @()
try { $fw = Get-NetFirewallProfile | ForEach-Object { @{ name = $_.Name; on = [bool]$_.Enabled } } } catch {}
$av = @()
try { $av = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { @{ name = $_.displayName; state = $_.productState } } } catch {}
$uac = 1
try { $uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA } catch {}
$ss = 1
try { $ss = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AppHost' -Name EnableWebContentEvaluation -EA SilentlyContinue).EnableWebContentEvaluation } catch {}
$ap = 0
try { $ap = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers' -Name DisableAutoplay -EA SilentlyContinue).DisableAutoplay } catch {}
$fwtype = "$env:firmware_type"
$sb = -1
try { $sb = [int](Confirm-SecureBootUEFI) } catch { $sb = -1 }
$tpm = 0
$tpmpresent = $false
try {
  $t = Get-Tpm
  $tpmpresent = [bool]$t.TpmPresent
  $tpm = if ($t.TpmEnabled -and $t.TpmActivated) { 1 } else { 0 }
} catch {
  try {
    $w = Get-CimInstance -Namespace root\CIMV2\Security\MicrosoftTpm -ClassName Win32_Tpm -EA SilentlyContinue
    $tpmpresent = ($null -ne $w)
    $tpm = if ($w -and $w.IsEnabled_InitialValue -and $w.IsActivated_InitialValue) { 1 } else { 0 }
  } catch {}
}
[pscustomobject]@{
  av_on = if ($mp) { [bool]$mp.AntivirusEnabled } else { $false }
  rt_on = if ($mp) { [bool]$mp.RealTimeProtectionEnabled } else { $false }
  sig_age = if ($mp) { [int]$mp.AntivirusSignatureAge } else { -1 }
  tamper = if ($mp) { [bool]$mp.IsTamperProtected } else { $false }
  fw = $fw
  products = $av
  uac = [int]$uac
  smartscreen = [int]$ss
  autoplay_disabled = [int]$ap
  firmware = $fwtype
  secure_boot = $sb
  tpm_present = $tpmpresent
  tpm_ready = [int]$tpm
} | ConvertTo-Json -Compress -Depth 4
"#;
            let v = match crate::proc::ps_json(script) {
                Ok(v) => v,
                Err(e) => return fail(buf, len, -3, &format!("安全体检失败: {e}")),
            };
            let av_on = v.get("av_on").and_then(|x| x.as_bool()).unwrap_or(false);
            let rt_on = v.get("rt_on").and_then(|x| x.as_bool()).unwrap_or(false);
            let sig_age = v.get("sig_age").and_then(|x| x.as_i64()).unwrap_or(-1);
            let uac = v.get("uac").and_then(|x| x.as_i64()).unwrap_or(1);
            let ss = v.get("smartscreen").and_then(|x| x.as_i64()).unwrap_or(1);
            let ap = v.get("autoplay_disabled").and_then(|x| x.as_i64()).unwrap_or(0);

            let fw_list = v.get("fw").cloned().unwrap_or(Value::Array(vec![]));
            let fw_arr = match fw_list {
                Value::Array(a) => a,
                other => vec![other],
            };
            let mut fw_on_all = !fw_arr.is_empty();
            for f in fw_arr.iter() {
                let on = f.get("on").and_then(|x| x.as_bool()).unwrap_or(false);
                let n = f.get("name").and_then(|x| x.as_str()).unwrap_or("");
                if !on {
                    fw_on_all = false;
                    issues.push(format!("防火墙 {n} 档未开启"));
                }
            }
            if !av_on {
                issues.push("Defender 防病毒未启用".into());
            }
            if !rt_on {
                issues.push("Defender 实时保护未开启".into());
            }
            if sig_age > 3 {
                issues.push(format!("病毒库已 {sig_age} 天未更新"));
            }
            if uac == 0 {
                issues.push("UAC 用户账户控制已关闭".into());
            }
            if ss == 0 {
                issues.push("SmartScreen 已关闭".into());
            }
            if ap == 0 {
                issues.push("自动播放未关闭（U 盘插入会自动运行）".into());
            }
            let firmware = v.get("firmware").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let sb = v.get("secure_boot").and_then(|x| x.as_i64()).unwrap_or(-1);
            let tpm_present = v.get("tpm_present").and_then(|x| x.as_bool()).unwrap_or(false);
            let tpm_ready = v.get("tpm_ready").and_then(|x| x.as_i64()).unwrap_or(0) == 1;
            let legacy_boot = firmware.eq_ignore_ascii_case("Legacy") || firmware.is_empty();
            if legacy_boot {
                issues.push("当前是 Legacy/BIOS 启动；若主板支持 UEFI，建议进 BIOS 改成 UEFI 启动（UEFI+GPT+Secure Boot 能挡引导区病毒）".into());
            } else if sb == 0 {
                issues.push("UEFI 已启用但 Secure Boot 关闭，建议在 BIOS 里打开".into());
            }
            if !tpm_present {
                issues.push("未检测到 TPM；较新主板可在 BIOS 里打开 TPM/PTT/fTPM 以支持 BitLocker 与 Win11".into());
            } else if !tpm_ready {
                issues.push("TPM 已存在但未启用/未激活，建议在 BIOS 里开启或清除后重新激活".into());
            }

            ok(
                buf,
                len,
                if issues.is_empty() { "安全体检通过" } else { "安全体检发现问题" },
                serde_json::json!({
                    "platform": "windows",
                    "av_on": av_on,
                    "realtime_on": rt_on,
                    "signature_age_days": sig_age,
                    "firewall_all_on": fw_on_all,
                    "uac": uac == 1,
                    "smartscreen": ss == 1,
                    "autoplay_disabled": ap == 1,
                    "firmware": firmware,
                    "secure_boot": sb,
                    "tpm_present": tpm_present,
                    "tpm_ready": tpm_ready,
                    "issues": issues,
                }),
            )
        }

        #[cfg(target_os = "linux")]
        {
            let run = |args: &[&str]| -> String {
                crate::proc::cmd(args[0])
                    .args(&args[1..])
                    .output()
                    .map(|o| {
                        let mut t = String::from_utf8_lossy(&o.stdout).to_string();
                        t.push_str(&String::from_utf8_lossy(&o.stderr));
                        t
                    })
                    .unwrap_or_default()
            };
            let ufw_txt = run(&["ufw", "status"]);
            let ufw_on = ufw_txt.to_ascii_lowercase().contains("status: active");
            let fwd_txt = run(&["systemctl", "is-active", "firewalld"]);
            let fwd_on = fwd_txt.trim() == "active";
            let selinux = run(&["getenforce"]).trim().to_string();
            let apparmor = run(&["aa-status", "--enabled"]).trim().to_string();
            let automount = run(&["gsettings", "get", "org.gnome.desktop.media-handling", "automount"]);
            let automount_on = automount.trim() == "true";

            if !ufw_on && !fwd_on {
                issues.push("ufw 与 firewalld 都没有启用".into());
            }
            if selinux.is_empty() || selinux.eq_ignore_ascii_case("disabled") {
                if apparmor.is_empty() {
                    issues.push("SELinux/AppArmor 都没有启用".into());
                }
            }
            if automount_on {
                issues.push("自动挂载已开启，插盘会自动挂上".into());
            }
            let efi = Path::new("/sys/firmware/efi").exists();
            let tpm = Path::new("/dev/tpm0").exists() || Path::new("/dev/tpmrm0").exists();
            if !efi {
                issues.push("当前是 Legacy 引导；支持 UEFI 的机器建议改用 UEFI 引导".into());
            }
            if !tpm {
                issues.push("未发现 TPM 设备（/dev/tpm0），可在 BIOS 中开启 fTPM/PTT".into());
            }
            ok(
                buf,
                len,
                if issues.is_empty() { "安全体检通过" } else { "安全体检发现问题" },
                serde_json::json!({
                    "platform": "linux",
                    "ufw": ufw_on,
                    "firewalld": fwd_on,
                    "selinux": selinux,
                    "apparmor": !apparmor.is_empty(),
                    "automount": automount_on,
                    "efi": efi,
                    "tpm": tpm,
                    "issues": issues,
                }),
            )
        }

        #[cfg(target_os = "macos")]
        {
            let run = |args: &[&str]| -> String {
                crate::proc::cmd(args[0])
                    .args(&args[1..])
                    .output()
                    .map(|o| {
                        let mut t = String::from_utf8_lossy(&o.stdout).to_string();
                        t.push_str(&String::from_utf8_lossy(&o.stderr));
                        t
                    })
                    .unwrap_or_default()
            };
            let fw = run(&["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]);
            let fw_on = fw.contains("enabled") && !fw.contains("disabled");
            let gk = run(&["spctl", "--status"]);
            let gk_on = gk.contains("enabled");
            let sip = run(&["csrutil", "status"]);
            let sip_on = sip.contains("enabled");
            let fv = run(&["fdesetup", "status"]);
            let fv_on = fv.contains("On");
            let auto_open = run(&["defaults", "read", "com.apple.Safari", "AutoOpenSafeDownloads"]);
            let auto_on = auto_open.trim() == "1";

            if !fw_on {
                issues.push("应用防火墙未开启".into());
            }
            if !gk_on {
                issues.push("Gatekeeper 未开启".into());
            }
            if !sip_on {
                issues.push("SIP 系统完整性保护未开启".into());
            }
            if !fv_on {
                issues.push("FileVault 磁盘加密未开启".into());
            }
            if auto_on {
                issues.push("Safari 会自动打开“安全的”下载文件".into());
            }
            let efi = Path::new("/sys/firmware/efi").exists() || cfg!(target_arch = "aarch64");
            if !efi {
                issues.push("未检测到 UEFI 固件信息（旧款 Intel Mac）".into());
            }
            ok(
                buf,
                len,
                if issues.is_empty() { "安全体检通过" } else { "安全体检发现问题" },
                serde_json::json!({
                    "platform": "macos",
                    "firewall": fw_on,
                    "gatekeeper": gk_on,
                    "sip": sip_on,
                    "filevault": fv_on,
                    "auto_open_downloads": auto_on,
                    "efi": efi,
                    "issues": issues,
                }),
            )
        }

        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = (buf, len);
            fail(buf, len, -2, "当前系统不支持安全体检")
        }
    })
}

/// 关闭/开启自动播放（Windows 写 HKCU，Linux 改 GNOME 自动挂载，macOS 改 Safari 自动打开）
#[no_mangle]
pub extern "C" fn autoplay_set(off: i32, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let want_off = off != 0;
        #[cfg(windows)]
        {
            let val = if want_off { "1" } else { "0" };
            let o = crate::proc::cmd("reg")
                .args([
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers",
                    "/v",
                    "DisableAutoplay",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    val,
                    "/f",
                ])
                .output();
            match o {
                Ok(x) if x.status.success() => ok(
                    buf,
                    len,
                    if want_off { "已关闭自动播放" } else { "已开启自动播放" },
                    serde_json::json!({ "autoplay_disabled": want_off }),
                ),
                _ => fail(buf, len, -3, "写入注册表失败（可能需要管理员）"),
            }
        }
        #[cfg(target_os = "linux")]
        {
            let v = if want_off { "false" } else { "true" };
            let o = crate::proc::cmd("gsettings")
                .args(["set", "org.gnome.desktop.media-handling", "automount", v])
                .output();
            match o {
                Ok(x) if x.status.success() => ok(
                    buf,
                    len,
                    if want_off { "已关闭自动挂载" } else { "已开启自动挂载" },
                    serde_json::json!({ "automount": !want_off }),
                ),
                _ => fail(buf, len, -3, "gsettings 执行失败"),
            }
        }
        #[cfg(target_os = "macos")]
        {
            let v = if want_off { "false" } else { "true" };
            let o = crate::proc::cmd("defaults")
                .args(["write", "com.apple.Safari", "AutoOpenSafeDownloads", "-bool", v])
                .output();
            match o {
                Ok(x) if x.status.success() => ok(
                    buf,
                    len,
                    if want_off { "已关闭自动打开下载文件" } else { "已开启自动打开下载文件" },
                    serde_json::json!({ "auto_open": !want_off }),
                ),
                _ => fail(buf, len, -3, "defaults 执行失败"),
            }
        }
    })
}

/// 驱动检测：厂商是否官方、签名状态、驱动日期，按风险分档
#[no_mangle]
pub extern "C" fn driver_check(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let script = r#"
$known = 'Microsoft','Intel','NVIDIA','AMD','Advanced Micro','Realtek','Qualcomm','Broadcom','Dell','HP','Lenovo','ASUS','Acer','MSI','Samsung','Kingston','MediaTek','Synaptics','ELAN','Wacom','Logitech','Corsair','Razer','SteelSeries','Toshiba','Fujitsu','Panasonic','Sony','Apple','Google','Marvell','Aquantia','Killer','Rivet'
$out = @()
foreach ($d in Get-CimInstance Win32_PnPSignedDriver) {
  if (-not $d.DeviceName) { continue }
  $prov = "$($d.DriverProviderName)"
  $official = $false
  foreach ($k in $known) { if ($prov -like "*$k*") { $official = $true; break } }
  $out += [pscustomobject]@{
    name     = "$($d.DeviceName)"
    provider = $prov
    version  = "$($d.DriverVersion)"
    date     = "$($d.DriverDate)"
    signed   = [bool]$d.IsSigned
    official = $official
    cls      = "$($d.DeviceClass)"
  }
}
$out | ConvertTo-Json -Compress -Depth 3
"#;
            let v = match crate::proc::ps_json(script) {
                Ok(v) => v,
                Err(e) => return fail(buf, len, -3, &format!("驱动枚举失败: {e}")),
            };
            let list = match v {
                Value::Array(a) => a,
                other => vec![other],
            };
            let bad_providers = [
                "未知", "Unknown", "To Be Filled", "OEM", "Microsoft Basic", "Generic",
            ];
            let mut items = Vec::new();
            let (mut high, mut mid, mut okc) = (0usize, 0usize, 0usize);
            for it in list {
                let name = it.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let provider = it.get("provider").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let version = it.get("version").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let date = it.get("date").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let signed = it.get("signed").and_then(|x| x.as_bool()).unwrap_or(false);
                let official = it.get("official").and_then(|x| x.as_bool()).unwrap_or(false);
                let cls = it.get("cls").and_then(|x| x.as_str()).unwrap_or("").to_string();

                let mut risk = 0u32;
                let mut reasons: Vec<String> = Vec::new();
                if !signed {
                    risk += 6;
                    reasons.push("驱动未签名".into());
                }
                if !official {
                    risk += 3;
                    reasons.push(format!("厂商不在官方白名单（{provider}）"));
                }
                if bad_providers.iter().any(|b| provider.contains(b)) {
                    risk += 2;
                    reasons.push("厂商信息缺失/通用驱动".into());
                }
                if date.is_empty() {
                    risk += 1;
                    reasons.push("日期未知".into());
                }
                let level = if risk >= 6 {
                    high += 1;
                    "高"
                } else if risk >= 3 {
                    mid += 1;
                    "中"
                } else {
                    okc += 1;
                    "低"
                };
                items.push(serde_json::json!({
                    "name": name,
                    "provider": provider,
                    "version": version,
                    "date": date,
                    "signed": signed,
                    "official": official,
                    "class": cls,
                    "risk": level,
                    "reasons": reasons,
                }));
            }
            ok(
                buf,
                len,
                "驱动检测完成",
                serde_json::json!({
                    "total": items.len(),
                    "high": high,
                    "mid": mid,
                    "low": okc,
                    "items": items,
                    "note": "官方判定按厂商白名单，签名读 IsSigned；不等于逐文件验证签名链",
                }),
            )
        }
        #[cfg(not(windows))]
        {
            let _ = (buf, len);
            fail(buf, len, -2, "驱动检测仅支持 Windows")
        }
    })
}

/// 内存安全检测：内存条信息 + 内存完整性(HVCI) + 当前占用
#[no_mangle]
pub extern "C" fn mem_check(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let script = r#"
$mods = @()
foreach ($m in Get-CimInstance Win32_PhysicalMemory) {
  $mods += [pscustomobject]@{
    slot     = "$($m.DeviceLocator)"
    size_gb  = [math]::Round($m.Capacity/1GB,1)
    speed    = $m.Speed
    maker    = "$($m.Manufacturer)"
    part     = "$($m.PartNumber)".Trim()
    voltage  = $m.ConfiguredVoltage
  }
}
$hvci = 0
try { $hvci = (Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard).SecurityServicesRunning } catch {}
[pscustomobject]@{ mods = $mods; hvci = $hvci } | ConvertTo-Json -Compress -Depth 4
"#;
            let v = match crate::proc::ps_json(script) {
                Ok(v) => v,
                Err(e) => return fail(buf, len, -3, &format!("内存读取失败: {e}")),
            };
            let mods = v
                .get("mods")
                .cloned()
                .unwrap_or(Value::Array(vec![]));
            let mod_list = match mods {
                Value::Array(a) => a,
                other => vec![other],
            };
            let hvci_raw = v.get("hvci").cloned().unwrap_or(Value::Number(0.into()));
            let hvci_on = match &hvci_raw {
                Value::Array(a) => a.iter().any(|x| x.as_u64() == Some(2)),
                Value::Number(n) => n.as_u64().map(|x| x == 2).unwrap_or(false),
                _ => false,
            };
            let total_gb: f64 = mod_list
                .iter()
                .filter_map(|m| m.get("size_gb").and_then(|x| x.as_f64()))
                .sum();
            let speeds: Vec<u64> = mod_list
                .iter()
                .filter_map(|m| m.get("speed").and_then(|x| x.as_u64()))
                .collect();
            let mixed_speed = speeds.len() > 1
                && speeds.iter().max() != speeds.iter().min();
            let mut risks: Vec<String> = Vec::new();
            if !hvci_on {
                risks.push("内存完整性(HVCI)未运行，内核攻击面更大".into());
            }
            if mixed_speed {
                risks.push("内存条频率不一致，会按最低频率跑".into());
            }
            if mod_list.len() == 1 {
                risks.push("只有一条内存，未组双通道".into());
            }
            let (load, used) = {
                let mut sys = hw_system().lock().unwrap_or_else(|e| e.into_inner());
                sys.refresh_memory();
                (
                    round1(sys.global_cpu_info().cpu_usage()),
                    round1(sys.used_memory() as f32 / 1073741824.0),
                )
            };
            let _ = load;
            ok(
                buf,
                len,
                "内存检测完成",
                serde_json::json!({
                    "modules": mod_list,
                    "module_count": mod_list.len(),
                    "total_gb": (total_gb * 10.0).round() / 10.0,
                    "used_gb": used,
                    "hvci": hvci_on,
                    "risks": risks,
                    "note": "内存完整性关闭会影响内核防护强度；硬件颗粒健康需跑 MemTest 或 Windows 内存诊断",
                }),
            )
        }
        #[cfg(not(windows))]
        {
            let _ = (buf, len);
            fail(buf, len, -2, "内存检测仅支持 Windows")
        }
    })
}

/// U 盘查杀：插上就扫 autorun.inf 与根目录可执行文件，命中规则/黑名单就报
#[no_mangle]
pub extern "C" fn usb_audit(letter: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let drive = cstr(letter).unwrap_or_default();
        let root = if drive.trim().is_empty() {
            String::new()
        } else {
            let d = drive.trim().trim_end_matches('\\');
            if d.contains(':') { format!("{d}\\") } else { format!("{d}:\\") }
        };
        if root.is_empty() {
            return fail(buf, len, -1, "缺少盘符");
        }
        #[cfg(windows)]
        {
            let mut findings: Vec<serde_json::Value> = Vec::new();
            let autorun = Path::new(&root).join("autorun.inf");
            if autorun.exists() {
                let txt = fs::read_to_string(&autorun).unwrap_or_default();
                findings.push(serde_json::json!({
                    "kind": "autorun",
                    "path": autorun.to_string_lossy(),
                    "detail": format!("发现 autorun.inf：{}", txt.lines().take(2).collect::<Vec<_>>().join(" | ")),
                    "risk": "高",
                }));
            }
            let mut scanned = 0usize;
            let t0 = std::time::Instant::now();
            if let Ok(rd) = fs::read_dir(&root) {
                for e in rd.flatten() {
                    if t0.elapsed().as_secs() > 8 || scanned > 300 {
                        break;
                    }
                    let p = e.path();
                    if !p.is_file() {
                        continue;
                    }
                    let ext = p
                        .extension()
                        .map(|x| x.to_string_lossy().to_ascii_lowercase())
                        .unwrap_or_default();
                    if !matches!(ext.as_str(), "exe" | "com" | "scr" | "bat" | "cmd" | "vbs" | "js" | "lnk" | "ps1") {
                        continue;
                    }
                    scanned += 1;
                    let name = p.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
                    let mut risk = "低";
                    let mut why: Vec<String> = Vec::new();
                    if name.matches('.').count() >= 2 {
                        risk = "中";
                        why.push("多扩展名伪装".to_string());
                    }
                    if let Some(r) = crate::engines::name_hit(&name) {
                        risk = "高";
                        why.push(format!("文件名命中规则 {r}"));
                    }
                    // 黑名单为空就不必把 U 盘上每个文件都读一遍算哈希
                    if !crate::engines::hash_rules_empty() {
                        if let Ok(h) = crate::engines::sha256_file(&p) {
                            if crate::engines::hash_hit(&h).is_some() {
                                risk = "高";
                                why.push("哈希命中黑名单".to_string());
                            }
                        }
                    }
                    if risk != "低" {
                        findings.push(serde_json::json!({
                            "kind": "file",
                            "path": p.to_string_lossy(),
                            "detail": why.join("；"),
                            "risk": risk,
                        }));
                    }
                }
            }
            let high = findings.iter().filter(|f| f["risk"] == "高").count();
            ok(
                buf,
                len,
                if findings.is_empty() { "U 盘安全" } else { "U 盘发现可疑项" },
                serde_json::json!({
                    "drive": root,
                    "scanned": scanned,
                    "findings": findings,
                    "high": high,
                }),
            )
        }
        #[cfg(not(windows))]
        {
            let _ = (letter, buf, len);
            fail(buf, len, -2, "U 盘查杀仅支持 Windows")
        }
    })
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
            // 以前：无论黑名单是否为空，都先把整个文件读一遍算 SHA-256。
            // 几个 GB 的镜像要等几十秒，而黑名单为空时这个哈希根本用不上。
            // 现在：先看黑名单有没有东西，有才算；并把计算推到启发式之后
            //       （启发式先给出快速结论，大文件哈希放最后）。
            let hash_needed = !crate::engines::hash_rules_empty();
            if hash_needed {
                if let Ok(h) = crate::engines::sha256_file(&pb) {
                    digest = h;
                }
                // 1) 哈希黑名单
                if !digest.is_empty() && crate::engines::hash_hit(&digest).is_some() {
                    score += 10;
                    evidence.push(format!(
                        "哈希命中内置黑名单：{}…",
                        &digest[..digest.len().min(16)]
                    ));
                }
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
static RT_BLOCK: AtomicBool = AtomicBool::new(false);
static RT_AUTOBACKUP: AtomicBool = AtomicBool::new(false);
static RT_STATE: OnceLock<Mutex<RtState>> = OnceLock::new();

struct RtState {
    seen: std::collections::HashMap<u32, String>,
    events: std::collections::VecDeque<(u64, String, String, u32, String)>,
    checks: u64,
    run_snap: std::collections::HashSet<String>,
    drv_snap: std::collections::HashSet<String>,
    usb_snap: std::collections::HashSet<String>,
    usb_drives: std::collections::HashSet<String>,
    inj_snap: std::collections::HashSet<String>,
    cam_snap: String,
    mic_snap: String,
    last_doc_alert: u64,
    last_auto_backup_ms: u64,
}

fn rt_cfg_path() -> PathBuf { crate::ext::cfg_dir().join("realtime.json") }
fn rt_cfg_get(key: &str) -> Option<bool> {
    let t = fs::read_to_string(rt_cfg_path()).ok()?;
    let v: Value = serde_json::from_str(&t).ok()?;
    v.get(key).and_then(|x| x.as_bool())
}
fn rt_cfg_set(key: &str, on: bool) {
    let mut v: Value = fs::read_to_string(rt_cfg_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| serde_json::json!({}));
    if let Some(o) = v.as_object_mut() { o.insert(key.to_string(), serde_json::json!(on)); }
    let _ = fs::write(rt_cfg_path(), v.to_string());
}
fn latest_doc_backup_secs() -> u64 {
    fs::read_dir(crate::ext::cfg_dir().join("ransom_backup")).ok().map(|rd| rd.flatten().filter_map(|e| e.file_name().to_string_lossy().parse::<u64>().ok()).max().unwrap_or(0)).unwrap_or(0)
}

fn rt_state() -> &'static Mutex<RtState> {
    RT_STATE.get_or_init(|| {
        Mutex::new(RtState {
            seen: std::collections::HashMap::new(),
            events: std::collections::VecDeque::new(),
            checks: 0,
            run_snap: std::collections::HashSet::new(),
            drv_snap: std::collections::HashSet::new(),
            usb_snap: std::collections::HashSet::new(),
            usb_drives: std::collections::HashSet::new(),
            inj_snap: std::collections::HashSet::new(),
            cam_snap: String::new(),
            mic_snap: String::new(),
            last_doc_alert: 0,
            last_auto_backup_ms: 0,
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
        // 以前 sys.refresh_processes()：每 3 秒对系统里每个进程都刷
        // 内存 / CPU / 磁盘 I/O 三项采样，几百个进程就是几百次系统调用，
        // 而实时防护只用 exe 路径和名字。只刷 exe（已拿到的进程不再重查），
        // 一次刷新的开销从「几百次采样」降到「只枚举进程表」。
        sys.refresh_processes_specifics(
            sysinfo::ProcessRefreshKind::new().with_exe(sysinfo::UpdateKind::OnlyIfNotSet),
        );
        let now = crate::util::now_millis();
        let mut fresh: Vec<(u32, String, String, String)> = Vec::new();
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
                let cmdline = p.cmd().iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" ");
                fresh.push((pid, name, exe, cmdline));
            }
            // 进程退出要清理，不然 seen 会一直涨
            let alive: std::collections::HashSet<u32> =
                sys.processes().keys().map(|p| p.as_u32()).collect();
            st_ptr.seen.retain(|k, _| alive.contains(k));
        }
        for (pid, name, exe, cmdline) in fresh {
            let mut score = 0u32;
            let mut category = "进程".to_string();
            let mut detail = exe.clone();
            if crate::engines::name_hit(&name).is_some() {
                score += 6;
            }
            // 路径小写只做一次，两个目录判断共用
            let low = exe.to_ascii_lowercase();
            if low.contains("\\temp\\") || low.contains("\\downloads\\") {
                score += 3;
            }
            if low.contains("\\appdata\\local\\temp\\") {
                score += 2;
            }
            // 行为启发式（用户态探测常见无文件/脚本执行链，不拦截只记事件）
            let cl = cmdline.to_ascii_lowercase();
            if !cl.is_empty() {
                let pats = [
                    ("-enc", 4u32), ("-encodedcommand", 4), ("frombase64string", 5),
                    ("downloadstring", 5), ("invoke-expression", 4), ("mshta", 4),
                    ("regsvr32", 3), ("scrobj.dll", 5), ("wmic process call create", 4),
                    ("certutil -urlcache", 4), ("bitsadmin /transfer", 4),
                    ("vssadmin delete shadows", 6), ("wbadmin delete catalog", 6),
                    ("bcdedit /set", 3), ("schtasks /create", 3), ("rundll32 javascript:", 5),
                ];
                for (pat, pts) in pats {
                    if cl.contains(pat) {
                        score += pts;
                        category = "行为".to_string();
                        detail = format!("{exe} | 命令行命中 {pat}");
                        break;
                    }
                }
            }
            if let Some(hit) = crate::pyas_update::match_process(&exe, &cmdline) {
                let pts = if hit.kill || hit.priority >= 150 { 9u32 } else { 6u32 };
                score += pts;
                category = "驱动规则".to_string();
                detail = format!("{exe} | 命中 {} (Code {})", hit.name, hit.code);
            }
            if score > 0 {
                let mut killed = false;
                if RT_BLOCK.load(Ordering::Relaxed) && score >= 6 && cfg!(windows) {
                    let _ = crate::proc::cmd("taskkill")
                        .args(["/F", "/PID", &pid.to_string()])
                        .output();
                    killed = true;
                    detail = format!("{detail} [已自动结束 PID {pid}]");
                    category = "拦截".to_string();
                }
                let _ = killed;
                let mut st = rt_state().lock().unwrap_or_else(|e| e.into_inner());
                if st.events.len() >= 200 {
                    st.events.pop_front();
                }
                st.events.push_back((now, name, detail, score, category));
            }
        }
        // 启动项：每两轮（约 6 秒）对比一次 Run 键
        // reg / sc 子进程各要几十毫秒，以前是在持锁状态下起的，
        // 这期间 realtime_status 读不到锁，界面上的「实时事件」就卡住。
        // 现在先在锁外把数据取回来，再进锁比对。
        {
            let checks = rt_state().lock().unwrap_or_else(|e| e.into_inner()).checks;
            if checks % 2 == 0 {
                let mut now_set = std::collections::HashSet::new();
                for key in [
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
                ] {
                    if let Ok(o) = crate::proc::cmd("reg").args(["query", key]).output() {
                        for line in String::from_utf8_lossy(&o.stdout).lines() {
                            let t = line.trim();
                            if let Some((k, v)) = t.split_once("    REG_SZ    ") {
                                now_set.insert(format!("{k} → {v}"));
                            }
                        }
                    }
                }
                let mut st = rt_state().lock().unwrap_or_else(|e| e.into_inner());
                let added: Vec<String> =
                    now_set.difference(&st.run_snap).take(10).cloned().collect();
                if !st.run_snap.is_empty() {
                    for item in added.iter() {
                        let mut parts = item.splitn(2, " → ");
                        let n = parts.next().unwrap_or("").to_string();
                        let p = parts.next().unwrap_or("").to_string();
                        if st.events.len() >= 200 {
                            st.events.pop_front();
                        }
                        st.events.push_back((now, n, p, 4, "启动项".to_string()));
                    }
                }
                st.run_snap = now_set;
            }

            // 驱动：每十轮（约 30 秒）对比一次已加载驱动名单
            if checks % 10 == 0 {
                let mut now_set = std::collections::HashSet::new();
                if let Ok(o) = crate::proc::cmd("sc")
                    .args(["query", "type=", "driver", "state=", "all"])
                    .output()
                {
                    for line in String::from_utf8_lossy(&o.stdout).lines() {
                        if let Some(n) = line.trim().strip_prefix("SERVICE_NAME:") {
                            now_set.insert(n.trim().to_string());
                        }
                    }
                }
                let mut st = rt_state().lock().unwrap_or_else(|e| e.into_inner());
                let dadd: Vec<String> =
                    now_set.difference(&st.drv_snap).take(10).cloned().collect();
                if !st.drv_snap.is_empty() {
                    for d in dadd.iter() {
                        if st.events.len() >= 200 {
                            st.events.pop_front();
                        }
                        st.events.push_back((now, d.clone(), "新加载驱动".to_string(), 5, "驱动".to_string()));
                    }
                }
                st.drv_snap = now_set;
            }
        }
            // U 盘 autorun.inf / 摄像头麦克风使用记录 / 文档批量改写：每 20 轮（约 60 秒）
            let checks_now = rt_state().lock().unwrap_or_else(|e| e.into_inner()).checks;
            if checks_now % 20 == 0 && cfg!(windows) {
                let mut st = rt_state().lock().unwrap_or_else(|e| e.into_inner());
                let mut new_drive = false;
                let usb_ev: Vec<String> = match crate::tools::usb_scan_value(false) {
                    Ok(v) => {
                        let drives: std::collections::HashSet<String> = v.get("drives").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|h| h.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
                        new_drive = !st.usb_drives.is_empty() && drives.difference(&st.usb_drives).next().is_some();
                        st.usb_drives = drives;
                        v.get("hits").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|h| h.get("file").and_then(|x| x.as_str()).map(|s| s.to_string())).collect()).unwrap_or_default()
                    }
                    Err(_) => Vec::new(),
                };
                let now_usb: std::collections::HashSet<String> = usb_ev.iter().cloned().collect();
                let added_usb: Vec<String> = now_usb.difference(&st.usb_snap).take(5).cloned().collect();
                if !st.usb_snap.is_empty() || !now_usb.is_empty() {
                    for f in added_usb {
                        if st.events.len() >= 200 { st.events.pop_front(); }
                        st.events.push_back((now, "autorun.inf".to_string(), f, 8, "U盘".to_string()));
                    }
                }
                st.usb_snap = now_usb;
                if new_drive {
                    if let Ok(sv) = crate::tools::usb_autoscan_value(30) {
                        let hs = sv.get("hits").and_then(|x| x.as_array()).cloned().unwrap_or_default();
                        let cnt = hs.len();
                        for h in hs.into_iter().take(5) {
                            let f = h.get("file").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let th = h.get("threats").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("; ")).unwrap_or_default();
                            if st.events.len() >= 200 { st.events.pop_front(); }
                            st.events.push_back((now, "U盘插入自动查杀".to_string(), format!("{f}  {th}"), 9, "U盘".to_string()));
                        }
                        if cnt == 0 {
                            if st.events.len() >= 200 { st.events.pop_front(); }
                            st.events.push_back((now, "U盘插入自动查杀".to_string(), format!("扫描 {} 个文件，未发现可疑", sv.get("scanned").and_then(|x| x.as_u64()).unwrap_or(0)), 2, "U盘".to_string()));
                        }
                    }
                }
                for (label, key, field) in [("摄像头", "webcam", 0u8), ("麦克风", "microphone", 1u8)] {
                    let out = crate::proc::cmd("reg").args(["query", &format!(r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{key}"), "/v", "LastUsedTimeStart"]).output();
                    let mut val = String::new();
                    if let Ok(o) = out {
                        for line in String::from_utf8_lossy(&o.stdout).lines() {
                            if line.contains("LastUsedTimeStart") {
                                val = line.split_whitespace().last().unwrap_or("").to_string();
                            }
                        }
                    }
                    let prev = if field == 0 { st.cam_snap.clone() } else { st.mic_snap.clone() };
                    if !val.is_empty() && !prev.is_empty() && prev != val {
                        if st.events.len() >= 200 { st.events.pop_front(); }
                        st.events.push_back((now, format!("{label}访问"), format!("LastUsedTimeStart={val}"), 4, "隐私".to_string()));
                    }
                    if !val.is_empty() { if field == 0 { st.cam_snap = val; } else { st.mic_snap = val; } }
                }
                let inj_hits: Vec<String> = match crate::tools::injection_scan_value() {
                    Ok(v) => {
                        let mut out: Vec<String> = Vec::new();
                        if let Some(a) = v.get("suspicious_modules").and_then(|x| x.as_array()) {
                            for h in a {
                                if let Some(m) = h.get("module").and_then(|x| x.as_str()) {
                                    out.push(format!("进程 {}[{}] 加载 {}", h.get("process").and_then(|x| x.as_str()).unwrap_or("?"), h.get("pid").and_then(|x| x.as_u64()).unwrap_or(0), m));
                                }
                            }
                        }
                        if let Some(a) = v.get("appcert_dlls").and_then(|x| x.as_array()) {
                            for h in a.iter().filter_map(|x| x.as_str()).take(5) { out.push(format!("AppCertDlls={h}")); }
                        }
                        if let Some(u) = v.get("user_appinit").and_then(|x| x.as_str()) { if !u.trim().is_empty() { out.push(format!("用户级 AppInit_DLLs={u}")); } }
                        out
                    }
                    Err(_) => Vec::new(),
                };
                let now_inj: std::collections::HashSet<String> = inj_hits.iter().cloned().collect();
                let added_inj: Vec<String> = now_inj.difference(&st.inj_snap).take(5).cloned().collect();
                for item in added_inj {
                    if st.events.len() >= 200 { st.events.pop_front(); }
                    st.events.push_back((now, "疑似注入".to_string(), item, 6, "注入".to_string()));
                }
                st.inj_snap = now_inj;
                let recent = doc_recent_burst();
                if recent >= 10 && now.saturating_sub(st.last_doc_alert) > 300_000 {
                    st.last_doc_alert = now;
                    if st.events.len() >= 200 { st.events.pop_front(); }
                    st.events.push_back((now, "疑似勒索批量改写".to_string(), format!("60 秒内 {recent} 个文档被修改"), 8, "文档".to_string()));
                }
                if RT_AUTOBACKUP.load(Ordering::Relaxed) && now.saturating_sub(st.last_auto_backup_ms) > 600_000 {
                    let latest = latest_doc_backup_secs();
                    let stale = latest == 0 || now / 1000 > latest.saturating_add(6 * 3600);
                    if stale {
                        st.last_auto_backup_ms = now;
                        std::thread::spawn(|| {
                            let mut b = vec![0u8; 16384];
                            let rc = crate::tools::doc_backup(b.as_mut_ptr(), b.len());
                            let raw = String::from_utf8_lossy(&b);
                            let text = raw.trim_matches('\0').trim();
                            let msg = serde_json::from_str::<Value>(text).ok().and_then(|v| v.get("message").and_then(|x| x.as_str()).map(|s| s.to_string())).unwrap_or_else(|| if rc >= 0 { "自动文档快照完成".into() } else { "自动文档快照失败".into() });
                            let st2 = rt_state();
                            let mut g = st2.lock().unwrap_or_else(|e| e.into_inner());
                            let now2 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
                            if g.events.len() >= 200 { g.events.pop_front(); }
                            g.events.push_back((now2, "自动文档快照".to_string(), msg, 2, "文档".to_string()));
                        });
                    }
                }
            }
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
}

/// 统计桌面/文档/图片目录近 60 秒被修改的常见文档数量（最多遍历 600 个文件）。
fn doc_recent_burst() -> u32 {
    fn walk(dir: &std::path::Path, cutoff: std::time::SystemTime, seen: &mut u32, hits: &mut u32, depth: usize) {
        if depth > 4 || *seen >= 600 { return; }
        let Ok(rd) = std::fs::read_dir(dir) else { return; };
        for e in rd.flatten() {
            if *seen >= 600 { break; }
            let p = e.path();
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                walk(&p, cutoff, seen, hits, depth + 1);
            } else if m.is_file() {
                *seen += 1;
                let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("").to_ascii_lowercase();
                if matches!(ext.as_str(), "doc"|"docx"|"xls"|"xlsx"|"ppt"|"pptx"|"pdf"|"wps"|"et"|"dps"|"jpg"|"jpeg"|"png"|"txt"|"rtf"|"csv") {
                    if let Ok(mt) = m.modified() {
                        if mt.duration_since(cutoff).is_ok() { *hits += 1; }
                    }
                }
            }
        }
    }
    let home = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")).unwrap_or_default();
    if home.is_empty() { return 0; }
    let cutoff = std::time::SystemTime::now().checked_sub(std::time::Duration::from_secs(60)).unwrap_or(std::time::UNIX_EPOCH);
    let h = std::path::PathBuf::from(home);
    let mut seen = 0u32; let mut hits = 0u32;
    for d in [h.join("Documents"), h.join("Desktop"), h.join("Pictures")] {
        if d.is_dir() { walk(&d, cutoff, &mut seen, &mut hits, 0); }
    }
    hits
}

/// 打开实时进程防护（默认开启，可关）
#[no_mangle]
pub extern "C" fn realtime_start(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let first = !RT_ON.swap(true, Ordering::Relaxed);
        // 读取已持久化的实时行为拦截 / 文档自动快照开关，重启后保持用户选择
        if let Some(b) = rt_cfg_get("block_enabled") { RT_BLOCK.store(b, Ordering::Relaxed); }
        if let Some(b) = rt_cfg_get("auto_backup_enabled") { RT_AUTOBACKUP.store(b, Ordering::Relaxed); }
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

/// 设置实时行为拦截：开启后对评分 >=6 的新进程自动结束（需管理员权限）。
#[no_mangle]
pub extern "C" fn realtime_set_block(arg: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let raw = cstr(arg).unwrap_or_default().trim().to_ascii_lowercase();
        let on = matches!(raw.as_str(), "on" | "1" | "true" | "enable");
        RT_BLOCK.store(on, Ordering::Relaxed);
        rt_cfg_set("block_enabled", on);
        ok(buf, len, if on { "实时行为拦截已开启" } else { "实时行为拦截已关闭" }, serde_json::json!({ "block_enabled": on }))
    })
}

/// 设置文档自动快照：开启后实时防护在最近 6 小时无备份时自动做一次文档防勒索备份。
#[no_mangle]
pub extern "C" fn realtime_set_autobackup(arg: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let raw = cstr(arg).unwrap_or_default().trim().to_ascii_lowercase();
        let on = matches!(raw.as_str(), "on" | "1" | "true" | "enable");
        RT_AUTOBACKUP.store(on, Ordering::Relaxed);
        rt_cfg_set("auto_backup_enabled", on);
        ok(buf, len, if on { "文档自动快照已开启（每 6 小时最多一次）" } else { "文档自动快照已关闭" }, serde_json::json!({ "auto_backup_enabled": on }))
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
            .map(|(t, n, p, s, c)| {
                serde_json::json!({ "time_ms": t, "name": n, "path": p, "score": s, "category": c })
            })
            .collect();
        ok(
            buf,
            len,
            "实时防护状态",
            serde_json::json!({
                "enabled": RT_ON.load(Ordering::Relaxed),
                "block_enabled": RT_BLOCK.load(Ordering::Relaxed),
                "auto_backup_enabled": RT_AUTOBACKUP.load(Ordering::Relaxed),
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

/// 导入外部 YARA 规则文件（.yar/.yara）到用户规则目录，立即生效。
#[no_mangle]
pub extern "C" fn yara_import(src: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(src) = cstr(src) else {
            return fail(buf, len, -1, "参数为空");
        };
        match crate::engines::import_yara(&src) {
            Ok(v) => ok(buf, len, "YARA 规则导入完成", v),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 导入 winapp2.ini 兼容清理规则，后续清理扫描自动追加精确文件条目。
#[no_mangle]
pub extern "C" fn winapp2_import(src: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(src) = cstr(src) else {
            return fail(buf, len, -1, "参数为空");
        };
        match crate::cleanup_ext::import_winapp2(&src) {
            Ok((sections, keys)) => ok(
                buf,
                len,
                "清理规则已导入",
                serde_json::json!({"sections": sections, "file_keys": keys, "status": cleanup_ext::winapp2_status()}),
            ),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 查询当前 winapp2.ini 规则状态。
#[no_mangle]
pub extern "C" fn winapp2_status(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        ok(buf, len, "清理规则状态", crate::cleanup_ext::winapp2_status())
    })
}

/// 启动项 / 持久化点查杀（只读检测，不自动改注册表）。
#[no_mangle]
pub extern "C" fn persistence_scan(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let v = crate::persistence::scan();
        let msg = format!(
            "启动项检查完成：共 {} 项，高风险 {}，中风险 {}",
            v["total"], v["high"], v["medium"]
        );
        ok(buf, len, &msg, v)
    })
}

/// 系统加固体检：hosts/代理/Winlogon Notify/AppInit/IFEO/WMI/.exe 关联/BootExecute（只读）。
#[no_mangle]
pub extern "C" fn system_check(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let v = crate::system_check::scan();
        let msg = format!(
            "系统体检完成：风险 {} 项，注意 {} 项，正常 {} 项",
            v["fail"], v["warn"], v["pass"]
        );
        ok(buf, len, &msg, v)
    })
}

/// 修复可修复的系统体检项（hosts/代理/AppInit/.exe 关联 + 刷新 DNS，操作前自动备份）。
#[no_mangle]
pub extern "C" fn system_repair(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let v = crate::system_check::repair();
        if v["ok"] == true {
            let msg = format!(
                "修复完成：评分 {} → {}，备份位于 {}",
                v["before_score"], v["after_score"], v["backup"].as_str().unwrap_or("")
            );
            ok(buf, len, &msg, v)
        } else {
            fail(buf, len, -3, "系统修复失败")
        }
    })
}

/// 硬件虚拟化加固（Windows VBS/HVCI）状态。
#[no_mangle]
pub extern "C" fn hvm_status(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let v = crate::hvm::status();
        let msg = v
            .get("note")
            .and_then(Value::as_str)
            .unwrap_or("硬件虚拟化加固状态")
            .to_string();
        ok(buf, len, &msg, v)
    })
}

/// 开启/关闭 Windows VBS/HVCI 硬件虚拟化加固（写入前自动备份，需管理员权限并重启）。
#[no_mangle]
pub extern "C" fn hvm_configure(
    req: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(r) = cstr(req) else {
            return fail(buf, len, -1, "参数为空");
        };
        match crate::hvm::configure(&r) {
            Ok(v) => {
                let msg = v
                    .get("note")
                    .and_then(Value::as_str)
                    .unwrap_or("已保存硬件虚拟化加固配置")
                    .to_string();
                ok(buf, len, &msg, v)
            }
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 自研 HVM 能力探测驱动（阶段一）状态。
#[no_mangle]
pub extern "C" fn hvm_kernel_status(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let v = crate::hvm::kernel_status();
        let msg = v
            .get("note")
            .and_then(Value::as_str)
            .unwrap_or("HVM 内核能力探测状态")
            .to_string();
        ok(buf, len, &msg, v)
    })
}

/// 自研 HVM 能力探测驱动（阶段一）安装/卸载/状态。
#[no_mangle]
pub extern "C" fn hvm_driver(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let raw = cstr(req).unwrap_or_default();
        let v: Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
        let action = v
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("status")
            .to_string();
        match crate::hvm::kernel_driver(&action) {
            Ok(res) => {
                let msg = res
                    .get("note")
                    .and_then(Value::as_str)
                    .unwrap_or("操作完成")
                    .to_string();
                ok(buf, len, &msg, res)
            }
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 清除云查杀哈希缓存。
#[no_mangle]
pub extern "C" fn cloud_cache_clear(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        match crate::cloud::clear_cache() {
            Ok(n) => ok(buf, len, "云查杀缓存已清除", serde_json::json!({"cleared": n})),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 在线更新病毒库（参数：url，空串用默认 GitHub 公开 IOC 源）。
/// 一次拉三样：SHA-256 哈希、文件名规则、YARA 在线规则（全部可选单项失败）。
#[no_mangle]
pub extern "C" fn rules_update(url: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let u = cstr(url).unwrap_or_default();
        match crate::engines::fetch_online_all(&u) {
            Ok(v) => ok(buf, len, "在线更新完成", v),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}


/// 动态资源最大级压缩：清临时文件、压工作集、降后台优先级、全核亲和。
/// 返回压缩前后可用内存、清理字节数、逻辑核数等。
#[no_mangle]
pub extern "C" fn resource_optimize(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let script = r#"
$ErrorActionPreference='SilentlyContinue'
$before = [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory/1024,1)
try { Add-Type -Namespace QWRes -Name Ps -MemberDefinition '[DllImport("psapi.dll")] public static extern bool EmptyWorkingSet(IntPtr hProcess);' } catch {}
$trimmed = 0
Get-Process | ForEach-Object { try { if ([QWRes.Ps]::EmptyWorkingSet($_.Handle)) { $trimmed++ } } catch {} }
$freed = 0
$cut = (Get-Date).AddHours(-1)
Get-ChildItem $env:TEMP -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -lt $cut } | ForEach-Object { try { $sz=$_.Length; Remove-Item $_.FullName -Force -ErrorAction Stop; $freed += $sz } catch {} }
try { Clear-RecycleBin -Force -ErrorAction SilentlyContinue } catch {}
$cores = [Environment]::ProcessorCount
$aff = 'failed'
try { $p=[System.Diagnostics.Process]::GetCurrentProcess(); $mask=(1L -shl $cores) - 1; $p.ProcessorAffinity = [IntPtr]$mask; $aff = 'all' } catch {}
$after = [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory/1024,1)
[pscustomobject]@{
  free_mb_before=$before; free_mb_after=$after;
  mem_freed_mb=[math]::Round($after-$before,1);
  trimmed_processes=$trimmed; temp_freed_bytes=$freed;
  logical_cpus=$cores; affinity=$aff; priority='high'
} | ConvertTo-Json -Compress
"#;
            match crate::proc::ps_json(script) {
                Ok(mut v) => {
                    // 主程序优先级保持默认高（第 2 档），不因资源压缩被降级
                    let _ = unsafe { SetPriorityClass(GetCurrentProcess(), 0x80) };
                    if let Some(o) = v.as_object_mut() {
                        o.insert("priority".into(), serde_json::json!("high"));
                    }
                    ok(buf, len, "资源压缩完成", v)
                }
                Err(e) => fail(buf, len, -3, &format!("资源压缩失败: {e}")),
            }
        }
        #[cfg(not(windows))]
        {
            let mut freed: u64 = 0;
            let tmp = std::env::temp_dir();
            let now = std::time::SystemTime::now();
            if let Ok(rd) = std::fs::read_dir(&tmp) {
                for e in rd.flatten() {
                    let p = e.path();
                    if let Ok(md) = std::fs::metadata(&p) {
                        if md.is_file() {
                            if let Ok(m) = md.modified() {
                                if now.duration_since(m).map(|d| d.as_secs() > 3600).unwrap_or(false) {
                                    let sz = md.len();
                                    if std::fs::remove_file(&p).is_ok() { freed += sz; }
                                }
                            }
                        }
                    }
                }
            }
            // Linux 用 glibc malloc_trim；macOS 用 malloc_zone_pressure_relief 释放空闲页
            let trimmed = {
                #[cfg(target_os = "linux")]
                {
                    extern "C" { fn malloc_trim(pad: usize) -> i32; }
                    unsafe { malloc_trim(0) }
                }
                #[cfg(target_os = "macos")]
                {
                    extern "C" { fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize; }
                    unsafe { malloc_zone_pressure_relief(std::ptr::null_mut(), 0) as i32 }
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                { 0 }
            };
            let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
            ok(buf, len, "资源压缩完成", serde_json::json!({
                "temp_freed_bytes": freed, "malloc_trim": trimmed, "logical_cpus": cores,
                "affinity": "all", "priority": "normal"
            }))
        }
    })
}

#[cfg(windows)]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut core::ffi::c_void;
    fn GetPriorityClass(hProcess: *mut core::ffi::c_void) -> u32;
    fn SetPriorityClass(hProcess: *mut core::ffi::c_void, dwPriorityClass: u32) -> i32;
    fn SetProcessAffinityMask(hProcess: *mut core::ffi::c_void, dwProcessAffinityMask: usize) -> i32;
    fn GetActiveProcessorGroupCount() -> u16;
    fn GetActiveProcessorCount(groupNumber: u16) -> u32;
}

/// 多 CPU 调度：把当前进程（不是 PowerShell 子进程）绑到全部逻辑处理器并返回核数
#[no_mangle]
pub extern "C" fn multi_cpu_apply(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let logical = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
            let groups = unsafe { GetActiveProcessorGroupCount() } as usize;
            let total = unsafe { GetActiveProcessorCount(0xFFFF) } as usize;
            let group0 = unsafe { GetActiveProcessorCount(0) } as usize;
            let cores = total.max(logical);
            let bits = usize::BITS as usize;
            let per_group = if group0 > 0 { group0 } else { cores.min(bits) };
            let mask = if per_group >= bits { usize::MAX } else { (1usize << per_group.max(1)) - 1 };
            let ok_set = unsafe { SetProcessAffinityMask(GetCurrentProcess(), mask) != 0 };
            ok(buf, len, if groups > 1 { "多核调度已应用（多处理器组）" } else { "多核调度已应用" }, serde_json::json!({
                "logical_cpus": cores,
                "processor_groups": groups,
                "group0_cpus": group0,
                "affinity_set": ok_set,
                "affinity_mask": format!("0x{:x}", mask),
                "mode": if groups > 1 {
                    format!("all-cores · {groups} 个处理器组（主进程绑第 0 组 {per_group} 核，扫描/清理线程池按全部 {cores} 逻辑核并行）")
                } else { "all-cores".to_string() },
                "api": "SetProcessAffinityMask + GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)"
            }))
        }
        #[cfg(not(windows))]
        {
            let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
            ok(buf, len, "多核调度已应用", serde_json::json!({
                "logical_cpus": cores, "affinity_set": true, "mode": "all-cores"
            }))
        }
    })
}

/// 主程序系统优先级：Windows 原生 6 档（实时/高/高于正常/正常/低于正常/低），默认高（第 2 项）。
/// 参数留空 = 查询当前；传 "high"/"高"/"2" 等 = 切换。
#[no_mangle]
pub extern "C" fn process_priority_set(arg: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let raw = cstr(arg).unwrap_or_default();
        let key = raw.trim().to_lowercase();
        #[cfg(windows)]
        {
            let levels: [(&str, &str, u32); 6] = [
                ("realtime", "实时", 0x100),
                ("high", "高", 0x80),
                ("abovenormal", "高于正常", 0x8000),
                ("normal", "正常", 0x20),
                ("belownormal", "低于正常", 0x4000),
                ("idle", "低", 0x40),
            ];
            let mut pick: Option<u32> = None;
            if !key.is_empty() {
                for (i, (en, zh, v)) in levels.iter().enumerate() {
                    let num = (i + 1).to_string();
                    if key == *en || key == *zh || key == num {
                        pick = Some(*v);
                        break;
                    }
                }
                if pick.is_none() {
                    return fail(
                        buf,
                        len,
                        -1,
                        &format!("未知优先级：{raw}（可选 realtime/high/abovenormal/normal/belownormal/idle 或 1-6）"),
                    );
                }
            }
            let before = unsafe { GetPriorityClass(GetCurrentProcess()) };
            let mut applied = false;
            if let Some(class) = pick {
                applied = unsafe { SetPriorityClass(GetCurrentProcess(), class) != 0 };
            }
            let cur = unsafe { GetPriorityClass(GetCurrentProcess()) };
            let name_of = |c: u32| {
                levels
                    .iter()
                    .find(|(_, _, v)| *v == c)
                    .map(|(en, zh, _)| (*en, *zh))
                    .unwrap_or(("unknown", "未知"))
            };
            let (before_en, _) = name_of(before);
            let (cur_en, cur_zh) = name_of(cur);
            let list: Vec<serde_json::Value> = levels
                .iter()
                .enumerate()
                .map(|(i, (en, zh, v))| {
                    serde_json::json!({
                        "index": i + 1, "id": en, "name": zh, "value": format!("0x{:x}", v)
                    })
                })
                .collect();
            ok(
                buf,
                len,
                if pick.is_some() { "进程优先级已设置" } else { "进程优先级查询" },
                serde_json::json!({
                    "requested": if key.is_empty() { serde_json::Value::Null } else { serde_json::Value::String(key) },
                    "applied": applied,
                    "before": before_en,
                    "priority": cur_en,
                    "priority_cn": cur_zh,
                    "class_hex": format!("0x{:x}", cur),
                    "levels": list,
                    "default": "high",
                    "api": "SetPriorityClass/GetPriorityClass",
                    "note": "Windows 原生 6 档进程优先级；主程序默认 High（第 2 档）"
                }),
            )
        }
        #[cfg(not(windows))]
        {
            ok(
                buf,
                len,
                "进程优先级仅 Windows 支持",
                serde_json::json!({
                    "applied": false, "priority": "normal", "priority_cn": "正常",
                    "default": "high", "api": "none",
                    "note": "非 Windows 平台不提供 6 档进程优先级"
                }),
            )
        }
    })
}

/// 云查杀“测试连接”：用全 0 哈希探路，200/404 表示网络与认证通过，401/403 表示 Key 无效。
#[no_mangle]
pub extern "C" fn cloud_test(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        match crate::cloud::test() {
            Ok(m) => ok(buf, len, &m, serde_json::json!({"ok": true, "message": m})),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

// ================= GPU 降低占用 / 多 GPU 同时调度 =================
/// GPU 降耗：枚举全部显卡并读取 GPU Engine 利用率；把指定 exe（默认 QWGuard）写入 Windows 显卡偏好
/// 为“省电”(GpuPreference=1)，读取硬件加速 GPU 计划状态；返回降耗前后占用。
#[no_mangle]
pub extern "C" fn gpu_lower_usage(exe: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let exe_s = cstr(exe).unwrap_or_default();
        let exe_s = if exe_s.trim().is_empty() {
            std::env::current_exe().ok().map(|p| p.to_string_lossy().to_string()).unwrap_or_default()
        } else { exe_s };
        let exe_esc = exe_s.replace('\'', "''");
        #[cfg(windows)]
        {
            let script = format!(r#"
$ErrorActionPreference='SilentlyContinue'
$exe='{exe_esc}'
function Get-Ut {{
  $util=@{{}}
  try {{
    $s=Get-Counter '\GPU Engine(*)\Utilization Percentage' -ErrorAction SilentlyContinue
    foreach($x in $s.CounterSamples) {{
      if($x.InstanceName -match 'luid_(0x[0-9a-f]+_0x[0-9a-f]+)') {{
        $k=$Matches[1].ToLower(); $util[$k]=[math]::Round(([double]$util[$k])+[double]$x.CookedValue,1)
      }}
    }}
  }} catch {{}}
  return $util
}}
$gpus=@(Get-CimInstance Win32_VideoController | ForEach-Object {{
  $vram=0; if($_.AdapterRAM) {{ $vram=[math]::Round([double]$_.AdapterRAM/1MB) }}
  $ven='unknown'; if($_.PNPDeviceID -match 'VEN_([0-9A-Fa-f]{{4}})') {{ $ven=$Matches[1].ToUpper() }}
  $brand='Other'; if($ven -eq '10DE') {{ $brand='NVIDIA' }} elseif($ven -eq '1002' -or $ven -eq '1022') {{ $brand='AMD' }} elseif($ven -eq '8086') {{ $brand='Intel' }} elseif($ven -eq '5143') {{ $brand='Qualcomm' }} elseif($ven -eq '13B5') {{ $brand='ARM' }}
  [pscustomobject]@{{ name=$_.Name; vram_mb=$vram; vendor=$ven; brand=$brand; driver=$_.DriverVersion; status=$_.Status }}
}})
$u1=Get-Ut; $t1=0.0; foreach($v in $u1.Values) {{ $t1+=[double]$v }}
$prefSet=$false
if($exe) {{
  try {{
    $k='HKCU:\Software\Microsoft\DirectX\UserGpuPreferences'
    if(!(Test-Path $k)) {{ New-Item -Path $k -Force | Out-Null }}
    Set-ItemProperty -Path $k -Name $exe -Value 'GpuPreference=1;' -Force
    $chk=(Get-ItemProperty -Path $k -Name $exe).$exe
    $prefSet=($chk -like '*GpuPreference=1*')
  }} catch {{}}
}}
Start-Sleep -Milliseconds 1200
$u2=Get-Ut; $t2=0.0; foreach($v in $u2.Values) {{ $t2+=[double]$v }}
$hags=-1
try {{ $h=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -Name HwSchMode).HwSchMode; if($h -ne $null) {{ $hags=[int]$h }} }} catch {{}}
[pscustomobject]@{{
  gpus=$gpus; gpu_count=$gpus.Count; gpus_util=$u2;
  util_total_before=[math]::Round($t1,1); util_total_after=[math]::Round($t2,1);
  pref_exe=$exe; pref_set=$prefSet; gpu_preference='power-saving';
  hags=$hags; lowered=($prefSet -and $t2 -le ($t1+5))
}} | ConvertTo-Json -Depth 6 -Compress
"#);
            match crate::proc::ps_json(&script) {
                Ok(v) => ok(buf, len, "GPU 降耗已应用", v),
                Err(e) => fail(buf, len, -3, &format!("GPU 降耗失败: {e}")),
            }
        }
        #[cfg(not(windows))]
        {
            let mut gpus: Vec<serde_json::Value> = Vec::new();
            if std::path::Path::new("/sys/class/drm").exists() {
                if let Ok(rd) = std::fs::read_dir("/sys/class/drm") {
                    for e in rd.flatten() {
                        let n = e.file_name().to_string_lossy().to_string();
                        if n.starts_with("card") && !n.contains('-') {
                            let base = e.path().join("device");
                            let vendor = std::fs::read_to_string(base.join("vendor")).map(|x| x.trim().to_string()).unwrap_or_default();
                            let brand = match vendor.as_str() { "0x10de" => "NVIDIA", "0x1002" | "0x1022" => "AMD", "0x8086" => "Intel", "0x5143" => "Qualcomm", "0x106b" => "Apple", _ => "Other" };
                            let vram = std::fs::read_to_string(base.join("mem_info_vram_total")).ok().and_then(|x| x.trim().parse::<u64>().ok()).map(|b| b / 1048576).unwrap_or(0);
                            gpus.push(serde_json::json!({"name": n, "brand": brand, "vendor": vendor, "vram_mb": vram}));
                        }
                    }
                }
            }
            ok(buf, len, "GPU 降耗已应用（非 Windows 平台不修改系统显卡偏好）", serde_json::json!({
                "gpus": gpus, "gpu_count": gpus.len(), "pref_set": false,
                "gpu_preference": "default", "note": "非 Windows 平台仅检测 GPU；进程优先级由多核调度/资源压缩处理"
            }))
        }
    })
}

/// 多 GPU 同时调度：枚举全部 GPU（含 NVIDIA 逐卡利用率/显存/温度），生成并落盘调度方案
/// （主卡前台渲染 + 副卡并行计算/查杀卸载任务），并写入 QWGuard 高性能显卡偏好。
#[no_mangle]
pub extern "C" fn multi_gpu_schedule(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let script = r#"
$ErrorActionPreference='SilentlyContinue'
$gpus=@(Get-CimInstance Win32_VideoController | ForEach-Object {
  $vram=0; if($_.AdapterRAM) { $vram=[math]::Round([double]$_.AdapterRAM/1MB) }
  $ven='unknown'; if($_.PNPDeviceID -match 'VEN_([0-9A-Fa-f]{4})') { $ven=$Matches[1].ToUpper() }
  $brand='Other'; if($ven -eq '10DE') { $brand='NVIDIA' } elseif($ven -eq '1002' -or $ven -eq '1022') { $brand='AMD' } elseif($ven -eq '8086') { $brand='Intel' } elseif($ven -eq '5143') { $brand='Qualcomm' } elseif($ven -eq '13B5') { $brand='ARM' }
  [pscustomobject]@{ name=$_.Name; vram_mb=$vram; vendor=$ven; brand=$brand; driver=$_.DriverVersion; status=$_.Status }
})
$nv=@()
$smi=Get-Command nvidia-smi -ErrorAction SilentlyContinue
if($smi) {
  foreach($line in @(& nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu --format=csv,noheader,nounits 2>$null)) {
    $p=$line -split ','
    if($p.Count -ge 6) {
      $nv += [pscustomobject]@{ index=[int]$p[0].Trim(); name=$p[1].Trim(); util=[double]$p[2].Trim(); mem_used_mb=[double]$p[3].Trim(); mem_total_mb=[double]$p[4].Trim(); temp_c=[double]$p[5].Trim() }
    }
  }
}
$util=@{}
try {
  $s=Get-Counter '\GPU Engine(*)\Utilization Percentage' -ErrorAction SilentlyContinue
  foreach($x in $s.CounterSamples) {
    if($x.InstanceName -match 'luid_(0x[0-9a-f]+_0x[0-9a-f]+)') {
      $k=$Matches[1].ToLower(); $util[$k]=[math]::Round(([double]$util[$k])+[double]$x.CookedValue,1)
    }
  }
} catch {}
$plan=@()
if($gpus.Count -ge 2) {
  $sorted=@($gpus | Sort-Object -Property @{Expression={[double]$_.vram_mb};Descending=$true})
  $plan += [pscustomobject]@{ gpu=$sorted[0].name; role='前台渲染/主界面'; engine='D3D12/Impeller'; weight=70 }
  for($i=1;$i -lt $sorted.Count;$i++) {
    $plan += [pscustomobject]@{ gpu=$sorted[$i].name; role=$(if($i -eq 1){'并行计算/查杀加速/副屏'}else{'通用并行卸载'}); engine='Compute/DX12'; weight=[math]::Round(30.0/($sorted.Count-1)) }
  }
} elseif($gpus.Count -eq 1) {
  $plan += [pscustomobject]@{ gpu=$gpus[0].name; role='单卡分时调度（渲染优先，空闲时查杀/计算）'; engine='D3D12/Impeller'; weight=100 }
}
$dir=Join-Path $env:LOCALAPPDATA 'QWGuard'
$pf=Join-Path $dir 'gpu_schedule.json'
try { New-Item -ItemType Directory -Force -Path $dir | Out-Null; [pscustomobject]@{ multi_gpu=($gpus.Count -ge 2); plan=$plan; nvidia=$nv } | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 $pf } catch {}
$exe=(Get-Process -Id $PID).Path
$prefSet=$false
if($exe) {
  try { $k='HKCU:\Software\Microsoft\DirectX\UserGpuPreferences'; Set-ItemProperty -Path $k -Name $exe -Value 'GpuPreference=2;' -Force; $prefSet=$true } catch {}
}
[pscustomobject]@{
  gpus=$gpus; gpu_count=$gpus.Count; nvidia=$nv; gpus_util=$util;
  multi_gpu=($gpus.Count -ge 2); plan=$plan; plan_file=$pf; pref_set=$prefSet
} | ConvertTo-Json -Depth 6 -Compress
"#;
            match crate::proc::ps_json(script) {
                Ok(v) => ok(buf, len, "多 GPU 调度方案已生成", v),
                Err(e) => fail(buf, len, -3, &format!("多 GPU 调度失败: {e}")),
            }
        }
        #[cfg(not(windows))]
        {
            // 非 Windows：尝试 nvidia-smi 逐卡信息，否则读取 /sys/class/drm
            let mut nv: Vec<serde_json::Value> = Vec::new();
            if let Ok(o) = crate::proc::cmd("nvidia-smi").args(["--query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu", "--format=csv,noheader,nounits"]).output() {
                if o.status.success() {
                    for line in String::from_utf8_lossy(&o.stdout).lines() {
                        let p: Vec<&str> = line.split(',').map(|x| x.trim()).collect();
                        if p.len() >= 6 {
                            nv.push(serde_json::json!({"index": p[0].parse::<i64>().unwrap_or(0), "name": p[1],
                                "util": p[2].parse::<f64>().unwrap_or(0.0), "mem_used_mb": p[3].parse::<f64>().unwrap_or(0.0),
                                "mem_total_mb": p[4].parse::<f64>().unwrap_or(0.0), "temp_c": p[5].parse::<f64>().unwrap_or(0.0)}));
                        }
                    }
                }
            }
            let mut gpus: Vec<serde_json::Value> = Vec::new();
            if std::path::Path::new("/sys/class/drm").exists() {
                if let Ok(rd) = std::fs::read_dir("/sys/class/drm") {
                    for e in rd.flatten() {
                        let n = e.file_name().to_string_lossy().to_string();
                        if n.starts_with("card") && !n.contains('-') {
                            let vendor = std::fs::read_to_string(e.path().join("device/vendor")).map(|x| x.trim().to_string()).unwrap_or_default();
                            let vram = std::fs::read_to_string(e.path().join("device/mem_info_vram_total")).ok().and_then(|x| x.trim().parse::<u64>().ok()).map(|b| b / 1048576).unwrap_or(0);
                            gpus.push(serde_json::json!({"name": n, "vendor": vendor, "vram_mb": vram}));
                        }
                    }
                }
            }
            if nv.is_empty() && gpus.is_empty() {
                nv.push(serde_json::json!({"index": 0, "name": "未检测到独立 GPU 接口（虚拟/无卡环境，使用软件渲染）", "util": 0.0}));
            }
            let cnt = nv.len().max(gpus.len());
            let plan = if cnt >= 2 { serde_json::json!([{"gpu": 0, "role": "主渲染", "weight": 70}, {"gpu": 1, "role": "并行计算/查杀加速", "weight": 30}]) }
                else { serde_json::json!([{"gpu": 0, "role": "单卡分时调度", "weight": 100}]) };
            ok(buf, len, "多 GPU 调度方案已生成", serde_json::json!({
                "gpus": gpus, "gpu_count": cnt, "nvidia": nv, "multi_gpu": cnt >= 2, "plan": plan, "pref_set": false
            }))
        }
    })
}

// ================= 系统音量 / 亮度控制（鸿蒙式粒子条底层） =================
#[cfg(windows)]
unsafe extern "system" {
    fn waveOutSetVolume(hwo: *mut core::ffi::c_void, dwvolume: u32) -> u32;
    fn waveOutGetVolume(hwo: *mut core::ffi::c_void, pdwvolume: *mut u32) -> u32;
}

/// 读取当前音量(0~100)/亮度(0~100，不支持时 -1)/平台
#[no_mangle]
pub extern "C" fn av_status(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let mut vol: u32 = 0;
            let vok = unsafe { waveOutGetVolume(core::ptr::null_mut(), &mut vol) } == 0;
            let pct = if vok { ((vol & 0xFFFF) as f64 * 100.0 / 65535.0).round() as i64 } else { -1 };
            let script = r#"
$ErrorActionPreference='SilentlyContinue'
$b=-1
try { $m=Get-CimInstance -Namespace root/WMI -ClassName WmiMonitorBrightness -ErrorAction Stop | Select-Object -First 1; if($m){ $b=[int]$m.CurrentBrightness } } catch {}
[pscustomobject]@{ brightness=$b } | ConvertTo-Json -Compress
"#;
            let br = crate::proc::ps_json(script).ok().and_then(|v| v.get("brightness").and_then(|x| x.as_i64())).unwrap_or(-1);
            ok(buf, len, "av_status", serde_json::json!({"platform":"windows","volume":pct,"brightness":br}))
        }
        #[cfg(target_os = "linux")]
        {
            let run = |a: &[&str]| -> String {
                crate::proc::cmd(a[0]).args(&a[1..]).output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default()
            };
            let am = run(&["amixer", "get", "Master"]);
            let mut vol = -1i64;
            if let Some(pos) = am.rfind('[') {
                if let Some(e) = am[pos + 1..].find('%') {
                    vol = am[pos + 1..pos + 1 + e].trim().parse::<i64>().unwrap_or(-1);
                }
            }
            let mut br = -1i64;
            if let Ok(rd) = std::fs::read_dir("/sys/class/backlight") {
                for e in rd.flatten() {
                    let cur = std::fs::read_to_string(e.path().join("brightness")).ok().and_then(|x| x.trim().parse::<i64>().ok());
                    let mx = std::fs::read_to_string(e.path().join("max_brightness")).ok().and_then(|x| x.trim().parse::<i64>().ok());
                    if let (Some(c), Some(m)) = (cur, mx) { if m > 0 { br = (c as f64 * 100.0 / m as f64).round() as i64; break; } }
                }
            }
            ok(buf, len, "av_status", serde_json::json!({"platform":"linux","volume":vol,"brightness":br}))
        }
        #[cfg(target_os = "macos")]
        {
            let o = crate::proc::cmd("osascript").args(["-e", "output volume of (get volume settings)"]).output().ok();
            let vol = o.and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<i64>().ok()).unwrap_or(-1);
            ok(buf, len, "av_status", serde_json::json!({"platform":"macos","volume":vol,"brightness":-1}))
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            ok(buf, len, "av_status", serde_json::json!({"platform":"other","volume":-1,"brightness":-1}))
        }
    })
}

/// 设置系统音量 0~100
#[no_mangle]
pub extern "C" fn system_volume_set(arg: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let pct = cstr(arg).and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(-1).clamp(0, 100);
        #[cfg(windows)]
        {
            let vol = ((pct as f64) * 65535.0 / 100.0).round() as u32;
            let r = unsafe { waveOutSetVolume(core::ptr::null_mut(), vol | (vol << 16)) };
            if r == 0 {
                ok(buf, len, "音量已设置", serde_json::json!({"volume": pct, "ok": true}))
            } else {
                fail(buf, len, -1, "设置音量失败")
            }
        }
        #[cfg(target_os = "linux")]
        {
            let a = format!("{pct}%");
            let r = crate::proc::cmd("amixer").args(["-q", "sset", "Master", &a, "unmute"]).status().map(|s| s.success()).unwrap_or(false);
            let r2 = if r { true } else { crate::proc::cmd("pactl").args(["set-sink-volume", "@DEFAULT_SINK@", &a]).status().map(|s| s.success()).unwrap_or(false) };
            if r2 || r { ok(buf, len, "音量已设置", serde_json::json!({"volume": pct, "ok": true})) }
            else { fail(buf, len, -1, "未找到 amixer/pactl，无法设置音量") }
        }
        #[cfg(target_os = "macos")]
        {
            let r = crate::proc::cmd("osascript").args(["-e", &format!("set volume output volume {pct}")]).status().map(|s| s.success()).unwrap_or(false);
            if r { ok(buf, len, "音量已设置", serde_json::json!({"volume": pct, "ok": true})) }
            else { fail(buf, len, -1, "osascript 设置音量失败") }
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        { fail(buf, len, -1, "当前平台不支持") }
    })
}

/// 设置屏幕亮度 0~100
#[no_mangle]
pub extern "C" fn system_brightness_set(arg: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let pct = cstr(arg).and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(-1).clamp(0, 100);
        #[cfg(windows)]
        {
            let script = format!(r#"
$ErrorActionPreference='Stop'
try {{
  $m=Get-CimInstance -Namespace root/WMI -ClassName WmiMonitorBrightnessMethods -ErrorAction Stop
  if(!$m) {{ throw 'no WmiMonitorBrightnessMethods' }}
  $m | ForEach-Object {{ $_.WmiSetBrightness(1,{pct}) | Out-Null }}
  [pscustomobject]@{{ brightness={pct}; ok=$true }} | ConvertTo-Json -Compress
}} catch {{ [pscustomobject]@{{ brightness={pct}; ok=$false; detail="$($_.Exception.Message)" }} | ConvertTo-Json -Compress }}
"#);
            match crate::proc::ps_json(&script) {
                Ok(v) => {
                    if v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false) { ok(buf, len, "亮度已设置", v) }
                    else { fail(buf, len, -2, &format!("亮度设置失败: {}", v.get("detail").and_then(|x| x.as_str()).unwrap_or("可能为外接显示器，不支持 WMI 亮度"))) }
                }
                Err(e) => fail(buf, len, -3, &format!("亮度设置失败: {e}")),
            }
        }
        #[cfg(target_os = "linux")]
        {
            let mut done = false;
            if let Ok(rd) = std::fs::read_dir("/sys/class/backlight") {
                for e in rd.flatten() {
                    if let Some(mx) = std::fs::read_to_string(e.path().join("max_brightness")).ok().and_then(|x| x.trim().parse::<i64>().ok()) {
                        if mx > 0 {
                            let val = ((pct as f64) * mx as f64 / 100.0).round() as i64;
                            if std::fs::write(e.path().join("brightness"), val.to_string()).is_ok() { done = true; break; }
                        }
                    }
                }
            }
            if done { ok(buf, len, "亮度已设置", serde_json::json!({"brightness": pct, "ok": true})) }
            else { fail(buf, len, -1, "无法写入 /sys/class/backlight（无权限或设备不支持）") }
        }
        #[cfg(target_os = "macos")]
        { fail(buf, len, -1, "macOS 未接入亮度控制接口") }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        { fail(buf, len, -1, "当前平台不支持") }
    })
}

// ================= 文件级 HIPS（\\.\QWGuardFs Minifilter） =================
const QW_FS_IOCTL_GET_STATS: u32 = 0x0022_6080;
const QW_FS_IOCTL_SET_RULES: u32 = 0x0022_A084;
const QW_FS_IOCTL_SET_ENABLED: u32 = 0x0022_A088;
const QW_FS_IOCTL_CLEAR: u32 = 0x0022_A08C;

#[repr(C)]
#[derive(Clone, Copy)]
struct QwFsStats {
    total_blocked: u64,
    rule_count: u32,
    enabled: u32,
    driver_version: u32,
    reserved: u32,
}

#[repr(C)]
struct QwFsRules {
    count: u32,
    reserved: u32,
    paths: [[u16; 260]; 32],
}

fn qw_fs_driver_path() -> String {
    let sys = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    format!("{}\\System32\\drivers\\qwguard_fs.sys", sys)
}

fn fs_hips_cfg_path() -> PathBuf {
    crate::ext::cfg_dir().join("fs_hips.json")
}

fn fs_hips_saved_rules() -> Vec<String> {
    fs::read_to_string(fs_hips_cfg_path())
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.get("rules").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()))
        .unwrap_or_default()
}

fn fs_hips_save_rules(rules: &[String], enabled: bool) {
    let _ = fs::write(fs_hips_cfg_path(), serde_json::json!({"rules": rules, "enabled": enabled}).to_string());
}

fn fs_hips_apply(rules: &[String], enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        let h = kdrv::open_named("QWGuardFs")?;
        let mut buf = Box::new(QwFsRules { count: 0, reserved: 0, paths: [[0u16; 260]; 32] });
        let n = rules.len().min(32);
        for (i, r) in rules.iter().take(n).enumerate() {
            let nt = kdrv::dos_to_nt(r);
            let w: Vec<u16> = nt.encode_utf16().take(259).collect();
            buf.paths[i][..w.len()].copy_from_slice(&w);
        }
        buf.count = n as u32;
        let r1 = unsafe {
            kdrv::ioctl(h, QW_FS_IOCTL_SET_RULES, &mut *buf as *mut QwFsRules as *mut core::ffi::c_void, std::mem::size_of::<QwFsRules>() as u32, std::ptr::null_mut(), 0)
        };
        let mut en: u32 = if enabled && n > 0 { 1 } else { 0 };
        let r2 = unsafe {
            kdrv::ioctl(h, QW_FS_IOCTL_SET_ENABLED, &mut en as *mut u32 as *mut core::ffi::c_void, 4, std::ptr::null_mut(), 0)
        };
        kdrv::close(h);
        r1.map_err(|e| format!("下发保护规则失败：{e}"))?;
        r2.map_err(|e| format!("设置开关失败：{e}"))?;
        fs_hips_save_rules(rules, enabled);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (rules, enabled);
        Err("仅支持 Windows".into())
    }
}

fn fs_hips_default_rules() -> Vec<String> {
    let mut out = Vec::new();
    let home = std::env::var("USERPROFILE").unwrap_or_default();
    if !home.is_empty() {
        for sub in ["Documents", "Desktop", "Pictures", "OneDrive\\Documents"] {
            let p = format!("{home}\\{sub}");
            if Path::new(&p).exists() {
                out.push(p);
            }
        }
    }
    let pubdoc = std::env::var("PUBLIC").map(|p| format!("{p}\\Documents")).unwrap_or_default();
    if !pubdoc.is_empty() && Path::new(&pubdoc).exists() {
        out.push(pubdoc);
    }
    out
}

#[no_mangle]
pub extern "C" fn fs_hips_status(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let file = qw_fs_driver_path();
        let saved = fs_hips_saved_rules();
        #[cfg(windows)]
        {
            match kdrv::open_named("QWGuardFs") {
                Ok(h) => {
                    let mut st = QwFsStats { total_blocked: 0, rule_count: 0, enabled: 0, driver_version: 0, reserved: 0 };
                    let r = unsafe {
                        kdrv::ioctl(h, QW_FS_IOCTL_GET_STATS, std::ptr::null_mut(), 0, &mut st as *mut QwFsStats as *mut core::ffi::c_void, std::mem::size_of::<QwFsStats>() as u32)
                    };
                    kdrv::close(h);
                    return match r {
                        Ok(_) => ok(buf, len, "文件级 HIPS 驱动在线", serde_json::json!({
                            "available": true, "driver_file": file, "enabled": st.enabled != 0,
                            "rule_count": st.rule_count, "total_blocked": st.total_blocked,
                            "driver_version": format!("{}.{}.0", st.driver_version >> 16, (st.driver_version >> 8) & 0xFF),
                            "rules": saved
                        })),
                        Err(e) => fail(buf, len, -3, &format!("读取文件级 HIPS 状态失败：{e}")),
                    };
                }
                Err(_) => {}
            }
        }
        ok(buf, len, "文件级 HIPS 驱动未加载", serde_json::json!({
            "available": false, "driver_file": file, "enabled": false,
            "rule_count": 0, "total_blocked": 0, "driver_version": "", "rules": saved
        }))
    })
}

#[no_mangle]
pub extern "C" fn fs_hips_config(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let raw = cstr(req).unwrap_or_default();
        let v: Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
        let mut rules: Vec<String> = v.get("rules").and_then(|x| x.as_array()).map(|a| {
            let mut out = Vec::new();
            for x in a {
                if let Some(s) = x.as_str() {
                    let t = s.trim().trim_end_matches('\\').to_string();
                    if !t.is_empty() && !out.contains(&t) { out.push(t); }
                }
            }
            out
        }).unwrap_or_default();
        if v.get("defaults").and_then(|x| x.as_bool()).unwrap_or(false) {
            for d in fs_hips_default_rules() { if !rules.contains(&d) { rules.push(d); } }
        }
        rules.truncate(32);
        let enabled = v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
        for r in &rules {
            if r.len() < 4 || r.contains('*') || r.contains('?') || r.contains('"') {
                return fail(buf, len, -1, &format!("无效的保护路径：{r}"));
            }
        }
        #[cfg(windows)]
        {
            // 驱动未加载时仍允许保存规则（安装/开启驱动后自动应用）
            let online = kdrv::open_named("QWGuardFs").is_ok();
            if !online {
                fs_hips_save_rules(&rules, enabled);
                return ok(buf, len, "文件级 HIPS 规则已保存（驱动未加载，安装并开启驱动后生效）", serde_json::json!({
                    "configured": true, "saved": true, "available": false, "enabled": false, "rules": rules
                }));
            }
        }
        match fs_hips_apply(&rules, enabled) {
            Ok(_) => ok(buf, len, if enabled && !rules.is_empty() { "文件级 HIPS 规则已生效" } else { "文件级 HIPS 已保存（当前未启用）" }, serde_json::json!({
                "configured": true, "enabled": enabled && !rules.is_empty(), "rules": rules
            })),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// req: {"action":"install|uninstall|apply"}；install 后自动应用已保存规则（无规则则使用默认文档目录）
#[no_mangle]
pub extern "C" fn fs_hips_driver(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let raw = cstr(req).unwrap_or_default();
        let v: Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
        let action = v.get("action").and_then(|x| x.as_str()).unwrap_or("status").to_ascii_lowercase();
        if !cfg!(windows) {
            return fail(buf, len, -3, "仅支持 Windows");
        }
        #[cfg(windows)]
        {
            let mut steps: Vec<Value> = Vec::new();
            if action == "install" {
                let file = qw_fs_driver_path();
                let bytes: &[u8] = include_bytes!("../kernel/qwguard_fs.sys");
                let w = fs::write(&file, bytes).is_ok();
                steps.push(serde_json::json!({"name":"写入驱动文件","ok":w,"detail":file}));
                if !w { return fail(buf, len, -3, "写入 qwguard_fs.sys 失败（需要管理员权限）"); }
                let _ = crate::proc::cmd("fltmc").args(["unload", "QWGuardFs"]).output();
                let _ = crate::proc::cmd("sc").args(["stop", "QWGuardFs"]).output();
                let out = crate::proc::cmd("sc").args(["create", "QWGuardFs", "type=", "filesys", "start=", "system", "group=", "FSFilter Activity Monitor", "binPath=", &file]).output();
                let text = out.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)).unwrap_or_default();
                let exists = text.contains("1073") || text.contains("已存在") || text.contains("already exists");
                let ok_create = out.as_ref().map(|o| o.status.success()).unwrap_or(false) || exists;
                steps.push(serde_json::json!({"name":"创建微过滤服务","ok":ok_create,"detail":text.trim()}));
                if exists {
                    let _ = crate::proc::cmd("sc").args(["config", "QWGuardFs", "type=", "filesys", "start=", "system", "group=", "FSFilter Activity Monitor", "binPath=", &file]).output();
                }
                for (key, val, typ) in [
                    (r"HKLM\SYSTEM\CurrentControlSet\Services\QWGuardFs\Instances", "DefaultInstance", "QWGuardFs Instance"),
                    (r"HKLM\SYSTEM\CurrentControlSet\Services\QWGuardFs\Instances\QWGuardFs Instance", "Altitude", "328000"),
                    (r"HKLM\SYSTEM\CurrentControlSet\Services\QWGuardFs\Instances\QWGuardFs Instance", "Flags", "0"),
                ] {
                    let t = if key.ends_with("Flags") { "REG_DWORD" } else { "REG_SZ" };
                    let _ = crate::proc::cmd("reg").args(["add", key, "/v", val, "/t", "REG_SZ", "/d", typ, "/f"]).output();
                    if t == "REG_DWORD" {
                        let _ = crate::proc::cmd("reg").args(["add", key, "/v", val, "/t", "REG_DWORD", "/d", typ, "/f"]).output();
                    }
                }
                let out2 = crate::proc::cmd("fltmc").args(["load", "QWGuardFs"]).output();
                let text2 = out2.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)).unwrap_or_default();
                let ok_load = out2.as_ref().map(|o| o.status.success()).unwrap_or(false);
                let online = kdrv::open_named("QWGuardFs").is_ok();
                steps.push(serde_json::json!({"name":"加载微过滤驱动","ok": ok_load || online, "detail": text2.trim()}));
                if !online {
                    return ok(buf, len, "文件级 HIPS 驱动加载失败（可能未开启测试签名或被安全策略拦截）", serde_json::json!({"installed": false, "online": false, "steps": steps}));
                }
                let mut rules = fs_hips_saved_rules();
                if rules.is_empty() { rules = fs_hips_default_rules(); }
                let enabled = v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
                let applied = fs_hips_apply(&rules, enabled);
                steps.push(serde_json::json!({"name":"应用文件保护规则","ok":applied.is_ok(),"detail":applied.as_ref().err().cloned().unwrap_or_else(|| format!("{} 个受保护目录", rules.len()))}));
                return ok(buf, len, "文件级 HIPS 驱动已安装并加载", serde_json::json!({"installed": true, "online": true, "rules": rules, "steps": steps}));
            } else if action == "uninstall" {
                let _ = crate::proc::cmd("fltmc").args(["unload", "QWGuardFs"]).output();
                let _ = crate::proc::cmd("sc").args(["stop", "QWGuardFs"]).output();
                let out = crate::proc::cmd("sc").args(["delete", "QWGuardFs"]).output();
                let text = out.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)).unwrap_or_default();
                let _ = fs::remove_file(qw_fs_driver_path());
                steps.push(serde_json::json!({"name":"卸载微过滤驱动","ok":out.as_ref().map(|o| o.status.success()).unwrap_or(false),"detail":text.trim()}));
                return ok(buf, len, "文件级 HIPS 驱动已卸载", serde_json::json!({"installed": false, "steps": steps}));
            }
            fail(buf, len, -1, "未知操作")
        }
        #[cfg(not(windows))]
        { let _ = action; fail(buf, len, -3, "仅支持 Windows") }
    })
}

// ================= 内核态 WFP 网络拦截（\\.\QWGuardWfp） =================
const QW_WFP_IOCTL_GET_STATS: u32 = 0x0022_60C0;
const QW_WFP_IOCTL_SET_IPS: u32 = 0x0022_A0C4;
const QW_WFP_MAX_IPS: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
struct QwWfpStats {
    total_blocked: u64,
    ip_count: u32,
    enabled: u32,
    driver_version: u32,
    reserved: u32,
}

#[repr(C)]
struct QwWfpIps {
    count: u32,
    reserved: u32,
    ips: [u32; QW_WFP_MAX_IPS],
}

fn qw_wfp_driver_path() -> String {
    let sys = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    format!("{}\\System32\\drivers\\qwguard_wfp.sys", sys)
}

fn wfp_cfg_path() -> PathBuf { crate::ext::cfg_dir().join("wfp_ips.json") }

fn wfp_saved_ips() -> Vec<String> {
    fs::read_to_string(wfp_cfg_path()).ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.get("ips").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()))
        .unwrap_or_default()
}

fn wfp_save_ips(ips: &[String]) {
    let _ = fs::write(wfp_cfg_path(), serde_json::json!({"ips": ips}).to_string());
}

#[cfg(windows)]
fn wfp_apply_ips(ips: &[String]) -> Result<usize, String> {
    let h = kdrv::open_named("QWGuardWfp")?;
    let mut buf = Box::new(QwWfpIps { count: 0, reserved: 0, ips: [0u32; QW_WFP_MAX_IPS] });
    let mut n = 0usize;
    for ip in ips.iter().take(QW_WFP_MAX_IPS) {
        let v4: std::net::Ipv4Addr = ip.parse().map_err(|_| format!("无效 IPv4 地址：{ip}"))?;
        buf.ips[n] = u32::from_ne_bytes(v4.octets());
        n += 1;
    }
    buf.count = n as u32;
    let r = unsafe {
        kdrv::ioctl(h, QW_WFP_IOCTL_SET_IPS, &mut *buf as *mut QwWfpIps as *mut core::ffi::c_void, std::mem::size_of::<QwWfpIps>() as u32, std::ptr::null_mut(), 0)
    };
    kdrv::close(h);
    r?;
    Ok(n)
}

#[no_mangle]
pub extern "C" fn wfp_status(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let file = qw_wfp_driver_path();
        let saved = wfp_saved_ips();
        #[cfg(windows)]
        {
            if let Ok(h) = kdrv::open_named("QWGuardWfp") {
                let mut st = QwWfpStats { total_blocked: 0, ip_count: 0, enabled: 0, driver_version: 0, reserved: 0 };
                let r = unsafe {
                    kdrv::ioctl(h, QW_WFP_IOCTL_GET_STATS, std::ptr::null_mut(), 0, &mut st as *mut QwWfpStats as *mut core::ffi::c_void, std::mem::size_of::<QwWfpStats>() as u32)
                };
                kdrv::close(h);
                return match r {
                    Ok(_) => ok(buf, len, "内核 WFP 驱动在线", serde_json::json!({
                        "available": true, "driver_file": file, "enabled": st.enabled != 0,
                        "ip_count": st.ip_count, "total_blocked": st.total_blocked,
                        "driver_version": format!("{}.{}.0", st.driver_version >> 16, (st.driver_version >> 8) & 0xFF),
                        "ips": saved
                    })),
                    Err(e) => fail(buf, len, -3, &format!("读取 WFP 驱动状态失败：{e}")),
                };
            }
        }
        ok(buf, len, "内核 WFP 驱动未加载", serde_json::json!({
            "available": false, "driver_file": file, "enabled": false,
            "ip_count": 0, "total_blocked": 0, "driver_version": "", "ips": saved
        }))
    })
}

/// req: {"action":"list|set|add|remove","ip":"1.2.3.4","ips":["1.2.3.4"]}
#[no_mangle]
pub extern "C" fn wfp_set_block(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let raw = cstr(req).unwrap_or_default();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
        let action = v.get("action").and_then(|x| x.as_str()).unwrap_or("list").to_ascii_lowercase();
        let mut ips = wfp_saved_ips();
        if action == "set" {
            let arr = v.get("ips").and_then(|x| x.as_array()).cloned().unwrap_or_default();
            let mut out: Vec<String> = Vec::new();
            for x in arr {
                if let Some(s) = x.as_str() {
                    let t = s.trim();
                    if t.is_empty() { continue; }
                    let v4: std::net::Ipv4Addr = match t.parse() { Ok(ip) => ip, Err(_) => return fail(buf, len, -1, &format!("无效 IPv4 地址：{t}")) };
                    let n = v4.to_string();
                    if !out.contains(&n) { out.push(n); }
                }
            }
            if out.len() > QW_WFP_MAX_IPS { return fail(buf, len, -1, &format!("最多 {} 个拦截 IP", QW_WFP_MAX_IPS)); }
            ips = out;
        } else if action == "add" || action == "remove" {
            let t = v.get("ip").and_then(|x| x.as_str()).unwrap_or("").trim();
            let v4: std::net::Ipv4Addr = match t.parse() { Ok(ip) => ip, Err(_) => return fail(buf, len, -1, &format!("无效 IPv4 地址：{t}")) };
            let n = v4.to_string();
            if action == "add" {
                if !ips.contains(&n) { ips.push(n); }
                if ips.len() > QW_WFP_MAX_IPS { return fail(buf, len, -1, &format!("最多 {} 个拦截 IP", QW_WFP_MAX_IPS)); }
            } else {
                ips.retain(|x| x != &n);
            }
        } else if action != "list" {
            return fail(buf, len, -1, "未知操作");
        }
        if action != "list" { wfp_save_ips(&ips); }
        #[cfg(windows)]
        {
            if kdrv::open_named("QWGuardWfp").is_ok() {
                if let Err(e) = wfp_apply_ips(&ips) { return fail(buf, len, -3, &e); }
                return ok(buf, len, if action == "list" { "内核 WFP 拦截列表" } else { "内核 WFP 拦截列表已生效" }, serde_json::json!({
                    "available": true, "applied": true, "ips": ips
                }));
            }
            if action != "list" {
                return ok(buf, len, "拦截列表已保存（内核 WFP 驱动未加载，安装并加载后生效）", serde_json::json!({
                    "available": false, "saved": true, "ips": ips
                }));
            }
        }
        ok(buf, len, "内核 WFP 拦截列表", serde_json::json!({ "available": false, "ips": ips }))
    })
}

/// req: {"action":"install|uninstall"}
#[no_mangle]
pub extern "C" fn wfp_driver(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let raw = cstr(req).unwrap_or_default();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
        let action = v.get("action").and_then(|x| x.as_str()).unwrap_or("status").to_ascii_lowercase();
        if !cfg!(windows) { return fail(buf, len, -3, "仅支持 Windows"); }
        #[cfg(windows)]
        {
            let mut steps: Vec<Value> = Vec::new();
            if action == "install" {
                let file = qw_wfp_driver_path();
                let bytes: &[u8] = include_bytes!("../kernel/qwguard_wfp.sys");
                let w = fs::write(&file, bytes).is_ok();
                steps.push(serde_json::json!({"name":"写入驱动文件","ok":w,"detail":file}));
                if !w { return fail(buf, len, -3, "写入 qwguard_wfp.sys 失败（需要管理员权限）"); }
                let _ = crate::proc::cmd("sc").args(["stop", "QWGuardWfp"]).output();
                let out = crate::proc::cmd("sc").args(["create", "QWGuardWfp", "type=", "kernel", "start=", "demand", "binPath=", &file]).output();
                let text = out.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)).unwrap_or_default();
                let exists = text.contains("1073") || text.contains("已存在") || text.contains("already exists");
                let ok_create = out.as_ref().map(|o| o.status.success()).unwrap_or(false) || exists;
                steps.push(serde_json::json!({"name":"创建 WFP 内核服务","ok":ok_create,"detail":text.trim()}));
                if exists {
                    let _ = crate::proc::cmd("sc").args(["config", "QWGuardWfp", "type=", "kernel", "start=", "demand", "binPath=", &file]).output();
                }
                let out2 = crate::proc::cmd("sc").args(["start", "QWGuardWfp"]).output();
                let text2 = out2.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)).unwrap_or_default();
                let ok_start = out2.as_ref().map(|o| o.status.success()).unwrap_or(false) || text2.contains("1056") || text2.contains("已启动") || text2.contains("already");
                let online = kdrv::open_named("QWGuardWfp").is_ok();
                steps.push(serde_json::json!({"name":"启动并打开 WFP 设备","ok": ok_start || online, "detail": text2.trim()}));
                if !online {
                    return ok(buf, len, "内核 WFP 驱动加载失败（可能未开启测试签名或被安全策略拦截）", serde_json::json!({"installed": false, "online": false, "steps": steps}));
                }
                let ips = wfp_saved_ips();
                let applied = wfp_apply_ips(&ips);
                steps.push(serde_json::json!({"name":"应用 IP 拦截列表","ok":applied.is_ok(),"detail":applied.as_ref().err().cloned().unwrap_or_else(|| format!("{} 个拦截 IP", ips.len()))}));
                return ok(buf, len, "内核 WFP 驱动已安装并加载", serde_json::json!({"installed": true, "online": true, "ips": ips, "steps": steps}));
            } else if action == "uninstall" {
                let _ = crate::proc::cmd("sc").args(["stop", "QWGuardWfp"]).output();
                let out = crate::proc::cmd("sc").args(["delete", "QWGuardWfp"]).output();
                let text = out.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)).unwrap_or_default();
                let _ = fs::remove_file(qw_wfp_driver_path());
                steps.push(serde_json::json!({"name":"卸载 WFP 驱动","ok":out.as_ref().map(|o| o.status.success()).unwrap_or(false),"detail":text.trim()}));
                return ok(buf, len, "内核 WFP 驱动已卸载", serde_json::json!({"installed": false, "steps": steps}));
            }
            fail(buf, len, -1, "未知操作")
        }
        #[cfg(not(windows))]
        { let _ = action; fail(buf, len, -3, "仅支持 Windows") }
    })
}

// ================= ELAM 早期启动驱动（\\.\QWGuardElam） =================
const QW_ELAM_IOCTL_GET_STATS: u32 = 0x0022_6100;

#[repr(C)]
#[derive(Clone, Copy)]
struct QwElamStats {
    total_images: u64,
    suspicious: u64,
    driver_version: u32,
    callback_active: u32,
}

fn qw_elam_driver_path() -> String {
    let sys = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    format!("{}\\System32\\drivers\\qwguard_elam.sys", sys)
}

#[no_mangle]
pub extern "C" fn elam_status(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let file = qw_elam_driver_path();
        let installed = Path::new(&file).exists();
        #[cfg(windows)]
        {
            if let Ok(h) = kdrv::open_named("QWGuardElam") {
                let mut st = QwElamStats { total_images: 0, suspicious: 0, driver_version: 0, callback_active: 0 };
                let r = unsafe {
                    kdrv::ioctl(h, QW_ELAM_IOCTL_GET_STATS, std::ptr::null_mut(), 0, &mut st as *mut QwElamStats as *mut core::ffi::c_void, std::mem::size_of::<QwElamStats>() as u32)
                };
                kdrv::close(h);
                return match r {
                    Ok(_) => ok(buf, len, "ELAM 驱动在线", serde_json::json!({
                        "available": true, "file_installed": true, "driver_file": file,
                        "total_images": st.total_images, "suspicious": st.suspicious,
                        "callback_active": st.callback_active != 0,
                        "driver_version": format!("{}.{}.0", st.driver_version >> 16, (st.driver_version >> 8) & 0xFF),
                        "note": "正式加载需要微软 ELAM 证书签名与启动审核；测试自签名仅在开启测试签名的测试环境有效"
                    })),
                    Err(e) => fail(buf, len, -3, &format!("读取 ELAM 驱动状态失败：{e}")),
                };
            }
        }
        ok(buf, len, if installed { "ELAM 驱动文件已安装，重启后由启动管理器尝试加载" } else { "ELAM 驱动未安装" }, serde_json::json!({
            "available": false, "file_installed": installed, "driver_file": file,
            "total_images": 0, "suspicious": 0, "callback_active": false, "driver_version": "",
            "note": "ELAM 必须在 boot 阶段加载，正式版需微软 ELAM 证书签名；未签名/仅测试签名时系统可能拒绝加载"
        }))
    })
}

/// req: {"action":"install|uninstall"}；install 只登记 boot 服务，重启后生效
#[no_mangle]
pub extern "C" fn elam_driver(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let raw = cstr(req).unwrap_or_default();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
        let action = v.get("action").and_then(|x| x.as_str()).unwrap_or("status").to_ascii_lowercase();
        if !cfg!(windows) { return fail(buf, len, -3, "仅支持 Windows"); }
        #[cfg(windows)]
        {
            let file = qw_elam_driver_path();
            if action == "install" {
                let bytes: &[u8] = include_bytes!("../kernel/qwguard_elam.sys");
                if fs::write(&file, bytes).is_err() {
                    return fail(buf, len, -3, "写入 qwguard_elam.sys 失败（需要管理员权限）");
                }
                let _ = crate::proc::cmd("sc").args(["stop", "QWGuardElam"]).output();
                let out = crate::proc::cmd("sc").args(["create", "QWGuardElam", "type=", "kernel", "start=", "boot", "group=", "Early-Launch", "binPath=", &file]).output();
                let text = out.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)).unwrap_or_default();
                let exists = text.contains("1073") || text.contains("已存在") || text.contains("already exists");
                if exists {
                    let _ = crate::proc::cmd("sc").args(["config", "QWGuardElam", "type=", "kernel", "start=", "boot", "group=", "Early-Launch", "binPath=", &file]).output();
                }
                let ok_service = out.as_ref().map(|o| o.status.success()).unwrap_or(false) || exists;
                return if ok_service {
                    ok(buf, len, "ELAM 驱动已登记为 boot 服务，重启后生效（需 ELAM 签名或测试签名环境）", serde_json::json!({"installed": true, "reboot_required": true, "driver_file": file}))
                } else {
                    fail(buf, len, -3, &format!("登记 ELAM 服务失败：{}", text.trim()))
                };
            } else if action == "uninstall" {
                let _ = crate::proc::cmd("sc").args(["stop", "QWGuardElam"]).output();
                let _ = crate::proc::cmd("sc").args(["delete", "QWGuardElam"]).output();
                let _ = fs::remove_file(&file);
                return ok(buf, len, "ELAM 驱动已卸载（重启后不再加载）", serde_json::json!({"installed": false, "reboot_required": true}));
            }
            fail(buf, len, -1, "未知操作")
        }
        #[cfg(not(windows))]
        { let _ = action; fail(buf, len, -3, "仅支持 Windows") }
    })
}

// ================= 内核防护（\\.\QWGuardKernel） =================
// 与 kernel/qwguard_kernel.c 配套的 IOCTL 定义与结构体（x64 自然对齐）
// CTL_CODE(0x22, 0x810..0x814, METHOD_BUFFERED, FILE_READ/WRITE_DATA)
// 注意 access 位在 bit14-15：FILE_READ_DATA=0x4000，FILE_WRITE_DATA=0x8000。
const QW_IOCTL_GET_EVENTS: u32 = 0x0022_6041;
const QW_IOCTL_SET_RULES: u32 = 0x0022_A044;
const QW_IOCTL_GET_STATS: u32 = 0x0022_6048;
const QW_IOCTL_CLEAR: u32 = 0x0022_A04C;
const QW_IOCTL_SET_PROTECT_PID: u32 = 0x0022_A050;
const QW_IOCTL_SET_HIPS: u32 = 0x0022_A054;

#[repr(C)]
#[derive(Clone, Copy)]
struct QwEvent {
    time: i64,
    pid: u32,
    parent_pid: u32,
    blocked: u32,
    _pad: u32,
    image: [u16; 260],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct QwStats {
    total_created: u64,
    total_blocked: u64,
    queue_count: u32,
    block_rule_count: u32,
    driver_version: u32,
    flags: u32,
    protected_pid: u32,
    reserved: u32,
}

#[repr(C)]
struct QwBlockRules {
    count: u32,
    names: [[u16; 64]; 32],
}

#[cfg(windows)]
mod kdrv {
    extern "system" {
        fn CreateFileW(
            lpfilename: *const u16,
            dwdesiredaccess: u32,
            dwsharemode: u32,
            lpsecurityattributes: *mut core::ffi::c_void,
            dwcreationdisposition: u32,
            dwflagsandattributes: u32,
            htemplatefile: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn DeviceIoControl(
            hdevice: *mut core::ffi::c_void,
            dwiocontrolcode: u32,
            lpinbuffer: *mut core::ffi::c_void,
            ninbuffersize: u32,
            lpoutbuffer: *mut core::ffi::c_void,
            noutbuffersize: u32,
            lpbytesreturned: *mut u32,
            lpoverlapped: *mut core::ffi::c_void,
        ) -> i32;
        fn CloseHandle(hobject: *mut core::ffi::c_void) -> i32;
        fn QueryDosDeviceW(lpdevicename: *const u16, lptargetpath: *mut u16, ucchmax: u32) -> u32;
    }

    pub fn open() -> Result<*mut core::ffi::c_void, String> {
        open_named("QWGuardKernel")
    }

    pub fn open_named(name: &str) -> Result<*mut core::ffi::c_void, String> {
        let path = format!("\\\\.\\{name}");
        let wide: Vec<u16> = path
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0xC000_0000,
                3,
                std::ptr::null_mut(),
                3,
                0,
                std::ptr::null_mut(),
            )
        };
        if h.is_null() || h as isize == -1 {
            Err(format!("打开 \\\\.\\{name} 失败（驱动未安装或未启动，或未开启测试签名）"))
        } else {
            Ok(h)
        }
    }

    pub fn dos_to_nt(path: &str) -> String {
        let p = path.trim().trim_end_matches('\\');
        let b = p.as_bytes();
        if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
            let drive = format!("{}:", (b[0] as char).to_ascii_uppercase());
            let dw: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
            let mut buf = [0u16; 1024];
            let n = unsafe { QueryDosDeviceW(dw.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            if n > 0 {
                let end = buf.iter().position(|&c| c == 0).unwrap_or(n as usize);
                let nt = String::from_utf16_lossy(&buf[..end]);
                let nt = nt.strip_prefix("\\??\\").unwrap_or(&nt).trim_end_matches('\\');
                return format!("{nt}{}", &p[2..]);
            }
        }
        p.to_string()
    }

    pub fn close(h: *mut core::ffi::c_void) {
        unsafe {
            CloseHandle(h);
        }
    }

    pub unsafe fn ioctl(
        h: *mut core::ffi::c_void,
        code: u32,
        in_buf: *mut core::ffi::c_void,
        in_len: u32,
        out_buf: *mut core::ffi::c_void,
        out_len: u32,
    ) -> Result<u32, String> {
        let mut ret: u32 = 0;
        let r = DeviceIoControl(h, code, in_buf, in_len, out_buf, out_len, &mut ret, std::ptr::null_mut());
        if r == 0 {
            Err(format!("DeviceIoControl 失败（错误码 {}）", std::io::Error::last_os_error().raw_os_error().unwrap_or(0)))
        } else {
            Ok(ret)
        }
    }
}

fn qw_driver_path() -> String {
    let sys = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    format!("{}\\System32\\drivers\\qwguard_kernel.sys", sys)
}

/// 内核驱动状态：是否在线 + 统计
#[no_mangle]
pub extern "C" fn kernel_status(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let file = qw_driver_path();
            let file_exists = std::path::Path::new(&file).exists();
            match kdrv::open() {
                Ok(h) => {
                    let mut st = QwStats {
                        total_created: 0,
                        total_blocked: 0,
                        queue_count: 0,
                        block_rule_count: 0,
                        driver_version: 0,
                        flags: 0,
                        protected_pid: 0,
                        reserved: 0,
                    };
                    let r = unsafe {
                        kdrv::ioctl(
                            h,
                            QW_IOCTL_GET_STATS,
                            std::ptr::null_mut(),
                            0,
                            &mut st as *mut QwStats as *mut core::ffi::c_void,
                            std::mem::size_of::<QwStats>() as u32,
                        )
                    };
                    kdrv::close(h);
                    match r {
                        Ok(_) => ok(
                            buf,
                            len,
                            "内核驱动在线",
                            serde_json::json!({
                                "available": true,
                                "driver_file": file,
                                "file_exists": true,
                                "total_created": st.total_created,
                                "total_blocked": st.total_blocked,
                                "queue_count": st.queue_count,
                                "block_rule_count": st.block_rule_count,
                                "self_protect_ready": (st.flags & 1) != 0,
                                "reg_protect_ready": (st.flags & 2) != 0,
                                "hips_enabled": (st.flags & 4) != 0,
                                "reg_blocked": st.reserved,
                                "protected_pid": st.protected_pid,
                                "version": format!("{}.{}.{}", (st.driver_version >> 16) & 0xFFFF, (st.driver_version >> 8) & 0xFF, st.driver_version & 0xFF),
                            }),
                        ),
                        Err(e) => ok(
                            buf,
                            len,
                            "内核驱动设备打不开",
                            serde_json::json!({ "available": false, "file_exists": file_exists, "driver_file": file, "detail": e }),
                        ),
                    }
                }
                Err(e) => ok(
                    buf,
                    len,
                    "内核驱动未加载",
                    serde_json::json!({ "available": false, "file_exists": file_exists, "driver_file": file, "detail": e }),
                ),
            }
        }
        #[cfg(not(windows))]
        {
            fail(buf, len, -2, "内核防护目前仅支持 Windows")
        }
    })
}

/// 取内核记录的新进程事件（每次最多 64 条）
#[no_mangle]
pub extern "C" fn kernel_events(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let h = match kdrv::open() {
                Ok(h) => h,
                Err(e) => return fail(buf, len, -3, &e),
            };
            let cap = 64usize;
            let mut out = vec![0u8; 4 + cap * std::mem::size_of::<QwEvent>()];
            let r = unsafe {
                kdrv::ioctl(
                    h,
                    QW_IOCTL_GET_EVENTS,
                    std::ptr::null_mut(),
                    0,
                    out.as_mut_ptr() as *mut core::ffi::c_void,
                    out.len() as u32,
                )
            };
            kdrv::close(h);
            match r {
                Ok(_) => {
                    let count = u32::from_le_bytes([out[0], out[1], out[2], out[3]]) as usize;
                    let mut events = Vec::new();
                    let off0 = 4usize;
                    let esz = std::mem::size_of::<QwEvent>();
                    for i in 0..count.min(cap) {
                        let p = unsafe { out.as_ptr().add(off0 + i * esz) };
                        let ev: QwEvent = unsafe { std::ptr::read_unaligned(p as *const QwEvent) };
                        let mut n = 0usize;
                        while n < 260 && ev.image[n] != 0 {
                            n += 1;
                        }
                        events.push(serde_json::json!({
                            "time": ev.time,
                            "pid": ev.pid,
                            "parent_pid": ev.parent_pid,
                            "blocked": ev.blocked != 0,
                            "image": String::from_utf16_lossy(&ev.image[..n]),
                        }));
                    }
                    ok(buf, len, "读取内核事件完成", serde_json::json!({ "events": events }))
                }
                Err(e) => fail(buf, len, -3, &e),
            }
        }
        #[cfg(not(windows))]
        {
            fail(buf, len, -2, "内核防护目前仅支持 Windows")
        }
    })
}

/// 下发内核态拦截名单（参数：逗号或分号分隔的文件名子串，空串清除）
#[no_mangle]
pub extern "C" fn kernel_set_rules(names: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let raw = cstr(names).unwrap_or_default();
            let mut rules = QwBlockRules { count: 0, names: [[0u16; 64]; 32] };
            let mut applied: Vec<String> = Vec::new();
            for part in raw.split(|c| c == ',' || c == ';' || c == '\n') {
                let t = part.trim();
                if t.is_empty() || rules.count as usize >= 32 {
                    continue;
                }
                let units: Vec<u16> = t.encode_utf16().take(63).collect();
                let idx = rules.count as usize;
                for (j, u) in units.iter().enumerate() {
                    rules.names[idx][j] = *u;
                }
                rules.count += 1;
                applied.push(t.to_string());
            }
            let h = match kdrv::open() {
                Ok(h) => h,
                Err(e) => return fail(buf, len, -3, &e),
            };
            let r = unsafe {
                kdrv::ioctl(
                    h,
                    QW_IOCTL_SET_RULES,
                    &mut rules as *mut QwBlockRules as *mut core::ffi::c_void,
                    std::mem::size_of::<QwBlockRules>() as u32,
                    std::ptr::null_mut(),
                    0,
                )
            };
            kdrv::close(h);
            match r {
                Ok(_) => ok(buf, len, "内核拦截名单已更新", serde_json::json!({ "count": applied.len(), "rules": applied })),
                Err(e) => fail(buf, len, -3, &e),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = names;
            fail(buf, len, -2, "内核防护目前仅支持 Windows")
        }
    })
}

/// 开关内核注册表防护（HIPS）：拦截对 Run/RunOnce/Winlogon/IFEO/BHO 持久化键的写入/删除。
#[no_mangle]
pub extern "C" fn kernel_set_hips(on: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let raw = cstr(on).unwrap_or_default().trim().to_ascii_lowercase();
        let enable = matches!(raw.as_str(), "on" | "1" | "true" | "enable");
        #[cfg(windows)]
        {
            let h = match kdrv::open() {
                Ok(h) => h,
                Err(e) => return fail(buf, len, -3, &e),
            };
            let mut v: u32 = if enable { 1 } else { 0 };
            let r = unsafe {
                kdrv::ioctl(
                    h,
                    QW_IOCTL_SET_HIPS,
                    &mut v as *mut u32 as *mut core::ffi::c_void,
                    std::mem::size_of::<u32>() as u32,
                    std::ptr::null_mut(),
                    0,
                )
            };
            kdrv::close(h);
            match r {
                Ok(_) => {
                    let _ = fs::write(crate::ext::cfg_dir().join("kernel_hips.json"), serde_json::json!({ "hips_enabled": enable }).to_string());
                    ok(buf, len, if enable { "内核注册表防护已开启" } else { "内核注册表防护已关闭" }, serde_json::json!({ "enabled": enable }))
                },
                Err(e) => fail(buf, len, -3, &format!("设置内核注册表防护失败：{e}（需要内核驱动 1.2.0）")),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = enable;
            fail(buf, len, -2, "内核防护目前仅支持 Windows")
        }
    })
}

/// 清空内核事件队列
#[no_mangle]
pub extern "C" fn kernel_clear(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let h = match kdrv::open() {
                Ok(h) => h,
                Err(e) => return fail(buf, len, -3, &e),
            };
            let r = unsafe {
                kdrv::ioctl(h, QW_IOCTL_CLEAR, std::ptr::null_mut(), 0, std::ptr::null_mut(), 0)
            };
            kdrv::close(h);
            match r {
                Ok(_) => ok(buf, len, "内核事件已清空", serde_json::json!({ "cleared": true })),
                Err(e) => fail(buf, len, -3, &e),
            }
        }
        #[cfg(not(windows))]
        {
            fail(buf, len, -2, "内核防护目前仅支持 Windows")
        }
    })
}

/// 启用/更新内核自我保护：保护当前 QWGuard 进程 PID（需驱动在线且 Ob 回调注册成功）
#[no_mangle]
pub extern "C" fn kernel_protect_self(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let h = match kdrv::open() {
                Ok(h) => h,
                Err(e) => return fail(buf, len, -3, &e),
            };
            let mut pid = std::process::id();
            let r = unsafe {
                kdrv::ioctl(
                    h,
                    QW_IOCTL_SET_PROTECT_PID,
                    &mut pid as *mut u32 as *mut core::ffi::c_void,
                    std::mem::size_of::<u32>() as u32,
                    std::ptr::null_mut(),
                    0,
                )
            };
            kdrv::close(h);
            match r {
                Ok(_) => ok(buf, len, "已启用内核自我保护", serde_json::json!({ "protected_pid": pid, "enabled": true })),
                Err(e) => fail(buf, len, -3, &format!("启用自我保护失败：{e}")),
            }
        }
        #[cfg(not(windows))]
        {
            fail(buf, len, -2, "内核防护目前仅支持 Windows")
        }
    })
}

/// 安装并启动内核驱动（逐步返回进度：写文件→建服务→启动→验证）
#[no_mangle]
pub extern "C" fn kernel_install(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            use std::process::Command;
            let file = qw_driver_path();
            let mut steps: Vec<serde_json::Value> = Vec::new();
            let mut push = |name: &str, ok: bool, detail: String| {
                steps.push(serde_json::json!({ "name": name, "ok": ok, "detail": detail }));
            };
            // 1) 写驱动文件
            let bytes: &[u8] = include_bytes!("../kernel/qwguard_kernel.sys");
            let ok_write = std::fs::write(&file, bytes).is_ok();
            push(
                "写入驱动文件",
                ok_write,
                if ok_write { file.clone() } else { format!("写入失败（需要管理员权限）: {file}") },
            );
            if !ok_write {
                return ok(buf, len, "安装内核驱动失败", serde_json::json!({ "installed": false, "steps": steps }));
            }
            // 2) 停止旧服务（忽略错误）
            let _ = crate::proc::cmd("sc").args(["stop", "QWGuardKernel"]).output();
            // 3) 创建服务
            let out = crate::proc::cmd("sc")
                .args(["create", "QWGuardKernel", "type=", "kernel", "start=", "demand", "binPath=", &file])
                .output();
            let text = out.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)).unwrap_or_default();
            let exists = text.contains("1073") || text.contains("已存在") || text.contains("already exists");
            let ok_create = out.as_ref().map(|o| o.status.success()).unwrap_or(false) || exists;
            push("创建内核服务", ok_create, if exists { "服务已存在，继续".into() } else { text.trim().to_string() });
            // 4) 启动服务
            let out2 = crate::proc::cmd("sc").args(["start", "QWGuardKernel"]).output();
            let text2 = out2.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)).unwrap_or_default();
            let ok_start = out2.as_ref().map(|o| o.status.success()).unwrap_or(false)
                || text2.contains("1056") || text2.contains("已启动") || text2.contains("已经在运行");
            push("启动内核服务", ok_start, text2.trim().to_string());
            // 5) 验证设备
            let verified = match kdrv::open() {
                Ok(h) => {
                    let mut st = QwStats { total_created: 0, total_blocked: 0, queue_count: 0, block_rule_count: 0, driver_version: 0, flags: 0, protected_pid: 0, reserved: 0 };
                    let r = unsafe {
                        kdrv::ioctl(h, QW_IOCTL_GET_STATS, std::ptr::null_mut(), 0, &mut st as *mut QwStats as *mut core::ffi::c_void, std::mem::size_of::<QwStats>() as u32)
                    };
                    kdrv::close(h);
                    r.is_ok()
                }
                Err(_) => false,
            };
            push("验证设备可打开", verified, if verified { "\\\\.\\QWGuardKernel 在线".into() } else { "打不开：驱动可能因签名不受信任被拒载（需开启测试签名 bcdedit /set testsigning on 并重启）".into() });
            let mut self_protected = false;
            let mut protect_detail = String::from("驱动未在线，跳过");
            if verified {
                match kdrv::open() {
                    Ok(h) => {
                        let mut pid = std::process::id();
                        let r = unsafe {
                            kdrv::ioctl(
                                h,
                                QW_IOCTL_SET_PROTECT_PID,
                                &mut pid as *mut u32 as *mut core::ffi::c_void,
                                std::mem::size_of::<u32>() as u32,
                                std::ptr::null_mut(),
                                0,
                            )
                        };
                        kdrv::close(h);
                        match r {
                            Ok(_) => { self_protected = true; protect_detail = format!("已保护当前进程 PID {pid}（终止/写入内存句柄被剥离）"); }
                            Err(e) => protect_detail = format!("驱动已加载但自我保护回调不可用：{e}"),
                        }
                    }
                    Err(e) => protect_detail = e,
                }
            }
            push("启用驱动自我保护", self_protected, protect_detail);
            if verified {
                let saved_hips = fs::read_to_string(crate::ext::cfg_dir().join("kernel_hips.json")).ok()
                    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                    .and_then(|v| v.get("hips_enabled").and_then(|x| x.as_bool()))
                    .unwrap_or(false);
                if saved_hips {
                    if let Ok(h) = kdrv::open() {
                        let mut v: u32 = 1;
                        let r = unsafe { kdrv::ioctl(h, QW_IOCTL_SET_HIPS, &mut v as *mut u32 as *mut core::ffi::c_void, 4, std::ptr::null_mut(), 0) };
                        kdrv::close(h);
                        push("恢复内核注册表防护", r.is_ok(), if r.is_ok() { "已按上次设置开启 HIPS".into() } else { format!("恢复失败：{}", r.err().unwrap_or_default()) });
                    }
                }
            }
            let installed = verified;
            ok(buf, len, if installed { "内核驱动安装成功" } else { "内核驱动未能加载" }, serde_json::json!({ "installed": installed, "self_protected": self_protected, "steps": steps }))
        }
        #[cfg(not(windows))]
        {
            fail(buf, len, -2, "内核防护目前仅支持 Windows")
        }
    })
}

/// 卸载内核驱动：停服务→删服务→删文件
#[no_mangle]
pub extern "C" fn kernel_uninstall(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let mut steps: Vec<serde_json::Value> = Vec::new();
            let _ = crate::proc::cmd("sc").args(["stop", "QWGuardKernel"]).output();
            steps.push(serde_json::json!({ "name": "停止内核服务", "ok": true, "detail": "" }));
            let out = crate::proc::cmd("sc").args(["delete", "QWGuardKernel"]).output();
            let ok_del = out.as_ref().map(|o| o.status.success()).unwrap_or(false);
            steps.push(serde_json::json!({ "name": "删除内核服务", "ok": ok_del, "detail": "" }));
            let file = qw_driver_path();
            let ok_file = std::fs::remove_file(&file).is_ok();
            steps.push(serde_json::json!({ "name": "删除驱动文件", "ok": ok_file, "detail": file }));
            ok(buf, len, "内核驱动已卸载", serde_json::json!({ "uninstalled": true, "steps": steps }))
        }
        #[cfg(not(windows))]
        {
            fail(buf, len, -2, "内核防护目前仅支持 Windows")
        }
    })
}


// ===== 第 4 项：GPU 加速查杀 / 烤机压测 / 内存 SPD / 硬件报告导出 =====

/// 遍历目录收集待查杀文件（最多 2000 个 / 深度 6）
fn collect_scan_files(root: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if out.len() >= 2000 || depth > 6 {
        return;
    }
    let rd = match fs::read_dir(root) {
        Ok(r) => r,
        Err(_) => return,
    };
    for e in rd.flatten() {
        if out.len() >= 2000 {
            break;
        }
        let p = e.path();
        let meta = match fs::metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_dir() {
            // 跳过系统目录与回收站，避免无意义遍历
            let name = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
            if matches!(name.as_str(), "$recycle.bin" | "system volume information" | "proc" | "sys" | "dev" | ".git" | "node_modules") {
                continue;
            }
            collect_scan_files(&p, out, depth + 1);
        } else if meta.is_file() && meta.len() > 0 {
            out.push(p);
        }
    }
}

/// GPU 加速查杀：计算着色器算字节直方图+指纹并预筛高熵/加壳文件，命中候选再交 CPU 深度复核。
/// 双显卡/多显卡时每张卡各建一个设备并行分担文件；无 GPU 时用全部逻辑核 CPU 并行回退。
#[no_mangle]
pub extern "C" fn gpu_scan_accel(path: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let raw = cstr(path).unwrap_or_default();
        let root = if raw.trim().is_empty() {
            std::env::var("USERPROFILE")
                .or_else(|_| std::env::var("HOME"))
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("."))
        } else {
            crate::expand(&raw).unwrap_or_else(|| PathBuf::from(&raw))
        };
        if !root.exists() {
            return fail(buf, len, -1, &format!("路径不存在：{}", root.display()));
        }
        let t0 = Instant::now();
        let mut files: Vec<PathBuf> = Vec::new();
        if root.is_file() {
            files.push(root.clone());
        } else {
            collect_scan_files(&root, &mut files, 0);
        }

        let gpu_list = gpu::init_all();
        let gpu_n = gpu_list.len();
        let cpu_threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        let workers = if gpu_n > 0 { gpu_n } else { cpu_threads.max(1) };

        const MAX_PER_FILE: usize = 8 * 1024 * 1024;
        const MAX_TOTAL: usize = 256 * 1024 * 1024;
        // 主线程先按元数据限量挑文件（总量 ≤ 256MB），并预判文件名特征；
        // 非可执行类且文件名未命中的文件直接跳过，不再读盘/跑 GPU 直方图。
        let mut picked: Vec<PathBuf> = Vec::new();
        let mut prep: Vec<(String, bool, u64)> = Vec::new();
        let mut skipped_big = 0u64;
        let mut total_planned = 0u64;
        for f in files {
            let size = fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
            if size == 0 {
                continue;
            }
            if size > MAX_PER_FILE as u64 {
                skipped_big += 1;
            }
            if total_planned >= MAX_TOTAL as u64 {
                break;
            }
            let upper = f.file_name().map(|n| n.to_string_lossy().to_uppercase()).unwrap_or_default();
            let is_exe_like = upper.ends_with(".EXE") || upper.ends_with(".DLL") || upper.ends_with(".SYS")
                || upper.ends_with(".SCR") || upper.ends_with(".COM") || upper.ends_with(".MSI")
                || upper.ends_with(".ZIP") || upper.ends_with(".RAR") || upper.ends_with(".7Z")
                || upper.ends_with(".PS1") || upper.ends_with(".JS") || upper.ends_with(".VBS") || upper.ends_with(".BAT");
            total_planned += size.min(MAX_PER_FILE as u64);
            picked.push(f);
            prep.push((upper, is_exe_like, size));
        }

        // 每个 worker 负责 idx % workers 的文件：有 GPU 时每张卡一个设备，无 GPU 时每核一线程
        type FileOut = (usize, usize, [u32; 256], u32, bool); // (idx, slice_len, hist, fnv, analyzed)
        let (mut results, gpu_fail): (Vec<FileOut>, u64) = std::thread::scope(|sc| {
            let mut handles = Vec::new();
            for w in 0..workers {
                let picked_ref = &picked;
                let prep_ref = &prep;
                let gpu_ref = gpu_list.get(w);
                handles.push(sc.spawn(move || -> (Vec<FileOut>, u64) {
                    let mut local: Vec<FileOut> = Vec::new();
                    let mut fails = 0u64;
                    let mut idx = w;
                    while idx < picked_ref.len() {
                        let (_, exe_like, size) = &prep_ref[idx];
                        // 不足 4KB 或非可执行类：内容特征不可能命中，只剩文件名规则，交给主线程判定
                        if !*exe_like || *size < 4096 {
                            local.push((idx, 0usize, [0u32; 256], 0u32, false));
                            idx += workers;
                            continue;
                        }
                        let f = &picked_ref[idx];
                        let data = match fs::read(f) {
                            Ok(d) => d,
                            Err(_) => {
                                idx += workers;
                                continue;
                            }
                        };
                        let slen = data.len().min(MAX_PER_FILE);
                        let slice = &data[..slen];
                        let (hist, fnv) = match gpu_ref {
                            Some(g) => match gpu::gpu_scan_bytes(g, slice) {
                                Ok(o) => (o.hist, o.fnv),
                                Err(_) => {
                                    fails += 1;
                                    let (h, fp) = cpu_scan_bytes(slice);
                                    (h, fp)
                                }
                            },
                            None => {
                                let (h, fp) = cpu_scan_bytes(slice);
                                (h, fp)
                            }
                        };
                        local.push((idx, slen, hist, fnv, true));
                        idx += workers;
                    }
                    (local, fails)
                }));
            }
            let mut all: Vec<FileOut> = Vec::new();
            let mut fails_total = 0u64;
            for h in handles {
                if let Ok((local, fl)) = h.join() {
                    all.extend(local);
                    fails_total += fl;
                }
            }
            all.sort_by_key(|x| x.0);
            (all, fails_total)
        });
        results.sort_by_key(|x| x.0);

        let mut total_bytes = 0u64;
        let mut scanned = 0u64;
        let mut skipped_light = 0u64;
        let mut candidates: Vec<(PathBuf, f64, String)> = Vec::new();
        for (idx, slen, hist, fnv, analyzed) in &results {
            let f = &picked[*idx];
            let (upper, is_exe_like, _size) = &prep[*idx];
            if *analyzed {
                scanned += 1;
                total_bytes += *slen as u64;
            } else {
                skipped_light += 1;
            }
            let ent = if *analyzed { gpu::shannon(hist, *slen as u64) } else { 0.0 };
            let fp = if *analyzed { format!("{:08x}", fnv) } else { "name-only".to_string() };
            let mut reason = String::new();
            if *analyzed && *slen >= 4096 && ent >= 7.2 && *is_exe_like {
                reason = format!("高熵 {:.2} / 疑似加壳或加密", ent);
            } else if let Some(r) = engines::name_hit(upper) {
                reason = format!("文件名命中：{r}");
            }
            if !reason.is_empty() {
                candidates.push((f.clone(), ent, format!("{reason} · fp={fp}")));
            }
        }

        // 候选深度复核（CPU：哈希库 + 特征码 + YARA）
        let mut deep_verified = 0u64;
        let mut threats: Vec<serde_json::Value> = Vec::new();
        for (p, ent, reason) in &candidates {
            deep_verified += 1;
            let mut hits: Vec<String> = vec![reason.clone()];
            if let Ok(digest) = engines::sha256_file(p) {
                if let Some(name) = engines::hash_hit(&digest) {
                    hits.push(format!("哈希库命中：{name}"));
                }
            }
            let ps = p.to_string_lossy().to_string();
            let (sig_bad, sig_hits) = engines::signature_scan(&ps);
            if sig_bad {
                hits.push(format!("特征码命中：{}", sig_hits.join("、")));
            }
            let (yar_bad, yar_hits) = engines::yara_scan(&ps);
            if yar_bad {
                hits.push(format!("YARA 命中：{}", yar_hits.join("、")));
            }
            if crate::pyas_ml::available() {
                if let Ok((ml_bad, ml_hits, prob)) = crate::pyas_ml::scan_file(&ps) {
                    if ml_bad {
                        hits.push(format!("机学模型命中（{:.4}）：{}", prob, ml_hits.join("、")));
                    }
                }
            }
            if threats.len() < 200 {
                threats.push(serde_json::json!({
                    "path": ps,
                    "entropy": (ent * 100.0).round() / 100.0,
                    "reasons": hits,
                    "confirmed": hits.len() > 1,
                }));
            }
        }
        let gpu_names: Vec<String> = gpu_list.iter().map(|g| g.name.clone()).collect();
        let backend = if gpu_n > 0 {
            format!("GPU×{}: {}", gpu_n, gpu_names.join(" + "))
        } else {
            "CPU 回退（未找到可用 GPU，按逻辑核并行）".to_string()
        };
        let el = t0.elapsed().as_secs_f64().max(0.001);
        let mb = total_bytes as f64 / 1024.0 / 1024.0;
        let confirmed = threats.iter().filter(|t| t.get("confirmed").and_then(|c| c.as_bool()).unwrap_or(false)).count();
        ok(buf, len, &format!("GPU 加速查杀完成：扫描 {scanned} 个文件，候选 {} 个，确认威胁 {} 个", candidates.len(), confirmed), serde_json::json!({
            "root": root.to_string_lossy(),
            "backend": backend,
            "gpu_prefilter": gpu_n > 0,
            "gpu_count": gpu_n,
            "multi_gpu": gpu_n >= 2,
            "gpu_names": gpu_names,
            "workers": workers,
            "cpu_threads": cpu_threads,
            "gpu_fail_fallback": gpu_fail,
            "scanned_files": scanned,
            "skipped_non_executable": skipped_light,
            "scanned_mb": (mb * 100.0).round() / 100.0,
            "elapsed_ms": (el * 1000.0).round() as u64,
            "throughput_mbs": (mb / el * 100.0).round() / 100.0,
            "candidates": candidates.len(),
            "deep_verified": deep_verified,
            "confirmed_threats": confirmed,
            "threats": threats,
            "skipped_large_files": skipped_big,
        }))
    })
}

/// GPU 能力探测：枚举全部图形后端（DX12/Vulkan/Metal/GLES）上的全部适配器（含核显+独显/双显卡），
/// 返回每张卡支持的计算特性（指令/扩展能力）与工作组上限。
#[no_mangle]
pub extern "C" fn gpu_capabilities(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let caps = gpu::enumerate_caps();
        let adapters: Vec<serde_json::Value> = caps
            .iter()
            .map(|c| {
                serde_json::json!({
                    "name": c.name,
                    "backend": c.backend,
                    "device_type": c.device_type,
                    "driver": c.driver,
                    "driver_info": c.driver_info,
                    "vendor_id": format!("0x{:04x}", c.vendor),
                    "device_id": format!("0x{:04x}", c.device),
                    "features_count": c.features.len(),
                    "features": c.features,
                    "max_invocations_per_workgroup": c.max_invocations,
                    "max_workgroup_size_x": c.max_wg_x,
                    "max_storage_buffers_per_shader_stage": c.max_storage_buffers,
                    "max_compute_workgroups_per_dimension": c.max_workgroups,
                })
            })
            .collect();
        let mut backends: Vec<String> = caps.iter().map(|c| c.backend.clone()).collect();
        backends.sort();
        backends.dedup();
        let discrete = caps.iter().filter(|c| c.device_type == "DiscreteGpu").count();
        let integrated = caps.iter().filter(|c| c.device_type == "IntegratedGpu").count();
        let n = caps.len();
        let msg = if n == 0 {
            "未找到可用 GPU 适配器（将回退 CPU 并行）".to_string()
        } else {
            format!("发现 {n} 张 GPU（独显 {discrete} / 核显 {integrated}），支持后端：{}", backends.join("、"))
        };
        ok(buf, len, &msg, serde_json::json!({
            "adapter_count": n,
            "discrete_count": discrete,
            "integrated_count": integrated,
            "multi_gpu": n >= 2,
            "dual_graphics": discrete >= 1 && integrated >= 1,
            "backends": backends,
            "compute_shader": n > 0,
            "shader_lang": "WGSL",
            "adapters": adapters,
        }))
    })
}

/// AVX2 快速全零判定（运行时探测指令集，避免老 CPU 非法指令）；不可用时返回 None 走标量统计。
#[cfg(target_arch = "x86_64")]
fn fast_all_zero(bytes: &[u8]) -> Option<bool> {
    if !std::arch::is_x86_feature_detected!("avx2") {
        return None;
    }
    unsafe {
        use std::arch::x86_64::*;
        let n = bytes.len();
        let mut i = 0usize;
        let zero = _mm256_setzero_si256();
        while i + 32 <= n {
            let v = _mm256_loadu_si256(bytes.as_ptr().add(i) as *const __m256i);
            if _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, zero)) != -1 {
                return Some(false);
            }
            i += 32;
        }
        while i < n {
            if bytes[i] != 0 {
                return Some(false);
            }
            i += 1;
        }
        Some(true)
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn fast_all_zero(_bytes: &[u8]) -> Option<bool> {
    None
}

fn collect_clean_files(root: &Path, out: &mut Vec<PathBuf>, depth: usize, limit: usize) {
    if out.len() >= limit || depth > 8 {
        return;
    }
    let Ok(rd) = fs::read_dir(root) else { return };
    for e in rd.flatten() {
        if out.len() >= limit {
            break;
        }
        let p = e.path();
        let Ok(md) = fs::symlink_metadata(&p) else { continue };
        if md.file_type().is_symlink() || crate::util::is_reparse(&md) {
            continue;
        }
        if md.is_dir() {
            let n = p.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
            if n.starts_with('$') || n == "System Volume Information" || n == "$Recycle.Bin" {
                continue;
            }
            collect_clean_files(&p, out, depth + 1, limit);
        } else if md.is_file() && md.len() > 0 {
            out.push(p);
        }
    }
}

/// GPU/CPU 清理加速分析：用全部显卡（无张数上限）+ 全部逻辑核并行读取清理目录里的文件，
/// GPU 走计算着色器直方图/指纹，CPU 走 AVX2 全零快检 + 直方图，找全零空洞文件、
/// 低熵可压缩缓存与重复缓存文件，给清理提供加速度指标。
fn gpu_cleanup_accel_roots(roots: &[PathBuf]) -> serde_json::Value {
    let t0 = Instant::now();
    let gpu_list = gpu::init_all();
    let gpu_n = gpu_list.len();
    let cpu_threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let workers = if gpu_n > 0 { gpu_n } else { cpu_threads.max(1) };

    const MAX_FILES: usize = 2000;
    const MAX_PER_FILE: usize = 4 * 1024 * 1024;
    const MAX_TOTAL: usize = 128 * 1024 * 1024;
    let mut files: Vec<PathBuf> = Vec::new();
    for r in roots {
        collect_clean_files(r, &mut files, 0, MAX_FILES);
        if files.len() >= MAX_FILES {
            break;
        }
    }
    // 按大小限总量，避免把清理扫描拖慢
    let mut picked: Vec<PathBuf> = Vec::new();
    let mut planned = 0usize;
    for f in files {
        let sz = fs::metadata(&f).map(|m| m.len()).unwrap_or(0) as usize;
        let take = sz.min(MAX_PER_FILE);
        if planned + take > MAX_TOTAL && !picked.is_empty() {
            break;
        }
        planned += take;
        picked.push(f);
        if planned >= MAX_TOTAL {
            break;
        }
    }

    // (idx, slice_len, is_zero, entropy_x1000, fnv)
    type Out = (usize, usize, bool, u32, u32);
    let outs: Vec<Out> = std::thread::scope(|sc| {
        let mut hs = Vec::new();
        for w in 0..workers {
            let picked_ref = &picked;
            let gpu_ref = gpu_list.get(w);
            hs.push(sc.spawn(move || -> Vec<Out> {
                let mut local = Vec::new();
                let mut idx = w;
                while idx < picked_ref.len() {
                    let f = &picked_ref[idx];
                    let data = match fs::read(f) {
                        Ok(d) => d,
                        Err(_) => {
                            idx += workers;
                            continue;
                        }
                    };
                    let slen = data.len().min(MAX_PER_FILE);
                    let slice = &data[..slen];
                    // AVX2 全零快检：命中的垃圾空洞文件直接记账，不再跑直方图/指纹
                    if let Some(true) = fast_all_zero(slice) {
                        local.push((idx, slen, true, 0, 0));
                        idx += workers;
                        continue;
                    }
                    let (hist, fnv) = match gpu_ref {
                        Some(g) => match gpu::gpu_scan_bytes(g, slice) {
                            Ok(o) => (o.hist, o.fnv),
                            Err(_) => {
                                let (h, fp) = cpu_scan_bytes(slice);
                                (h, fp)
                            }
                        },
                        None => {
                            let (h, fp) = cpu_scan_bytes(slice);
                            (h, fp)
                        }
                    };
                    let ent = gpu::shannon(&hist, slen as u64);
                    local.push((idx, slen, false, (ent * 1000.0) as u32, fnv));
                    idx += workers;
                }
                local
            }));
        }
        let mut all: Vec<Out> = Vec::new();
        for h in hs {
            if let Ok(v) = h.join() {
                all.extend(v);
            }
        }
        all.sort_by_key(|x| x.0);
        all
    });

    let mut analyzed_files = 0u64;
    let mut analyzed_bytes = 0u64;
    let mut zero_files = 0u64;
    let mut zero_bytes = 0u64;
    let mut low_entropy_bytes = 0u64;
    let mut duplicate_bytes = 0u64;
    let mut seen: std::collections::HashMap<(u32, usize), usize> = std::collections::HashMap::new();
    for (idx, slen, is_zero, ent_x1000, fnv) in &outs {
        analyzed_files += 1;
        analyzed_bytes += *slen as u64;
        if *is_zero {
            zero_files += 1;
            zero_bytes += *slen as u64;
            continue;
        }
        if *ent_x1000 < 1500 {
            low_entropy_bytes += *slen as u64;
        }
        let key = (*fnv, *slen);
        if seen.contains_key(&key) {
            duplicate_bytes += *slen as u64;
        } else {
            seen.insert(key, *idx);
        }
    }
    let el = t0.elapsed().as_secs_f64().max(0.001);
    let mb = analyzed_bytes as f64 / 1024.0 / 1024.0;
    let gpu_names: Vec<String> = gpu_list.iter().map(|g| g.name.clone()).collect();
    let backend = if gpu_n > 0 {
        format!("GPU×{}（清理加速）: {}", gpu_n, gpu_names.join(" + "))
    } else {
        format!("CPU 并行×{workers}（清理加速，AVX2 快检{}）", if cfg!(target_arch = "x86_64") { "可用时启用" } else { "不适用" })
    };
    serde_json::json!({
        "ok": true,
        "backend": backend,
        "gpu_count": gpu_n,
        "multi_gpu": gpu_n >= 2,
        "gpu_names": gpu_names,
        "workers": workers,
        "cpu_threads": cpu_threads,
        "analyzed_files": analyzed_files,
        "analyzed_mb": (mb * 100.0).round() / 100.0,
        "zero_files": zero_files,
        "zero_bytes": zero_bytes,
        "low_entropy_bytes": low_entropy_bytes,
        "duplicate_bytes": duplicate_bytes,
        "reclaimable_hint_bytes": zero_bytes + duplicate_bytes,
        "elapsed_ms": (el * 1000.0).round() as u64,
        "throughput_mbs": (mb / el * 100.0).round() / 100.0,
    })
}

/// GPU 加速清理分析（独立入口）：path 留空 = 内置清理目录；传入路径 = 指定目录
#[no_mangle]
pub extern "C" fn gpu_cleanup_accel(path: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let raw = cstr(path).unwrap_or_default();
        let roots: Vec<PathBuf> = if raw.trim().is_empty() {
            rules()
                .into_iter()
                .flat_map(|(_, raw, _, _)| cleanup_ext::expand_any(&raw))
                .filter(|p| p.exists())
                .collect()
        } else {
            let p = crate::expand(&raw).unwrap_or_else(|| PathBuf::from(&raw));
            if !p.exists() {
                return fail(buf, len, -1, &format!("路径不存在：{}", p.display()));
            }
            vec![p]
        };
        let v = gpu_cleanup_accel_roots(&roots);
        let msg = format!(
            "清理加速分析完成：{} 个文件 / {} MB，全零空洞 {} 字节，重复缓存 {} 字节",
            v["analyzed_files"], v["analyzed_mb"], v["zero_bytes"], v["duplicate_bytes"]
        );
        ok(buf, len, &msg, v)
    })
}

/// CPU 回退扫描：直方图 + 词级 FNV
fn cpu_scan_bytes(bytes: &[u8]) -> ([u32; 256], u32) {
    let mut hist = [0u32; 256];
    for &b in bytes {
        hist[b as usize] += 1;
    }
    let mut h: u32 = 2166136261;
    let mut i = 0usize;
    while i < bytes.len() {
        let mut w: u32 = 0;
        for k in 0..4 {
            if i + k < bytes.len() {
                w |= (bytes[i + k] as u32) << (8 * k);
            }
        }
        h = (h ^ w).wrapping_mul(16777619);
        i += 4;
    }
    (hist, h)
}

/// 烤机压力测试（CPU + 内存 + GPU），arg 为秒数（可空，默认 20）
#[no_mangle]
pub extern "C" fn burn_in_test(arg: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let a = cstr(arg).unwrap_or_default();
        let secs: u64 = a
            .trim()
            .trim_matches(|c| c == '{' || c == '}' || c == '"')
            .parse::<u64>()
            .unwrap_or(20);
        let r = adv::burn_in(secs);
        let okv = r.get("passed").and_then(|v| v.as_bool()).unwrap_or(false);
        let msg = if okv {
            format!("压力测试完成（{} 秒）：CPU {} GFLOPS，内存 {} GB/s", r["duration_s"], r["cpu"]["gflops"], r["memory"]["bandwidth_gbs"])
        } else {
            "压力测试完成，但未获得有效负载".to_string()
        };
        ok(buf, len, &msg, r)
    })
}

/// 内存 SPD 信息（插槽/容量/频率/厂商/型号/序列号/电压/类型）
#[no_mangle]
pub extern "C" fn memory_spd(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let r = adv::memory_spd();
        let n = r.get("slots").and_then(|s| s.as_array()).map(|a| a.len()).unwrap_or(0);
        ok(buf, len, &format!("读取到 {n} 条内存插槽信息"), r)
    })
}

/// HWiNFO 级硬件报告导出（HTML），path 为空写到桌面
#[no_mangle]
pub extern "C" fn hw_export(path: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let p = cstr(path).unwrap_or_default();
        match adv::hw_export(&p) {
            Ok((path, bytes, sections)) => ok(buf, len, &format!("硬件报告已导出：{}（{} 字节）", path.display(), bytes), serde_json::json!({
                "path": path.to_string_lossy(),
                "bytes": bytes,
                "sections": sections,
            })),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 只读枚举本机 TCP/UDP 连接与对应进程（Linux /proc、macOS lsof、Windows PowerShell/netstat）。
#[no_mangle]
pub extern "C" fn network_connections(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        match crate::netconn::collect_connections() {
            Ok(v) => ok(buf, len, "网络连接读取完成", v),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 可逆启用/禁用当前用户启动项（请求 JSON：{"id":"...","enable":true}）。
#[no_mangle]
pub extern "C" fn persistence_toggle(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(raw) = cstr(req) else {
            return fail(buf, len, -1, "请求为空");
        };
        let v: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => return fail(buf, len, -1, &format!("请求解析失败: {e}")),
        };
        let id = v["id"].as_str().unwrap_or("");
        if id.trim().is_empty() {
            return fail(buf, len, -1, "缺少启动项编号");
        }
        let enable = v["enable"].as_bool().unwrap_or(false);
        match crate::persistence::toggle(id, enable) {
            Ok(data) => ok(
                buf,
                len,
                if enable { "已启用启动项" } else { "已禁用启动项" },
                data,
            ),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 进程列表（CPU/内存/命令行/PID，系统关键项受保护）。
#[no_mangle]
pub extern "C" fn process_list(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        ok(buf, len, "进程列表读取完成", crate::manage::process_list())
    })
}

/// 结束指定进程（请求 JSON：{"pid":123,"force":true}）。
#[no_mangle]
pub extern "C" fn process_kill(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(raw) = cstr(req) else {
            return fail(buf, len, -1, "请求为空");
        };
        let v: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => return fail(buf, len, -1, &format!("请求解析失败: {e}")),
        };
        let pid = v["pid"].as_u64().unwrap_or(0) as u32;
        let force = v["force"].as_bool().unwrap_or(false);
        match crate::manage::process_kill(pid, force) {
            Ok(data) => ok(buf, len, "已结束进程", data),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 磁盘分析：卷容量、顶层条目占用与大文件。
#[no_mangle]
pub extern "C" fn disk_analyze(path: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let p = cstr(path).unwrap_or_default();
        match crate::manage::disk_analyze(&p) {
            Ok(v) => ok(buf, len, "磁盘分析完成", v),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 注册表无效项扫描（Windows；只报启动项/App Paths 指向缺失路径）。
#[no_mangle]
pub extern "C" fn registry_scan(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        match crate::registry::scan() {
            Ok(v) => {
                let n = v["total"].as_u64().unwrap_or(0);
                ok(buf, len, &format!("注册表扫描完成：发现 {n} 个无效项"), v)
            }
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 注册表清理（请求 JSON：{"ids":["..."],"dry_run":false}）；清理前导出 .reg 备份。
#[no_mangle]
pub extern "C" fn registry_clean(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(raw) = cstr(req) else {
            return fail(buf, len, -1, "请求为空");
        };
        match crate::registry::clean(&raw) {
            Ok(v) => {
                let deleted = v["deleted"].as_u64().unwrap_or(0);
                let failed = v["failed"].as_array().map(|a| a.len()).unwrap_or(0);
                let msg = if failed > 0 {
                    format!("注册表清理完成：删除 {deleted} 项，失败 {failed} 项")
                } else {
                    format!("注册表清理完成：删除 {deleted} 项")
                };
                ok(buf, len, &msg, v)
            }
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 网络诊断（请求 JSON：{"host":"www.baidu.com","port":443,"local_port":443}）。
#[no_mangle]
pub extern "C" fn network_diagnose(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(raw) = cstr(req) else {
            return fail(buf, len, -1, "请求为空");
        };
        match crate::netdiag::diagnose(&raw) {
            Ok(v) => ok(buf, len, "网络诊断完成", v),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}


/// 鸿蒙 PC（HarmonyOS PC）统一 C ABI 入口：按白名单分发跨平台只读/用户确认动作。
#[no_mangle]
pub extern "C" fn qw_ohos_invoke(
    action: *const c_char,
    req: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ohos::qw_ohos_invoke(action, req, buf, len)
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

    #[test]
    fn project_junk_requires_project_markers_and_skips_bare_cache_dirs() {
        let root = std::env::temp_dir().join(format!(
            "qw_project_junk_test_{}_{}",
            std::process::id(),
            crate::util::now_millis()
        ));
        let _ = fs::remove_dir_all(&root);
        let proj = root.join("real-project");
        fs::create_dir_all(proj.join("node_modules").join("pkg")).unwrap();
        fs::write(proj.join("package.json"), "{}").unwrap();
        fs::write(proj.join("node_modules").join("pkg").join("a.js"), "12345").unwrap();
        let py = root.join("py-project");
        fs::create_dir_all(py.join(".venv").join("lib")).unwrap();
        fs::write(py.join("pyproject.toml"), "[project]").unwrap();
        fs::write(py.join(".venv").join("lib").join("a.py"), "1234").unwrap();
        let bare = root.join("not-a-project");
        fs::create_dir_all(bare.join("node_modules")).unwrap();
        fs::write(bare.join("node_modules").join("x.js"), "123").unwrap();

        let items = project_junk_items(&root, 5, 80);
        assert!(items.iter().any(|(_, c, p, b, _)| c == "Node 依赖缓存"
            && (p.ends_with("real-project/node_modules")
                || p.ends_with("real-project\\node_modules"))
            && *b == 5));
        assert!(items.iter().any(|(_, c, p, _, _)| c == "Python 虚拟环境"
            && (p.ends_with("py-project/.venv") || p.ends_with("py-project\\.venv"))));
        assert!(!items.iter().any(|(_, _, p, _, _)| p.contains("not-a-project")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dir_usage_items_lists_large_child_dirs_only() {
        let dir = std::env::temp_dir().join(format!("qw_tree_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("large")).unwrap();
        std::fs::create_dir_all(dir.join("small")).unwrap();
        std::fs::write(dir.join("large/big.bin"), vec![1u8; 2048]).unwrap();
        std::fs::write(dir.join("small/tiny.bin"), vec![1u8; 8]).unwrap();
        let got = dir_usage_items(&dir, 1000, 10);
        assert_eq!(got.len(), 1);
        assert!(got[0].2.ends_with("large"));
        assert_eq!(got[0].3, 2048);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn big_file_items_returns_largest_first_and_respects_threshold() {
        let dir = std::env::temp_dir().join(format!("qw_big_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.bin"), vec![1u8; 128]).unwrap();
        std::fs::write(dir.join("b.bin"), vec![1u8; 512]).unwrap();
        std::fs::write(dir.join("c.bin"), vec![1u8; 64]).unwrap();
        let got = big_file_items(&dir, 100, 10);
        assert_eq!(got.len(), 2);
        assert!(got[0].2.ends_with("b.bin"));
        assert!(got[1].2.ends_with("a.bin"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_file_items_keep_first_and_skip_same_size_different_content() {
        let root = std::env::temp_dir().join(format!(
            "qw_duplicate_test_{}_{}",
            std::process::id(),
            crate::util::now_millis()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("a.bin"), "hello world").unwrap();
        fs::write(root.join("sub").join("b.bin"), "hello world").unwrap();
        fs::write(root.join("c.bin"), "HELLO WORLD").unwrap();

        let items = duplicate_file_items(&root, 5, 100, 4, 10);
        assert_eq!(items.len(), 1);
        let (_, category, path, bytes, source) = &items[0];
        assert_eq!(category, "重复文件");
        assert_eq!(*bytes, 11);
        assert!(path.ends_with("sub/b.bin") || path.ends_with("sub\\b.bin"));
        assert!(source.contains("a.bin"));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn xdg_trash_moves_file_and_writes_info() {
        let base = std::env::temp_dir().join(format!("qw_trash_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("src");
        std::fs::create_dir_all(&src).unwrap();
        let f = src.join("a b.txt");
        std::fs::write(&f, b"abc").unwrap();
        let trash = base.join("Trash");
        let dest = move_to_trash_in(&f, &trash).unwrap();
        assert!(!f.exists());
        assert_eq!(std::fs::read(&dest).unwrap(), b"abc");
        let info = std::fs::read_to_string(trash.join("info/a b.txt.trashinfo")).unwrap();
        assert!(info.contains("Path=/"));
        assert!(info.contains("DeletionDate="));
        // 重名再放一次，不能覆盖前一份
        std::fs::write(&f, b"def").unwrap();
        let dest2 = move_to_trash_in(&f, &trash).unwrap();
        assert_ne!(dest, dest2);
        assert_eq!(std::fs::read(&dest).unwrap(), b"abc");
        assert_eq!(std::fs::read(&dest2).unwrap(), b"def");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn empty_dir_items_finds_only_truly_empty_non_hidden_dirs() {
        let root = std::env::temp_dir().join(format!("qw_empty_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("empty")).unwrap();
        fs::create_dir_all(root.join("full")).unwrap();
        fs::write(root.join("full/a.txt"), b"x").unwrap();
        fs::create_dir_all(root.join("parent/child_empty")).unwrap();
        fs::create_dir_all(root.join(".hidden_empty")).unwrap();
        fs::create_dir_all(root.join("node_modules/empty_inside_dep")).unwrap();
        let got = empty_dir_items(&root, 8, 100);
        let names: Vec<String> = got
            .iter()
            .map(|(_, _, p, _, _)| Path::new(p).file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["empty".to_string(), "child_empty".to_string()]);
        assert!(got.iter().all(|(id, _, _, _, _)| id.starts_with("empty:")));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn broken_link_items_reports_only_dangling_links() {
        let root = std::env::temp_dir().join(format!("qw_badlink_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sub")).unwrap();
        let target = root.join("target.txt");
        fs::write(&target, b"ok").unwrap();
        std::os::unix::fs::symlink(&target, root.join("good")).unwrap();
        std::os::unix::fs::symlink(root.join("missing.txt"), root.join("sub/bad")).unwrap();
        let got = broken_link_items(&root, 8, 100);
        assert_eq!(got.len(), 1);
        assert!(got[0].2.ends_with("sub/bad"));
        assert!(got[0].0.starts_with("badlink:"));
        assert!(got[0].4.contains("missing.txt"));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn wipe_removes_directories_and_symlinks_without_following() {
        let base = std::env::temp_dir().join(format!("qw_wipe_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("cleanme");
        let outside = base.join("outside.txt");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/a.bin"), b"12345").unwrap();
        fs::write(&outside, b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("link")).unwrap();
        let (mut deleted, mut freed, mut failed) = (0u64, 0u64, Vec::new());
        wipe(&dir, false, &mut deleted, &mut freed, &mut failed);
        assert!(!dir.exists(), "目录本身也要被删除");
        assert!(outside.exists(), "不能跟随符号链接删除目标");
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
        assert!(failed.is_empty(), "failed: {failed:?}");
        assert_eq!(freed, 5);
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn undo_last_cleanup_restores_files_and_refuses_overwrite() {
        let base = std::env::temp_dir().join(format!("qw_undo_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        fs::create_dir_all(&src).unwrap();
        let f = src.join("a.txt");
        fs::write(&f, b"abc").unwrap();
        let trash = base.join("Trash");
        let journal = base.join("qwguard/cleanup_undo.json");

        let dest = move_to_trash_in(&f, &trash).unwrap();
        write_undo_journal(
            &journal,
            &[TrashEntry {
                original: f.to_string_lossy().to_string(),
                trashed: dest.to_string_lossy().to_string(),
            }],
        )
        .unwrap();
        let (restored, failed) = undo_last_cleanup_at(&journal).unwrap();
        assert_eq!(restored, 1);
        assert!(failed.is_empty());
        assert_eq!(fs::read(&f).unwrap(), b"abc");
        assert!(!dest.exists());
        assert!(!trash.join("info/a.txt.trashinfo").exists());
        assert!(!journal.exists());

        // 原位置已有同名项：不覆盖、记录保留、回收站副本保留
        let dest2 = move_to_trash_in(&f, &trash).unwrap();
        fs::write(&f, b"new").unwrap();
        write_undo_journal(
            &journal,
            &[TrashEntry {
                original: f.to_string_lossy().to_string(),
                trashed: dest2.to_string_lossy().to_string(),
            }],
        )
        .unwrap();
        let (restored2, failed2) = undo_last_cleanup_at(&journal).unwrap();
        assert_eq!(restored2, 0);
        assert_eq!(failed2.len(), 1);
        assert!(failed2[0].contains("已存在"));
        assert_eq!(fs::read(&f).unwrap(), b"new");
        assert!(dest2.exists());
        assert!(journal.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cleanup_risk_grading_matches_safety_defaults() {
        assert_eq!(cleanup_risk_for("mac_user_cache:/tmp/x", true).0, "safe");
        assert_eq!(cleanup_risk_for("mac_trash:/tmp/x", false).0, "review");
        assert_eq!(cleanup_risk_for("proj:Node:/tmp/x", false).0, "review");
        assert_eq!(cleanup_risk_for("dup:abc:/tmp/x", false).0, "review");
        assert_eq!(cleanup_risk_for("custom:/tmp/x", true).0, "review");
        assert_eq!(cleanup_risk_for("winapp2:1:2", true).0, "review");
        assert!(!cleanup_risk_for("mac_user_cache:/tmp/x", true).1.is_empty());
    }

    #[test]
    fn macos_cleanup_rules_are_unique_and_safe() {
        let rules = macos_rules();
        assert!(rules.len() >= 12);
        let mut ids = std::collections::HashSet::new();
        let mut paths = std::collections::HashSet::new();
        for (id, raw, _, category) in rules {
            assert!(ids.insert(id), "重复 id: {id}");
            assert!(paths.insert(raw), "重复路径: {raw}");
            assert!(!category.is_empty());
            assert!(
                raw.starts_with("~/Library/")
                    || raw.starts_with("~/.")
                    || raw == "/private/tmp",
                "macOS 规则只应指向用户缓存/日志/临时目录: {raw}"
            );
        }
        for id in ["mac_trash", "mac_xcode_archives", "mac_sim_devices", "mac_ollama_models"] {
            assert!(cleanup_optional_default_off(id), "{id} 必须默认不勾选");
        }
        for id in ["mac_user_cache", "mac_xcode_derived", "mac_npm_cache"] {
            assert!(!cleanup_optional_default_off(id), "{id} 应可默认清理");
        }
    }
}
