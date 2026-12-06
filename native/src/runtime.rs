//! 运行库补全（工具箱第十个工具）
//!
//! 定位：检查本机 VC++ / DirectX 运行库是否完整，缺了就补。
//! 底层用两个内置工具，不自己写安装逻辑：
//!   - VisualCppRedist AIO（abbodi1406/vcredist，GitHub 开源）→ 管 VC++ 全套
//!   - DirectX Repair（原版 exe，只外部调用，不拆不改）→ 只管 DirectX 组件
//!
//! 分工是硬性的：VC++ 一律交给 AIO，DirectX Repair 只处理 d3d/dx 那部分，
//! 避免两个工具同时动 VC++ 的注册表互相打架。
//!
//! 两个 exe 放在 <安装目录>/runtime/ 下，由安装器释放；
//! 每次执行前比对该目录下 tools.json 里的 sha256，被换过就拒绝执行。

use crate::{cstr, fail, ok, round1};
use serde::Serialize;
use std::ffi::c_char;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// VC++ AIO 的固定文件名（GitHub 上就是这个名字，别改）
const VCREDIST: &str = "VisualCppRedist_AIO_x86_x64.exe";
/// DirectX Repair 各家下载站文件名不统一，按候选顺序找
const DX_NAMES: [&str; 4] = [
    "DirectX Repair.exe",
    "DirectX_Repair.exe",
    "DirectXRepair.exe",
    "DirectX Repair (Enhanced Edition).exe",
];
/// 微软官方 DirectX Web 安装器：DirectX Repair 不在时的官方兜底，只 288KB
const DXWEB: &str = "dxwebsetup.exe";

/// 后台修复状态
static FIXING: AtomicBool = AtomicBool::new(false);
static LAST_MODE: Mutex<Option<String>> = Mutex::new(None);
static EXIT_CODE: Mutex<Option<i32>> = Mutex::new(None);
static LAST_TOOL: Mutex<Option<String>> = Mutex::new(None);

fn app_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 工具可能在这几个位置，依次找。
/// 最后一个是用户目录：安装包不带离线运行库时，下载的工具落在这里，
/// 普通权限也能写，不用每次修复都重新拉一遍。
fn tool_dirs() -> Vec<PathBuf> {
    let base = app_dir();
    vec![
        base.join("runtime"),
        base.join("tools"),
        base.join("bundle").join("runtime"),
        base.join("data").join("runtime"),
        dl_dir(),
    ]
}

/// 下载来的工具目录
fn dl_dir() -> PathBuf {
    crate::ext::cfg_dir().join("runtime")
}

fn find_tool(names: &[&str]) -> Option<PathBuf> {
    for d in tool_dirs() {
        for n in names {
            let p = d.join(n);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

// ============ 工具缺失时的联网补齐 ============
//
// 安装包里已经不带 30MB 的 VC++ AIO 和 233MB 的 DirectX 离线包了。
// 不补这一段的话，新装的机器上「运行库补全」会直接报“没找到工具”，
// 等于这个功能对全新安装是坏的。

/// 官方下载源：GitHub 的固定 latest 资产 + 微软官方 Web 安装器
const VCREDIST_URL: &str =
    "https://github.com/abbodi1406/vcredist/releases/latest/download/VisualCppRedist_AIO_x86_x64.exe";
const DXWEB_URL: &str =
    "https://download.microsoft.com/download/1/7/1/1718CCC4-6315-4D8D-9543-8E28A4E18C4C/dxwebsetup.exe";

fn log_line(msg: &str) {
    use std::io::Write as _;
    crate::bg_log(msg);
    let lp = log_path();
    trim_log(&lp);
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&lp) {
        let _ = writeln!(f, "{msg}");
    }
}

/// 用 PowerShell 下载：跟着系统代理走，企业网里比 Rust 直连稳。
/// 只收 https，落盘后大小不够就当失败，避免把半截文件当工具去执行。
#[cfg(windows)]
fn http_download(url: &str, dst: &Path, min_bytes: u64) -> Result<u64, String> {
    if !url.starts_with("https://") {
        return Err("下载地址必须是 https".into());
    }
    if let Some(dir) = dst.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("创建目录失败：{e}"))?;
    }
    let script = "$ProgressPreference='SilentlyContinue';\
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12;\
try { Invoke-WebRequest -Uri $env:QW_URL -OutFile $env:QW_DST -UseBasicParsing -TimeoutSec 600; Write-Output 'OK' }\
catch { Write-Output \"__ERR__ $($_.Exception.Message)\" }";
    let out = crate::proc::ps(script)
        .env("QW_URL", url)
        .env("QW_DST", dst)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("调用 PowerShell 失败：{e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.starts_with("__ERR__") {
        return Err(text.trim_start_matches("__ERR__ ").trim().to_string());
    }
    let size = fs::metadata(dst).map(|m| m.len()).unwrap_or(0);
    if size < min_bytes {
        let _ = fs::remove_file(dst);
        return Err(format!("下载的文件不完整（{size} 字节），已删除"));
    }
    Ok(size)
}

#[cfg(not(windows))]
fn http_download(_url: &str, _dst: &Path, _min_bytes: u64) -> Result<u64, String> {
    Err("运行库补全仅在 Windows 上可用".into())
}

/// 把下载来的工具登记进同目录的 tools.json。
/// 这里记的是本机下载后算出的哈希，防的是“装完之后被替换”，
/// 不是防下载源；下载源是 GitHub / 微软，传输走 HTTPS。
fn register_tool(path: &Path) -> Result<(), String> {
    let dir = path.parent().ok_or("路径异常")?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("文件名异常")?;
    let hash = crate::engines::sha256_file(path).map_err(|e| format!("计算哈希失败：{e}"))?;
    let mf = dir.join("tools.json");
    let mut map = fs::read_to_string(&mf)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    map.insert(name.to_string(), serde_json::Value::String(hash));
    let text = serde_json::to_string_pretty(&serde_json::Value::Object(map))
        .map_err(|e| format!("生成清单失败：{e}"))?;
    crate::write_atomic(&mf, &text).map_err(|e| format!("写清单失败：{e}"))?;
    Ok(())
}

/// 本地找不到就联网补一个，返回可直接执行的路径
fn ensure_tool(names: &[&str], url: &str, min_bytes: u64, label: &str) -> Result<PathBuf, String> {
    if let Some(p) = find_tool(names) {
        return Ok(p);
    }
    log_line(&format!("{label} 不在本地，开始下载：{url}"));
    let dst = dl_dir().join(names[0]);
    let size = http_download(url, &dst, min_bytes)?;
    register_tool(&dst)?;
    log_line(&format!(
        "{label} 下载完成，{:.1} MB",
        size as f64 / 1048576.0
    ));
    Ok(dst)
}

/// DirectX：优先离线 DirectX Repair，其次本地 dxwebsetup，最后联网补
fn ensure_dx() -> Result<(PathBuf, bool), String> {
    if let Some(v) = find_dx() {
        return Ok(v);
    }
    let p = ensure_tool(&[DXWEB], DXWEB_URL, 100 * 1024, "DirectX 官方安装器")?;
    Ok((p, true))
}

/// DirectX 工具：只有在离线数据包 Data/A、Data/B 都在时，才用 DirectX Repair；
/// 否则用微软官方 dxwebsetup（联网装，288KB）。
///
/// 安装包不再携带 233MB 的 DirectX Repair 离线数据包：
/// 它能离线修 d3dx，但占了安装体积的 70%，而且微软官方 Web 安装器
/// 能在线补齐同一批组件。功能不减，安装包从 ~170MB 降到 ~60MB。
fn find_dx() -> Option<(PathBuf, bool)> {
    if dx_data_dirs().is_some() {
        if let Some(p) = find_tool(&DX_NAMES) {
            return Some((p, false));
        }
    }
    find_tool(&[DXWEB]).map(|p| (p, true))
}

/// DirectX Repair 自带的数据包目录（Data/A = 32 位，Data/B = 64 位）
/// 它的「扫描判断」本质就是拿这两个目录的清单去比对系统目录，
/// 这里直接复用它这套清单，和下面的自研 DLL 检测互相印证。
fn dx_data_dirs() -> Option<(PathBuf, PathBuf)> {
    for d in tool_dirs() {
        let a = d.join("Data").join("A");
        let b = d.join("Data").join("B");
        if a.is_dir() && b.is_dir() {
            return Some((a, b));
        }
    }
    None
}

/// 比对结果缓存 30 秒：连点两次「运行库补全」不用把 260 个 DLL 重新 stat 一遍
static DX_DATA_CACHE: Mutex<Option<(Instant, Vec<String>, Vec<String>)>> = Mutex::new(None);

/// 按 DirectX Repair 的清单比对系统目录，返回 (缺的 32 位, 缺的 64 位)
/// 64 位系统上 32 位组件落在 SysWOW64，64 位组件落在 System32
fn dx_missing_by_data() -> (Vec<String>, Vec<String>) {
    // 开发机（非 Windows）不比对，否则会把清单全判成缺失
    if !cfg!(windows) {
        return (Vec::new(), Vec::new());
    }
    if let Ok(g) = DX_DATA_CACHE.lock() {
        if let Some((t, a, b)) = g.as_ref() {
            if t.elapsed() < Duration::from_secs(30) {
                return (a.clone(), b.clone());
            }
        }
    }

    let mut m32 = Vec::new();
    let mut m64 = Vec::new();
    if let Some((a, b)) = dx_data_dirs() {
        let root = std::env::var("SystemRoot")
            .or_else(|_| std::env::var("windir"))
            .unwrap_or_else(|_| r"C:\Windows".to_string());
        let sys32 = PathBuf::from(&root).join("System32");
        let wow64 = PathBuf::from(&root).join("SysWOW64");

        let collect = |dir: &Path, target: &Path, out: &mut Vec<String>| {
            if let Ok(rd) = fs::read_dir(dir) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    if !name.to_lowercase().ends_with(".dll") {
                        continue;
                    }
                    if !target.join(&name).exists() {
                        out.push(name);
                    }
                }
            }
        };
        collect(&a, &wow64, &mut m32);
        collect(&b, &sys32, &mut m64);

        // 只回前 40 个，界面不用看全量
        m32.truncate(40);
        m64.truncate(40);
    }

    if let Ok(mut g) = DX_DATA_CACHE.lock() {
        *g = Some((Instant::now(), m32.clone(), m64.clone()));
    }
    (m32, m64)
}

// ============ 运行库检测 ============

/// 一项运行库：看关键 DLL 在不在
#[derive(Serialize)]
struct LibItem {
    key: &'static str,
    name: &'static str,
    dll: &'static str,
    ok: bool,
}

/// 要查的清单。DLL 名是这个版本独有的，有就等于装了。
const LIBS: [(&str, &str, &str); 12] = [
    ("vc2005", "VC++ 2005", "msvcr80.dll"),
    ("vc2008", "VC++ 2008", "msvcr90.dll"),
    ("vc2010", "VC++ 2010", "msvcr100.dll"),
    ("vc2012", "VC++ 2012", "msvcr110.dll"),
    ("vc2013", "VC++ 2013", "msvcr120.dll"),
    ("vc2015", "VC++ 2015-2026", "msvcp140.dll"),
    ("vcruntime", "VC++ 运行库核心", "vcruntime140.dll"),
    ("ucrt", "Universal CRT", "ucrtbase.dll"),
    ("vb6", "VB 运行库", "msvbvm60.dll"),
    ("dx9", "DirectX 9 组件", "d3dx9_43.dll"),
    ("xinput", "XInput 手柄组件", "xinput1_3.dll"),
    ("d3dcompiler", "D3D 着色器编译", "d3dcompiler_47.dll"),
];

/// 系统目录只解析一次，后面每查一个 DLL 都复用，省掉重复读环境变量和拼路径
static SYS_DIRS: OnceLock<Vec<PathBuf>> = OnceLock::new();

fn sys_dirs() -> &'static Vec<PathBuf> {
    SYS_DIRS.get_or_init(|| {
        let mut v = Vec::new();
        for key in ["SystemRoot", "windir"] {
            if let Ok(root) = std::env::var(key) {
                v.push(PathBuf::from(&root).join("System32"));
                v.push(PathBuf::from(&root).join("SysWOW64"));
            }
        }
        // 非 Windows（开发机上跑测试）给个占位，避免空数组
        if v.is_empty() {
            v.push(PathBuf::from("/usr/lib"));
        }
        v
    })
}

fn dll_exists(name: &str) -> bool {
    sys_dirs().iter().any(|d| d.join(name).is_file())
}

#[no_mangle]
pub extern "C" fn runtime_scan(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let items: Vec<LibItem> = LIBS
            .iter()
            .map(|(k, n, d)| LibItem {
                key: *k,
                name: *n,
                dll: *d,
                ok: dll_exists(*d),
            })
            .collect();

        let missing: Vec<&str> = items.iter().filter(|i| !i.ok).map(|i| i.name).collect();
        let total = items.len();
        let ok_count = total - missing.len();

        // 第二重判定：拿 DirectX Repair 自带 Data 清单比对系统目录
        let (m32, m64) = dx_missing_by_data();
        let dx_data_missing = m32.len() + m64.len();
        let dx_data_ready = dx_data_dirs().is_some();

        let need_vc = items
            .iter()
            .any(|i| !i.ok && i.key != "dx9" && i.key != "xinput" && i.key != "d3dcompiler");
        let need_dx = items
            .iter()
            .any(|i| !i.ok && matches!(i.key, "dx9" | "xinput" | "d3dcompiler"))
            || dx_data_missing > 0;

        let complete = missing.is_empty() && dx_data_missing == 0;

        ok(
            buf,
            len,
            if complete {
                "运行库完整"
            } else {
                "发现缺失的运行库"
            },
            serde_json::json!({
                "items": items,
                "total": total,
                "ok_count": ok_count,
                "missing": missing,
                "need_vc": need_vc,
                "need_dx": need_dx,
                // 自研 DLL 检测 + DirectX Repair 自带清单，两重结果都给前端
                "dx_data_ready": dx_data_ready,
                "dx_data_missing": dx_data_missing,
                "dx_data_32": m32,
                "dx_data_64": m64,
                "vc_tool": find_tool(&[VCREDIST]).map(|p| p.to_string_lossy().to_string()),
                "dx_tool": find_dx().map(|(p, _)| p.to_string_lossy().to_string()),
            }),
        )
    })
}

// ============ 工具本体校验 ============

/// tools.json 格式：{"VisualCppRedist_AIO_x86_x64.exe":"<sha256>", "DirectX Repair.exe":"<sha256>"}

/// 返回 (可用, 说明)。校验清单缺失/格式错/文件没登记一律拒绝：
/// 运行库补全要提权执行下载来的 exe，宁可装不上，也不能在"没校验"的状态下跑。
fn verify_tool(path: &Path) -> (bool, String) {
    let Some(dir) = path.parent() else {
        return (false, "路径异常".into());
    };
    let manifest = dir.join("tools.json");
    let Ok(text) = fs::read_to_string(&manifest) else {
        return (
            false,
            "缺少 tools.json 校验清单，已拒绝执行未校验工具".into(),
        );
    };
    let Ok(map) = serde_json::from_str::<serde_json::Value>(&text) else {
        return (false, "校验清单格式损坏，已拒绝执行".into());
    };
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return (false, "文件名异常".into());
    };
    let Some(want) = map.get(name).and_then(|v| v.as_str()) else {
        return (false, "文件未在 tools.json 登记，已拒绝执行".into());
    };
    let Some(got) = crate::engines::sha256_file(path).ok() else {
        return (false, "读取文件失败".into());
    };
    if got.eq_ignore_ascii_case(want) {
        (true, "哈希校验通过".into())
    } else {
        (
            false,
            "文件哈希与清单不一致，可能被替换过，已拒绝执行".into(),
        )
    }
}

#[no_mangle]
pub extern "C" fn runtime_tools(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let vc = find_tool(&[VCREDIST]);
        let dx = find_dx().map(|(p, _)| p);

        let vc_info = vc.as_ref().map(|p| {
            let (good, msg) = verify_tool(p);
            let mb = fs::metadata(p)
                .map(|m| round1(m.len() as f32 / 1048576.0))
                .unwrap_or(0.0);
            serde_json::json!({
                "name": p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(),
                "path": p.to_string_lossy(),
                "size_mb": mb,
                "verified": good,
                "note": msg,
            })
        });

        let dx_info = dx.as_ref().map(|p| {
            let (good, msg) = verify_tool(p);
            let mb = fs::metadata(p)
                .map(|m| round1(m.len() as f32 / 1048576.0))
                .unwrap_or(0.0);
            serde_json::json!({
                "name": p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(),
                "path": p.to_string_lossy(),
                "size_mb": mb,
                "verified": good,
                "note": msg,
            })
        });

        let all_ok = vc_info.is_some() && dx_info.is_some();
        ok(
            buf,
            len,
            if all_ok {
                "两个修复工具就位"
            } else {
                "修复工具不全"
            },
            serde_json::json!({
                "vcredist": vc_info,
                "dxrepair": dx_info,
                "all_ok": all_ok,
                "dir": tool_dirs().first().map(|p| p.to_string_lossy().to_string()),
            }),
        )
    })
}

// ============ 执行修复 ============

fn log_path() -> PathBuf {
    let dir = crate::ext::cfg_dir();
    let _ = fs::create_dir_all(&dir);
    dir.join("runtime.log")
}

/// 日志超过 2MB 只留尾部 200KB，防止一年年累积把用户磁盘写满
fn trim_log(path: &Path) {
    let Ok(meta) = fs::metadata(path) else { return };
    if meta.len() <= 2 * 1024 * 1024 {
        return;
    }
    if let Ok(text) = fs::read_to_string(path) {
        let total = text.chars().count();
        let tail: String = text
            .chars()
            .skip(total.saturating_sub(200 * 1024))
            .collect();
        let _ = fs::write(path, format!("（日志过长，只保留尾部）\n{tail}"));
    }
}

/// 跑一个子进程并等它结束，输出写日志。返回 exit code
/// 带超时：安装器卡住就 kill 掉，别把后台线程永久挂死
/// PowerShell 单引号转义。运行库工具路径里可能有 `'`，不能直接拼。
#[cfg(windows)]
fn ps_quote(s: &str) -> String {
    s.replace('\'', "''")
}

/// 非管理员时用 UAC 拉起安装器，等它结束并返回真实退出码。
/// 之前直接 Command::spawn 继承的是当前普通权限，VC++/DirectX 安装器
/// 会以 5 / 740 这类退出码结束；用户看到“跑完了但退出码不是 0”，
/// 实际是根本没有管理员令牌。
#[cfg(windows)]
fn run_elevated_tool(
    exe: &Path,
    args: &[&str],
    label: &str,
    timeout: Duration,
) -> Result<i32, String> {
    let arg_list = args
        .iter()
        .map(|a| format!("'{}'", ps_quote(a)))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         try {{ \
           $p = Start-Process -FilePath '{}' -ArgumentList @({}) \
                 -Verb RunAs -Wait -PassThru -WindowStyle Hidden; \
           exit $p.ExitCode \
         }} catch {{ \
           Write-Output $_.Exception.Message; exit 1223 \
         }}",
        ps_quote(&exe.to_string_lossy()),
        arg_list
    );

    let mut cmd = crate::proc::cmd("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("UAC 启动失败（{label}）: {e}"))?;
    let t0 = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                return Ok(st.code().unwrap_or(-1));
            }
            Ok(None) => {
                if t0.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(-1);
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(e) => return Err(format!("等待 UAC 子进程失败（{label}）: {e}")),
        }
    }
}

fn run_tool(exe: &Path, args: &[&str], log_name: &str, timeout: Duration) -> Result<i32, String> {
    use std::io::{Read as _, Write as _};
    let lp = log_path();
    trim_log(&lp);
    let mut log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&lp)
        .map_err(|e| format!("日志打不开: {e}"))?;
    let _ = writeln!(
        log,
        "\n=== {log_name} | {} | args={:?}",
        exe.display(),
        args
    );

    // 没管理员令牌就直接起安装器，VC++/DirectX 会以权限错误退出。
    // 这里先检查，必要时走 UAC 重新拉起，日志和退出码仍然回给界面。
    #[cfg(windows)]
    if !crate::installer::is_elevated() {
        let _ = writeln!(log, "当前不是管理员，正在请求 UAC 提权...");
        let code = run_elevated_tool(exe, args, log_name, timeout).unwrap_or(-1);
        let _ = writeln!(log, "exit = {code}");
        return Ok(code);
    }

    let mut cmd = crate::proc::cmd(exe);
    cmd.args(args)
        .current_dir(exe.parent().unwrap_or(Path::new(".")))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|e| format!("启动失败: {e}"))?;

    // 起两个线程把管道读空，否则输出一多子进程会卡在写管道上
    let so = child.stdout.take();
    let se = child.stderr.take();
    let th_out = so.map(|mut s| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = s.read_to_end(&mut b);
            b
        })
    });
    let th_err = se.map(|mut s| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = s.read_to_end(&mut b);
            b
        })
    });

    // 轮询等结果，超时就 kill
    let t0 = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if t0.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break None;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(e) => return Err(format!("等待失败: {e}")),
        }
    };

    let out = th_out.and_then(|h| h.join().ok()).unwrap_or_default();
    let err = th_err.and_then(|h| h.join().ok()).unwrap_or_default();
    let _ = writeln!(log, "{}", String::from_utf8_lossy(&out));
    let _ = writeln!(log, "{}", String::from_utf8_lossy(&err));
    if timed_out {
        let _ = writeln!(log, "超时（{}s）已终止", timeout.as_secs());
    }
    let code = status.and_then(|s| s.code()).unwrap_or(-1);
    let _ = writeln!(log, "exit = {code}");
    Ok(code)
}

/// 后台跑：先 VC++ 再 DirectX，串行，避免两个安装器抢注册表
fn run_all(mode: String) {
    *LAST_MODE.lock().unwrap_or_else(|e| e.into_inner()) = Some(mode.clone());
    *EXIT_CODE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *LAST_TOOL.lock().unwrap_or_else(|e| e.into_inner()) = None;
    FIXING.store(true, Ordering::SeqCst);

    let steps: &[&str] = match mode.as_str() {
        "vc" => &["vc"],
        "dx" => &["dx"],
        _ => &["vc", "dx"],
    };

    for step in steps {
        // 工具不在本地就现下：安装包已经不带离线运行库了。
        // 下载放在后台线程里做，界面点完「开始修复」不会卡住。
        let resolved: Result<(PathBuf, Vec<&str>, &str), String> = if *step == "vc" {
            ensure_tool(
                &[VCREDIST],
                VCREDIST_URL,
                5 * 1024 * 1024,
                "VisualCppRedist AIO",
            )
            .map(|p| (p, vec!["/ai"], "VisualCppRedist AIO"))
        } else {
            ensure_dx().map(|(p, is_web)| {
                // DirectX Repair 走 /silent /nosound：不弹它自己的窗口、不响提示音
                // 微软官方 dxwebsetup 走 /q
                if is_web {
                    (p, vec!["/q"], "DirectX 官方安装器")
                } else {
                    (p, vec!["/silent", "/nosound"], "DirectX Repair")
                }
            })
        };
        let (exe, args, label) = match resolved {
            Ok(v) => v,
            Err(e) => {
                log_line(&format!("{step} 准备失败：{e}"));
                *EXIT_CODE.lock().unwrap_or_else(|x| x.into_inner()) = Some(-2);
                continue;
            }
        };
        let (tool_ok, why) = verify_tool(&exe);
        if !tool_ok {
            log_line(&format!("{label} 校验不通过：{why}"));
            *EXIT_CODE.lock().unwrap_or_else(|e| e.into_inner()) = Some(-2);
            continue;
        }

        *LAST_TOOL.lock().unwrap_or_else(|e| e.into_inner()) = Some(label.to_string());
        // VC++ 全量装慢，给 20 分钟；DirectX 15 分钟，超时就当失败
        let timeout = if *step == "vc" {
            Duration::from_secs(20 * 60)
        } else {
            Duration::from_secs(15 * 60)
        };
        let code = run_tool(&exe, &args, label, timeout).unwrap_or(-1);
        *EXIT_CODE.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
    }

    FIXING.store(false, Ordering::SeqCst);
    crate::bg_log(&format!("运行库补全结束，mode={mode}"));
}

#[no_mangle]
pub extern "C" fn runtime_fix(mode: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        // 严格模式下，运行库补全也会提权执行外部安装器，属于高危动作，
        // 必须先在上一个动作里验过密码（一次性授权，用掉即失效）。
        if let Err(e) = crate::security::require_admin("运行库补全") {
            return fail(buf, len, -5, &e);
        }
        let Some(mode) = cstr(mode) else {
            return fail(buf, len, -1, "参数为空");
        };
        let m = match mode.as_str() {
            "vc" | "dx" | "all" => mode,
            _ => return fail(buf, len, -1, "mode 只能是 vc / dx / all"),
        };
        if FIXING.load(Ordering::SeqCst) {
            return fail(buf, len, -3, "已经在修了，等这一轮跑完");
        }

        // 工具缺失不再当场报错：安装包已经不携带离线包，缺了会在后台
        // 下载（GitHub / 微软官方源），进度和失败原因都写进 runtime.log。
        let mode2 = m.clone();
        std::thread::spawn(move || run_all(mode2));

        ok(
            buf,
            len,
            "已开始修复，进度走后台",
            serde_json::json!({ "mode": m, "log": log_path().to_string_lossy() }),
        )
    })
}

#[no_mangle]
pub extern "C" fn runtime_status(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let running = FIXING.load(Ordering::SeqCst);
        let code = *EXIT_CODE.lock().unwrap_or_else(|e| e.into_inner());
        let mode = LAST_MODE.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let tool = LAST_TOOL.lock().unwrap_or_else(|e| e.into_inner()).clone();

        // 日志尾巴，给界面滚动区显示
        let tail = fs::read_to_string(log_path())
            .map(|s| {
                let lines: Vec<&str> = s.lines().rev().take(12).collect();
                lines.into_iter().rev().collect::<Vec<_>>().join("\n")
            })
            .unwrap_or_default();

        ok(
            buf,
            len,
            "状态读取完成",
            serde_json::json!({
                "running": running,
                "mode": mode,
                "tool": tool,
                "exit_code": code,
                "finished": !running && mode.is_some(),
                "success": code == Some(0),
                "log_tail": tail,
            }),
        )
    })
}

/// 界面启动一个轮询用的轻量等待：给秒数，阻塞最多这么久看是否结束
#[no_mangle]
pub extern "C" fn runtime_wait(secs: i32) -> i32 {
    crate::ffi_guard_none!({
        let deadline = Instant::now() + Duration::from_secs(secs.clamp(0, 30) as u64);
        while Instant::now() < deadline {
            if !FIXING.load(Ordering::SeqCst) {
                return 1;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        0
    })
}
