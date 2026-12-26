//! 启动项 / 持久化点查杀。
//!
//! 思路来自 360 的「系统启动项云检测」与火绒的 autoruns/HIPS 持久化清单：
//! 不只看文件，还要看病毒怎么让自己每次开机都跑起来。
//!
//! 覆盖：
//! - Windows：HKCU/HKLM Run、RunOnce、Wow6432Node Run、Winlogon Shell/Userinit、
//!   启动文件夹、非微软计划任务
//! - Linux：~/.config/autostart、/etc/xdg/autostart、systemd 用户服务、crontab
//! - macOS：~/Library/LaunchAgents、/Library/LaunchAgents、/Library/LaunchDaemons
//!
//! 判定分两层：
//! 1. 命令本身的结构特征（临时目录、PowerShell 编码/隐藏执行、mshta/regsvr32 远程脚本、
//!    certutil/bitsadmin 下载等）
//! 2. 启动目标文件交给本地已有引擎（SHA-256 库 / 启发式 / YARA）再扫一遍
//!
//! 扫描仍只读；「启动项管理」只对当前用户可控项做可逆禁用/启用
//! （改 Hidden 标记 / 同目录加 `.qwguard-disabled` 后缀 / 重命名 HKCU Run 值），
//! 系统级项只展示，不在未授权时改动。

use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::engines;

#[derive(Serialize, Clone, Debug)]
struct PersistItem {
    id: String,
    name: String,
    source: String,
    kind: String,
    enabled: bool,
    manageable: bool,
    command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    exists: bool,
    risk: String,
    reasons: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    threats: Vec<String>,
    scanned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    registry_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    registry_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    registry_type: Option<String>,
}

#[derive(Clone, Debug)]
struct ItemMeta {
    kind: String,
    enabled: bool,
    manageable: bool,
    source_path: Option<String>,
    registry_key: Option<String>,
    registry_name: Option<String>,
    registry_type: Option<String>,
}

impl ItemMeta {
    fn readonly(kind: &str) -> Self {
        Self {
            kind: kind.to_string(),
            enabled: true,
            manageable: false,
            source_path: None,
            registry_key: None,
            registry_name: None,
            registry_type: None,
        }
    }
}

fn default_kind(source: &str) -> &'static str {
    match source {
        "autostart" | "system-autostart" => "autostart",
        "systemd 用户服务" => "systemd_user",
        "LaunchAgent" => "launch_agent",
        "LaunchDaemon" => "launch_daemon",
        "用户启动目录" | "公共启动目录" => "startup_folder",
        "计划任务" => "scheduled_task",
        "crontab" => "cron",
        "Winlogon Shell" | "Winlogon Userinit" => "winlogon",
        _ => "registry_run",
    }
}

fn normalized_path_key(p: &str) -> String {
    let p = p.strip_suffix(".qwguard-disabled").unwrap_or(p);
    p.replace('\\', "/").to_ascii_lowercase()
}

fn item_id(source: &str, name: &str, source_path: Option<&str>) -> String {
    let key = match source_path {
        Some(p) => format!("file|{}|{}|{}", source, name.to_ascii_lowercase(), normalized_path_key(p)),
        None => format!("{}|{}", source, name.to_ascii_lowercase()),
    };
    format!("{:x}", md5::compute(key))
}

fn expand_vars(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('"').to_string();
    while let Some(start) = s.find('%') {
        let Some(rel) = s[start + 1..].find('%') else {
            break;
        };
        let end = start + 1 + rel;
        if let Ok(val) = std::env::var(&s[start + 1..end]) {
            s = format!("{}{}{}", &s[..start], val, &s[end + 1..]);
        } else {
            break;
        }
    }
    if let Some(rest) = s.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
            s = format!("{}/{}", home.trim_end_matches(['\\', '/']), rest);
        }
    }
    s
}

/// 从命令行里取可执行文件路径：
/// - 带引号直接取第一段
/// - 不带引号取到第一个常见扩展名结尾（处理 `C:\Program Files\...` 空格）
fn extract_exe(command: &str) -> Option<String> {
    let raw = expand_vars(command);
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            let p = rest[..end].trim();
            if !p.is_empty() {
                return Some(p.to_string());
            }
        }
    }
    let low = s.to_lowercase();
    let exts = [
        ".exe", ".dll", ".com", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js",
        ".jse", ".wsf", ".hta", ".lnk", ".sys", ".sh",
    ];
    let mut best: Option<usize> = None;
    for e in exts {
        if let Some(i) = low.find(e) {
            let end = i + e.len();
            let boundary = low.as_bytes().get(end).map(|c| c.is_ascii_whitespace() || *c == b',' || *c == b'"').unwrap_or(true);
            if boundary {
                best = Some(best.map(|b| b.min(end)).unwrap_or(end));
            }
        }
    }
    if let Some(end) = best {
        return Some(s[..end].trim().to_string());
    }
    // Linux/macOS 命令：取第一个 token
    let tok = s.split_whitespace().next().unwrap_or("").trim_matches(['"', '\'']);
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_string())
    }
}

/// 解析相对命令名（如 powershell / sh）到实际可执行文件；找不到就返回原值。
fn resolve_target(raw: &str) -> (String, bool) {
    let p = Path::new(raw);
    if p.is_file() || p.is_dir() {
        return (raw.to_string(), true);
    }
    let relative = !raw.contains('/') && !raw.contains('\\');
    if relative {
        if let Ok(path_env) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_env) {
                let cand = dir.join(raw);
                if cand.is_file() {
                    return (cand.to_string_lossy().to_string(), true);
                }
                #[cfg(windows)]
                if !raw.to_ascii_lowercase().ends_with(".exe") {
                    let cand_exe = dir.join(format!("{}.exe", raw));
                    if cand_exe.is_file() {
                        return (cand_exe.to_string_lossy().to_string(), true);
                    }
                }
            }
        }
    }
    (raw.to_string(), false)
}

fn looks_like_script_or_shell(command: &str) -> bool {
    let c = command.to_ascii_lowercase();
    [
        "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
        "cmd.exe", "cmd /c", "bash -c", "sh -c", "curl ", "wget ", "certutil", "bitsadmin",
        "msiexec", "javascript:", "vbscript:", "scrobj.dll",
    ]
    .iter()
    .any(|k| c.contains(k))
}

fn evaluate(item: &mut PersistItem) {
    let cmd_low = item.command.to_ascii_lowercase();
    let mut high = false;
    let mut medium = false;
    let mut reasons: Vec<String> = Vec::new();

    // 1) 命令结构特征
    if cmd_low.contains("powershell") || cmd_low.contains("pwsh") {
        if [
            "-enc", "-encodedcommand", "frombase64string", "downloadstring", "invoke-expression",
            "iex(", "iex ", "-w hidden", "-windowstyle hidden", "bypass", "hidden",
        ]
        .iter()
        .any(|k| cmd_low.contains(k))
        {
            high = true;
            reasons.push("PowerShell 编码/隐藏/绕过执行".into());
        }
    }
    if cmd_low.contains("mshta") {
        if cmd_low.contains("http://") || cmd_low.contains("https://") || cmd_low.contains("javascript:") || cmd_low.contains("vbscript:") {
            high = true;
            reasons.push("mshta 执行远程/脚本 URL".into());
        }
    }
    if cmd_low.contains("regsvr32") && (cmd_low.contains("scrobj.dll") || cmd_low.contains("/i:http")) {
        high = true;
        reasons.push("regsvr32 远程脚本加载（Squiblydoo）".into());
    }
    if cmd_low.contains("rundll32") && (cmd_low.contains("javascript:") || cmd_low.contains("http://") || cmd_low.contains("https://")) {
        high = true;
        reasons.push("rundll32 执行远程/脚本代码".into());
    }
    if (cmd_low.contains("certutil") && (cmd_low.contains("-urlcache") || cmd_low.contains("-decode")))
        || (cmd_low.contains("bitsadmin") && (cmd_low.contains("/transfer") || cmd_low.contains("/download")))
        || ((cmd_low.contains("curl ") || cmd_low.contains("wget ")) && (cmd_low.contains("http://") || cmd_low.contains("https://")))
    {
        high = true;
        reasons.push("命令行下载器落地载荷".into());
    }
    if (cmd_low.contains("bash -c") || cmd_low.contains("sh -c"))
        && (cmd_low.contains("curl") || cmd_low.contains("wget"))
        && cmd_low.contains("|")
    {
        high = true;
        reasons.push("管道执行网络脚本".into());
    }

    // 2) 可执行文件位置与存在性
    if let Some(p) = item.path.as_deref() {
        let path_low = p.replace('/', "\\").to_ascii_lowercase();
        let tempy = path_low.contains("\\appdata\\local\\temp\\")
            || path_low.contains("\\windows\\temp\\")
            || path_low.contains("\\users\\public\\")
            || path_low.contains("\\downloads\\")
            || path_low.contains("/tmp/")
            || path_low.contains("/var/tmp/")
            || path_low.contains("/dev/shm/");
        if tempy {
            medium = true;
            reasons.push("启动目标位于临时/下载/公共目录".into());
            if looks_like_script_or_shell(&item.command) {
                high = true;
                reasons.push("临时目录 + 脚本解释器组合".into());
            }
        }
        let ext = Path::new(p)
            .extension()
            .map(|x| x.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(ext.as_str(), "vbs" | "vbe" | "js" | "jse" | "hta" | "wsf" | "ps1") && !item.exists {
            medium = true;
            reasons.push("启动脚本缺失或依赖环境变量".into());
        }
    }
    if item.path.is_none() && !item.command.trim().is_empty() {
        medium = true;
        reasons.push("无法解析启动目标，仅保留命令行".into());
    } else if !item.exists && item.path.is_some() {
        medium = true;
        reasons.push("启动目标文件不存在（可能已失效或使用特殊变量）".into());
    }

    // 3) 本地引擎复核目标文件
    if let Some(p) = item.path.as_deref() {
        let path = Path::new(p);
        if path.is_file() {
            item.scanned = true;
            let mut hits: Vec<String> = Vec::new();
            let (sig, sig_th) = engines::signature_scan(p);
            if sig {
                hits.extend(sig_th);
            }
            let (heu, heu_th, _) = engines::heuristic_scan_scored(p);
            if heu {
                hits.extend(heu_th);
            }
            let (yar, yar_th) = engines::yara_scan(p);
            if yar {
                hits.extend(yar_th);
            }
            if !hits.is_empty() {
                high = true;
                reasons.push(format!("本地引擎命中 {} 条", hits.len()));
                item.threats = hits;
            }
        }
    }

    item.risk = if high {
        "high".into()
    } else if medium {
        "medium".into()
    } else {
        "low".into()
    };
    item.reasons = reasons;
}

fn push_item(
    items: &mut Vec<PersistItem>,
    seen: &mut HashSet<String>,
    name: &str,
    source: &str,
    command: &str,
) {
    let meta = ItemMeta::readonly(default_kind(source));
    push_item_meta(items, seen, name, source, command, meta);
}

fn push_item_meta(
    items: &mut Vec<PersistItem>,
    seen: &mut HashSet<String>,
    name: &str,
    source: &str,
    command: &str,
    meta: ItemMeta,
) {
    let command = command.trim().trim_matches('\0').to_string();
    if command.is_empty() || name.trim().is_empty() {
        return;
    }
    let key = format!("{}|{}|{}", source, name, command.to_ascii_lowercase());
    if !seen.insert(key) {
        return;
    }
    let path = extract_exe(&command).map(|p| {
        let (resolved, _) = resolve_target(&p);
        let exists = Path::new(&resolved).is_file() || Path::new(&resolved).is_dir();
        (resolved, exists)
    });
    let exists = path.as_ref().map(|(_, e)| *e).unwrap_or(false);
    let path = path.map(|(p, _)| p);
    let id = item_id(source, name, meta.source_path.as_deref());
    let kind = if meta.kind.is_empty() {
        default_kind(source).to_string()
    } else {
        meta.kind.clone()
    };
    items.push(PersistItem {
        id,
        name: name.to_string(),
        source: source.to_string(),
        kind,
        enabled: meta.enabled,
        manageable: meta.manageable,
        command,
        path,
        exists,
        risk: "low".into(),
        reasons: Vec::new(),
        threats: Vec::new(),
        scanned: false,
        source_path: meta.source_path,
        registry_key: meta.registry_key,
        registry_name: meta.registry_name,
        registry_type: meta.registry_type,
    });
}

#[cfg(windows)]
fn parse_reg_output(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim_end();
        if !t.starts_with("    ") || t.starts_with("HKEY_") {
            continue;
        }
        let body = t.trim();
        let Some(pos) = body.find("REG_") else { continue };
        let tag_end = body[pos..].find(char::is_whitespace).map(|x| pos + x).unwrap_or(body.len());
        let tag = &body[pos..tag_end];
        if !matches!(tag, "REG_SZ" | "REG_EXPAND_SZ" | "REG_MULTI_SZ" | "REG_BINARY") {
            continue;
        }
        let name = body[..pos].trim();
        let data = body[tag_end..].trim();
        if name.is_empty() || data.is_empty() || tag == "REG_BINARY" {
            continue;
        }
        out.push((
            if name == "(Default)" { "(Default)".to_string() } else { name.to_string() },
            tag.to_string(),
            data.to_string(),
        ));
    }
    out
}

#[cfg(windows)]
const REG_DISABLED_PREFIX: &str = "QWGuardDisabled__";

#[cfg(windows)]
fn collect_windows(items: &mut Vec<PersistItem>, seen: &mut HashSet<String>) {
    let keys = [
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
        (r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
        (r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
        (r"HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM WOW64 Run"),
        (r"HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM WOW64 RunOnce"),
    ];
    for (key, label) in keys {
        if let Ok(o) = crate::proc::cmd("reg").args(["query", key]).output() {
            if !o.status.success() {
                continue;
            }
            let text = String::from_utf8_lossy(&o.stdout);
            for (reg_name, reg_type, data) in parse_reg_output(&text) {
                let manageable = key.starts_with("HKCU\\");
                let (display_name, enabled) = if let Some(orig) = reg_name.strip_prefix(REG_DISABLED_PREFIX) {
                    if orig.is_empty() { (reg_name.clone(), true) } else { (orig.to_string(), false) }
                } else {
                    (reg_name.clone(), true)
                };
                let meta = ItemMeta {
                    kind: "registry_run".into(),
                    enabled,
                    manageable,
                    source_path: None,
                    registry_key: Some(key.to_string()),
                    registry_name: Some(reg_name.clone()),
                    registry_type: Some(reg_type.clone()),
                };
                push_item_meta(items, seen, &display_name, label, &data, meta);
            }
        }
    }

    // Winlogon Shell / Userinit（系统级，只读）
    for (val, label) in [("Shell", "Winlogon Shell"), ("Userinit", "Winlogon Userinit")] {
        if let Ok(o) = crate::proc::cmd("reg")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                "/v",
                val,
            ])
            .output()
        {
            let text = String::from_utf8_lossy(&o.stdout);
            for (_, _, data) in parse_reg_output(&text) {
                push_item(items, seen, val, label, &data);
            }
        }
    }

    // 启动文件夹（解析 .lnk 快捷方式；带 .qwguard-disabled 后缀的是被本工具禁用的项）
    let mut dirs: Vec<(PathBuf, &str, bool)> = Vec::new();
    for (env, label, manageable) in [
        ("APPDATA", "用户启动目录", true),
        ("ProgramData", "公共启动目录", false),
    ] {
        if let Ok(base) = std::env::var(env) {
            let p = PathBuf::from(base)
                .join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            if p.is_dir() {
                dirs.push((p, label, manageable));
            }
        }
    }
    for (dir, label, manageable) in dirs {
        let script = r#"
$ErrorActionPreference='SilentlyContinue'
$ws = New-Object -ComObject WScript.Shell
$out = @()
Get-ChildItem -LiteralPath $env:QW_DIR -File -ErrorAction SilentlyContinue | ForEach-Object {
  $orig = $_.Name -replace '\.qwguard-disabled$',''
  $t = $_.FullName; $a = ''
  if ($orig -like '*.lnk') {
    try { $s = $ws.CreateShortcut($_.FullName); if ($s.TargetPath) { $t = $s.TargetPath; $a = $s.Arguments } } catch {}
  }
  $cmd = ($t + ' ' + $a).Trim()
  $out += [pscustomobject]@{ name = $orig; cmd = $cmd; path = $_.FullName }
}
$out | ConvertTo-Json -Compress -Depth 2
"#;
        let mut handled = false;
        if let Ok(o) = crate::proc::ps(script).env("QW_DIR", &dir).output() {
            let text = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                let list = match v {
                    Value::Array(a) => a,
                    Value::Object(_) => vec![v],
                    _ => Vec::new(),
                };
                for it in list {
                    let actual_path = it.get("path").and_then(|x| x.as_str()).unwrap_or("");
                    if actual_path.is_empty() {
                        continue;
                    }
                    let file_name = Path::new(actual_path)
                        .file_name()
                        .map(|x| x.to_string_lossy().to_string())
                        .unwrap_or_else(|| it.get("name").and_then(|x| x.as_str()).unwrap_or("启动项").to_string());
                    let enabled = !file_name.to_ascii_lowercase().ends_with(".qwguard-disabled");
                    let display_name = file_name
                        .strip_suffix(".qwguard-disabled")
                        .unwrap_or(&file_name)
                        .to_string();
                    let cmd = it.get("cmd").and_then(|x| x.as_str()).unwrap_or("");
                    let meta = ItemMeta {
                        kind: "startup_folder".into(),
                        enabled,
                        manageable,
                        source_path: Some(actual_path.to_string()),
                        registry_key: None,
                        registry_name: None,
                        registry_type: None,
                    };
                    push_item_meta(items, seen, &display_name, label, cmd, meta);
                }
                handled = true;
            }
        }
        if handled {
            continue;
        }
        // 兜底：PowerShell 不可用时只列文件名
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                if !p.is_file() {
                    continue;
                }
                let file_name = e.file_name().to_string_lossy().to_string();
                let enabled = !file_name.to_ascii_lowercase().ends_with(".qwguard-disabled");
                let display_name = file_name
                    .strip_suffix(".qwguard-disabled")
                    .unwrap_or(&file_name)
                    .to_string();
                let meta = ItemMeta {
                    kind: "startup_folder".into(),
                    enabled,
                    manageable,
                    source_path: Some(p.to_string_lossy().to_string()),
                    registry_key: None,
                    registry_name: None,
                    registry_type: None,
                };
                push_item_meta(items, seen, &display_name, label, &p.to_string_lossy(), meta);
            }
        }
    }

    // 非微软计划任务（只读）
    let task_script = r#"
$ErrorActionPreference='SilentlyContinue'
$tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } | Select-Object -First 160
$out = @()
foreach ($t in $tasks) {
  $a = $t.Actions | Select-Object -First 1
  if ($a -and ($a.Execute -or $a.ComHandlerClass)) {
    $cmd = ("$($a.Execute) $($a.Arguments)").Trim()
    if (-not $cmd) { $cmd = $a.ComHandlerClass }
    $out += [pscustomobject]@{ name = ($t.TaskPath + $t.TaskName); cmd = $cmd }
  }
}
$out | ConvertTo-Json -Compress -Depth 2
"#;
    if let Ok(v) = crate::proc::ps_json(task_script) {
        let list = match v {
            Value::Array(a) => a,
            Value::Object(_) => vec![v],
            _ => Vec::new(),
        };
        for it in list {
            let name = it.get("name").and_then(|x| x.as_str()).unwrap_or("计划任务");
            let cmd = it.get("cmd").and_then(|x| x.as_str()).unwrap_or("");
            push_item(items, seen, name, "计划任务", cmd);
        }
    }
}

#[cfg(not(windows))]
fn desktop_hidden(text: &str) -> bool {
    text.lines().any(|l| {
        l.trim()
            .split_once('=')
            .map(|(k, v)| k.trim().eq_ignore_ascii_case("Hidden") && v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    })
}

#[cfg(not(windows))]
fn collect_unix(items: &mut Vec<PersistItem>, seen: &mut HashSet<String>) {
    // 桌面 autostart：用户目录可禁用/启用（Hidden 标记），系统目录只读
    let mut autodirs: Vec<(PathBuf, bool)> = vec![(PathBuf::from("/etc/xdg/autostart"), false)];
    if let Ok(home) = std::env::var("HOME") {
        autodirs.insert(0, (PathBuf::from(&home).join(".config/autostart"), true));
    }
    for (dir, manageable) in autodirs {
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) != Some("desktop") {
                    continue;
                }
                let text = fs::read_to_string(&p).unwrap_or_default();
                let enabled = !desktop_hidden(&text);
                let name = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Name="))
                    .map(|x| x.trim().to_string())
                    .unwrap_or_else(|| e.file_name().to_string_lossy().to_string());
                if let Some(exec) = text.lines().find_map(|l| l.strip_prefix("Exec=")) {
                    let meta = ItemMeta {
                        kind: "autostart".into(),
                        enabled,
                        manageable,
                        source_path: Some(p.to_string_lossy().to_string()),
                        registry_key: None,
                        registry_name: None,
                        registry_type: None,
                    };
                    push_item_meta(items, seen, &name, "autostart", exec, meta);
                }
            }
        }
    }
    // systemd 用户服务：禁用时把 .service 改名为 .service.qwguard-disabled，启用时改回
    if let Ok(home) = std::env::var("HOME") {
        let dir = PathBuf::from(&home).join(".config/systemd/user");
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                let file_name = e.file_name().to_string_lossy().to_string();
                let (base, enabled) = if let Some(base) = file_name.strip_suffix(".service.qwguard-disabled") {
                    (base.to_string(), false)
                } else if let Some(base) = file_name.strip_suffix(".service") {
                    (base.to_string(), true)
                } else {
                    continue;
                };
                let p = e.path();
                let text = fs::read_to_string(&p).unwrap_or_default();
                for line in text.lines() {
                    if let Some(exec) = line.trim().strip_prefix("ExecStart=") {
                        let meta = ItemMeta {
                            kind: "systemd_user".into(),
                            enabled,
                            manageable: true,
                            source_path: Some(p.to_string_lossy().to_string()),
                            registry_key: None,
                            registry_name: None,
                            registry_type: None,
                        };
                        push_item_meta(
                            items,
                            seen,
                            &format!("{base}.service"),
                            "systemd 用户服务",
                            exec.split_whitespace().next().unwrap_or(exec),
                            meta,
                        );
                    }
                }
            }
        }
    }
    // 当前用户 crontab（只读；避免误改用户计划任务）
    if let Ok(o) = crate::proc::cmd("crontab").args(["-l"]).output() {
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.contains("=") && !t.contains(' ') {
                continue;
            }
            let name = format!("cron: {}", t.chars().take(36).collect::<String>());
            push_item(items, seen, &name, "crontab", t);
        }
    }
    // macOS LaunchAgents（用户目录可禁用/启用，系统目录只读）
    if cfg!(target_os = "macos") {
        if let Ok(home) = std::env::var("HOME") {
            let dirs = [
                (PathBuf::from(&home).join("Library/LaunchAgents"), "LaunchAgent", "launch_agent", true),
                (PathBuf::from("/Library/LaunchAgents"), "LaunchAgent", "launch_agent", false),
                (PathBuf::from("/Library/LaunchDaemons"), "LaunchDaemon", "launch_daemon", false),
            ];
            for (dir, source, kind, manageable) in dirs {
                if let Ok(rd) = fs::read_dir(dir) {
                    for e in rd.flatten() {
                        let file_name = e.file_name().to_string_lossy().to_string();
                        let (base, enabled) = if let Some(base) = file_name.strip_suffix(".plist.qwguard-disabled") {
                            (base.to_string(), false)
                        } else if let Some(base) = file_name.strip_suffix(".plist") {
                            (base.to_string(), true)
                        } else {
                            continue;
                        };
                        let p = e.path();
                        let text = fs::read_to_string(&p).unwrap_or_default();
                        if let Some(cmd) = parse_launch_plist_command(&text) {
                            let meta = ItemMeta {
                                kind: kind.into(),
                                enabled,
                                manageable,
                                source_path: Some(p.to_string_lossy().to_string()),
                                registry_key: None,
                                registry_name: None,
                                registry_type: None,
                            };
                            push_item_meta(
                                items,
                                seen,
                                &format!("{base}.plist"),
                                source,
                                cmd.trim(),
                                meta,
                            );
                        }
                    }
                }
            }
        }
    }
}

/// 解析 launchd plist 的启动命令：优先 Program，其次 ProgramArguments 数组。
/// 之前把所有 `<string>` 拼在一起，Label 排在前面时会把名字当成可执行文件。
fn parse_launch_plist_command(text: &str) -> Option<String> {
    let strings_in = |section: &str| -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = section;
        while let Some(i) = rest.find("<string>") {
            rest = &rest[i + 8..];
            let Some(j) = rest.find("</string>") else { break };
            let v = rest[..j].trim();
            if !v.is_empty() {
                // 跳过纯标签（com.apple.xxx / 反向域名样式）
                if !v.starts_with("com.") && !v.starts_with("org.") {
                    out.push(v.to_string());
                }
            }
            rest = &rest[j + 9..];
        }
        out
    };
    if let Some(i) = text.find("<key>Program</key>") {
        let after = &text[i + "<key>Program</key>".len()..];
        if let Some(s) = strings_in(after).into_iter().next() {
            return Some(s);
        }
    }
    if let Some(i) = text.find("<key>ProgramArguments</key>") {
        let after = &text[i + "<key>ProgramArguments</key>".len()..];
        let seg = match after.find("</array>") {
            Some(j) => &after[..j],
            None => after,
        };
        let args = strings_in(seg);
        if !args.is_empty() {
            return Some(args.join(" "));
        }
    }
    None
}

/// 只读扫描所有持久化点，返回完整结果。
pub fn scan() -> Value {
    let mut items: Vec<PersistItem> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    #[cfg(windows)]
    collect_windows(&mut items, &mut seen);
    #[cfg(not(windows))]
    collect_unix(&mut items, &mut seen);

    // 同一个可执行文件被多处引用时只扫一次本地引擎（缓存由 engines 自己做）
    for it in items.iter_mut() {
        evaluate(it);
    }
    let total = items.len();
    let high = items.iter().filter(|x| x.risk == "high").count();
    let medium = items.iter().filter(|x| x.risk == "medium").count();
    let scanned = items.iter().filter(|x| x.scanned).count();
    let disabled = items.iter().filter(|x| !x.enabled).count();
    let manageable = items.iter().filter(|x| x.manageable).count();
    let warnings: Vec<String> = items
        .iter()
        .filter(|x| x.risk == "high" || x.risk == "medium")
        .take(80)
        .map(|x| {
            let p = x.path.clone().unwrap_or_else(|| x.command.clone());
            format!("{} · [{}] {}（{}）", x.name, x.source, x.reasons.join("，"), p)
        })
        .collect();
    let threats: Vec<Value> = items
        .iter()
        .filter(|x| !x.threats.is_empty())
        .map(|x| {
            json!({
                "file": x.path.clone().unwrap_or_else(|| x.name.clone()),
                "engine": "persistence",
                "entry": x.name,
                "source": x.source,
                "command": x.command,
                "threats": x.threats,
            })
        })
        .collect();
    items.sort_by_key(|x| match x.risk.as_str() {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    });
    // 输出最多 300 条，免得缓冲区被异常多的启动项打爆
    if items.len() > 300 {
        items.truncate(300);
    }
    json!({
        "platform": std::env::consts::OS,
        "total": total,
        "high": high,
        "medium": medium,
        "scanned": scanned,
        "disabled": disabled,
        "manageable": manageable,
        "items": items,
        "warnings": warnings,
        "threats": threats,
    })
}

#[cfg(not(windows))]
fn set_desktop_enabled(path: &Path, enable: bool) -> Result<(), String> {
    let text = fs::read_to_string(path).map_err(|e| format!("读取启动项失败：{e}"))?;
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut found = false;
    for line in &mut lines {
        if let Some((k, _)) = line.trim().split_once('=') {
            if k.trim().eq_ignore_ascii_case("Hidden") {
                *line = format!("Hidden={}", if enable { "false" } else { "true" });
                found = true;
            }
        }
    }
    if !found && !enable {
        lines.push("Hidden=true".into());
    }
    let mut out = lines.join("\n");
    out.push('\n');
    crate::write_atomic(path, &out).map_err(|e| format!("写入启动项失败：{e}"))
}

fn toggle_path_suffix(actual: &Path, enable: bool) -> Result<(), String> {
    let file_name = actual
        .file_name()
        .map(|x| x.to_string_lossy().to_string())
        .ok_or_else(|| "启动项路径无效".to_string())?;
    if enable {
        let Some(orig) = file_name.strip_suffix(".qwguard-disabled") else {
            return Ok(());
        };
        let dest = actual.with_file_name(orig);
        if dest.exists() {
            return Err(format!("无法启用：{} 已存在", dest.display()));
        }
        fs::rename(actual, &dest).map_err(|e| format!("启用失败：{e}"))
    } else {
        if file_name.ends_with(".qwguard-disabled") {
            return Ok(());
        }
        let dest = actual.with_file_name(format!("{file_name}.qwguard-disabled"));
        if dest.exists() {
            return Err(format!("无法禁用：{} 已存在", dest.display()));
        }
        fs::rename(actual, &dest).map_err(|e| format!("禁用失败：{e}"))
    }
}

#[cfg(windows)]
fn registry_rename_value(
    key: &str,
    from_name: &str,
    to_name: &str,
    value_type: &str,
    data: &str,
) -> Result<(), String> {
    let out = crate::proc::cmd("reg")
        .args(["add", key, "/v", to_name, "/t", value_type, "/d", data, "/f"])
        .output()
        .map_err(|e| format!("调用 reg 失败：{e}"))?;
    if !out.status.success() {
        return Err(format!(
            "写入注册表失败：{}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let del = crate::proc::cmd("reg")
        .args(["delete", key, "/v", from_name, "/f"])
        .output()
        .map_err(|e| format!("调用 reg 失败：{e}"))?;
    if !del.status.success() {
        let rollback = crate::proc::cmd("reg")
            .args(["delete", key, "/v", to_name, "/f"])
            .output();
        let _ = rollback;
        return Err(format!(
            "删除旧注册表值失败：{}",
            String::from_utf8_lossy(&del.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn registry_toggle(
    key: &str,
    current_name: &str,
    display_name: &str,
    value_type: &str,
    data: &str,
    enable: bool,
) -> Result<(), String> {
    const PREFIX: &str = "QWGuardDisabled__";
    if enable {
        if !current_name.starts_with(PREFIX) {
            return Ok(());
        }
        let orig = current_name.strip_prefix(PREFIX).unwrap_or(current_name);
        if orig != display_name {
            return Err("禁用项名称与记录不一致，已拒绝修改".into());
        }
        registry_rename_value(key, current_name, orig, value_type, data)
    } else {
        if current_name.starts_with(PREFIX) {
            return Ok(());
        }
        let disabled = format!("{PREFIX}{current_name}");
        registry_rename_value(key, current_name, &disabled, value_type, data)
    }
}

#[cfg(not(windows))]
fn registry_toggle(
    _key: &str,
    _current_name: &str,
    _display_name: &str,
    _value_type: &str,
    _data: &str,
    _enable: bool,
) -> Result<(), String> {
    Err("当前平台不支持注册表启动项".into())
}

/// 可逆启用/禁用启动项；只允许扫描结果里 `manageable=true` 的当前用户项。
pub fn toggle(id: &str, enable: bool) -> Result<Value, String> {
    let current = scan();
    let item = current["items"]
        .as_array()
        .and_then(|arr| arr.iter().find(|x| x["id"].as_str() == Some(id)))
        .cloned()
        .ok_or_else(|| "未找到该启动项，请刷新后重试".to_string())?;
    if item["manageable"].as_bool() != Some(true) {
        return Err("系统级启动项仅支持查看，请在系统设置中修改".into());
    }
    if item["enabled"].as_bool() == Some(enable) {
        let mut v = current;
        v["toggled"] = json!(false);
        v["toggled_enabled"] = json!(enable);
        return Ok(v);
    }
    let kind = item["kind"].as_str().unwrap_or("");
    let name = item["name"].as_str().unwrap_or("");
    match kind {
        "autostart" => {
            #[cfg(not(windows))]
            {
                let path = item["source_path"]
                    .as_str()
                    .ok_or_else(|| "启动项缺少文件路径".to_string())?;
                set_desktop_enabled(Path::new(path), enable)?;
            }
            #[cfg(windows)]
            {
                let _ = name;
                return Err("当前平台不支持该启动项".into());
            }
        }
        "systemd_user" | "startup_folder" | "launch_agent" => {
            let path = item["source_path"]
                .as_str()
                .ok_or_else(|| "启动项缺少文件路径".to_string())?;
            toggle_path_suffix(Path::new(path), enable)?;
        }
        "registry_run" => {
            registry_toggle(
                item["registry_key"].as_str().unwrap_or(""),
                item["registry_name"].as_str().unwrap_or(""),
                name,
                item["registry_type"].as_str().unwrap_or("REG_SZ"),
                item["command"].as_str().unwrap_or(""),
                enable,
            )?;
        }
        _ => return Err("当前启动项类型暂不支持直接开关".into()),
    }
    let mut fresh = scan();
    fresh["toggled"] = json!(true);
    fresh["toggled_enabled"] = json!(enable);
    Ok(fresh)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_quoted_and_unquoted() {
        assert_eq!(
            extract_exe(r#""C:\Program Files\App\app.exe" --silent"#).as_deref(),
            Some(r"C:\Program Files\App\app.exe")
        );
        assert_eq!(
            extract_exe(r"C:\Program Files\App\app.exe --silent").as_deref(),
            Some(r"C:\Program Files\App\app.exe")
        );
        assert_eq!(extract_exe("/usr/bin/foo --bar").as_deref(), Some("/usr/bin/foo"));
    }

    #[test]
    fn launch_plist_prefers_program_and_program_arguments() {
        let a = r#"<plist><dict><key>Label</key><string>com.example.agent</string><key>Program</key><string>/usr/local/bin/agent</string><key>ProgramArguments</key><array><string>/usr/local/bin/agent</string><string>--run</string></array></dict></plist>"#;
        assert_eq!(parse_launch_plist_command(a).as_deref(), Some("/usr/local/bin/agent"));
        let b = r#"<plist><dict><key>Label</key><string>com.example.runner</string><key>ProgramArguments</key><array><string>/usr/bin/python3</string><string>/tmp/x.py</string></array></dict></plist>"#;
        assert_eq!(parse_launch_plist_command(b).as_deref(), Some("/usr/bin/python3 /tmp/x.py"));
        assert_eq!(parse_launch_plist_command("<plist><dict><key>Label</key><string>com.x</string></dict></plist>"), None);
    }

    #[test]
    fn scan_is_safe_and_structured() {
        let v = scan();
        assert!(v["items"].is_array());
        assert!(v["warnings"].is_array());
        assert!(v["threats"].is_array());
        assert!(v["total"].is_u64());
    }

    #[test]
    fn flags_powershell_encoded() {
        let mut it = PersistItem {
            id: "test".into(),
            name: "x".into(),
            source: "test".into(),
            kind: "test".into(),
            enabled: true,
            manageable: false,
            command: "powershell -w hidden -enc SQBFAFgA".into(),
            path: Some("powershell".into()),
            exists: false,
            risk: "low".into(),
            reasons: vec![],
            threats: vec![],
            scanned: false,
            source_path: None,
            registry_key: None,
            registry_name: None,
            registry_type: None,
        };
        evaluate(&mut it);
        assert_eq!(it.risk, "high");
        assert!(it.reasons.iter().any(|r| r.contains("PowerShell")));
    }

    #[cfg(not(windows))]
    #[test]
    fn desktop_toggle_roundtrip_is_reversible() {
        let dir = std::env::temp_dir().join(format!(
            "qw_startup_toggle_test_{}_{}",
            std::process::id(),
            crate::util::now_millis()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("demo.desktop");
        fs::write(&file, "[Desktop Entry]\nName=Demo\nExec=/bin/true\n").unwrap();
        assert!(!desktop_hidden(&fs::read_to_string(&file).unwrap()));
        set_desktop_enabled(&file, false).unwrap();
        assert!(desktop_hidden(&fs::read_to_string(&file).unwrap()));
        assert_eq!(item_id("autostart", "Demo", Some(&file.to_string_lossy())), item_id("autostart", "Demo", Some(&format!("{}.qwguard-disabled", file.display()))));
        set_desktop_enabled(&file, true).unwrap();
        assert!(!desktop_hidden(&fs::read_to_string(&file).unwrap()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn path_suffix_toggle_roundtrip_and_collision() {
        let dir = std::env::temp_dir().join(format!(
            "qw_startup_file_test_{}_{}",
            std::process::id(),
            crate::util::now_millis()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("Demo.desktop");
        fs::write(&file, "x").unwrap();
        toggle_path_suffix(&file, false).unwrap();
        let off = dir.join("Demo.desktop.qwguard-disabled");
        assert!(off.is_file() && !file.exists());
        toggle_path_suffix(&off, true).unwrap();
        assert!(file.is_file() && !off.exists());
        // 同名目标已存在时拒绝覆盖
        fs::write(&off, "other").unwrap();
        assert!(toggle_path_suffix(&file, false).is_err());
        assert!(file.is_file());
        let _ = fs::remove_dir_all(&dir);
    }

}