//! 工具箱里的几把小工具：小箭头开关、文件后缀开关、文件粉碎、环境自检
//!
//! 几个约定：
//! - 小箭头和后缀都是改注册表，天然可逆，再点一次就还原
//! - 粉碎机走「先解除占用 → 三遍覆写 → 删文件」，覆写顺序 0x00 / 0xFF / 伪随机
//! - 粉碎机不碰自己的文件：安装目录、配置目录、隔离库一律拒绝

use serde_json::json;
use std::ffi::c_char;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::ext::cfg_dir;
use crate::{cstr, fail, ok};

const SHELL_ICONS: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Icons";
const EXPLORER_ADV: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";

fn refresh_explorer() {
    // 让资源管理器重新读注册表，不然要等下次登录
    let _ = crate::proc::cmd("ie4uinit.exe").arg("-show").output();
    let _ = crate::proc::cmd("taskkill")
        .args(["/F", "/IM", "explorer.exe"])
        .output();
}

// ================= 快捷方式小箭头 =================

/// `on = true` 去掉小箭头，`false` 恢复系统默认
#[no_mangle]
pub extern "C" fn shortcut_arrow(on: i32, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("修改快捷方式小箭头") {
            return fail(buf, len, -5, &e);
        }
        if !cfg!(windows) {
            return fail(buf, len, -3, "仅支持 Windows");
        }
        let ok_flag = if on != 0 {
            // 值 29 是快捷方式角标，指向一个空图标就等于把它抹掉
            crate::proc::cmd("reg")
                .args([
                    "add",
                    SHELL_ICONS,
                    "/v",
                    "29",
                    "/t",
                    "REG_SZ",
                    "/d",
                    r"%SystemRoot%\System32\shell32.dll,50",
                    "/f",
                ])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        } else {
            crate::proc::cmd("reg")
                .args(["delete", SHELL_ICONS, "/v", "29", "/f"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(true)
        };

        if !ok_flag {
            return fail(buf, len, -3, "注册表写入失败（需要管理员权限）");
        }
        refresh_explorer();
        ok(
            buf,
            len,
            if on != 0 {
                "小箭头已去掉"
            } else {
                "小箭头已恢复"
            },
            json!({"removed": on != 0, "reversible": true}),
        )
    })
}

// ================= 文件后缀显示 =================

/// `show = true` 显示所有扩展名，`false` 恢复隐藏
#[no_mangle]
pub extern "C" fn file_ext_show(show: i32, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("修改文件后缀显示") {
            return fail(buf, len, -5, &e);
        }
        if !cfg!(windows) {
            return fail(buf, len, -3, "仅支持 Windows");
        }
        let v = if show != 0 { "0" } else { "1" };
        let done = crate::proc::cmd("reg")
            .args([
                "add",
                EXPLORER_ADV,
                "/v",
                "HideFileExt",
                "/t",
                "REG_DWORD",
                "/d",
                v,
                "/f",
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !done {
            return fail(buf, len, -3, "注册表写入失败");
        }
        refresh_explorer();
        ok(
            buf,
            len,
            if show != 0 {
                "已显示所有扩展名"
            } else {
                "已恢复隐藏扩展名"
            },
            json!({"shown": show != 0, "reversible": true}),
        )
    })
}

// ================= 文件粉碎 =================

fn is_self_file(p: &Path) -> bool {
    let c = p.to_string_lossy().to_lowercase();
    let cfg = cfg_dir().to_string_lossy().to_lowercase();
    if c.starts_with(&cfg) {
        return true;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let d = dir.to_string_lossy().to_lowercase();
            if c.starts_with(&d) {
                return true;
            }
        }
    }
    false
}

/// 系统关键位置，禁止粉碎——防止手滑把系统删了
/// 只在入口判一次（路径数量有限），不跟着递归跑

/// 尝试解除占用：清掉只读/系统/隐藏属性，再 rename 探测；最多重试 5 次。
/// 参考 360 FileSmasher / 火绒 fileshred 的“先解锁再粉碎”流程。
fn try_unlock(path: &Path) -> bool {
    if let Ok(meta) = fs::metadata(path) {
        let mut perm = meta.permissions();
        if perm.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perm.set_readonly(false);
            let _ = fs::set_permissions(path, perm);
        }
    }
    #[cfg(windows)]
    {
        let p = path.to_string_lossy().replace('\'', "''");
        let _ = crate::proc::cmd("attrib")
            .args(["-R", "-S", "-H", p.as_str()])
            .output();
    }
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "qw".into());
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    for i in 0..5u32 {
        let tmp = parent.join(format!(".{}.qwtmp{}-{}", stem, std::process::id(), i));
        if fs::rename(path, &tmp).is_ok() {
            let _ = fs::rename(&tmp, path);
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(300 + u64::from(i) * 150));
    }
    false
}

fn shred_seed(len: u64, pass: u8) -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b97f4a7c15);
    t ^ (len.wrapping_mul(0x100000001b3)) ^ (u64::from(pass) << 32) ^ u64::from(std::process::id())
}

fn fill_pass(buf: &mut [u8], pass: u8, passes: u8, state: &mut u64, offset: u64) {
    // 1 遍：随机；2 遍：0x00 + 随机；3 遍及以上：随机 + 0xFF + 0x00 + 多遍随机。
    // 每遍都用 xorshift64* 产生不可预测字节，比固定 251 取模更难恢复。
    let kind = if pass == 0 && passes >= 3 {
        1
    } else if pass == 1 && passes >= 3 {
        2
    } else if pass == 0 && passes == 2 {
        3
    } else {
        0
    };
    match kind {
        1 => buf.fill(0xFF),
        2 => buf.fill(0x00),
        3 => buf.fill(0x00),
        _ => {
            let mut i = 0;
            while i < buf.len() {
                // xorshift64*
                let mut x = *state;
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                *state = x;
                let mut v = x.wrapping_mul(0x2545F4914F6CDD1D) ^ offset.wrapping_add(i as u64);
                for _ in 0..8 {
                    if i >= buf.len() {
                        break;
                    }
                    buf[i] = (v & 0xff) as u8;
                    v >>= 8;
                    i += 1;
                }
            }
        }
    }
}

fn shred_file(path: &Path, passes: u8) -> Result<u64, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("读不到 {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err("不是普通文件".into());
    }
    let len = meta.len();
    if len == 0 {
        let _ = fs::remove_file(path);
        return Ok(0);
    }

    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| format!("打不开（可能被占用）: {e}"))?;
    let mut buf = vec![0u8; 256 * 1024];

    for pass in 0..passes {
        f.seek(SeekFrom::Start(0))
            .map_err(|e| format!("定位失败: {e}"))?;
        let mut state = shred_seed(len, pass) | 1;
        let mut written = 0u64;
        while written < len {
            let chunk = ((len - written) as usize).min(buf.len());
            fill_pass(&mut buf[..chunk], pass, passes, &mut state, written);
            f.write_all(&buf[..chunk])
                .map_err(|e| format!("写入失败: {e}"))?;
            written += chunk as u64;
        }
        let _ = f.sync_all();
    }
    // 最后一层：截断长度并打乱文件名，降低按文件名/长度“再生”或定向恢复的概率。
    let _ = f.set_len(0);
    let _ = f.sync_all();
    drop(f);

    let seed = shred_seed(len, passes);
    let renamed = path.with_file_name(format!(".qw-wipe-{seed:016x}"));
    let target = if fs::rename(path, &renamed).is_ok() {
        renamed
    } else {
        path.to_path_buf()
    };
    fs::remove_file(&target).map_err(|e| format!("删除失败: {e}"))?;
    if target.exists() {
        return Err("删除后文件仍存在".into());
    }
    Ok(len)
}

fn dry_walk(path: &Path, depth: u8, files: &mut u64, bytes: &mut u64) {
    if depth > 64 {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if meta.file_type().is_symlink() || crate::util::is_reparse(&meta) {
        return;
    }
    if meta.is_file() {
        if !is_self_file(path) {
            *files += 1;
            *bytes += meta.len();
        }
        return;
    }
    if let Ok(rd) = fs::read_dir(path) {
        for e in rd.flatten() {
            dry_walk(&e.path(), depth + 1, files, bytes);
        }
    }
}

fn shred_walk(
    path: &Path,
    passes: u8,
    depth: u8,
    done: &mut u64,
    bytes: &mut u64,
    failed: &mut Vec<String>,
) {
    // 层级过深就停，防止极端目录结构把递归栈撑爆
    if depth > 64 {
        failed.push(format!("{}: 目录层级过深，已跳过", path.display()));
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        failed.push(format!("{}: 不存在", path.display()));
        return;
    };
    if meta.file_type().is_symlink() || crate::util::is_reparse(&meta) {
        return;
    }
    if meta.is_file() {
        if is_self_file(path) {
            failed.push(format!("{}: 本程序自己的文件，拒绝粉碎", path.display()));
            return;
        }
        if !try_unlock(path) {
            failed.push(format!("{}: 被占用且无法解除", path.display()));
            return;
        }
        match shred_file(path, passes) {
            Ok(n) => {
                *done += 1;
                *bytes += n;
            }
            Err(e) => failed.push(format!("{}: {e}", path.display())),
        }
        return;
    }
    if let Ok(rd) = fs::read_dir(path) {
        for e in rd.flatten() {
            shred_walk(&e.path(), passes, depth + 1, done, bytes, failed);
        }
    }
    let _ = fs::remove_dir(path);
}

fn record_shred_history(files: u64, bytes: u64, passes: u8, failed: usize) -> String {
    use std::io::Write as _;
    let dir = cfg_dir();
    let _ = fs::create_dir_all(&dir);
    let file = dir.join("shred_history.jsonl");
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&file) {
        let _ = writeln!(
            f,
            "{}",
            json!({"ts": ts, "files": files, "bytes": bytes, "passes": passes, "failed": failed})
        );
    }
    file.to_string_lossy().to_string()
}

/// 粉碎入口：接受 JSON 数组，元素可以是文件或目录
#[no_mangle]
pub extern "C" fn shredder_run(
    paths: *const c_char,
    passes: i32,
    dry_run: i32,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(raw) = cstr(paths) else {
            return fail(buf, len, -1, "参数为空");
        };
        let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) else {
            return fail(buf, len, -1, "路径列表解析失败");
        };
        if list.is_empty() {
            return fail(buf, len, -1, "没有选中任何文件");
        }
        if dry_run == 0 {
            if let Err(e) = crate::security::require_admin("文件粉碎") {
                return fail(buf, len, -5, &e);
            }
        }

        let p = passes.clamp(1, 7) as u8;
        let (mut done, mut bytes, mut failed) = (0u64, 0u64, Vec::new());

        for item in &list {
            let path = PathBuf::from(item);
            if crate::util::is_protected(&path) {
                failed.push(format!("{item}: 系统关键位置，禁止粉碎"));
                continue;
            }
            if dry_run != 0 {
                if !path.exists() {
                    failed.push(format!("{item}: 不存在"));
                    continue;
                }
                if is_self_file(&path) {
                    failed.push(format!("{item}: 本程序自己的文件，拒绝粉碎"));
                    continue;
                }
                dry_walk(&path, 0, &mut done, &mut bytes);
                continue;
            }
            shred_walk(&path, p, 0, &mut done, &mut bytes, &mut failed);
        }

        let history = if dry_run == 0 {
            record_shred_history(done, bytes, p, failed.len())
        } else {
            String::new()
        };
        ok(
            buf,
            len,
            if dry_run != 0 {
                "预演完成"
            } else {
                "粉碎完成"
            },
            json!({
                "files": done,
                "bytes": bytes,
                "passes": p,
                "failed": failed,
                "dry_run": dry_run != 0,
                "history_file": history
            }),
        )
    })
}

// ================= 断网修复 =================

/// 断网修复：刷新 DNS、清空 ARP、重置 WinHTTP 代理、重置 Winsock 与 TCP/IP 栈，
/// 并重新续约 DHCP。修改网络栈后部分系统需要重启才完全生效。
#[no_mangle]
pub extern "C" fn net_repair(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            if let Err(e) = crate::security::require_admin("断网修复") {
                return fail(buf, len, -5, &e);
            }
            let script = r#"
$ProgressPreference='SilentlyContinue'
$res=@()
function Add($id,$ok,$note){ $script:res += [pscustomobject]@{id=$id; ok=$ok; note=$note} }
try { & ipconfig.exe /flushdns *> $null; Add 'flush_dns' ($LASTEXITCODE -eq 0) '' } catch { Add 'flush_dns' $false $_.Exception.Message }
try { & netsh.exe winhttp reset proxy *> $null; Add 'winhttp_proxy' ($LASTEXITCODE -eq 0) '' } catch { Add 'winhttp_proxy' $false $_.Exception.Message }
try { & netsh.exe int ip reset *> $null; Add 'tcpip_reset' ($LASTEXITCODE -eq 0) '可能需要重启' } catch { Add 'tcpip_reset' $false $_.Exception.Message }
try { & netsh.exe winsock reset *> $null; Add 'winsock_reset' ($LASTEXITCODE -eq 0) '可能需要重启' } catch { Add 'winsock_reset' $false $_.Exception.Message }
try { & arp.exe -d *> $null; Add 'arp_flush' ($LASTEXITCODE -eq 0) '' } catch { Add 'arp_flush' $false $_.Exception.Message }
try { & ipconfig.exe /renew *> $null; Add 'dhcp_renew' ($LASTEXITCODE -eq 0) '' } catch { Add 'dhcp_renew' $false $_.Exception.Message }
$res | ConvertTo-Json -Compress -Depth 4
"#;
            let out = crate::proc::ps(script).output();
            let stdout = out
                .as_ref()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|_| json!([]));
            let actions: serde_json::Value = match parsed {
                serde_json::Value::Array(_) => parsed,
                serde_json::Value::Object(_) => json!([parsed]),
                _ => json!([]),
            };
            let ok_count = actions
                .as_array()
                .map(|a| a.iter().filter(|x| x["ok"] == true).count())
                .unwrap_or(0);
            ok(
                buf,
                len,
                "断网修复完成（部分项目需重启生效）",
                json!({"actions": actions, "ok_count": ok_count, "reboot_recommended": true}),
            )
        }
        #[cfg(not(windows))]
        {
            fail(buf, len, -3, "断网修复仅支持 Windows")
        }
    })
}

// ================= 漏洞扫描 =================

/// 漏洞/安全基线扫描：系统构建与补丁时间、SMBv1、UAC、防火墙、Guest 账户、
/// 远程桌面、自动更新、Defender 实时防护等。只读扫描，不修改系统。
/// 把跨平台防御体检结果转换成漏洞扫描的统一格式，供 Linux/macOS 使用。
fn summarize_defense_vuln(audit: &serde_json::Value) -> (String, serde_json::Value) {
    let checks = audit.get("checks").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    let mut items = Vec::new();
    let (mut pass, mut warn, mut fail) = (0u32, 0u32, 0u32);
    for c in &checks {
        let status = c.get("status").and_then(|x| x.as_str()).unwrap_or("unknown");
        match status {
            "pass" => pass += 1,
            "warn" => warn += 1,
            "fail" => fail += 1,
            _ => {}
        }
        items.push(json!({
            "id": c.get("id").and_then(|x| x.as_str()).unwrap_or(""),
            "name": c.get("name").and_then(|x| x.as_str()).unwrap_or(""),
            "status": status,
            "severity": c.get("severity").and_then(|x| x.as_str()).unwrap_or("low"),
            "detail": c.get("detail").and_then(|x| x.as_str()).unwrap_or(""),
            "recommendation": c.get("recommendation").and_then(|x| x.as_str()).unwrap_or(""),
        }));
    }
    let total = (pass + warn + fail).max(1);
    let score = audit
        .get("score")
        .and_then(|x| x.as_u64())
        .unwrap_or(((pass as f64 * 100.0 / total as f64).round()) as u64);
    let msg = if fail > 0 {
        "发现高危漏洞/风险项".to_string()
    } else if warn > 0 {
        "发现可加固项".to_string()
    } else {
        "未发现明显漏洞".to_string()
    };
    let data = json!({
        "score": score, "pass": pass, "warn": warn, "fail": fail,
        "unknown": audit.get("unknown").and_then(|x| x.as_u64()).unwrap_or(0),
        "platform": audit.get("platform").cloned().unwrap_or_else(|| json!(std::env::consts::OS)),
        "items": items,
        "note": audit.get("note").cloned().unwrap_or_else(|| json!("只读体检，不会修改系统设置")),
    });
    (msg, data)
}

#[no_mangle]
pub extern "C" fn vuln_scan(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let script = r#"
$ProgressPreference='SilentlyContinue'
$items=@()
function C($id,$name,$status,$sev,$detail,$rec){ $script:items += [pscustomobject]@{id=$id; name=$name; status=$status; severity=$sev; detail=$detail; recommendation=$rec} }
try {
  $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
  $build=[int]$os.BuildNumber
  if($build -lt 10240){ C 'os_build' '系统版本' 'fail' 'high' ("Windows 构建 "+$build+" 过旧") '升级到 Windows 10/11 受支持版本' }
  elseif($build -lt 17763){ C 'os_build' '系统版本' 'warn' 'medium' ("Windows 构建 "+$build+" 已停止支持") '升级到 Windows 10 1809 及以上' }
  else { C 'os_build' '系统版本' 'pass' 'low' ($os.Caption+' 构建 '+$build) '保持系统更新' }
} catch { C 'os_build' '系统版本' 'unknown' 'low' '读取系统版本失败' '手动确认 Windows 更新' }
try {
  $hf=Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
  if($hf){ $days=[int]((Get-Date)-$hf.InstalledOn).TotalDays; if($days -gt 90){ C 'patch_age' '系统补丁' 'warn' 'medium' ("最近补丁 "+$hf.HotFixID+" 已 "+$days+" 天") '打开 Windows 更新安装最新累积更新' } else { C 'patch_age' '系统补丁' 'pass' 'low' ("最近补丁 "+$hf.HotFixID+"，"+$days+" 天前") '保持自动更新' } }
  else { C 'patch_age' '系统补丁' 'warn' 'medium' '未读取到补丁安装记录' '打开 Windows 更新检查更新' }
} catch { C 'patch_age' '系统补丁' 'unknown' 'low' '读取补丁记录失败' '手动打开 Windows 更新' }
try {
  $s=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name SMB1 -ErrorAction SilentlyContinue).SMB1
  if($s -eq 1){ C 'smb1' 'SMBv1 协议' 'fail' 'high' 'SMBv1 已启用' '在 Windows 功能中关闭 SMB 1.0/CIFS 文件共享支持' } else { C 'smb1' 'SMBv1 协议' 'pass' 'low' 'SMBv1 未启用' '保持关闭' }
} catch { C 'smb1' 'SMBv1 协议' 'unknown' 'low' '读取 SMB1 配置失败' '确认 SMB 1.0 功能已关闭' }
try {
  $u=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction Stop).EnableLUA
  if([int]$u -eq 0){ C 'uac' '用户账户控制 UAC' 'fail' 'high' 'UAC 已关闭' '在控制面板中把 UAC 调到默认或更高' } else { C 'uac' '用户账户控制 UAC' 'pass' 'low' 'UAC 已启用' '保持开启' }
} catch { C 'uac' '用户账户控制 UAC' 'unknown' 'low' '读取 UAC 失败' '手动确认 UAC 设置' }
try {
  $fw=@(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled })
  if($fw.Count -gt 0){ C 'firewall' 'Windows 防火墙' 'warn' 'medium' ("已关闭的配置文件："+($fw.Name -join ',')) '在 Windows 安全中心重新开启防火墙' } else { C 'firewall' 'Windows 防火墙' 'pass' 'low' '防火墙配置均已启用' '保持开启' }
} catch { C 'firewall' 'Windows 防火墙' 'unknown' 'low' '读取防火墙状态失败' '手动检查 Windows 安全中心' }
try {
  $g=Get-LocalUser -Name Guest -ErrorAction Stop
  if($g.Enabled){ C 'guest' '来宾账户 Guest' 'warn' 'medium' 'Guest 账户已启用' '在本地用户管理中禁用 Guest' } else { C 'guest' '来宾账户 Guest' 'pass' 'low' 'Guest 已禁用' '保持禁用' }
} catch { C 'guest' '来宾账户 Guest' 'pass' 'low' '未发现 Guest 账户' '保持默认' }
try {
  $rdp=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction Stop).fDenyTSConnections
  if([int]$rdp -eq 0){ C 'rdp' '远程桌面 RDP' 'warn' 'medium' '远程桌面已开启' '若不需要远程桌面，在系统设置中关闭' } else { C 'rdp' '远程桌面 RDP' 'pass' 'low' '远程桌面未开启' '保持关闭' }
} catch { C 'rdp' '远程桌面 RDP' 'unknown' 'low' '读取远程桌面设置失败' '手动确认远程桌面状态' }
try {
  $mp=Get-MpComputerStatus -ErrorAction Stop
  if($mp.RealTimeProtectionEnabled){ C 'defender_rt' 'Defender 实时防护' 'pass' 'low' '实时防护已启用' '保持开启' } else { C 'defender_rt' 'Defender 实时防护' 'warn' 'medium' 'Defender 实时防护已关闭' '在 Windows 安全中心开启实时保护' }
} catch { C 'defender_rt' 'Defender 实时防护' 'unknown' 'low' '读取 Defender 状态失败' '手动检查 Windows 安全中心' }
[pscustomobject]@{items=@($items)} | ConvertTo-Json -Depth 5 -Compress
"#;
            let v = match crate::proc::ps_json(script) {
                Ok(v) => v,
                Err(e) => return fail(buf, len, -3, &format!("漏洞扫描失败：{e}")),
            };
            let items = v.get("items").cloned().unwrap_or_else(|| json!([]));
            let mut pass = 0u32;
            let mut warn = 0u32;
            let mut fail = 0u32;
            if let Some(a) = items.as_array() {
                for it in a {
                    match it["status"].as_str().unwrap_or("") {
                        "pass" => pass += 1,
                        "warn" => warn += 1,
                        "fail" => fail += 1,
                        _ => {}
                    }
                }
            }
            let total = (pass + warn + fail).max(1);
            let score = (pass as f64 * 100.0 / total as f64).round() as u32;
            ok(
                buf,
                len,
                if fail > 0 { "发现高危漏洞/风险项" } else if warn > 0 { "发现可加固项" } else { "未发现明显漏洞" },
                json!({"score": score, "pass": pass, "warn": warn, "fail": fail, "items": items}),
            )
        }
        #[cfg(not(windows))]
        {
            let (msg, data) = summarize_defense_vuln(&crate::defense::audit());
            ok(buf, len, &msg, data)
        }
    })
}

// ================= MBR 备份与修复 =================

fn mbr_backup_internal() -> Result<serde_json::Value, String> {
    #[cfg(windows)]
    {
        use sha2::{Digest, Sha256};
        let mut f = fs::File::open(r"\\.\PhysicalDrive0")
            .map_err(|e| format!("打开物理磁盘 0 失败（需要管理员权限）: {e}"))?;
        let mut mbr = [0u8; 512];
        f.read_exact(&mut mbr).map_err(|e| format!("读取 MBR 失败: {e}"))?;
        let dir = cfg_dir().join("mbr_backup");
        fs::create_dir_all(&dir).map_err(|e| format!("创建备份目录失败: {e}"))?;
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let path = dir.join(format!("mbr_pd0_{ts}.bin"));
        fs::write(&path, &mbr).map_err(|e| format!("写入 MBR 备份失败: {e}"))?;
        let hash: String = Sha256::digest(&mbr).iter().map(|b| format!("{b:02x}")).collect();
        let sig_ok = mbr[510] == 0x55 && mbr[511] == 0xAA;
        Ok(json!({
            "backup": path.to_string_lossy().to_string(),
            "bytes": 512,
            "sha256": hash,
            "boot_signature_valid": sig_ok,
            "bootable": sig_ok,
            "disk": r"\\.\PhysicalDrive0"
        }))
    }
    #[cfg(not(windows))]
    {
        Err("MBR 备份仅支持 Windows".into())
    }
}

/// 备份物理磁盘 0 的前 512 字节 MBR 到配置目录 mbr_backup/。
#[no_mangle]
pub extern "C" fn mbr_backup(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("备份 MBR") {
            return fail(buf, len, -5, &e);
        }
        match mbr_backup_internal() {
            Ok(v) => ok(buf, len, "MBR 已备份", v),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 修复 MBR：先自动备份当前 MBR，再调用 bootrec /fixmbr（只重写引导代码，不碰分区表和磁盘签名）。
#[no_mangle]
pub extern "C" fn mbr_repair(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            if let Err(e) = crate::security::require_admin("修复 MBR") {
                return fail(buf, len, -5, &e);
            }
            let backup = match mbr_backup_internal() {
                Ok(v) => v,
                Err(e) => return fail(buf, len, -3, &format!("修复前备份失败，已中止：{e}")),
            };
            let out = crate::proc::cmd("bootrec.exe").arg("/fixmbr").output();
            let (ok_repair, detail) = match out {
                Ok(o) => {
                    let text = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
                    (o.status.success(), text.trim().to_string())
                }
                Err(e) => (false, format!("无法启动 bootrec.exe：{e}")),
            };
            ok(
                buf,
                len,
                if ok_repair { "MBR 引导代码修复完成（先备份后修复）" } else { "MBR 修复失败，请使用 Windows 恢复介质" },
                json!({
                    "repaired": ok_repair,
                    "backup": backup,
                    "detail": detail,
                    "note": "bootrec /fixmbr 只重写主引导记录引导代码，不改分区表；若无法启动请使用 Windows 安装介质修复"
                }),
            )
        }
        #[cfg(not(windows))]
        {
            fail(buf, len, -3, "MBR 修复仅支持 Windows")
        }
    })
}

// ================= 文件关联 / 图标 / 壁纸修复 =================

/// 修复常见系统文件关联（.exe/.lnk/.txt/.zip/.bat/.cmd/.reg），修改前把相关注册表键导出备份。
#[no_mangle]
pub extern "C" fn file_assoc_repair(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            if let Err(e) = crate::security::require_admin("修复文件关联") {
                return fail(buf, len, -5, &e);
            }
            let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let backup = cfg_dir().join("system_repair_backup").join(format!("assoc_{ts}"));
            let script = r#"
$ProgressPreference='SilentlyContinue'
$b=$env:QW_BACKUP_DIR
New-Item -ItemType Directory -Force -Path $b | Out-Null
$keys=@('HKCR\.exe','HKCR\.lnk','HKCR\.txt','HKCR\.zip','HKCR\.bat','HKCR\.cmd','HKCR\.reg','HKCR\exefile','HKCR\lnkfile','HKCR\txtfile','HKCR\CompressedFolder','HKCR\batfile','HKCR\cmdfile','HKCR\regfile')
$i=0
foreach($k in $keys){ $i++; try { & reg.exe export $k (Join-Path $b ("key_$i.reg")) /y *> $null } catch {} }
$res=@()
function Fix($id,$key,$val,$data,$type){
  $a=@('add',$key)
  if($val -eq ''){ $a += @('/ve','/d',$data,'/t',$type,'/f') } else { $a += @('/v',$val,'/d',$data,'/t',$type,'/f') }
  & reg.exe @a *> $null
  $script:res += [pscustomobject]@{id=$id; ok=($LASTEXITCODE -eq 0); key=$key}
}
Fix 'exe_ext' 'HKCR\.exe' '' 'exefile' 'REG_SZ'
Fix 'exe_cmd' 'HKCR\exefile\shell\open\command' '' '"%1" %*' 'REG_SZ'
Fix 'lnk_ext' 'HKCR\.lnk' '' 'lnkfile' 'REG_SZ'
Fix 'lnk_shortcut' 'HKCR\lnkfile' 'IsShortcut' '' 'REG_SZ'
Fix 'txt_ext' 'HKCR\.txt' '' 'txtfile' 'REG_SZ'
Fix 'txt_cmd' 'HKCR\txtfile\shell\open\command' '' '%SystemRoot%\system32\NOTEPAD.EXE %1' 'REG_SZ'
Fix 'zip_ext' 'HKCR\.zip' '' 'CompressedFolder' 'REG_SZ'
Fix 'zip_cmd' 'HKCR\CompressedFolder\shell\open\command' '' '%SystemRoot%\Explorer.exe /root,"%1"' 'REG_SZ'
Fix 'bat_ext' 'HKCR\.bat' '' 'batfile' 'REG_SZ'
Fix 'bat_cmd' 'HKCR\batfile\shell\open\command' '' '"%1" %*' 'REG_SZ'
Fix 'cmd_ext' 'HKCR\.cmd' '' 'cmdfile' 'REG_SZ'
Fix 'cmd_cmd' 'HKCR\cmdfile\shell\open\command' '' '"%1" %*' 'REG_SZ'
Fix 'reg_ext' 'HKCR\.reg' '' 'regfile' 'REG_SZ'
Fix 'reg_cmd' 'HKCR\regfile\shell\open\command' '' 'regedit.exe "%1"' 'REG_SZ'
& ie4uinit.exe -show *> $null
$res | ConvertTo-Json -Compress -Depth 4
"#;
            let out = crate::proc::ps(script).env("QW_BACKUP_DIR", &backup).output();
            let stdout = out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
            let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|_| json!([]));
            let actions = match parsed {
                serde_json::Value::Array(_) => parsed,
                serde_json::Value::Object(_) => json!([parsed]),
                _ => json!([]),
            };
            let ok_n = actions.as_array().map(|a| a.iter().filter(|x| x["ok"] == true).count()).unwrap_or(0);
            let total = actions.as_array().map(|a| a.len()).unwrap_or(0);
            ok(
                buf,
                len,
                if total > 0 && ok_n == total { "文件关联已恢复为系统默认" } else { "部分文件关联修复失败" },
                json!({"backup": backup.to_string_lossy().to_string(), "ok_count": ok_n, "total": total, "actions": actions}),
            )
        }
        #[cfg(not(windows))]
        {
            fail(buf, len, -3, "文件关联修复仅支持 Windows")
        }
    })
}

/// 修复资源管理器图标缓存注册项与异常壁纸路径：先导出备份，再清 Shell Icons 覆盖并重置壁纸。
#[no_mangle]
pub extern "C" fn visual_repair(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            if let Err(e) = crate::security::require_admin("修复图标与壁纸") {
                return fail(buf, len, -5, &e);
            }
            let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let backup = cfg_dir().join("system_repair_backup").join(format!("visual_{ts}"));
            let script = r#"
$ProgressPreference='SilentlyContinue'
$b=$env:QW_BACKUP_DIR
New-Item -ItemType Directory -Force -Path $b | Out-Null
$keys=[ordered]@{
 'shell_icons_hklm.reg'='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Icons';
 'shell_icons_hkcu.reg'='HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Icons';
 'desktop.reg'='HKCU\Control Panel\Desktop';
 'desktop_general.reg'='HKCU\Software\Microsoft\Internet Explorer\Desktop\General'
}
foreach($k in $keys.Keys){ try { & reg.exe export $keys[$k] (Join-Path $b $k) /y *> $null } catch {} }
$removed=0
foreach($rk in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Icons','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Icons')){
  try {
    if(Test-Path $rk){
      $p=Get-ItemProperty $rk -ErrorAction SilentlyContinue
      foreach($n in $p.PSObject.Properties){ if($n.Name -notmatch '^PS' -and $n.Name -ne '(default)'){ Remove-ItemProperty -Path $rk -Name $n.Name -ErrorAction SilentlyContinue; $removed++ } }
    }
  } catch {}
}
$wpOk=$false
try {
  $d='HKCU:\Control Panel\Desktop'
  Set-ItemProperty -Path $d -Name Wallpaper -Value '' -ErrorAction Stop
  Set-ItemProperty -Path $d -Name WallpaperStyle -Value '10' -ErrorAction SilentlyContinue
  Set-ItemProperty -Path $d -Name TileWallpaper -Value '0' -ErrorAction SilentlyContinue
  $g='HKCU:\Software\Microsoft\Internet Explorer\Desktop\General'
  if(Test-Path $g){ Set-ItemProperty -Path $g -Name WallpaperSource -Value '' -ErrorAction SilentlyContinue }
  $wpOk=$true
} catch {}
try { & rundll32.exe user32.dll,UpdatePerUserSystemParameters *> $null } catch {}
try { & ie4uinit.exe -show *> $null } catch {}
try { Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 600; Start-Process explorer.exe -ErrorAction SilentlyContinue } catch {}
[pscustomobject]@{removed_icon_values=$removed; wallpaper_reset=$wpOk} | ConvertTo-Json -Compress
"#;
            let out = crate::proc::ps(script).env("QW_BACKUP_DIR", &backup).output();
            let stdout = out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
            let v: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|_| json!({}));
            ok(
                buf,
                len,
                "图标与壁纸修复完成，资源管理器已刷新",
                json!({
                    "backup": backup.to_string_lossy().to_string(),
                    "removed_icon_values": v["removed_icon_values"].as_u64().unwrap_or(0),
                    "wallpaper_reset": v["wallpaper_reset"] == true
                }),
            )
        }
        #[cfg(not(windows))]
        {
            fail(buf, len, -3, "图标与壁纸修复仅支持 Windows")
        }
    })
}

// ================= 自动垃圾清理 =================

/// 自动垃圾清理：mode = "scan" 只统计不删除；"clean" 清理安全的默认垃圾目录。
/// 只清理 rules() 中非痕迹类、非预读类缓存，跳过最近使用痕迹、Prefetch、回收站和固定盘全盘项。
#[no_mangle]
pub extern "C" fn auto_junk_clean(mode: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let mode_s = cstr(mode).unwrap_or_default();
        let apply = mode_s.trim().eq_ignore_ascii_case("clean") || mode_s.trim() == "1";
        if apply {
            if let Err(e) = crate::security::require_admin("自动垃圾清理") {
                return fail(buf, len, -5, &e);
            }
        }
        let safe_ids = [
            "win_temp", "local_temp", "wer", "wer_local", "thumb", "crashdumps",
            "chrome_cache", "chrome_code", "chrome_gpu", "chrome_profile_cache", "chrome_profile_code",
            "edge_cache", "edge_code", "edge_gpu", "edge_profile_cache", "firefox_cache", "firefox_startup",
            "d3d_shader", "nvidia_dx", "nvidia_gl", "amd_dx", "intel_shader", "steam_html",
            "linux_tmp", "user_cache", "thumb_cache",
            "mac_user_cache", "mac_user_logs", "mac_tmp", "mac_xcode_derived",
            "mac_xcode_sim_cache", "mac_dev_cache", "mac_npm_cache", "mac_cargo_cache",
            "mac_gradle_cache",
        ];
        let mut items: Vec<serde_json::Value> = Vec::new();
        let mut total_bytes = 0u64;
        let mut total_files = 0u64;
        let (mut deleted, mut freed, mut failed) = (0u64, 0u64, Vec::<String>::new());
        for (id, raw, source, category) in crate::rules() {
            if !safe_ids.contains(&id) {
                continue;
            }
            for p in crate::cleanup_ext::expand_any(raw) {
                if !p.exists() || crate::is_protected(&p.to_string_lossy()) {
                    continue;
                }
                let (mut f, mut b) = (0u64, 0u64);
                if apply {
                    crate::wipe(&p, false, &mut deleted, &mut freed, &mut failed);
                    total_files += 1;
                    items.push(json!({"id": id, "category": category, "path": p.to_string_lossy(), "source": source, "cleaned": true}));
                } else {
                    crate::walk_stat(&p, &mut f, &mut b, 0);
                    if b == 0 { continue; }
                    total_files += f;
                    total_bytes += b;
                    items.push(json!({"id": id, "category": category, "path": p.to_string_lossy(), "source": source, "files": f, "bytes": b}));
                }
            }
        }
        if apply {
            let msg = if failed.is_empty() { "自动垃圾清理完成" } else { "自动垃圾清理完成（部分文件被占用）" };
            ok(buf, len, msg, json!({
                "mode": "clean", "deleted_files": deleted, "freed_bytes": freed,
                "failed_count": failed.len(), "failed": failed.iter().take(8).cloned().collect::<Vec<_>>(),
                "items": items
            }))
        } else {
            ok(buf, len, "自动垃圾扫描完成", json!({
                "mode": "scan", "total_bytes": total_bytes, "total_files": total_files, "items": items
            }))
        }
    })
}

// ================= DNS 优化 =================

/// DNS 优化：choice = auto / ali / dnspod / 114 / 自定义 IPv4 列表（逗号分隔）。
/// 修改前备份当前各网卡 DNS 配置，应用到所有已启用的物理/非回环网卡，并刷新 DNS 缓存。
#[no_mangle]
pub extern "C" fn dns_optimize(choice: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let choice_s = cstr(choice).unwrap_or_default();
        let key = choice_s.trim().to_ascii_lowercase();
        let servers: Vec<String> = match key.as_str() {
            "auto" | "" => Vec::new(),
            "ali" => vec!["223.5.5.5".into(), "223.6.6.6".into()],
            "dnspod" | "tencent" => vec!["119.29.29.29".into(), "182.254.116.116".into()],
            "114" => vec!["114.114.114.114".into(), "114.114.115.115".into()],
            custom => custom.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        };
        if servers.len() > 3 {
            return fail(buf, len, -1, "DNS 最多设置 3 个地址");
        }
        for sv in &servers {
            let ok_v4 = sv.parse::<std::net::Ipv4Addr>().is_ok();
            let ok_v6 = sv.parse::<std::net::Ipv6Addr>().is_ok();
            if !ok_v4 && !ok_v6 {
                return fail(buf, len, -1, &format!("不是有效的 DNS 服务器地址：{sv}"));
            }
        }
        #[cfg(windows)]
        {
            if let Err(e) = crate::security::require_admin("DNS 优化") {
                return fail(buf, len, -5, &e);
            }
            let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let backup_dir = cfg_dir().join("dns_backup");
            let _ = fs::create_dir_all(&backup_dir);
            let backup_path = backup_dir.join(format!("dns_{ts}.json"));
            let script = r#"
$ProgressPreference='SilentlyContinue'
try {
  $before=@(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.ServerAddresses.Count -gt 0 } | ForEach-Object { [pscustomobject]@{alias=[string]$_.InterfaceAlias; index=[int]$_.InterfaceIndex; servers=@($_.ServerAddresses)} })
  $before | ConvertTo-Json -Depth 4 -Compress | Set-Content -LiteralPath $env:QW_DNS_BACKUP -Encoding UTF8
} catch { Set-Content -LiteralPath $env:QW_DNS_BACKUP -Value '[]' -Encoding UTF8 }
$servers=@()
if($env:QW_DNS_SERVERS){ $servers=@($env:QW_DNS_SERVERS.Split(',') | Where-Object { $_ }) }
try {
  $ifs=@(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' })
  if($ifs.Count -eq 0){ $ifs=@(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback' }) }
} catch {
  $ifs=@(Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.NetAdapter.Status -eq 'Up' -and $_.InterfaceAlias -notmatch 'Loopback' } | ForEach-Object { [pscustomobject]@{InterfaceIndex=$_.InterfaceIndex; Name=$_.InterfaceAlias} })
}
$done=@(); $err=@()
foreach($i in $ifs){
  try {
    if($servers.Count -eq 0){ Set-DnsClientServerAddress -InterfaceIndex $i.InterfaceIndex -ResetServerAddresses -ErrorAction Stop }
    else { Set-DnsClientServerAddress -InterfaceIndex $i.InterfaceIndex -ServerAddresses $servers -ErrorAction Stop }
    $done += [string]$i.Name
  } catch { $err += ([string]$i.Name + ': ' + $_.Exception.Message) }
}
try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch {}
try { & ipconfig.exe /flushdns *> $null } catch {}
[pscustomobject]@{mode=$(if($servers.Count -eq 0){'auto'}else{'static'}); servers=$servers; applied=$done; errors=$err} | ConvertTo-Json -Compress -Depth 4
"#;
            let out = crate::proc::ps(script)
                .env("QW_DNS_BACKUP", &backup_path)
                .env("QW_DNS_SERVERS", servers.join(","))
                .output();
            let stdout = out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
            let v: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|_| json!({}));
            let applied = v["applied"].as_array().map(|a| a.len()).unwrap_or(0);
            ok(
                buf,
                len,
                if applied > 0 { "DNS 优化已应用" } else { "DNS 优化未生效" },
                json!({
                    "backup": backup_path.to_string_lossy().to_string(),
                    "servers": servers,
                    "auto": servers.is_empty(),
                    "applied_interfaces": v["applied"],
                    "errors": v["errors"],
                    "flushed": true
                }),
            )
        }
        #[cfg(not(windows))]
        {
            let _ = (servers, key);
            fail(buf, len, -3, "DNS 优化仅支持 Windows")
        }
    })
}

// ================= 感染型病毒专杀 / 修复 =================

#[derive(serde::Deserialize)]
struct InfectionReq {
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    apply: bool,
}

fn pe_image_end(data: &[u8]) -> Option<usize> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    if pe.checked_add(24)? > data.len() || &data[pe..pe + 4] != b"PE\0\0" {
        return None;
    }
    let nsec = u16::from_le_bytes([data[pe + 6], data[pe + 7]]) as usize;
    let opt_size = u16::from_le_bytes([data[pe + 20], data[pe + 21]]) as usize;
    let opt = pe + 24;
    if opt.checked_add(opt_size)? > data.len() || nsec > 96 || opt_size < 64 {
        return None;
    }
    let headers = u32::from_le_bytes([data[opt + 60], data[opt + 61], data[opt + 62], data[opt + 63]]) as usize;
    let mut end = headers.min(data.len());
    let sec = opt.checked_add(opt_size)?;
    for i in 0..nsec {
        let o = sec.checked_add(i * 40)?;
        if o + 40 > data.len() {
            break;
        }
        let raw_size = u32::from_le_bytes([data[o + 16], data[o + 17], data[o + 18], data[o + 19]]) as usize;
        let raw_ptr = u32::from_le_bytes([data[o + 20], data[o + 21], data[o + 22], data[o + 23]]) as usize;
        if raw_size > 0 {
            if let Some(e) = raw_ptr.checked_add(raw_size) {
                if e > end && e <= data.len() {
                    end = e;
                }
            }
        }
    }
    Some(end)
}

fn overlay_has_embedded_pe(overlay: &[u8]) -> bool {
    if overlay.len() < 0x80 {
        return false;
    }
    let mut i = 0usize;
    while i + 0x40 <= overlay.len() && i < 65536 {
        if &overlay[i..i + 2] == b"MZ" {
            let pe = u32::from_le_bytes([overlay[i + 0x3c], overlay[i + 0x3d], overlay[i + 0x3e], overlay[i + 0x3f]]) as usize;
            if pe > 0 && pe < 0x1000 && i + pe + 4 <= overlay.len() && &overlay[i + pe..i + pe + 4] == b"PE\0\0" {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn collect_pe_paths(p: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if out.len() >= 1000 || depth > 6 {
        return;
    }
    if p.is_file() {
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
        if matches!(ext.as_str(), "exe" | "dll" | "scr" | "com" | "ocx" | "cpl") {
            out.push(p.to_path_buf());
        }
        return;
    }
    if p.is_dir() {
        if let Ok(rd) = fs::read_dir(p) {
            for e in rd.flatten() {
                if let Ok(md) = fs::symlink_metadata(e.path()) {
                    if md.file_type().is_symlink() {
                        continue;
                    }
                    collect_pe_paths(&e.path(), out, depth + 1);
                }
            }
        }
    }
}

/// 感染型病毒专杀/修复（PE 附加覆盖层修复）：
/// 检测 PE 文件末尾附加覆盖层中是否嵌入第二个 PE（常见于文件捆绑/感染器追加病毒体），
/// apply=false 只扫描；apply=true 先把原文件完整备份到 infection_backup/，再截断覆盖层。
/// 对原始节区被改写型感染只做告警，不贸然改写，避免破坏签名文件。
#[no_mangle]
pub extern "C" fn infection_repair(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(raw) = cstr(req) else {
            return fail(buf, len, -1, "请求为空");
        };
        let Ok(r) = serde_json::from_str::<InfectionReq>(&raw) else {
            return fail(buf, len, -1, "请求解析失败");
        };
        if r.apply {
            if let Err(e) = crate::security::require_admin("感染型病毒修复") {
                return fail(buf, len, -5, &e);
            }
        }
        let mut files = Vec::new();
        for p in &r.paths {
            collect_pe_paths(Path::new(p), &mut files, 0);
        }
        let mut items = Vec::new();
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let backup_dir = cfg_dir().join("infection_backup").join(ts.to_string());
        let mut findings = 0u32;
        let mut repaired = 0u32;
        for f in &files {
            let Ok(data) = fs::read(f) else { continue };
            let Some(end) = pe_image_end(&data) else { continue };
            if end == 0 || data.len() <= end + 64 {
                continue;
            }
            let overlay = &data[end..];
            let embedded = overlay_has_embedded_pe(overlay);
            // 只在覆盖层确实嵌入 PE 时判为可疑，避免把普通资源/安装包覆盖层误判。
            if !embedded {
                continue;
            }
            findings += 1;
            let mut rec = json!({
                "path": f.to_string_lossy(),
                "size": data.len(),
                "pe_end": end,
                "overlay_size": data.len() - end,
                "embedded_pe": true,
                "repaired": false
            });
            if r.apply {
                let _ = fs::create_dir_all(&backup_dir);
                let name = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "file".into());
                let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' }).collect();
                let bak = backup_dir.join(format!("{}_{}.bak", safe, findings));
                if fs::write(&bak, &data).is_ok() {
                    match fs::OpenOptions::new().write(true).open(&f) {
                        Ok(fh) => match fh.set_len(end as u64) {
                            Ok(_) => { repaired += 1; rec["repaired"] = json!(true); rec["backup"] = json!(bak.to_string_lossy()); }
                            Err(e) => { rec["error"] = json!(format!("截断失败: {e}")); }
                        },
                        Err(e) => { rec["error"] = json!(format!("打开写入失败: {e}")); }
                    }
                } else {
                    rec["error"] = json!("备份失败，未修改原文件");
                }
            }
            items.push(rec);
        }
        ok(
            buf,
            len,
            if r.apply {
                if repaired > 0 { "疑似感染覆盖层已修复（原文件已备份）" } else { "未修复任何文件" }
            } else if findings > 0 {
                "发现疑似被追加病毒体的 PE 文件"
            } else {
                "未发现 PE 附加覆盖层感染"
            },
            json!({
                "applied": r.apply,
                "scanned": files.len(),
                "findings": findings,
                "repaired": repaired,
                "backup_dir": backup_dir.to_string_lossy(),
                "items": items,
                "note": "仅修复 PE 覆盖层中嵌入可执行体的候选文件，原文件完整备份；写入型感染需重新安装或从干净来源恢复"
            }),
        )
    })
}

// ================= 反注入扫描 =================

/// 反注入底层扫描：返回 { scanned_processes, suspicious_modules, appcert_dlls, user_appinit }。
pub fn injection_scan_value() -> Result<serde_json::Value, String> {
    if !cfg!(windows) {
        return Err("仅支持 Windows".into());
    }
    let script = r#"
$ErrorActionPreference='SilentlyContinue'
$procs=0; $hits=@()
foreach($p in @(Get-Process)){
  $procs++
  try {
    foreach($m in @($p.Modules)){
      $f=[string]$m.FileName; $low=$f.ToLowerInvariant()
      if($low -match '\\temp\\' -or $low -match '\\downloads\\' -or $low -match '\\users\\public\\' -or $low -match '\\appdata\\local\\temp\\'){
        $hits += [pscustomobject]@{pid=[int]$p.Id; process=[string]$p.ProcessName; module=[string]$f}
      }
    }
  } catch {}
}
$appcert=@()
foreach($rk in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppCertDlls','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows\AppCertDlls')){
  try {
    $k=Get-Item -LiteralPath $rk -ErrorAction Stop
    foreach($n in @($k.GetValueNames())){ if($n){ $appcert += ($n + '=' + [string]$k.GetValue($n)) } }
  } catch {}
}
$uapp=''
try { $uapp=[string](Get-ItemProperty 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows' -Name AppInit_DLLs -ErrorAction Stop).AppInit_DLLs } catch {}
@{
  scanned_processes=$procs
  suspicious_modules=@($hits | Select-Object -Unique -First 40)
  appcert_dlls=@($appcert | Select-Object -Unique -First 20)
  user_appinit=$uapp
} | ConvertTo-Json -Depth 4 -Compress
"#;
    crate::proc::ps_json(script)
}

/// 用户态反注入体检：扫描进程已加载模块是否来自临时/下载目录，并检查 AppCertDlls、
/// 用户级 AppInit_DLLs 等注入持久化点。只读，不卸载模块，不修改注册表。
#[no_mangle]
pub extern "C" fn injection_scan(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        match injection_scan_value() {
            Ok(v) => {
                let sus = v.get("suspicious_modules").and_then(|x| x.as_array()).cloned().unwrap_or_default();
                let appcert = v.get("appcert_dlls").and_then(|x| x.as_array()).cloned().unwrap_or_default();
                let uapp = v.get("user_appinit").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                let risk = !sus.is_empty() || !appcert.is_empty() || !uapp.is_empty();
                let msg = if risk {
                    format!("反注入扫描：发现 {} 个可疑注入线索，请查看明细", sus.len() + appcert.len() + usize::from(!uapp.is_empty()))
                } else {
                    "反注入扫描：未发现临时目录模块或 AppCertDlls/用户级 AppInit 注入".into()
                };
                ok(
                    buf,
                    len,
                    &msg,
                    json!({
                        "platform": "windows",
                        "scanned_processes": v.get("scanned_processes").and_then(|x| x.as_u64()).unwrap_or(0),
                        "suspicious_modules": sus,
                        "appcert_dlls": appcert,
                        "user_appinit": uapp,
                        "risk": risk,
                        "note": "只读扫描：命中项可能来自便携软件或安装残留，请核对路径来源后处理"
                    }),
                )
            }
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 结束携带可疑注入模块的进程（需用户确认；跳过 PID<=4 与自身进程）。
/// req: {"pids":[1234,5678]}
#[no_mangle]
pub extern "C" fn injection_kill(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        if !cfg!(windows) {
            return fail(buf, len, -3, "仅支持 Windows");
        }
        let raw = cstr(req).unwrap_or_default();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
        let mut pids: Vec<u32> = Vec::new();
        if let Some(a) = v.get("pids").and_then(|x| x.as_array()) {
            for x in a {
                if let Some(n) = x.as_u64() {
                    if n > 4 && n <= u32::MAX as u64 {
                        let pid = n as u32;
                        if pid != std::process::id() && !pids.contains(&pid) { pids.push(pid); }
                    }
                }
            }
        }
        pids.truncate(16);
        if pids.is_empty() { return fail(buf, len, -1, "没有可结束的进程（已跳过系统进程与自身）"); }
        let mut items = Vec::new();
        let mut killed = 0u32;
        let mut failed = 0u32;
        for pid in pids {
            let out = crate::proc::cmd("taskkill").args(["/F", "/PID", &pid.to_string()]).output();
            let ok = out.as_ref().map(|o| o.status.success()).unwrap_or(false);
            let detail = out.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string() + " " + String::from_utf8_lossy(&o.stderr).trim()).unwrap_or_default();
            if ok { killed += 1; } else { failed += 1; }
            items.push(json!({"pid": pid, "ok": ok, "detail": detail.trim()}));
        }
        ok(buf, len, &format!("已结束 {killed} 个可疑进程，失败 {failed} 个"), json!({
            "killed": killed, "failed": failed, "items": items,
            "note": "仅强制结束了含临时/下载目录模块的进程；如为正常便携软件请重新打开，反复注入请全盘查杀"
        }))
    })
}

// ================= 文档防勒索备份 =================

fn collect_doc_files(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 6 || out.len() >= 800 { return; }
    let Ok(rd) = fs::read_dir(dir) else { return; };
    for e in rd.flatten() {
        if out.len() >= 800 { break; }
        let p = e.path();
        let meta = match e.metadata() { Ok(m) => m, Err(_) => continue };
        if meta.file_type().is_symlink() { continue; }
        if meta.is_dir() {
            let nm = e.file_name().to_string_lossy().to_ascii_lowercase();
            if nm == "node_modules" || nm == ".git" || nm == "$recycle.bin" { continue; }
            collect_doc_files(&p, exts, out, depth + 1);
        } else if meta.is_file() {
            let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("").to_ascii_lowercase();
            if exts.contains(&ext.as_str()) && meta.len() <= 20 * 1024 * 1024 {
                out.push(p);
            }
        }
    }
}

fn doc_home_dir() -> Option<PathBuf> {
    let raw = if cfg!(windows) {
        std::env::var("USERPROFILE").ok()
    } else {
        std::env::var("HOME").ok()
    }?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

/// 解析 XDG `user-dirs.dirs` 中指定 key 的目录，支持 `$HOME/...` 与绝对路径。
pub(crate) fn parse_xdg_user_dir(text: &str, key: &str, home: &Path) -> Option<PathBuf> {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        if k.trim() != key {
            continue;
        }
        let val = v.trim().trim_matches('"').trim_matches('\'');
        if val.is_empty() {
            continue;
        }
        let p = if let Some(rest) = val.strip_prefix("$HOME/") {
            home.join(rest)
        } else if val == "$HOME" {
            home.to_path_buf()
        } else if Path::new(val).is_absolute() {
            PathBuf::from(val)
        } else {
            home.join(val)
        };
        // 只接受目录本身，不允许把 root / home 当作文档根目录扫全盘
        if p == home || p.parent().is_none() {
            continue;
        }
        return Some(p);
    }
    None
}

/// 按平台给出文档保护根目录：Windows 保留 OneDrive 目录，Linux 尊重 XDG 用户目录，
/// macOS 使用标准 Documents/Desktop/Pictures。纯函数便于单测。
pub(crate) fn doc_roots_for(platform: &str, home: &Path, xdg_text: &str) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if p != home && p.parent().is_some() && !roots.contains(&p) {
            roots.push(p);
        }
    };
    match platform {
        "windows" => {
            for name in ["Documents", "Desktop", "Pictures"] {
                push(home.join(name));
            }
            for name in ["Documents", "Desktop", "Pictures"] {
                push(home.join("OneDrive").join(name));
            }
        }
        "linux" => {
            for (key, fallback) in [
                ("XDG_DOCUMENTS_DIR", "Documents"),
                ("XDG_DESKTOP_DIR", "Desktop"),
                ("XDG_PICTURES_DIR", "Pictures"),
            ] {
                push(parse_xdg_user_dir(xdg_text, key, home).unwrap_or_else(|| home.join(fallback)));
            }
        }
        _ => {
            for name in ["Documents", "Desktop", "Pictures"] {
                push(home.join(name));
            }
        }
    }
    roots
}

fn doc_roots() -> Vec<PathBuf> {
    let home = doc_home_dir().unwrap_or_default();
    if home.as_os_str().is_empty() {
        return Vec::new();
    }
    let platform = if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "other"
    };
    let xdg_path = home.join(".config").join("user-dirs.dirs");
    let xdg_text = if platform == "linux" {
        fs::read_to_string(xdg_path).unwrap_or_default()
    } else {
        String::new()
    };
    doc_roots_for(platform, &home, &xdg_text)
}

/// 文档防勒索备份：把桌面/文档/图片中的常见办公文档与照片复制到配置目录
/// ransom_backup/<时间戳>/，用于勒索软件加密前的干净快照。只复制，不删除原文件。
/// Windows / Linux / macOS 使用各自用户目录（Linux 读取 XDG user-dirs.dirs）。
#[no_mangle]
pub extern "C" fn doc_backup(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let roots = doc_roots();
        if roots.is_empty() {
            return fail(buf, len, -3, "无法获取用户目录");
        }
        let exts = ["doc","docx","xls","xlsx","ppt","pptx","pdf","wps","et","dps","rtf","txt","csv","jpg","jpeg","png","heic","ofd"];
        let mut files = Vec::new();
        for r in &roots {
            if r.is_dir() { collect_doc_files(r, &exts, &mut files, 0); }
        }
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let dir = cfg_dir().join("ransom_backup").join(ts.to_string());
        if let Err(e) = fs::create_dir_all(&dir) {
            return fail(buf, len, -3, &format!("创建备份目录失败：{e}"));
        }
        let mut copied = 0usize;
        let mut skipped = 0usize;
        let mut bytes = 0u64;
        let mut items = Vec::new();
        let mut manifest = Vec::new();
        for p in files {
            let meta = match fs::metadata(&p) { Ok(m) => m, Err(_) => { skipped += 1; continue; } };
            if bytes + meta.len() > 512 * 1024 * 1024 { skipped += 1; continue; }
            let name = p.file_name().and_then(|x| x.to_str()).unwrap_or("file");
            let key = {
                use std::hash::{Hash, Hasher};
                let mut hsh = std::collections::hash_map::DefaultHasher::new();
                p.to_string_lossy().hash(&mut hsh);
                format!("{:016x}", hsh.finish())
            };
            let dst = dir.join(format!("{key}_{name}"));
            match fs::copy(&p, &dst) {
                Ok(n) => {
                    copied += 1;
                    bytes += n;
                    let rec = json!({"name": name, "source": p.to_string_lossy(), "backup": dst.to_string_lossy(), "bytes": n});
                    manifest.push(rec.clone());
                    if items.len() < 60 { items.push(rec); }
                }
                Err(_) => skipped += 1,
            }
        }
        let _ = fs::write(dir.join("manifest.json"), serde_json::to_string(&json!({"created": ts, "items": manifest})).unwrap_or_default());
        ok(
            buf,
            len,
            &format!("文档防勒索备份完成：{copied} 个文件，{} MB", bytes / 1024 / 1024),
            json!({
                "backup_dir": dir.to_string_lossy(),
                "files": copied,
                "bytes": bytes,
                "skipped": skipped,
                "items": items,
                "note": "已备份桌面/文档/图片中的常见文档，单个≤20MB、总量≤512MB；可在工具箱「文档快照恢复」中从最新备份还原"
            }),
        )
    })
}

/// 从最新一次文档防勒索备份恢复文件到原路径（覆盖同名文件前先记录失败项）。
#[no_mangle]
pub extern "C" fn doc_restore(_req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let root = cfg_dir().join("ransom_backup");
        let Ok(rd) = fs::read_dir(&root) else {
            return fail(buf, len, -3, "还没有文档备份");
        };
        let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_dir() && p.join("manifest.json").is_file()).collect();
        dirs.sort_by_key(|p| p.file_name().and_then(|s| s.to_str()).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0));
        let Some(dir) = dirs.pop() else {
            return fail(buf, len, -3, "没有找到带 manifest.json 的文档备份");
        };
        let Ok(txt) = fs::read_to_string(dir.join("manifest.json")) else {
            return fail(buf, len, -3, "读取备份清单失败");
        };
        let v: serde_json::Value = serde_json::from_str(&txt).unwrap_or(json!({}));
        let items = v.get("items").and_then(|x| x.as_array()).cloned().unwrap_or_default();
        let mut restored = 0u32;
        let mut failed = 0u32;
        let mut out_items = Vec::new();
        for it in items {
            let src = it.get("source").and_then(|x| x.as_str()).unwrap_or("");
            let bak = it.get("backup").and_then(|x| x.as_str()).unwrap_or("");
            if src.is_empty() || bak.is_empty() { failed += 1; continue; }
            let sp = PathBuf::from(src);
            if let Some(par) = sp.parent() { let _ = fs::create_dir_all(par); }
            match fs::copy(bak, &sp) {
                Ok(n) => {
                    restored += 1;
                    if out_items.len() < 40 { out_items.push(json!({"path": src, "bytes": n, "ok": true})); }
                }
                Err(e) => {
                    failed += 1;
                    if out_items.len() < 40 { out_items.push(json!({"path": src, "ok": false, "error": e.to_string()})); }
                }
            }
        }
        ok(
            buf,
            len,
            &format!("文档快照恢复完成：成功 {restored} 个，失败 {failed} 个"),
            json!({
                "backup_dir": dir.to_string_lossy(),
                "restored": restored,
                "failed": failed,
                "items": out_items,
                "note": "已按最新备份清单覆盖还原；如原文件已改名/移动会按原路径重建"
            }),
        )
    })
}

// ================= U 盘防护 =================

/// 把 `/proc/mounts` 里的八进制转义还原成真实路径（空格/制表符/换行/反斜杠）。
pub(crate) fn decode_mount_path(raw: &str) -> String {
    let b = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() {
            let ok_oct = b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c));
            if ok_oct {
                let val = ((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0')) as u8;
                out.push(val as char);
                i += 4;
                continue;
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

/// Linux `/proc/mounts` 中筛选可移动盘挂载点：只接受 /dev 设备且位于常见外接挂载目录。
pub(crate) fn parse_proc_mounts_removable(text: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(source) = it.next() else { continue };
        let Some(mount_raw) = it.next() else { continue };
        if !source.starts_with("/dev/") {
            continue;
        }
        let mount = decode_mount_path(mount_raw);
        let mp = PathBuf::from(&mount);
        let media = mp.starts_with("/media")
            || mp.starts_with("/run/media")
            || (mp.starts_with("/mnt") && mp != Path::new("/mnt"))
            // 鸿蒙 PC 与部分 Linux 桌面把外置存储挂载在 /storage 下
            || (mp.starts_with("/storage") && mp != Path::new("/storage"));
        if media && mp != Path::new("/") && !out.contains(&mp) {
            out.push(mp);
        }
    }
    out
}

#[cfg(not(windows))]
fn removable_roots() -> Vec<PathBuf> {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(txt) = fs::read_to_string("/proc/mounts") {
            out = parse_proc_mounts_removable(&txt);
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let root_dev = fs::metadata("/").map(|m| m.dev()).unwrap_or(0);
        if let Ok(rd) = fs::read_dir("/Volumes") {
            for e in rd.flatten() {
                let p = e.path();
                let Ok(ft) = e.file_type() else { continue };
                if ft.is_symlink() || !ft.is_dir() {
                    continue;
                }
                if let Ok(meta) = fs::metadata(&p) {
                    if meta.dev() == root_dev {
                        continue;
                    }
                }
                out.push(p);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(not(windows))]
fn find_autorun(root: &Path) -> Option<PathBuf> {
    let exact = root.join("autorun.inf");
    if exact.is_file() {
        return Some(exact);
    }
    let rd = fs::read_dir(root).ok()?;
    for e in rd.flatten() {
        if e.file_name().to_string_lossy().eq_ignore_ascii_case("autorun.inf") {
            let p = e.path();
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn usb_backup_label(drive: &str, idx: usize) -> String {
    let trimmed = drive.trim_end_matches(':').trim_end_matches(['/', '\\']);
    let last = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let mut label: String = last
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    if label.is_empty() {
        label = format!("usb{idx}");
    }
    format!("{label}_{idx}")
}

#[cfg(windows)]
fn usb_scan_windows(clean: bool) -> Result<serde_json::Value, String> {
    let script = r#"
$ErrorActionPreference='SilentlyContinue'
$drives=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' | ForEach-Object { [string]$_.DeviceID })
$hits=@()
foreach($d in $drives){
  $root=$d + '\'
  $af=Join-Path $root 'autorun.inf'
  if(Test-Path -LiteralPath $af){
    $txt=''
    try { $txt=[string](Get-Content -LiteralPath $af -Raw -ErrorAction Stop) } catch {}
    $hits += [pscustomobject]@{ drive=$d; file=$af; content=$txt }
  }
}
@{ drives=@($drives); hits=@($hits) } | ConvertTo-Json -Depth 4 -Compress
"#;
    let v = crate::proc::ps_json(script)?;
    let drives: Vec<String> = v.get("drives").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    let hits: Vec<serde_json::Value> = v.get("hits").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    let mut cleaned = 0usize;
    let mut failed = 0usize;
    if clean && !hits.is_empty() {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let bakdir = cfg_dir().join("usb_backup").join(ts.to_string());
        let _ = fs::create_dir_all(&bakdir);
        for (idx, h) in hits.iter().enumerate() {
            let file = h.get("file").and_then(|x| x.as_str()).unwrap_or("");
            let drive = h.get("drive").and_then(|x| x.as_str()).unwrap_or("usb");
            let content = h.get("content").and_then(|x| x.as_str()).unwrap_or("");
            if file.is_empty() { failed += 1; continue; }
            let label = usb_backup_label(drive, idx);
            let _ = fs::write(bakdir.join(format!("{label}_autorun.inf.txt")), content.as_bytes());
            match fs::remove_file(file) {
                Ok(_) => cleaned += 1,
                Err(_) => failed += 1,
            }
        }
    }
    Ok(json!({
        "drives": drives,
        "hits": hits,
        "cleaned": cleaned,
        "failed": failed,
        "note": if clean { "已备份 autorun.inf 内容后再删除" } else { "只读扫描，未删除任何文件" }
    }))
}

#[cfg(not(windows))]
fn usb_scan_unix(clean: bool) -> Result<serde_json::Value, String> {
    let roots = removable_roots();
    let drives: Vec<String> = roots.iter().map(|p| p.to_string_lossy().to_string()).collect();
    let mut hits: Vec<serde_json::Value> = Vec::new();
    for root in &roots {
        let Some(af) = find_autorun(root) else { continue };
        let content = fs::read_to_string(&af).unwrap_or_default();
        hits.push(json!({
            "drive": root.to_string_lossy(),
            "file": af.to_string_lossy(),
            "content": content,
        }));
    }
    let mut cleaned = 0usize;
    let mut failed = 0usize;
    if clean && !hits.is_empty() {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let bakdir = cfg_dir().join("usb_backup").join(ts.to_string());
        let _ = fs::create_dir_all(&bakdir);
        for (idx, h) in hits.iter().enumerate() {
            let file = h.get("file").and_then(|x| x.as_str()).unwrap_or("");
            let drive = h.get("drive").and_then(|x| x.as_str()).unwrap_or("usb");
            let content = h.get("content").and_then(|x| x.as_str()).unwrap_or("");
            if file.is_empty() { failed += 1; continue; }
            let label = usb_backup_label(drive, idx);
            let _ = fs::write(bakdir.join(format!("{label}_autorun.inf.txt")), content.as_bytes());
            match fs::remove_file(file) {
                Ok(_) => cleaned += 1,
                Err(_) => failed += 1,
            }
        }
    }
    Ok(json!({
        "drives": drives,
        "hits": hits,
        "cleaned": cleaned,
        "failed": failed,
        "note": if clean { "已备份 autorun.inf 内容后再删除" } else { "只读扫描，未删除任何文件" }
    }))
}

/// 扫描/清理可移动磁盘 autorun.inf。mode="clean" 时先备份 autorun.inf 内容再删除。
/// Windows 走 DriveType=2；Linux 解析 /proc/mounts；macOS 枚举 /Volumes。
pub fn usb_scan_value(clean: bool) -> Result<serde_json::Value, String> {
    #[cfg(windows)]
    {
        usb_scan_windows(clean)
    }
    #[cfg(not(windows))]
    {
        usb_scan_unix(clean)
    }
}

#[no_mangle]
pub extern "C" fn usb_guard(mode: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let m = crate::cstr(mode).unwrap_or_else(|| "scan".into());
        let clean = m.trim().eq_ignore_ascii_case("clean");
        match usb_scan_value(clean) {
            Ok(v) => {
                let hits = v.get("hits").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0);
                let cleaned = v.get("cleaned").and_then(|x| x.as_u64()).unwrap_or(0);
                let msg = if clean { format!("U 盘检查完成：清理 {cleaned} 个 autorun.inf") } else if hits > 0 { format!("U 盘检查：发现 {hits} 个 autorun.inf") } else { "U 盘检查：未发现 autorun.inf".into() };
                ok(buf, len, &msg, v)
            }
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

// ================= U 盘快速查杀 =================

const USB_SCAN_EXTS: &[&str] = &[
    "exe", "dll", "scr", "com", "bat", "cmd", "vbs", "js", "ps1", "lnk", "hta",
    "sh", "command", "py", "jar", "applescript", "scpt",
];

#[cfg(not(windows))]
fn collect_usb_scan_files(dir: &Path, out: &mut Vec<PathBuf>, depth: usize, max_files: usize) {
    if depth > 6 || out.len() >= max_files {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if out.len() >= max_files {
            break;
        }
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        let lower = name.to_ascii_lowercase();
        if ft.is_dir() {
            if matches!(lower.as_str(), "$recycle.bin" | "system volume information" | ".spotlight-v100" | ".trashes" | ".fseventsd" | ".git" | "node_modules") {
                continue;
            }
            collect_usb_scan_files(&e.path(), out, depth + 1, max_files);
        } else if ft.is_file() {
            let ext = Path::new(&name).extension().and_then(|x| x.to_str()).unwrap_or("").to_ascii_lowercase();
            if !USB_SCAN_EXTS.contains(&ext.as_str()) {
                continue;
            }
            if let Ok(meta) = e.metadata() {
                if meta.len() <= 20 * 1024 * 1024 {
                    out.push(e.path());
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn usb_autoscan_unix(max_files: usize) -> Result<serde_json::Value, String> {
    let roots = removable_roots();
    let drives: Vec<String> = roots.iter().map(|p| p.to_string_lossy().to_string()).collect();
    let mut paths = Vec::new();
    for root in &roots {
        collect_usb_scan_files(root, &mut paths, 0, max_files);
        if paths.len() >= max_files {
            break;
        }
    }
    let mut hits = Vec::new();
    let mut scanned = 0usize;
    for p in paths {
        let f = p.to_string_lossy().to_string();
        if !p.exists() || crate::ext::is_whitelisted(&f) {
            continue;
        }
        scanned += 1;
        let (h1, t1, score) = crate::engines::heuristic_scan_scored(&f);
        let (h2, t2) = crate::engines::yara_scan(&f);
        if h1 || h2 {
            let mut th = t1;
            th.extend(t2);
            hits.push(json!({"file": f, "score": score, "threats": th}));
        }
    }
    Ok(json!({"drives": drives, "scanned": scanned, "hits": hits, "note": "只读查杀，未自动删除；如命中需人工确认后处理"}))
}

/// 扫描可移动磁盘上的可执行/脚本文件（启发式 + YARA），max_files 限制数量。
pub fn usb_autoscan_value(max_files: usize) -> Result<serde_json::Value, String> {
    #[cfg(windows)]
    {
        let script = format!(r#"
$ErrorActionPreference='SilentlyContinue'
$drives=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' | ForEach-Object {{ [string]$_.DeviceID }})
$files=@()
foreach($d in $drives){{
  $root=$d + '\'
  $files += @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue | Where-Object {{ $_.Extension -match '^\.(exe|dll|scr|com|bat|cmd|vbs|js|ps1|lnk|hta)$' -and $_.Length -le 20971520 }} | Select-Object -First {max_files} | ForEach-Object {{ [string]$_.FullName }})
}}
@{{ drives=@($drives); files=@($files | Select-Object -Unique) }} | ConvertTo-Json -Depth 3 -Compress
"#);
        let v = crate::proc::ps_json(&script)?;
        let drives: Vec<String> = v.get("drives").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
        let files: Vec<String> = v.get("files").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
        let mut hits = Vec::new();
        let mut scanned = 0usize;
        for f in files {
            if !Path::new(&f).exists() { continue; }
            if crate::ext::is_whitelisted(&f) { continue; }
            scanned += 1;
            let (h1, t1, score) = crate::engines::heuristic_scan_scored(&f);
            let (h2, t2) = crate::engines::yara_scan(&f);
            if h1 || h2 {
                let mut th = t1; th.extend(t2);
                hits.push(json!({"file": f, "score": score, "threats": th}));
            }
        }
        Ok(json!({"drives": drives, "scanned": scanned, "hits": hits, "note": "只读查杀，未自动删除；如命中需人工确认后处理"}))
    }
    #[cfg(not(windows))]
    {
        usb_autoscan_unix(max_files)
    }
}

#[no_mangle]
pub extern "C" fn usb_autoscan(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        match usb_autoscan_value(60) {
            Ok(v) => {
                let n = v.get("hits").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0);
                let msg = if n == 0 { format!("扫描 {} 个文件，未发现威胁", v.get("scanned").and_then(|x| x.as_u64()).unwrap_or(0)) }
                    else { format!("发现 {} 个可疑文件", n) };
                ok(buf, len, &msg, v)
            }
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

// ================= 网络访问拦截（Windows 防火墙 / WFP 规则） =================

fn fnv64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// 用 Windows 防火墙（基于 WFP）为指定程序路径或 IP 添加/解除出站拦截规则。
/// req JSON: {"action":"block|unblock|list","target":"C:\\x.exe 或 1.2.3.4"}
#[no_mangle]
pub extern "C" fn net_block(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        if !cfg!(windows) {
            return fail(buf, len, -3, "仅支持 Windows");
        }
        let raw = crate::cstr(req).unwrap_or_default();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap_or(json!({}));
        let action = v.get("action").and_then(|x| x.as_str()).unwrap_or("block").trim().to_ascii_lowercase();
        let target = v.get("target").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        if action != "list" && target.is_empty() {
            return fail(buf, len, -1, "请输入程序路径或 IP 地址");
        }
        let kind = if target.parse::<std::net::IpAddr>().is_ok() && !target.contains('\\') && !target.contains('/') {
            "ip"
        } else {
            "program"
        };
        let name = format!("QWGuard-Block-{:016x}", fnv64(&target.to_ascii_lowercase()));
        let script = r#"
$ErrorActionPreference='Stop'
$act=$env:QW_NB_ACTION; $target=$env:QW_NB_TARGET; $name=$env:QW_NB_NAME; $kind=$env:QW_NB_KIND
$res=@{ ok=$true; action=$act; name=$name; target=$target; kind=$kind }
try {
  if($act -eq 'list'){
    $rules=@(Get-NetFirewallRule -DisplayName 'QWGuard-Block-*' -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ name=[string]$_.DisplayName; enabled=[string]$_.Enabled; direction=[string]$_.Direction; action=[string]$_.Action } })
    $res.rules=$rules
  } elseif($act -eq 'unblock'){
    $fs=@(Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue)
    if($fs.Count -gt 0){ $fs | Remove-NetFirewallRule -ErrorAction Stop }
    $res.removed=$fs.Count
  } else {
    $old=@(Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue)
    if($old.Count -gt 0){ $old | Remove-NetFirewallRule -ErrorAction SilentlyContinue }
    if($kind -eq 'ip'){
      New-NetFirewallRule -DisplayName $name -Direction Outbound -RemoteAddress $target -Action Block -Profile Any -Enabled True | Out-Null
    } else {
      New-NetFirewallRule -DisplayName $name -Direction Outbound -Program $target -Action Block -Profile Any -Enabled True | Out-Null
    }
    $res.blocked=$true
  }
} catch { $res.ok=$false; $res.error=$_.Exception.Message }
$res | ConvertTo-Json -Compress -Depth 4
"#;
        let out = crate::proc::ps(script)
            .env("QW_NB_ACTION", &action)
            .env("QW_NB_TARGET", &target)
            .env("QW_NB_NAME", &name)
            .env("QW_NB_KIND", kind)
            .output();
        match out {
            Ok(o) => {
                let stdout = String::from_utf8_lossy(&o.stdout).trim().to_string();
                match serde_json::from_str::<serde_json::Value>(&stdout) {
                    Ok(j) if j.get("ok").and_then(|x| x.as_bool()).unwrap_or(false) => {
                        let msg = if action == "block" { format!("已添加出站拦截规则：{target}") }
                            else if action == "unblock" { format!("已解除拦截规则：{target}（移除 {} 条）", j.get("removed").and_then(|x| x.as_u64()).unwrap_or(0)) }
                            else { "已读取 QWGuard 拦截规则".into() };
                        ok(buf, len, &msg, j)
                    }
                    Ok(j) => fail(buf, len, -3, &format!("防火墙规则操作失败：{}", j.get("error").and_then(|x| x.as_str()).unwrap_or("未知错误（需要管理员权限）"))),
                    Err(_) => fail(buf, len, -3, &format!("解析结果失败：{}", stdout.chars().take(200).collect::<String>())),
                }
            }
            Err(e) => fail(buf, len, -3, &format!("调用 PowerShell 失败：{e}")),
        }
    })
}

// ================= 环境自检 =================

/// 启动时调用：确认自己在安装目录里、依赖齐全
/// 只被单独提取出去（没装本程序）时，这里会列出一堆缺失，前端据此报错
#[no_mangle]
pub extern "C" fn env_check(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let exe = std::env::current_exe().ok();
        let root = exe
            .as_ref()
            .and_then(|p| p.parent())
            .map(|p| p.to_path_buf());

        let mut issues: Vec<String> = Vec::new();
        let mut installed = false;

        if let Some(dir) = &root {
            for need in ["flutter_windows.dll", "data", "toolkit_native.dll"] {
                if !dir.join(need).exists() {
                    issues.push(format!("缺少 {need}"));
                }
            }
            // 装没装过，不能拿注册表说了算：
            //   · Inno 写的是 Uninstall\{GUID}_is1，跟这里的 QWGuard 永远对不上
            //   · 免安装版压根没有卸载项
            //   · 换台机器拷贝过去的、系统还原后注册表丢了的，文件其实都是齐的
            // 只要三个文件在，就说明是一份完整的程序，能跑。装没装过只影响
            // 「有没有卸载入口」，不影响能不能启动。
            installed = dir.join("toolkit_native.dll").exists() && dir.join("data").exists();
        } else {
            issues.push("拿不到自身路径".into());
        }

        ok(
            buf,
            len,
            if issues.is_empty() {
                "环境正常"
            } else {
                "环境异常"
            },
            json!({
                "ok": issues.is_empty(),
                "installed": installed,
                "root": root.map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
                "issues": issues
            }),
        )
    })
}

/// 当前是否已装（轻量版，只查注册表）
#[no_mangle]
pub extern "C" fn is_installed(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        if !cfg!(windows) {
            return ok(buf, len, "非 Windows", json!({"installed": false}));
        }
        let installed = crate::proc::cmd("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\QWGuard",
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        ok(buf, len, "安装状态", json!({"installed": installed}))
    })
}

/// 系统版本：判断是否达到 Windows 10 1809（内部版本 17763）
///
/// 达不到不给装、也不假装能跑，界面直接给一句人话，别让用户以为软件坏了。
#[no_mangle]
pub extern "C" fn os_version(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let mut build: u32 = 0;
        let mut product = String::new();

        if cfg!(windows) {
            for (key, slot) in [("CurrentBuildNumber", 0u8), ("ProductName", 1u8)] {
                let Ok(o) = crate::proc::cmd("reg")
                    .args([
                        "query",
                        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                        "/v",
                        key,
                    ])
                    .output()
                else {
                    continue;
                };
                let text = String::from_utf8_lossy(&o.stdout).to_string();
                let Some(pos) = text.find("REG_SZ") else {
                    continue;
                };
                let rest = text[pos + 6..].trim();
                if slot == 0 {
                    build = rest
                        .split_whitespace()
                        .next()
                        .unwrap_or("0")
                        .parse()
                        .unwrap_or(0);
                } else {
                    product = rest.lines().next().unwrap_or("").trim().to_string();
                }
            }
        }

        const MIN_BUILD: u32 = 17763;
        let supported = !cfg!(windows) || build >= MIN_BUILD;
        let label = if build >= 22000 {
            "Windows 11"
        } else if build >= MIN_BUILD {
            "Windows 10"
        } else if build > 0 {
            "低于 Windows 10 1809"
        } else {
            "未知系统"
        };

        ok(
            buf,
            len,
            "系统版本",
            json!({
                "build": build,
                "product": product,
                "label": label,
                "supported": supported,
                "min_build": MIN_BUILD,
                "tip": if supported {
                    "".to_string()
                } else {
                    "本程序需要 Windows 10 1809（内部版本 17763）及以上。当前系统版本过低，装上也跑不起来，建议先在设置里更新系统。".to_string()
                }
            }),
        )
    })
}

#[cfg(test)]
mod tests_vuln_summary {
    use super::summarize_defense_vuln;
    use serde_json::json;

    #[test]
    fn defense_audit_maps_to_vuln_scan_shape() {
        let audit = json!({
            "score": 55,
            "unknown": 1,
            "platform": "linux",
            "note": "只读体检",
            "checks": [
                {"id":"aslr","name":"ASLR","status":"pass","severity":"medium","detail":"2","recommendation":"保持"},
                {"id":"ptrace_scope","name":"ptrace","status":"warn","severity":"medium","detail":"0","recommendation":"设为 1"},
                {"id":"firewall","name":"防火墙","status":"fail","severity":"high","detail":"未开启","recommendation":"开启"}
            ]
        });
        let (msg, data) = summarize_defense_vuln(&audit);
        assert_eq!(msg, "发现高危漏洞/风险项");
        assert_eq!(data["score"], 55);
        assert_eq!(data["pass"], 1);
        assert_eq!(data["warn"], 1);
        assert_eq!(data["fail"], 1);
        assert_eq!(data["platform"], "linux");
        assert_eq!(data["items"][2]["recommendation"], "开启");
    }

    #[test]
    fn clean_defense_audit_reports_no_obvious_risk() {
        let audit = json!({"score": 100, "checks": [{"id":"a","name":"A","status":"pass"}]});
        let (msg, data) = summarize_defense_vuln(&audit);
        assert_eq!(msg, "未发现明显漏洞");
        assert_eq!(data["items"][0]["severity"], "low");
    }
}

#[cfg(test)]
mod tests_usb_mounts {
    use super::{decode_mount_path, parse_proc_mounts_removable, usb_backup_label};
    use std::path::PathBuf;

    #[test]
    fn mount_path_decodes_octal_spaces() {
        assert_eq!(decode_mount_path("/media/alice/My\\040USB"), "/media/alice/My USB");
        assert_eq!(decode_mount_path("/run/media/a/b"), "/run/media/a/b");
    }

    #[test]
    fn proc_mounts_keeps_only_dev_removable_dirs() {
        let txt = r#"
/dev/sda1 / ext4 rw 0 0
/dev/sdb1 /media/alice/USB\040DISK vfat rw 0 0
/dev/sdc1 /run/media/alice/CARD exfat rw 0 0
//server/share /mnt/share cifs rw 0 0
tmpfs /run tmpfs rw 0 0
/dev/loop0 /mnt/loop ext4 ro 0 0
/dev/sdd1 /storage/USB1 exfat rw 0 0
/dev/sde1 /storage ext4 rw 0 0
"#;
        let got = parse_proc_mounts_removable(txt);
        assert_eq!(
            got,
            vec![
                PathBuf::from("/media/alice/USB DISK"),
                PathBuf::from("/run/media/alice/CARD"),
                PathBuf::from("/mnt/loop"),
                PathBuf::from("/storage/USB1"),
            ]
        );
    }

    #[test]
    fn usb_backup_label_is_path_safe() {
        assert_eq!(usb_backup_label("D:", 0), "D_0");
        assert_eq!(usb_backup_label("/Volumes/My USB/", 1), "My_USB_1");
        assert_eq!(usb_backup_label("/", 2), "usb2_2");
    }
}

#[cfg(test)]
mod tests_doc_roots {
    use super::{doc_roots_for, parse_xdg_user_dir};
    use std::path::{Path, PathBuf};

    #[test]
    fn xdg_dirs_parse_quotes_and_home() {
        let home = Path::new("/home/alice");
        let txt = r#"
# comment
XDG_DESKTOP_DIR="$HOME/桌面"
XDG_DOCUMENTS_DIR='/data/docs'
XDG_PICTURES_DIR="$HOME"
"#;
        assert_eq!(parse_xdg_user_dir(txt, "XDG_DESKTOP_DIR", home), Some(PathBuf::from("/home/alice/桌面")));
        assert_eq!(parse_xdg_user_dir(txt, "XDG_DOCUMENTS_DIR", home), Some(PathBuf::from("/data/docs")));
        // home 本身不能作为备份根目录，避免把整个家目录扫进去
        assert_eq!(parse_xdg_user_dir(txt, "XDG_PICTURES_DIR", home), None);
    }

    #[test]
    fn roots_respect_platform_and_dedupe() {
        let home = Path::new("/home/alice");
        let xdg = "XDG_DOCUMENTS_DIR=\"$HOME/Documents\"\nXDG_DESKTOP_DIR=\"$HOME/Desktop\"\n";
        let linux = doc_roots_for("linux", home, xdg);
        assert_eq!(
            linux,
            vec![
                home.join("Documents"),
                home.join("Desktop"),
                home.join("Pictures"),
            ]
        );
        let mac = doc_roots_for("macos", home, "");
        assert!(mac.contains(&home.join("Documents")));
        assert!(mac.contains(&home.join("Desktop")));
        let win = doc_roots_for("windows", Path::new("C:/Users/alice"), "");
        assert!(win.contains(&PathBuf::from("C:/Users/alice/OneDrive").join("Documents")));
        assert_eq!(win.len(), 6);
    }
}

#[cfg(test)]
mod tests_pe_repair {
    use super::{overlay_has_embedded_pe, pe_image_end};

    fn tiny_pe() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
        b[0x94..0x96].copy_from_slice(&224u16.to_le_bytes()); // SizeOfOptionalHeader
        b[0x98 + 60..0x98 + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        let sec = 0x80 + 24 + 224;
        b[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        b
    }

    #[test]
    fn pe_end_and_embedded_overlay() {
        let pe = tiny_pe();
        assert_eq!(pe_image_end(&pe), Some(0x400));
        let mut infected = pe.clone();
        infected.extend_from_slice(b"JUNK");
        infected.extend_from_slice(&tiny_pe());
        let end = pe_image_end(&infected).unwrap();
        assert_eq!(end, 0x400);
        assert!(overlay_has_embedded_pe(&infected[end..]));
        let clean_overlay = b"JUNKJUNKJUNKJUNK".repeat(16);
        assert!(!overlay_has_embedded_pe(&clean_overlay));
    }
}
