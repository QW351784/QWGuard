//! 工具箱里的几把小工具：小箭头开关、文件后缀开关、文件粉碎、环境自检
//!
//! 几个约定：
//! - 小箭头和后缀都是改注册表，天然可逆，再点一次就还原
//! - 粉碎机走「先解除占用 → 三遍覆写 → 删文件」，覆写顺序 0x00 / 0xFF / 伪随机
//! - 粉碎机不碰自己的文件：安装目录、配置目录、隔离库一律拒绝

use serde_json::json;
use std::ffi::c_char;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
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
            fail(buf, len, -3, "漏洞扫描当前仅支持 Windows")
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
