//! 安装 / 卸载底层：复制文件、建快捷方式、写注册表、清残留
//!
//! 设计：安装器和主程序是同一个二进制（同一套 Flutter 引擎），
//! 靠参数区分 `--setup` / `--uninstall`，不额外多打一份引擎，省体积。

use serde_json::json;
use std::ffi::c_char;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::ext::cfg_dir;
use crate::{cstr, fail, ok};
use rayon::prelude::*;

const APP_NAME: &str = "QW 安全电脑管家";
// 必须跟 CI 改名后的实际文件名一致：flutter 项目名是 system_toolbox，
// 但构建脚本会把它改名成 QWGuard.exe，这里再写旧名字就会导致
// 快捷方式 / 卸载项 / taskkill 全部指向不存在的文件，安装看起来“装了个空壳”。
const EXE_NAME: &str = "QWGuard.exe";

/// 结束同名进程，但跳过当前进程。
///
/// 安装器本身就是 `QWGuard.exe --setup`，直接 `taskkill /IM QWGuard.exe`
/// 会把自己一起杀掉：窗口瞬间消失、文件只换了一半，用户看到的就是「装不上」。
fn kill_image_except_current(image: &str) {
    if !cfg!(windows) {
        return;
    }
    let self_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .unwrap_or_default();
    let pid = std::process::id().to_string();
    if image.eq_ignore_ascii_case(&self_name) {
        let _ = crate::proc::cmd("taskkill")
            .args(["/F", "/FI", &format!("PID ne {pid}"), "/IM", image])
            .output();
    } else {
        let _ = crate::proc::cmd("taskkill")
            .args(["/F", "/IM", image])
            .output();
    }
}
// 卸载走独立的卸载器 exe（同一份二进制按文件名分流进卸载向导）
const UNINST_EXE: &str = "QWGuard-Uninstall.exe";

fn collect_copy_files(
    src: &Path,
    dst: &Path,
    out: &mut Vec<(PathBuf, PathBuf, u64)>,
) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("创建目录失败 {}: {e}", dst.display()))?;
    let rd = fs::read_dir(src).map_err(|e| format!("读取失败 {}: {e}", src.display()))?;
    for e in rd.flatten() {
        let p = e.path();
        let Some(name) = p.file_name().map(|n| n.to_owned()) else {
            continue;
        };
        if p == dst {
            continue;
        }
        // qw_setup 在解压目录里探测渲染后端，会生成这份运行时文件。
        // 它不属于 payload，也不该被复制进安装目录；安装器成功后自己写。
        if name.to_string_lossy() == "render-backend.txt" {
            continue;
        }
        let target = dst.join(&name);
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_copy_files(&p, &target, out)?;
        } else if meta.is_file() {
            out.push((p, target, meta.len()));
        }
    }
    Ok(())
}

/// 先把目录树收集成文件清单，再并行复制大文件；目录本身串行建，数量很少。
fn copy_tree(
    src: &Path,
    dst: &Path,
    copied: &mut u64,
    bytes: &mut u64,
    total: u64,
) -> Result<(), String> {
    let mut files = Vec::new();
    collect_copy_files(src, dst, &mut files)?;
    let done = AtomicU64::new(0);
    let written = AtomicU64::new(0);
    files.par_iter().try_for_each(|(p, target, size)| {
        fs::copy(p, target).map_err(|e| format!("复制失败 {}: {e}", p.display()))?;
        written.fetch_add(*size, Ordering::Relaxed);
        let n = done.fetch_add(1, Ordering::Relaxed) + 1;
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        // 校验 0~45%，写入 45~95%。进度只向前走，绝不在阶段切换时归零，
        // 否则界面上看起来就是同一条进度条跑了两遍。
        let frac = if total == 0 { 1.0 } else { n as f64 / total as f64 };
        set_progress(0.45 + 0.50 * frac, "正在写入文件", &name, n, total);
        Ok::<(), String>(())
    })?;
    *copied += done.load(Ordering::Relaxed);
    *bytes += written.load(Ordering::Relaxed);
    Ok(())
}

fn remove_tree(path: &Path, removed: &mut u64) {
    let Ok(rd) = fs::read_dir(path) else {
        let _ = fs::remove_file(path);
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if crate::util::is_reparse(&meta) {
            // junction 只删链接本身，绝不进去删目标
            let _ = fs::remove_dir(&p);
        } else if meta.is_dir() {
            remove_tree(&p, removed);
        } else {
            // 删不掉的常见原因：只读/隐藏属性、被杀软或索引服务瞬时占用。
            // 先直接删，失败就清属性再删一次，别一声不响地漏掉。
            if fs::remove_file(&p).is_ok() {
                *removed += 1;
            } else {
                let _ = crate::proc::cmd("attrib")
                    .args(["-R", "-H", "-S", &p.to_string_lossy()])
                    .output();
                if fs::remove_file(&p).is_ok() {
                    *removed += 1;
                }
            }
        }
    }
    let _ = fs::remove_dir(path);
}

/// 桌面目录候选：`PUBLIC` 环境变量有时拿不到（外壳进程沙箱化），
/// 之前只认 PUBLIC，拿不到就静默不建 → 用户装完桌面没图标。这里多给几条兜底。
fn desktop_dirs() -> Vec<std::path::PathBuf> {
    let mut v: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("PUBLIC") {
        if !p.trim().is_empty() {
            v.push(std::path::PathBuf::from(p));
        }
    }
    if let Ok(sd) = std::env::var("SystemDrive") {
        if !sd.trim().is_empty() {
            v.push(std::path::PathBuf::from(format!("{sd}\\Users\\Public")));
        }
    }
    v.push(std::path::PathBuf::from("C:\\Users\\Public"));
    if let Ok(up) = std::env::var("USERPROFILE") {
        if !up.trim().is_empty() {
            v.push(std::path::PathBuf::from(format!("{up}\\Desktop")));
        }
    }
    // Win11 把桌面重定向到 OneDrive 后，%USERPROFILE%\Desktop 可能根本不存在，
    // 上面几条全落空 —— 装完桌面就没图标。这里问系统要真实桌面路径：
    // 先 KnownFolder，再读 User Shell Folders 注册表（并展开 %VAR%）。
    for script in [
        "[Environment]::GetFolderPath('Desktop')",
        "[Environment]::ExpandEnvironmentVariables((Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders').Desktop)",
    ] {
        if let Ok(o) = crate::proc::cmd("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
        {
            let p = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if !p.is_empty() {
                let pb = std::path::PathBuf::from(&p);
                if !v.contains(&pb) {
                    v.push(pb);
                }
            }
        }
    }
    v
}

/// PowerShell 建快捷方式（不依赖额外 crate）
/// Windows PowerShell 没有内置超时；Server Core 上 WScript/签名查询可能
/// 永久卡住，安装线程就会一直不返回。统一加 15 秒硬超时。
fn powershell_timeout(script: &str, secs: u64) -> Result<Output, String> {
    let mut child = crate::proc::cmd("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("PowerShell 无法启动：{e}"))?;
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child
                    .wait_with_output()
                    .map_err(|e| format!("PowerShell 输出读取失败：{e}"));
            }
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("PowerShell 超时".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(format!("PowerShell 等待失败：{e}")),
        }
    }
}

/// PowerShell 单引号字符串；路径里可能出现单引号，必须双写。
fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn make_shortcut(lnk: &Path, target: &Path, workdir: &Path, desc: &str) -> Result<(), String> {
    let lnk_s = lnk.to_string_lossy().replace('\'', "''");
    let tgt_s = target.to_string_lossy().replace('\'', "''");
    let wd_s = workdir.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$ws=New-Object -ComObject WScript.Shell;\
         $s=$ws.CreateShortcut('{lnk_s}');\
         $s.TargetPath='{tgt_s}';\
         $s.WorkingDirectory='{wd_s}';\
         $s.IconLocation='{tgt_s},0';\
         $s.Description='{desc}';\
         $s.Save()"
    );
    match powershell_timeout(&script, 15) {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// 旧版（Inno 外壳）写的卸载键：AppId + `_is1`
/// 跟新版自己写的 `Uninstall\QWGuard` 是两个完全不同的键，
/// 所以不主动清就会出现「控制面板两条同名卸载项」。
const LEGACY_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\{8E2C1A44-9F3B-4C71-8A55-2E6D7B4C1F90}_is1";

/// 同一份旧卸载键落在 HKLM 下的版本（管理员身份安装时写的是这里）
const LEGACY_KEY_HKLM: &str = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\{8E2C1A44-9F3B-4C71-8A55-2E6D7B4C1F90}_is1";

/// 删一个注册表键；`value` 有值时只删这个值，没有时整键连子键一起删
fn reg_del(key: &str, value: Option<&str>) {
    let mut c = crate::proc::cmd("reg");
    c.arg("delete").arg(key);
    if let Some(v) = value {
        c.args(["/v", v]);
    }
    c.arg("/f");
    let _ = c.output();
}

/// 把所有可能被写过的注册表位置**全部**清一遍
///
/// 之前卸载只删了 `Run\QWGuard` 和 `Uninstall\QWGuard` 两处，剩下几处没动：
///   ① 主程序首次启动和安装器写的是中文值名 `Run\QW安全电脑管家`，只删英文名会残留自启动；
///   ② Inno 时期写的 `Uninstall\{8E2C1A44…}_is1`（HKCU 那份）
///   ③ 同一个 AppId 在 HKLM 下的那份（旧版按管理员装时写的是这里）
///   ④ `StartupApproved\Run` 里的中英文名 —— Windows 记录「自启动已被批准」的开关，
///      不删的话任务管理器「启动」页会留一条没有主的孤儿条目
/// 顺带把 App Paths 和 `HKCU\Software\QWGuard` 也扫掉，宁可多删不可漏删。
fn purge_registry() {
    const RUN: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    const RUN_APPROVED: &str =
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    const UNINST_HKCU: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\QWGuard";
    const UNINST_HKLM: &str = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\QWGuard";
    const IS1: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{8E2C1A44-9F3B-4C71-8A55-2E6D7B4C1F90}_is1";
    const APP_PATH: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\App Paths\QWGuard.exe";

    reg_del(RUN, Some("QWGuard"));
    reg_del(RUN, Some("QW安全电脑管家"));
    reg_del(RUN_APPROVED, Some("QWGuard"));
    reg_del(RUN_APPROVED, Some("QW安全电脑管家"));
    reg_del(UNINST_HKCU, None);
    reg_del(UNINST_HKLM, None);
    reg_del(&format!(r"HKCU\{IS1}"), None);
    reg_del(&format!(r"HKLM\{IS1}"), None);
    reg_del(
        r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{8E2C1A44-9F3B-4C71-8A55-2E6D7B4C1F90}_is1",
        None,
    );
    reg_del(APP_PATH, None);
    reg_del(r"HKCU\Software\QWGuard", None);
    reg_del(r"HKLM\Software\QWGuard", None);
    reg_del(r"HKLM\Software\WOW6432Node\QWGuard", None);
}

/// 装新版之前先把旧版的**安装目录**清掉，但绝不动用户数据
///
/// 关键：不能调旧版的 `unins000.exe`。旧 Inno 脚本的 [UninstallDelete] 里有
/// `{userappdata}\QWGuard`，而新版配置目录正好也是 `%APPDATA%\QWGuard`
/// （见 ext::cfg_dir），跑一次卸载器就会把白名单 / 隔离区 / 全部设置清空。
/// 所以这里只做两件事：删安装目录、删旧注册表键，配置目录一个字节都不碰。
fn cleanup_legacy() -> Option<String> {
    // 旧版可能落在 HKCU（当前用户装）也可能落在 HKLM（管理员装），两个都要查，
    // 只查 HKCU 的话，用管理员身份装过旧版的人这里永远查不到，目录就一直赖着
    let mut dir: Option<String> = None;
    for key in [LEGACY_KEY, LEGACY_KEY_HKLM] {
        let Some(out) = crate::proc::cmd("reg")
            .args(["query", key, "/v", "InstallLocation"])
            .output()
            .ok()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(d) = text
            .lines()
            .find(|l| l.contains("InstallLocation"))
            .and_then(|l| l.split("REG_SZ").nth(1))
            .map(|s| s.trim().to_string())
        {
            if !d.is_empty() {
                dir = Some(d);
                break;
            }
        }
    }
    let dir = dir?;
    let old = PathBuf::from(&dir);

    // 注册表是普通用户可写的：不校验就删，等于把「任意目录删除」交给一个 HKCU 值。
    // 只接受「确实是旧安装目录」的路径：必须在盘内、不是系统目录，且里面能找到主程序或卸载器。
    let normals: Vec<String> = old
        .components()
        .filter_map(|c| {
            if let std::path::Component::Normal(s) = c {
                Some(s.to_string_lossy().to_uppercase())
            } else {
                None
            }
        })
        .collect();
    let first = normals.first().cloned().unwrap_or_default();
    let looks_like_install = old.join(EXE_NAME).exists() || old.join("unins000.exe").exists();
    if first.is_empty()
        || matches!(
            first.as_str(),
            "WINDOWS"
                | "PROGRAMDATA"
                | "$RECYCLE.BIN"
                | "SYSTEM VOLUME INFORMATION"
                | "BOOT"
                | "EFI"
                | "RECOVERY"
        )
        || !looks_like_install
    {
        return Some(format!(
            "跳过旧目录清理：{dir} 不像本程序安装目录（可能是注册表残留）"
        ));
    }

    // 旧安装目录里的进程要先停，否则文件被占用删不掉；
    // 但必须排除安装器自己，否则会自杀。
    kill_image_except_current(EXE_NAME);
    std::thread::sleep(std::time::Duration::from_millis(400));

    let mut removed = 0u64;
    if old.exists() {
        remove_tree(&old, &mut removed);
    }
    // 覆盖安装时也顺手把旧键清干净（不管 HKCU / HKLM / AppId 哪一份），
    // 不然装完控制面板会同时出现新旧两条卸载项
    purge_registry();

    Some(format!("已替换旧版安装目录：{dir}（用户数据保留）"))
}

/// SHA-256 十六进制小写（仅测试构造清单用）
#[cfg(test)]
fn hex_sha256(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// 递归收集目录下所有文件的相对路径（统一用 `/`）
fn collect_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("读取目录失败：{e}"))?;
    for ent in rd {
        let ent = ent.map_err(|e| format!("读取目录项失败：{e}"))?;
        let path = ent.path();
        let ft = fs::symlink_metadata(&path)
            .map_err(|e| format!("读取类型失败：{e}"))?
            .file_type();
        if ft.is_symlink() {
            return Err(format!(
                "安装包内发现符号链接/联接点，已拒绝：{}",
                path.display()
            ));
        }
        if crate::util::is_reparse(
            &fs::symlink_metadata(&path).map_err(|e| format!("读取类型失败：{e}"))?,
        ) {
            return Err(format!(
                "安装包内发现符号链接/联接点，已拒绝：{}",
                path.display()
            ));
        }
        if ft.is_dir() {
            collect_files(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| "路径不在安装目录内".to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
    Ok(())
}

/// 校验待安装目录的完整性：清单里每个文件哈希必须对上，且目录里不能有清单外文件。
/// 后者是关键：只校验清单内文件的话，攻击者往 payload 里塞一个未登记的 dll，
/// 安装器照样会把它复制到安装目录。
fn verify_manifest(dir: &Path) -> Result<usize, String> {
    let mf = dir.join("manifest.json");
    let text = fs::read_to_string(&mf)
        .map_err(|e| format!("本安装程序缺少校验清单 manifest.json（{e}）"))?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("校验清单格式损坏：{e}"))?;
    let files = v
        .get("files")
        .and_then(|f| f.as_array())
        .ok_or_else(|| "校验清单里没有 files 列表".to_string())?;
    if files.is_empty() {
        return Err("校验清单是空的".to_string());
    }

    // 并行 + 流式哈希：以前每个文件 fs::read 整个读进内存，大包会顶峰值内存，
    // 而且一个一个算。安装包就几十万个文件时，这一步是安装耗时的大头。
    let verify_total = files.len() as u64;
    let verify_done = AtomicU64::new(0);
    let checked: Vec<Result<String, String>> = files
        .par_iter()
        .map(|item| {
            let p = item
                .get("path")
                .and_then(|x| x.as_str())
                .ok_or_else(|| "校验清单里有缺少 path 的记录".to_string())?;
            let want = item
                .get("sha256")
                .and_then(|x| x.as_str())
                .ok_or_else(|| format!("校验清单里 {p} 缺少 sha256"))?;
            let norm = p.replace('\\', "/");
            if norm.starts_with('/')
                || norm.contains(':')
                || norm.split('/').any(|seg| seg == ".." || seg.is_empty())
            {
                return Err(format!("校验清单里的路径不合法：{p}"));
            }
            let full = dir.join(&norm);
            if !full.is_file() {
                return Err(format!("安装文件缺失：{p}"));
            }
            let got =
                crate::engines::sha256_file(&full).map_err(|e| format!("读取 {p} 失败：{e}"))?;
            if !got.eq_ignore_ascii_case(want) {
                return Err(format!("文件校验不通过：{p}\n期望 {want}\n实际 {got}"));
            }
            let n = verify_done.fetch_add(1, Ordering::Relaxed) + 1;
            let frac = if verify_total == 0 {
                1.0
            } else {
                n as f64 / verify_total as f64
            };
            // 校验占前 45%，写入占后 50%，收尾 5%。一条进度条只向前走。
            set_progress(
                0.02 + 0.43 * frac,
                "正在校验安装文件",
                p,
                n,
                verify_total,
            );
            Ok(norm)
        })
        .collect();
    if checked.is_empty() {
        return Err("校验清单里没有一条可用记录".to_string());
    }
    let mut listed = std::collections::HashSet::new();
    for item in checked {
        listed.insert(item?);
    }
    let count = listed.len();

    let mut actual = Vec::new();
    collect_files(dir, dir, &mut actual)?;
    for rel in actual {
        if rel == "manifest.json" || rel == "render-backend.txt" {
            continue;
        }
        if !listed.contains(&rel) {
            return Err(format!("安装包里有未登记文件，已拒绝安装：{rel}"));
        }
    }
    Ok(count)
}

/// Authenticode 签名状态
///
/// `Valid` = 签名有效且受信任；`NotSigned` = 没签名（自编译包常态）。
/// 其它状态（哈希不匹配、证书不受信）一律当失败 —— 那说明文件被动过。
#[cfg(windows)]
fn signature_status(path: &Path) -> Result<String, String> {
    let p = path.to_string_lossy().replace('\'', "''");
    let script = format!("(Get-AuthenticodeSignature -LiteralPath '{p}').Status");
    let o = powershell_timeout(&script, 15)
        .map_err(|e| format!("签名检测无法执行：{e}"))?;
    let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if out.is_empty() {
        return Ok("Unknown".into());
    }
    Ok(out)
}

/// 安装进度：后台 isolate 在写文件，UI isolate 轮询这个单元。
/// 不用回调指针 —— 跨 isolate 传函数指针太脆，轮询一段 JSON 最稳。
#[derive(Clone, Default)]
struct InstallProgress {
    /// 0.0 ~ 1.0 的总体进度，跨阶段只增不减
    overall: f64,
    phase: String,
    file: String,
    done: u64,
    total: u64,
}

fn progress_cell() -> &'static Mutex<InstallProgress> {
    static P: OnceLock<Mutex<InstallProgress>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(InstallProgress::default()))
}

fn set_progress(overall: f64, phase: &str, file: &str, done: u64, total: u64) {
    if let Ok(mut g) = progress_cell().lock() {
        // UI 只认单调递增；并发复制时完成顺序会乱，直接用 max 兜住。
        g.overall = overall.clamp(0.0, 1.0).max(g.overall);
        g.phase = phase.to_string();
        g.file = file.to_string();
        g.done = done;
        g.total = total;
    }
}

fn count_files(dir: &Path) -> u64 {
    let mut n = 0u64;
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                n += count_files(&p);
            } else if meta.is_file() {
                n += 1;
            }
        }
    }
    n
}

/// 给 Dart 轮询：{copied,total,phase}
#[no_mangle]
pub extern "C" fn install_progress(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let g = progress_cell().lock().map(|g| g.clone()).unwrap_or_default();
        let v = json!({
            "success": true,
            "data": {
                "progress": g.overall,
                "copied": g.done,
                "total": g.total,
                "phase": g.phase,
                "file": g.file
            }
        });
        ok(buf, len, "", v)
    })
}

#[cfg(not(windows))]
fn signature_status(_path: &Path) -> Result<String, String> {
    Ok("NotSigned".into())
}

/// 安装：把 payload 目录整体复制到目标目录，按开关建快捷方式、自启动、卸载注册表项
#[no_mangle]
pub extern "C" fn install_run(
    src: *const c_char,
    dst: *const c_char,
    desktop_icon: i32,
    autostart: i32,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        let (Some(src), Some(dst)) = (cstr(src), cstr(dst)) else {
            return fail(buf, len, -1, "参数为空");
        };
        let from = PathBuf::from(&src);
        let to = PathBuf::from(&dst);
        if !from.is_dir() {
            return fail(buf, len, -3, "安装源目录不存在");
        }
        if !cfg!(windows) {
            return fail(buf, len, -3, "安装流程仅支持 Windows");
        }
        // 安装目标必须是绝对路径，且不能是盘根 / 系统目录。
        // 同时拒绝 `..` 和「父目录是联接点」的写法：`C:\Users\Public\..\Windows`
        // 或 `C:\Users\Public\link`（link 指向 C:\Windows）都能绕过只看首段的白名单。
        if !to.is_absolute() {
            return fail(buf, len, -1, "安装路径必须是绝对路径");
        }
        if to.exists() && !to.is_dir() {
            return fail(buf, len, -1, "安装目标已存在但不是目录");
        }
        if to
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return fail(buf, len, -1, "安装路径不能包含 ..");
        }
        let first_normal = |p: &Path| -> String {
            p.components()
                .find_map(|c| {
                    if let std::path::Component::Normal(s) = c {
                        Some(s.to_string_lossy().to_uppercase())
                    } else {
                        None
                    }
                })
                .unwrap_or_default()
        };
        let first = first_normal(&to);
        if first.is_empty() {
            return fail(buf, len, -1, "不能装到盘符根目录");
        }
        let blocked = |name: &str| {
            matches!(
                name,
                "WINDOWS"
                    | "PROGRAMDATA"
                    | "$RECYCLE.BIN"
                    | "SYSTEM VOLUME INFORMATION"
                    | "BOOT"
                    | "EFI"
                    | "RECOVERY"
            )
        };
        if blocked(&first) {
            return fail(buf, len, -1, "不能安装到系统目录");
        }
        // 已存在的目标 / 父目录做一次规范化，挡住短文件名、联接点和符号链接别名
        let resolved = if to.exists() {
            to.canonicalize().ok()
        } else {
            to.parent()
                .and_then(|p| p.canonicalize().ok())
                .map(|p| p.join(to.file_name().unwrap_or_default()))
        };
        if let Some(real) = resolved {
            let rf = first_normal(&real);
            if rf.is_empty() || blocked(&rf) {
                return fail(buf, len, -1, "安装路径解析后落在系统目录，已拒绝");
            }
        }
        let total_files = count_files(&from);
        set_progress(0.0, "正在校验安装文件", "", 0, total_files);

        // ① 完整性校验：manifest.json 里每个文件的 SHA-256 必须对上
        let verified = match verify_manifest(&from) {
            Ok(n) => n,
            Err(e) => return fail(buf, len, -4, &format!("安装文件完整性校验失败：{e}")),
        };

        let mut warnings: Vec<String> = Vec::new();

        // ② 签名校验：有签名就必须有效；没签名（自编译包）放行但记一条警告
        match signature_status(&from.join(EXE_NAME)) {
            Ok(s) if s.eq_ignore_ascii_case("Valid") => {}
            Ok(s) if s.eq_ignore_ascii_case("NotSigned") || s.eq_ignore_ascii_case("Unknown") => {
                warnings.push("本安装程序未做数字签名（自编译版本），已跳过签名验证".into());
            }
            Ok(s) => {
                return fail(
                    buf,
                    len,
                    -4,
                    &format!("数字签名校验失败（状态 {s}）：安装文件可能被篡改"),
                );
            }
            Err(e) => warnings.push(format!("签名检测未执行：{e}")),
        }

        // ③ 覆盖安装：目标目录已经有旧版本时，先停掉正在跑的进程再原地覆盖。
        //    配置目录在 %APPDATA%\QWGuard，不在安装目录里，所以换文件不会丢数据。
        if to.join(EXE_NAME).exists() {
            // 覆盖安装：只停掉别的实例，不能把自己（--setup 这个进程）杀掉
            kill_image_except_current(EXE_NAME);
            std::thread::sleep(std::time::Duration::from_millis(600));
            warnings.push("检测到已有安装，执行覆盖升级（用户数据保留）".into());
        }

        // 复制之前先清旧版安装目录：旧版目录名和新版不同，不清就是两套并存
        let legacy = cleanup_legacy();

        let mut copied = 0u64;
        let mut bytes = 0u64;
        set_progress(0.45, "正在写入文件", "", 0, total_files);
        if let Err(e) = copy_tree(&from, &to, &mut copied, &mut bytes, total_files) {
            return fail(buf, len, -3, &e);
        }

        set_progress(0.95, "正在创建快捷方式", "", total_files, total_files);
        let exe = to.join(EXE_NAME);
        if let Some(l) = legacy {
            warnings.push(l);
        }

        // 开始菜单
        if let Ok(appdata) = std::env::var("APPDATA") {
            let start = Path::new(&appdata)
                .join("Microsoft\\Windows\\Start Menu\\Programs")
                .join(APP_NAME);
            let _ = fs::create_dir_all(&start);
            let lnk = start.join(format!("{APP_NAME}.lnk"));
            if let Err(e) = make_shortcut(&lnk, &exe, &to, APP_NAME) {
                warnings.push(format!("开始菜单快捷方式失败: {e}"));
            }
        }

        // 桌面
        if desktop_icon != 0 {
            let mut okd = false;
            let mut last_err = String::new();
            for dir in desktop_dirs() {
                if !dir.exists() {
                    continue;
                }
                let lnk = dir.join(format!("{APP_NAME}.lnk"));
                match make_shortcut(&lnk, &exe, &to, APP_NAME) {
                    Ok(_) => {
                        okd = true;
                        break;
                    }
                    Err(e) => last_err = e,
                }
            }
            if !okd {
                warnings.push(format!(
                    "桌面快捷方式没建成（{}）",
                    if last_err.is_empty() {
                        "没有可写的桌面目录".to_string()
                    } else {
                        last_err
                    }
                ));
            }
        }

        // 自启动：跟卸载注册项一样走 PowerShell 注册表提供程序并回读校验。
        // 真机上 reg.exe 曾出现返回成功但未落盘；静默忽略失败会让「自启动默认开启」
        // 变成只在设置页画开关。先删老英文项，再写中文值名并验证回读一致。
        if autostart != 0 {
            let run_key = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run";
            let exe_s = exe.to_string_lossy();
            let run_script = format!(
                "$k={}; New-Item -Path $k -Force | Out-Null; \
                 Remove-ItemProperty -Path $k -Name 'QWGuard' -ErrorAction SilentlyContinue; \
                 New-ItemProperty -Path $k -Name 'QW安全电脑管家' -Value {} -PropertyType String -Force | Out-Null; \
                 (Get-ItemProperty -Path $k).'QW安全电脑管家'",
                ps_quote(run_key),
                ps_quote(&exe_s),
            );
            match powershell_timeout(&run_script, 15) {
                Ok(o) if o.status.success() => {
                    let got = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    if got != exe_s {
                        warnings.push(format!("自启动注册项回读不一致：{got}"));
                    }
                }
                Ok(o) => warnings.push(format!(
                    "自启动注册项写入失败：{}",
                    String::from_utf8_lossy(&o.stderr).trim()
                )),
                Err(e) => warnings.push(format!("自启动注册项写入失败：{e}")),
            }
        }

        // 控制面板的卸载入口：优先指向独立卸载器，退回主程序 --uninstall。
        // 真机验收发现 `reg add` 在这台 Win11 上没有落盘，改用 PowerShell 注册表
        // 提供程序写入并回读校验；失败只记 warning，不阻塞复制结果。
        // PowerShell 的注册表提供程序路径必须带冒号（HKCU:\...）；
        // 之前沿用 reg.exe 的 HKCU\... 写法，New-Item 会把它当相对文件路径，
        // 结果是安装成功但控制面板卸载项根本没落盘。CI #23 已抓到。
        let uninst_key = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\QWGuard";
        let uninst_exe = to.join(UNINST_EXE);
        let uninst_cmd = if uninst_exe.exists() {
            format!("\"{}\"", uninst_exe.to_string_lossy())
        } else {
            format!("\"{}\" --uninstall", exe.to_string_lossy())
        };
        let uninst_script = format!(
            "$k={};\
             New-Item -Path $k -Force | Out-Null;\
             Set-ItemProperty -Path $k -Name DisplayName -Value {};\
             Set-ItemProperty -Path $k -Name DisplayVersion -Value '1.4.0';\
             Set-ItemProperty -Path $k -Name DisplayIcon -Value {};\
             Set-ItemProperty -Path $k -Name InstallLocation -Value {};\
             Set-ItemProperty -Path $k -Name UninstallString -Value {};\
             Set-ItemProperty -Path $k -Name Publisher -Value 'QW';\
             New-ItemProperty -Path $k -Name NoModify -Value 1 -PropertyType DWord -Force | Out-Null;\
             (Get-ItemProperty -Path $k).DisplayName",
            ps_quote(uninst_key),
            ps_quote(APP_NAME),
            ps_quote(&exe.to_string_lossy()),
            ps_quote(&to.to_string_lossy()),
            ps_quote(&uninst_cmd),
        );
        set_progress(0.98, "正在登记卸载信息", "", total_files, total_files);
        match powershell_timeout(&uninst_script, 15) {
            Ok(o) if o.status.success() => {
                let got = String::from_utf8_lossy(&o.stdout).trim().to_string();
                if got != APP_NAME {
                    warnings.push(format!("卸载注册项回读不一致：{got}"));
                }
            }
            Ok(o) => warnings.push(format!(
                "卸载注册项写入失败：{}",
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => warnings.push(format!("卸载注册项写入失败：{e}")),
        }

        set_progress(1.0, "安装完成", "", total_files, total_files);
        // ④ 安装后复核：复制完再对「已落盘的目标目录」跑一遍 manifest。
        //    ③ 之前校验的是安装包本身；从安装包到目标目录这段窗口里，
        //    文件可能被杀软误删、被另一个进程覆盖、或者磁盘写入出错。
        //    这一步就是把「装上去的」和「应该装上去的」再对一次，不一致就不报成功。
        let installed_verified = match verify_manifest(&to) {
            Ok(n) => n,
            Err(e) => {
                return fail(
                    buf,
                    len,
                    -4,
                    &format!("安装后文件校验失败：{e}。文件可能已被其它程序改动，请重新安装"),
                )
            }
        };
        // 渲染后端配置最后落盘：它是安装完成的「信号文件」，写入时卸载注册项、
        // 快捷方式和安装后校验都必须已经完成，避免烟雾测试或自动更新提前抢跑。
        let render_backend = match std::env::var("QWGUARD_RENDER") {
            Ok(v) if v.trim() == "d3d11" => "d3d11",
            _ => "d3d12",
        };
        if let Err(e) = fs::write(to.join("render-backend.txt"), format!("{render_backend}\n")) {
            return fail(buf, len, -3, &format!("渲染后端配置写入失败：{e}"));
        }
        ok(
            buf,
            len,
            "安装完成",
            json!({
                "path": to.to_string_lossy(),
                "copied": copied,
                "bytes": bytes,
                "verified": verified,
                "installed_verified": installed_verified,
                "warnings": warnings
            }),
        )
    })
}

/// 卸载：先杀进程，再删目录、配置、快捷方式、注册表
/// 当前进程是不是管理员（高完整性级别）。
/// 不用 OpenProcessToken：whoami /groups 里高完整性会带 S-1-16-12288，
/// 系统级是 S-1-16-16384，这两个 SID 不随系统语言变化。
fn is_elevated() -> bool {
    if !cfg!(windows) {
        return true;
    }
    if let Ok(o) = crate::proc::cmd("whoami").args(["/groups"]).output() {
        let t = String::from_utf8_lossy(&o.stdout);
        return t.contains("S-1-16-12288") || t.contains("S-1-16-16384");
    }
    false
}

/// 让卸载器以管理员身份重开自己。
/// 清单里写 requireAdministrator 会让主程序每次启动都弹 UAC，
/// 所以只在「卸载」这条路上做运行时提权：先普通权限起来，需要时再拉高。
#[no_mangle]
pub extern "C" fn ensure_elevated(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        if is_elevated() {
            return ok(
                buf,
                len,
                "已是管理员权限",
                json!({"elevated": true, "relaunching": false}),
            );
        }
        if !cfg!(windows) {
            return ok(
                buf,
                len,
                "非 Windows，无需提权",
                json!({"elevated": true, "relaunching": false}),
            );
        }
        let exe = std::env::current_exe().unwrap_or_default();
        // 保留原始参数（尤其是 --silent / --dir=），否则静默卸载提权后会变成可见窗口，
        // 或丢掉自定义安装目录；独立卸载器不带 --uninstall 时补上该标记。
        let mut args: Vec<String> = std::env::args().skip(1).collect();
        if !args.iter().any(|a| a == "--uninstall") {
            args.push("--uninstall".to_string());
        }
        if !args.iter().any(|a| a == "--elevated") {
            args.push("--elevated".to_string());
        }
        let list = args
            .iter()
            .map(|a| format!("'{}'", a.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join(",");
        let script = format!(
            "Start-Process -FilePath '{}' -ArgumentList @({}) -Verb RunAs",
            exe.display().to_string().replace('\'', "''"),
            list
        );
        let launched = crate::proc::cmd("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        ok(
            buf,
            len,
            if launched {
                "正在请求管理员权限"
            } else {
                "用户取消了管理员授权"
            },
            json!({"elevated": false, "relaunching": launched}),
        )
    })
}

/// cmd.exe 不认 Rust `Path::canonicalize()` 产生的 `\\?\` 扩展长度前缀；
/// 直接拼进 del/rmdir 会导致命令返回失败，卸载后 exe/dll 全部残留。
fn cmd_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.to_string()
    }
}

#[cfg(windows)]
fn spawn_self_cleanup(self_exe: &Path, app: &Path) {
    use std::os::windows::process::CommandExt;
    // 必须异步脱离：之前用 .output() 等清理进程跑完，2 秒延时结束时卸载进程还活着，
    // 删除全被文件锁拒绝，等进程退出后却再也没人删目录了。
    // 把 PowerShell 脚本写成临时 .ps1 再 -File 执行，避开 Rust→cmd/pwsh 多层引号转义；
    // CREATE_NO_WINDOW 隐藏控制台，CREATE_NEW_PROCESS_GROUP 让子进程独立于父进程退出。
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let tmp = std::env::temp_dir();
    let script_path = tmp.join(format!("qwguard_cleanup_{}.ps1", std::process::id()));
    let log_path = tmp.join("qwguard_cleanup.log");
    let self_p = ps_quote(&cmd_path(self_exe));
    let app_p = ps_quote(&cmd_path(app));
    let log_p = ps_quote(&cmd_path(&log_path));
    let script = format!(
        concat!("\u{FEFF}", "$ErrorActionPreference='SilentlyContinue'; \
         $log={log_p}; 'start' | Out-File -LiteralPath $log -Append -Encoding utf8; \
         Start-Sleep -Seconds 2; \
         for ($i=0; $i -lt 15; $i++) {{ \
           Remove-Item -LiteralPath {self_p} -Force -ErrorAction SilentlyContinue; \
           Remove-Item -LiteralPath {app_p} -Recurse -Force -ErrorAction SilentlyContinue; \
           if (-not (Test-Path -LiteralPath {app_p})) {{ break }}; \
           Start-Sleep -Milliseconds 500 \
         }}; \
         \"exists=$(Test-Path -LiteralPath {app_p})\" | Out-File -LiteralPath $log -Append -Encoding utf8"),
        log_p = log_p,
        self_p = self_p,
        app_p = app_p
    );
    let _ = fs::write(&script_path, script);
    let _ = fs::write(
        &log_path,
        format!(
            "prepare self={} app={} script={}\n",
            cmd_path(self_exe),
            cmd_path(app),
            cmd_path(&script_path)
        ),
    );
    match std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
        ])
        .arg(&script_path)
        .current_dir(&tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        .spawn()
    {
        Ok(child) => {
            let _ = fs::OpenOptions::new()
                .append(true)
                .open(&log_path)
                .and_then(|mut f| {
                    use std::io::Write;
                    writeln!(f, "spawned pid={}", child.id())
                });
        }
        Err(e) => {
            let _ = fs::OpenOptions::new()
                .append(true)
                .open(&log_path)
                .and_then(|mut f| {
                    use std::io::Write;
                    writeln!(f, "spawn failed: {e}")
                });
        }
    }
}

#[cfg(not(windows))]
fn spawn_self_cleanup(_self_exe: &Path, _app: &Path) {}

/// 解锁：先把自家进程全结束，再找出「加载了安装目录里 exe/dll 的其它进程」并结束。
/// 不做这一步，删除就只会得到「文件正在使用」。
fn kill_holders(dir: &Path) {
    if !cfg!(windows) {
        return;
    }
    let self_pid = std::process::id();
    let self_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .unwrap_or_default();
    for img in ["QWGuard.exe", "QWGuard-Setup.exe"] {
        if img.eq_ignore_ascii_case(&self_name) {
            continue;
        }
        let _ = crate::proc::cmd("taskkill")
            .args(["/F", "/IM", img])
            .output();
    }

    // Restart Manager 的替代实现：枚举各进程已加载模块，
    // 谁的模块路径落在安装目录里，谁就是占用者。比盲删精准，也不需要额外驱动。
    let d = dir.to_string_lossy().to_string();
    let script = format!(
        "$d='{}'; Get-Process | ForEach-Object {{ $p=$_; try {{ if ($p.Modules | Where-Object {{ $_.FileName -like \"$d*\" }}) {{ $p.Id }} }} catch {{}} }}",
        d
    );
    let Ok(o) = crate::proc::cmd("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
        .output()
    else {
        return;
    };
    for line in String::from_utf8_lossy(&o.stdout).lines() {
        if let Ok(pid) = line.trim().parse::<u32>() {
            if pid != self_pid {
                let _ = crate::proc::cmd("taskkill")
                    .args(["/F", "/PID", &pid.to_string()])
                    .output();
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn uninstall_run(
    app_dir: *const c_char,
    keep_config: i32,
    pwd: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(dir) = cstr(app_dir) else {
            return fail(buf, len, -1, "参数为空");
        };
        if !cfg!(windows) {
            return fail(buf, len, -3, "卸载流程仅支持 Windows");
        }
        // 密码保护一旦开启，控制面板 / 命令行 / 第三方卸载器调进来都要过这道闸。
        let pass = cstr(pwd).unwrap_or_default();
        if let Err(msg) = crate::security::check_uninstall_pwd(&pass) {
            return fail(buf, len, -5, msg);
        }
        // 不信任调用方传进来的目录：以「当前正在运行的 exe」所在目录为准。
        // 否则任何本地进程都能拿这个接口递归删掉任意目录（Documents、D:\ 都行）。
        let requested = PathBuf::from(&dir);
        let app = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .filter(|d| d.join(EXE_NAME).exists())
            .unwrap_or(requested);
        if app.parent().is_none() || !app.join(EXE_NAME).exists() {
            return fail(buf, len, -3, "目标不是本程序的安装目录，已拒绝卸载");
        }
        let app = app.canonicalize().unwrap_or(app);

        // 先解锁：结束自家所有实例，再清掉加载了安装目录 dll/exe 的其它进程。
        // 只 taskkill 一个镜像名不够——托盘、悬浮窗、多实例、崩溃上报都会各自占句柄。
        kill_holders(&app);
        std::thread::sleep(std::time::Duration::from_millis(900));

        let mut removed = 0u64;
        // 反复三次：刚 taskkill 完，Explorer / Defender / 索引服务可能还捏着句柄
        for _ in 0..3 {
            if !app.exists() {
                break;
            }
            remove_tree(&app, &mut removed);
            if app.exists() {
                std::thread::sleep(std::time::Duration::from_millis(350));
            }
        }

        // 配置目录
        if keep_config == 0 {
            let cfg = cfg_dir();
            if cfg.exists() {
                remove_tree(&cfg, &mut removed);
            }
        }

        // 快捷方式
        if let Ok(appdata) = std::env::var("APPDATA") {
            let start = Path::new(&appdata)
                .join("Microsoft\\Windows\\Start Menu\\Programs")
                .join(APP_NAME);
            let _ = fs::remove_dir_all(&start);
        }
        for dir in desktop_dirs() {
            let _ = fs::remove_file(dir.join(format!("{APP_NAME}.lnk")));
        }

        // 注册表：一次清干净。之前只删两处，Inno 时期的 AppId 键、
        // HKLM 那份、StartupApproved 记录全都留在了系统里。
        purge_registry();

        // 收尾：卸载器自己正在运行，exe 和目录会被文件锁占住删不掉，
        // 于是「卸载完成」之后安装目录还会剩下一个 Uninstall.exe + 空壳目录。
        // 交给系统在进程退出后再补一刀：等 2 秒 → 删自己 → 删目录。
        // 不带这步，用户回控制面板看是干净的，去 D:\ 一看目录还在。
        // 三次还删不掉的（被杀软占着、或目录 ACL 只有管理员能改），
        // 登记到下次登录时再清，别留一个空壳目录让用户以为没卸干净。
        if app.exists() {
            let pstr = cmd_path(&app);
            // RunOnce 的值最终交给 cmd 执行：路径里出现 " 或 % 就可能跳出引号 / 变量展开；
            // ^ & | < > 和控制字符也一并拒绝，少一个解析口子。
            let cmd_safe = !pstr
                .chars()
                .any(|c| matches!(c, '"' | '%' | '^' | '&' | '|' | '<' | '>') || c.is_control());
            if cmd_safe {
                let line = format!("cmd /c rmdir /s /q \"{pstr}\"");
                let _ = crate::proc::cmd("reg")
                    .args([
                        "add",
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                        "/v",
                        "QWGuardCleanup",
                        "/t",
                        "REG_SZ",
                        "/d",
                        &line,
                        "/f",
                    ])
                    .output();
            }
        }
        if app.exists() {
            let self_exe = std::env::current_exe().unwrap_or_default();
            spawn_self_cleanup(&self_exe, &app);
        }

        ok(
            buf,
            len,
            "卸载完成",
            json!({"removed_files": removed, "kept_config": keep_config != 0}),
        )
    })
}

/// 系统深浅色：Windows 读注册表，其它平台默认浅色
#[no_mangle]
pub extern "C" fn system_theme(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let mut dark = false;
        if cfg!(windows) {
            if let Ok(o) = crate::proc::cmd("reg")
                .args([
                    "query",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                    "/v",
                    "AppsUseLightTheme",
                ])
                .output()
            {
                let text = String::from_utf8_lossy(&o.stdout);
                if let Some(pos) = text.find("REG_DWORD") {
                    let tail = text[pos..].trim();
                    if let Some(v) = tail.split_whitespace().nth(1) {
                        dark = v.trim() == "0x0";
                    }
                }
            }
        }
        ok(buf, len, "系统主题", json!({"dark": dark}))
    })
}

/// 安装器自检：确认 payload 完整（缺 dll 或 data 就报错，不让人装半个软件）
#[no_mangle]
pub extern "C" fn install_precheck(src: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(src) = cstr(src) else {
            return fail(buf, len, -1, "参数为空");
        };
        let root = PathBuf::from(&src);
        let mut missing: Vec<String> = Vec::new();
        // manifest.json 是完整性校验的依据，缺了就没法验证，提前在前端就报出来
        for need in [
            EXE_NAME,
            "flutter_windows.dll",
            "qw_mcp.exe",
            "data",
            "manifest.json",
        ] {
            if !root.join(need).exists() {
                missing.push(need.to_string());
            }
        }
        ok(
            buf,
            len,
            if missing.is_empty() {
                "环境完整"
            } else {
                "环境不完整"
            },
            json!({"ok": missing.is_empty(), "missing": missing, "src": src}),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("qw-manifest-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn write_manifest(dir: &Path, files: &[(&str, &str)]) {
        let list: Vec<serde_json::Value> = files
            .iter()
            .map(|(p, h)| serde_json::json!({"path": p, "sha256": h}))
            .collect();
        fs::write(
            dir.join("manifest.json"),
            serde_json::json!({"version": 1, "files": list}).to_string(),
        )
        .unwrap();
    }

    #[test]
    fn manifest_rejects_extra_and_tampered_files() {
        let d = tmpdir("basic");
        fs::write(d.join("a.dll"), b"aaa").unwrap();
        fs::create_dir_all(d.join("data")).unwrap();
        fs::write(d.join("data/b.bin"), b"bbb").unwrap();
        let ha = hex_sha256(b"aaa");
        let hb = hex_sha256(b"bbb");
        write_manifest(&d, &[("a.dll", &ha), ("data/b.bin", &hb)]);
        assert_eq!(verify_manifest(&d).unwrap(), 2);

        fs::write(d.join("evil.dll"), b"evil").unwrap();
        let err = verify_manifest(&d).unwrap_err();
        assert!(err.contains("未登记"), "{err}");
        fs::remove_file(d.join("evil.dll")).unwrap();

        fs::write(d.join("a.dll"), b"tampered").unwrap();
        assert!(verify_manifest(&d).is_err());

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn manifest_rejects_parent_paths() {
        let d = tmpdir("trav");
        fs::write(d.join("a.dll"), b"aaa").unwrap();
        let ha = hex_sha256(b"aaa");
        write_manifest(&d, &[("../a.dll", &ha)]);
        assert!(verify_manifest(&d).is_err());
        let _ = fs::remove_dir_all(&d);
    }
}
