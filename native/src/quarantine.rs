//! 隔离库：查到的威胁不直接删，先关进隔离区
//!
//! 用户要求的效果：像 360 那样，文件被收走之后资源管理器里原目录就"没有"这个文件了；
//! 隔离区里能看、能恢复回原位置、能手动清、能按文件名搜、能反选、能一键清。
//!
//! 存储设计：
//! - 索引 `quarantine.json`：id / 原名 / 原路径 / 大小 / 时间 / 引擎 / 原因 / sha256
//! - 内容 `<id>.qqt`：QQT2 头 + AES-256-GCM 分块密文（每文件 HMAC 子密钥、随机 nonce）
//!   老版本 QQT1（单字节 XOR）仍能恢复，升级不会让旧隔离项作废
//! - 不整体读进内存，64KB 分块流式处理，几个 G 的文件也不炸内存

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::ffi::c_char;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::ext::cfg_dir;
use crate::{cstr, fail, ok};

const SANDBOX_TIMEOUT_MS: u64 = 12_000;

const MAGIC2: [u8; 4] = *b"QQT2";
const MAGIC1: [u8; 4] = *b"QQT1";
const BLOCK: usize = 65536;
const TAG: usize = 16;

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct QItem {
    pub id: String,
    pub name: String,
    pub origin: String,
    pub size: u64,
    pub time: u64,
    pub engine: String,
    pub reason: String,
    pub sha: String,
    #[serde(default)]
    pub restored: bool,
}

fn qdir() -> PathBuf {
    let d = cfg_dir().join("quarantine");
    let _ = fs::create_dir_all(&d);
    d
}

fn index_path() -> PathBuf {
    cfg_dir().join("quarantine.json")
}

fn load_index() -> Vec<QItem> {
    fs::read_to_string(index_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_index(items: &[QItem]) {
    let text = serde_json::to_string_pretty(items).unwrap_or_else(|_| "[]".into());
    let _ = crate::write_atomic(&index_path(), &text);
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 40 && id.chars().all(|c| c.is_ascii_hexdigit())
}

fn qfile(id: &str) -> PathBuf {
    // id 只允许十六进制：挡住 ../../ 这类路径穿越
    debug_assert!(valid_id(id));
    qdir().join(format!("{id}.qqt"))
}

fn new_id() -> String {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("{:x}{:06x}", d.as_secs(), d.subsec_micros())
}

fn hex32(k: &[u8; 32]) -> String {
    k.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut k = [0u8; 32];
    for i in 0..32 {
        k[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(k)
}

/// 隔离库主密钥：32 字节，随机生成，存 `quarantine.key`。
/// 它防的是「.qqt 被随手拷走 / 被其它程序误读」，不是防本机同用户逆向——
/// 同用户能读配置目录，任何纯本机方案都挡不住，这一点不吹。
fn master_key() -> std::io::Result<[u8; 32]> {
    let path = qdir().join("quarantine.key");
    if let Ok(t) = fs::read_to_string(&path) {
        return parse_hex32(t.trim())
            .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidData, "隔离库密钥损坏"));
    }
    let mut k = [0u8; 32];
    getrandom::getrandom(&mut k)
        .map_err(|e| std::io::Error::other(format!("随机数生成失败: {e}")))?;
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(mut f) => {
            f.write_all(hex32(&k).as_bytes())?;
            f.flush()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            }
            Ok(k)
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let t = fs::read_to_string(&path)?;
            parse_hex32(t.trim())
                .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidData, "隔离库密钥损坏"))
        }
        Err(e) => Err(e),
    }
}

/// 每个隔离文件独立子密钥：HMAC-SHA256(主密钥, id)
fn file_key(master: &[u8; 32], id: &str) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(master).expect("HMAC 接受任意长度密钥");
    mac.update(id.as_bytes());
    let out = mac.finalize().into_bytes();
    let mut k = [0u8; 32];
    k.copy_from_slice(&out);
    k
}

fn chunk_aad(id: &str, idx: u32, size: u64) -> Vec<u8> {
    let mut a = id.as_bytes().to_vec();
    a.extend_from_slice(&idx.to_be_bytes());
    a.extend_from_slice(&size.to_le_bytes());
    a
}

fn nonce_for(base: &[u8; 12], idx: u32) -> [u8; 12] {
    let mut n = *base;
    n[8..12].copy_from_slice(&idx.to_be_bytes());
    n
}

/// QQT2 格式：4 魔数 + 8 原始大小 + 12 随机 nonce 基 + 若干
/// 「4 字节密文长度 + AES-256-GCM 密文（含 16 字节 tag）」块。
/// 分块是为了几个 G 的文件也能流式处理，不整体进内存。
fn seal(src: &Path, dst: &Path, id: &str, size: u64) -> std::io::Result<()> {
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit};
    let master = master_key()?;
    let cipher = Aes256Gcm::new_from_slice(&file_key(&master, id))
        .map_err(|e| std::io::Error::other(format!("初始化加密失败: {e}")))?;
    let mut base = [0u8; 12];
    getrandom::getrandom(&mut base)
        .map_err(|e| std::io::Error::other(format!("随机数生成失败: {e}")))?;

    let mut f = fs::File::open(src)?;
    let mut out = fs::File::create(dst)?;
    out.write_all(&MAGIC2)?;
    out.write_all(&size.to_le_bytes())?;
    out.write_all(&base)?;

    let mut buf = vec![0u8; BLOCK];
    let mut idx = 0u32;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let nonce = nonce_for(&base, idx);
        let aad = chunk_aad(id, idx, size);
        let ct = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &buf[..n],
                    aad: &aad,
                },
            )
            .map_err(|e| std::io::Error::other(format!("加密失败: {e}")))?;
        out.write_all(&(ct.len() as u32).to_le_bytes())?;
        out.write_all(&ct)?;
        idx = idx
            .checked_add(1)
            .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidData, "文件过大，分块计数溢出"))?;
    }
    out.flush()?;
    Ok(())
}

fn unseal(src: &Path, dst: &Path, id: &str) -> std::io::Result<()> {
    let mut f = fs::File::open(src)?;
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic)?;
    if magic == MAGIC1 {
        return unseal_legacy(f, dst);
    }
    if magic != MAGIC2 {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "隔离文件头损坏",
        ));
    }

    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit};
    let master = master_key()?;
    let cipher = Aes256Gcm::new_from_slice(&file_key(&master, id))
        .map_err(|e| std::io::Error::other(format!("初始化解密失败: {e}")))?;

    let mut head = [0u8; 20]; // size 8 + nonce 12
    f.read_exact(&mut head)?;
    let size = u64::from_le_bytes(head[0..8].try_into().unwrap());
    let mut base = [0u8; 12];
    base.copy_from_slice(&head[8..20]);

    let mut out = fs::File::create(dst)?;
    let mut written = 0u64;
    let mut idx = 0u32;
    while written < size {
        let mut lb = [0u8; 4];
        f.read_exact(&mut lb)?;
        let clen = u32::from_le_bytes(lb) as usize;
        if !(TAG..=BLOCK + TAG).contains(&clen) {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "隔离文件分块损坏",
            ));
        }
        let mut ct = vec![0u8; clen];
        f.read_exact(&mut ct)?;
        let nonce = nonce_for(&base, idx);
        let aad = chunk_aad(id, idx, size);
        let pt = cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| std::io::Error::new(ErrorKind::InvalidData, "隔离文件损坏或密钥不匹配"))?;
        let remain = size - written;
        let take = (pt.len() as u64).min(remain) as usize;
        out.write_all(&pt[..take])?;
        written += take as u64;
        idx = idx
            .checked_add(1)
            .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidData, "文件过大，分块计数溢出"))?;
        if pt.len() as u64 > remain {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "隔离文件大小与索引不一致",
            ));
        }
    }
    out.flush()?;
    Ok(())
}

/// 兼容老版本 QQT1（单字节 XOR）。升级后老隔离项还能恢复，不会一升级就全废。
fn unseal_legacy(mut f: fs::File, dst: &Path) -> std::io::Result<()> {
    let mut head = [0u8; 9]; // 原头共 13 字节，已读走 4
    f.read_exact(&mut head)?;
    let size = u64::from_le_bytes(head[0..8].try_into().unwrap());
    let key = head[8];
    let mut out = fs::File::create(dst)?;
    let mut buf = vec![0u8; BLOCK];
    let mut written = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        for b in buf.iter_mut().take(n) {
            *b ^= key;
        }
        let remain = (size - written) as usize;
        let take = remain.min(n);
        out.write_all(&buf[..take])?;
        written += take as u64;
        if written >= size {
            break;
        }
    }
    out.flush()?;
    Ok(())
}

fn sha256_of(path: &Path) -> String {
    let mut f = match fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return String::new(),
    };
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BLOCK];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => break,
        }
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}


// ================= 隔离沙盒（用户态） =================
//
// 隔离库里的 `.qqt` 始终是加密封存的；「隔离沙盒」是按需解密一份到
// `<cfg>/sandbox/<id>/sample/` 做隔离观察，不恢复原路径、不改隔离索引。
// 隔离边界（明确告知用户，不冒充虚拟机）：
// - 独立 sample / workspace / profile / temp / logs 目录；
// - 子进程清空继承环境，只注入最小系统环境与沙盒内的 HOME/TEMP/APPDATA；
// - 运行限时 12 秒，超时强制结束（Windows 用 taskkill /T /F 杀进程树）；
// - 不阻断网络、不拦截内核驱动/注册表写入 —— 用户态机制无法做到这些。
// 删除/恢复/清空隔离项时同步销毁对应沙盒，避免解密样本残留。

#[derive(Serialize, Deserialize, Clone, Default)]
struct SandboxRun {
    pub time: u64,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub killed_tree: bool,
    #[serde(default)]
    pub stdout_tail: String,
    #[serde(default)]
    pub stderr_tail: String,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct SandboxManifest {
    pub id: String,
    pub name: String,
    pub origin: String,
    pub sha256: String,
    pub size: u64,
    pub prepared_at: u64,
    pub mode: String,
    pub sample: String,
    pub dir: String,
    pub timeout_ms: u64,
    #[serde(default)]
    pub runs: Vec<SandboxRun>,
}

fn sandbox_root() -> PathBuf {
    cfg_dir().join("sandbox")
}

fn sandbox_manifest_path(root: &Path) -> PathBuf {
    root.join("manifest.json")
}

fn sandbox_read_manifest(root: &Path) -> Option<SandboxManifest> {
    fs::read_to_string(sandbox_manifest_path(root))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
}

fn sandbox_write_manifest(root: &Path, m: &SandboxManifest) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(m).unwrap_or_else(|_| "{}".into());
    crate::write_atomic(&sandbox_manifest_path(root), &text)
}

/// 把隔离项原名收敛成安全文件名：禁止路径分隔符、控制字符、Windows 保留字符。
fn sandbox_safe_name(name: &str) -> String {
    let base = name
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or("")
        .trim();
    let mut out = String::new();
    for ch in base.chars() {
        if ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim().trim_matches('.').trim();
    let safe = if trimmed.is_empty() { "sample.bin".to_string() } else { trimmed.to_string() };
    if safe.chars().count() > 160 {
        safe.chars().take(160).collect()
    } else {
        safe
    }
}

fn read_log_tail(path: &Path, limit: usize) -> String {
    let data = fs::read(path).unwrap_or_default();
    if data.is_empty() {
        return String::new();
    }
    let slice = if data.len() > limit {
        &data[data.len() - limit..]
    } else {
        &data[..]
    };
    String::from_utf8_lossy(slice).to_string()
}

fn sandbox_prepare_at(
    root: &Path,
    id: &str,
    item: &QItem,
    qsrc: &Path,
) -> Result<SandboxManifest, String> {
    if !qsrc.exists() {
        return Err("隔离文件已丢失，无法进入沙盒".into());
    }
    for d in ["", "sample", "workspace", "profile", "temp", "logs"] {
        let p = if d.is_empty() { root.to_path_buf() } else { root.join(d) };
        fs::create_dir_all(&p).map_err(|e| format!("创建沙盒目录失败: {e}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
    }

    let name = sandbox_safe_name(&item.name);
    let sample = root.join("sample").join(&name);

    // 已有沙盒且样本哈希与索引一致：直接复用，不重复解密。
    if let Some(old) = sandbox_read_manifest(root) {
        if old.id == id && sample.is_file() {
            let ok_size = fs::metadata(&sample).map(|m| m.len() == item.size).unwrap_or(false);
            let ok_hash = item.sha.is_empty() || sha256_of(&sample) == item.sha;
            if ok_size && ok_hash {
                return Ok(old);
            }
        }
    }

    if sample.exists() {
        let _ = fs::remove_file(&sample);
    }
    unseal(qsrc, &sample, id).map_err(|e| format!("沙盒解密失败: {e}"))?;

    let meta = fs::metadata(&sample).map_err(|e| format!("沙盒样本不可读: {e}"))?;
    if meta.len() != item.size {
        let _ = fs::remove_file(&sample);
        return Err("沙盒样本大小与隔离索引不一致".into());
    }
    let sha = if item.sha.is_empty() {
        sha256_of(&sample)
    } else {
        let got = sha256_of(&sample);
        if got != item.sha {
            let _ = fs::remove_file(&sample);
            return Err("沙盒样本 SHA-256 校验失败".into());
        }
        got
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&sample, fs::Permissions::from_mode(0o500));
    }

    let runs = sandbox_read_manifest(root).map(|m| m.runs).unwrap_or_default();
    let manifest = SandboxManifest {
        id: id.to_string(),
        name,
        origin: item.origin.clone(),
        sha256: sha,
        size: item.size,
        prepared_at: crate::util::now_secs(),
        mode: "user-mode".into(),
        sample: sample.to_string_lossy().to_string(),
        dir: root.to_string_lossy().to_string(),
        timeout_ms: SANDBOX_TIMEOUT_MS,
        runs,
    };
    sandbox_write_manifest(root, &manifest).map_err(|e| format!("写入沙盒清单失败: {e}"))?;
    Ok(manifest)
}

fn sandbox_prepare_item(id: &str) -> Result<(SandboxManifest, PathBuf, QItem), String> {
    let idx = load_index();
    let item = idx
        .iter()
        .find(|i| i.id == id)
        .cloned()
        .ok_or_else(|| "隔离库里没有这一项".to_string())?;
    let root = sandbox_root().join(id);
    let manifest = sandbox_prepare_at(&root, id, &item, &qfile(id))?;
    Ok((manifest, root, item))
}

fn inherit_env(cmd: &mut Command, key: &str) {
    if let Ok(v) = std::env::var(key) {
        cmd.env(key, v);
    }
}

#[cfg(windows)]
fn kill_process_tree(child: &mut std::process::Child) -> bool {
    use std::os::windows::process::CommandExt;
    let pid = child.id();
    let mut tk = Command::new("taskkill");
    tk.args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x0800_0000);
    let tree = tk.status().map(|s| s.success()).unwrap_or(false);
    let _ = child.kill();
    tree
}

#[cfg(not(windows))]
fn kill_process_tree(child: &mut std::process::Child) -> bool {
    let _ = child.kill();
    false
}

fn sandbox_run_with_timeout(
    root: &Path,
    id: &str,
    item: &QItem,
    qsrc: &Path,
    timeout_ms: u64,
) -> Result<SandboxRun, String> {
    let manifest = sandbox_prepare_at(root, id, item, qsrc)?;
    let sample = PathBuf::from(&manifest.sample);
    if !sample.is_file() {
        return Err("沙盒样本不存在，请重建沙盒".into());
    }
    let workspace = root.join("workspace");
    let profile = root.join("profile");
    let temp = root.join("temp");
    let logs = root.join("logs");
    for d in [&workspace, &profile, &temp, &logs] {
        let _ = fs::create_dir_all(d);
    }
    let out_path = logs.join("stdout.log");
    let err_path = logs.join("stderr.log");
    let out_file = fs::File::create(&out_path).map_err(|e| format!("创建沙盒输出日志失败: {e}"))?;
    let err_file = fs::File::create(&err_path).map_err(|e| format!("创建沙盒错误日志失败: {e}"))?;

    let mut cmd = Command::new(&sample);
    cmd.current_dir(&workspace)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file));

    // 只保留系统运行必需变量，绝不把父进程的 token / API key 带进沙盒。
    for key in [
        "PATH",
        "PATHEXT",
        "SystemRoot",
        "WINDIR",
        "COMSPEC",
        "SystemDrive",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "OS",
        "LANG",
        "LC_ALL",
        "LD_LIBRARY_PATH",
    ] {
        inherit_env(&mut cmd, key);
    }
    cmd.env("HOME", &profile)
        .env("USERPROFILE", &profile)
        .env("APPDATA", &profile)
        .env("LOCALAPPDATA", &profile)
        .env("TEMP", &temp)
        .env("TMP", &temp)
        .env("TMPDIR", &temp)
        .env("XDG_CONFIG_HOME", profile.join(".config"))
        .env("XDG_CACHE_HOME", temp.join("cache"))
        .env("XDG_DATA_HOME", profile.join(".local").join("share"))
        .env("USERNAME", "sandbox")
        .env("LOGNAME", "sandbox")
        .env("QWGUARD_SANDBOX", "1")
        .env("QWGUARD_SANDBOX_ID", id);

    let started = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动沙盒进程失败（脚本或无执行权限的文件可能无法直接运行）: {e}"))?;
    let mut exit_code: Option<i32> = None;
    let mut timed_out = false;
    let mut killed_tree = false;
    let limit = Duration::from_millis(timeout_ms.max(100));
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if started.elapsed() >= limit {
                    timed_out = true;
                    killed_tree = kill_process_tree(&mut child);
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("等待沙盒进程失败: {e}"));
            }
        }
    }
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let run = SandboxRun {
        time: crate::util::now_secs(),
        exit_code,
        timed_out,
        elapsed_ms,
        killed_tree,
        stdout_tail: read_log_tail(&out_path, 8192),
        stderr_tail: read_log_tail(&err_path, 8192),
    };

    let mut updated = manifest;
    updated.runs.push(run.clone());
    if updated.runs.len() > 20 {
        let drop_n = updated.runs.len() - 20;
        updated.runs.drain(0..drop_n);
    }
    let _ = sandbox_write_manifest(root, &updated);
    Ok(run)
}

fn sandbox_clean_root(root: &Path) -> bool {
    let existed = root.exists();
    if existed {
        let _ = fs::remove_dir_all(root);
    }
    existed
}

// ================= 导出接口 =================

/// 内部版本：不走 FFI，后台线程直接调用
pub(crate) fn add_internal(p: &str, engine: &str, reason: &str) -> Result<String, String> {
    let src = Path::new(p);
    let meta = fs::symlink_metadata(src).map_err(|_| "文件不存在".to_string())?;
    if !meta.is_file() {
        return Err("只能隔离单个文件，目录不能直接隔离".into());
    }
    if meta.file_type().is_symlink() {
        return Err("符号链接不隔离".into());
    }

    let size = meta.len();
    let id = new_id();
    let sha = sha256_of(src);
    let dst = qfile(&id);

    seal(src, &dst, &id, size).map_err(|e| format!("写入隔离区失败: {e}"))?;
    if let Err(e) = fs::remove_file(src) {
        let _ = fs::remove_file(&dst);
        return Err(format!("隔离后删原文件失败（可能被占用）: {e}"));
    }

    let item = QItem {
        id: id.clone(),
        name: src
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default(),
        origin: p.to_string(),
        size,
        time: crate::util::now_secs(),
        engine: if engine.is_empty() {
            "manual".into()
        } else {
            engine.to_string()
        },
        reason: reason.to_string(),
        sha,
        restored: false,
    };
    let mut idx = load_index();
    idx.insert(0, item);
    save_index(&idx);
    Ok(id)
}

/// 把文件收进隔离库（成功返回 0，原文件已被移除）
#[no_mangle]
pub extern "C" fn quarantine_add(
    path: *const c_char,
    engine: *const c_char,
    reason: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("将文件移入隔离库") {
            return fail(buf, len, -5, &e);
        }
        let Some(p) = cstr(path) else {
            return fail(buf, len, -1, "路径为空");
        };
        let engine_s = cstr(engine).unwrap_or_default();
        let reason_s = cstr(reason).unwrap_or_default();
        let src = Path::new(&p);

        let Ok(meta) = fs::symlink_metadata(src) else {
            return fail(buf, len, -3, "文件不存在");
        };
        if !meta.is_file() {
            return fail(buf, len, -3, "只能隔离单个文件，目录不能直接隔离");
        }
        if meta.file_type().is_symlink() {
            return fail(buf, len, -3, "符号链接不隔离");
        }

        let size = meta.len();
        let id = new_id();
        let sha = sha256_of(src);
        let dst = qfile(&id);

        if let Err(e) = seal(src, &dst, &id, size) {
            let _ = fs::remove_file(&dst);
            return fail(buf, len, -3, &format!("写入隔离区失败: {e}"));
        }

        // 原文件删掉 —— 这一步之后，资源管理器里那个目录就看不到它了
        if let Err(e) = fs::remove_file(src) {
            let _ = fs::remove_file(&dst);
            return fail(
                buf,
                len,
                -3,
                &format!("隔离后删原文件失败（可能被占用）: {e}"),
            );
        }

        let item = QItem {
            id: id.clone(),
            name: src
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default(),
            origin: p.clone(),
            size,
            time: crate::util::now_secs(),
            engine: if engine_s.is_empty() {
                "manual".into()
            } else {
                engine_s
            },
            reason: reason_s,
            sha: sha.clone(),
            restored: false,
        };

        let mut idx = load_index();
        idx.insert(0, item.clone());
        save_index(&idx);

        ok(
            buf,
            len,
            "已移入隔离库",
            json!({
                "id": id,
                "name": item.name,
                "origin": p,
                "size": size,
                "sha": sha,
                "count": idx.len()
            }),
        )
    })
}

/// 列出全部隔离项
#[no_mangle]
pub extern "C" fn quarantine_list(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let idx = load_index();
        let total: u64 = idx.iter().map(|i| i.size).sum();
        let items: Vec<Value> = idx
            .iter()
            .map(|i| {
                let mut v = serde_json::to_value(i).unwrap_or(Value::Null);
                if let Value::Object(ref mut m) = v {
                    let mf = sandbox_root().join(&i.id).join("manifest.json");
                    let ready = mf.is_file();
                    m.insert("sandbox_ready".into(), json!(ready));
                    let runs = if ready {
                        sandbox_read_manifest(&sandbox_root().join(&i.id))
                            .map(|x| x.runs.len())
                            .unwrap_or(0)
                    } else {
                        0
                    };
                    m.insert("sandbox_runs".into(), json!(runs));
                }
                v
            })
            .collect();
        ok(
            buf,
            len,
            "隔离库",
            json!({
                "items": items,
                "count": idx.len(),
                "total_bytes": total
            }),
        )
    })
}

/// 恢复到原位置（原路径被占用自动加 _restored 后缀，不覆盖）
#[no_mangle]
pub extern "C" fn quarantine_restore(id: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("恢复隔离文件") {
            return fail(buf, len, -5, &e);
        }
        let Some(id) = cstr(id) else {
            return fail(buf, len, -1, "参数为空");
        };
        if !valid_id(&id) {
            return fail(buf, len, -1, "隔离项编号不合法");
        }
        let mut idx = load_index();
        let Some(pos) = idx.iter().position(|i| i.id == id) else {
            return fail(buf, len, -3, "隔离库里没有这一项");
        };
        let item = idx[pos].clone();
        let src = qfile(&id);
        if !src.exists() {
            return fail(buf, len, -3, "隔离文件已丢失，无法恢复");
        }

        let origin = PathBuf::from(&item.origin);
        if let Some(parent) = origin.parent() {
            let _ = fs::create_dir_all(parent);
        }

        let mut dst = origin.clone();
        if dst.exists() {
            let stem = origin
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "restored".into());
            let ext = origin
                .extension()
                .map(|s| format!(".{}", s.to_string_lossy()))
                .unwrap_or_default();
            for n in 1..1000 {
                let cand = origin.with_file_name(format!("{stem}_restored{n}{ext}"));
                if !cand.exists() {
                    dst = cand;
                    break;
                }
            }
        }

        if let Err(e) = unseal(&src, &dst, &id) {
            return fail(buf, len, -3, &format!("恢复失败: {e}"));
        }
        let _ = fs::remove_file(&src);
        idx.remove(pos);
        save_index(&idx);
        let _ = fs::remove_dir_all(sandbox_root().join(&id));

        ok(
            buf,
            len,
            "已恢复到原位置",
            json!({
                "id": id,
                "restored_to": dst.to_string_lossy(),
                "count": idx.len()
            }),
        )
    })
}

/// 手动清除单项（彻底删掉，不可恢复）
#[no_mangle]
pub extern "C" fn quarantine_delete(id: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("彻底删除隔离文件") {
            return fail(buf, len, -5, &e);
        }
        let Some(id) = cstr(id) else {
            return fail(buf, len, -1, "参数为空");
        };
        if !valid_id(&id) {
            return fail(buf, len, -1, "隔离项编号不合法");
        }
        let mut idx = load_index();
        let exists = idx.iter().any(|i| i.id == id);
        let _ = fs::remove_file(qfile(&id));
        idx.retain(|i| i.id != id);
        save_index(&idx);
        let _ = fs::remove_dir_all(sandbox_root().join(&id));
        if !exists {
            return fail(buf, len, -3, "隔离库里没有这一项");
        }
        ok(
            buf,
            len,
            "已彻底删除",
            json!({"id": id, "count": idx.len()}),
        )
    })
}

/// 一键清空
#[no_mangle]
pub extern "C" fn quarantine_clear(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("清空隔离库") {
            return fail(buf, len, -5, &e);
        }
        let idx = load_index();
        let mut removed = 0u32;
        for i in &idx {
            if fs::remove_file(qfile(&i.id)).is_ok() {
                removed += 1;
            }
        }
        // 清掉目录里可能残留的 qqt
        if let Ok(rd) = fs::read_dir(qdir()) {
            for e in rd.flatten() {
                if e.path().extension().map(|x| x == "qqt").unwrap_or(false)
                    && fs::remove_file(e.path()).is_ok()
                {
                    removed += 1;
                }
            }
        }
        let _ = fs::remove_dir_all(sandbox_root());
        save_index(&[]);
        ok(
            buf,
            len,
            "隔离库已清空",
            json!({"removed": removed, "count": 0}),
        )
    })
}

// ================= 隔离沙盒 FFI =================

/// 进入隔离沙盒：把隔离项解密到独立沙盒目录并返回清单。
/// 不会恢复原路径，也不会修改隔离索引里的原文件。
#[no_mangle]
pub extern "C" fn quarantine_sandbox_prepare(
    id: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("准备隔离沙盒") {
            return fail(buf, len, -5, &e);
        }
        let Some(id_s) = cstr(id) else {
            return fail(buf, len, -1, "参数为空");
        };
        if !valid_id(&id_s) {
            return fail(buf, len, -1, "隔离项编号不合法");
        }
        match sandbox_prepare_item(&id_s) {
            Ok((m, root, _)) => {
                let mut v = serde_json::to_value(&m).unwrap_or(Value::Null);
                if let Value::Object(ref mut obj) = v {
                    obj.insert("prepared".into(), json!(true));
                    obj.insert("sha_match".into(), json!(true));
                    obj.insert("manifest_path".into(), json!(sandbox_manifest_path(&root).to_string_lossy()));
                }
                ok(buf, len, "隔离沙盒已就绪", v)
            }
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 查询某隔离项的沙盒状态与运行历史（只读）。
#[no_mangle]
pub extern "C" fn quarantine_sandbox_status(
    id: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(id_s) = cstr(id) else {
            return fail(buf, len, -1, "参数为空");
        };
        if !valid_id(&id_s) {
            return fail(buf, len, -1, "隔离项编号不合法");
        }
        let root = sandbox_root().join(&id_s);
        let manifest = sandbox_read_manifest(&root);
        let prepared = manifest.is_some();
        let runs = manifest.as_ref().map(|m| m.runs.len()).unwrap_or(0);
        let item_exists = load_index().iter().any(|i| i.id == id_s);
        ok(
            buf,
            len,
            "隔离沙盒状态",
            json!({
                "id": id_s,
                "prepared": prepared,
                "runs": runs,
                "item_exists": item_exists,
                "manifest": manifest,
            }),
        )
    })
}

/// 在隔离沙盒中以最小环境与独立工作目录运行样本，限时自动终止并记录输出。
#[no_mangle]
pub extern "C" fn quarantine_sandbox_run(
    id: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("在隔离沙盒中运行文件") {
            return fail(buf, len, -5, &e);
        }
        let Some(id_s) = cstr(id) else {
            return fail(buf, len, -1, "参数为空");
        };
        if !valid_id(&id_s) {
            return fail(buf, len, -1, "隔离项编号不合法");
        }
        let idx = load_index();
        let Some(item) = idx.iter().find(|i| i.id == id_s).cloned() else {
            return fail(buf, len, -3, "隔离库里没有这一项");
        };
        let root = sandbox_root().join(&id_s);
        match sandbox_run_with_timeout(&root, &id_s, &item, &qfile(&id_s), SANDBOX_TIMEOUT_MS) {
            Ok(run) => {
                ok(
                    buf,
                    len,
                    if run.timed_out {
                        "沙盒运行超时，已终止"
                    } else {
                        "沙盒运行结束"
                    },
                    json!({
                        "id": id_s,
                        "run": run,
                        "timeout_ms": SANDBOX_TIMEOUT_MS,
                    }),
                )
            }
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 销毁隔离沙盒（删除解密样本、日志与独立目录；不影响隔离库密文）。
#[no_mangle]
pub extern "C" fn quarantine_sandbox_clean(
    id: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("销毁隔离沙盒") {
            return fail(buf, len, -5, &e);
        }
        let Some(id_s) = cstr(id) else {
            return fail(buf, len, -1, "参数为空");
        };
        if !valid_id(&id_s) {
            return fail(buf, len, -1, "隔离项编号不合法");
        }
        let root = sandbox_root().join(&id_s);
        let existed = sandbox_clean_root(&root);
        ok(
            buf,
            len,
            "隔离沙盒已销毁",
            json!({"id": id_s, "cleaned": existed}),
        )
    })
}

#[cfg(test)]
mod sandbox_tests {
    use super::*;

    fn qqt1_wrap(data: &[u8], key: u8) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC1);
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.push(key);
        out.extend(data.iter().map(|b| b ^ key));
        out
    }

    fn sha_hex(data: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn tmp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "qw_sandbox_test_{tag}_{}_{}",
            std::process::id(),
            crate::util::now_millis()
        ));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn sandbox_safe_name_blocks_traversal_and_reserved_chars() {
        assert_eq!(sandbox_safe_name("../../etc/passwd"), "passwd");
        assert_eq!(sandbox_safe_name("C:\\tmp\\bad<>name.exe"), "bad__name.exe");
        assert_eq!(sandbox_safe_name(".."), "sample.bin");
        assert_eq!(sandbox_safe_name(""), "sample.bin");
    }

    #[test]
    fn sandbox_prepare_decrypts_verifies_and_cleans() {
        let root = tmp_root("prep");
        let qsrc = root.with_extension("qqt");
        let data = b"MZ fake sample bytes for sandbox prepare test";
        fs::write(&qsrc, qqt1_wrap(data, 0x5A)).unwrap();
        let item = QItem {
            id: "abc123".into(),
            name: "bad<name>.exe".into(),
            origin: "C:\\Users\\x\\bad.exe".into(),
            size: data.len() as u64,
            time: 1,
            engine: "test".into(),
            reason: "test".into(),
            sha: sha_hex(data),
            restored: false,
        };
        let m = sandbox_prepare_at(&root, "abc123", &item, &qsrc).expect("prepare");
        assert_eq!(m.name, "bad_name_.exe");
        assert_eq!(m.sha256, sha_hex(data));
        let dec = fs::read(&m.sample).unwrap();
        assert_eq!(dec, data);
        assert!(sandbox_read_manifest(&root).is_some());
        assert!(sandbox_clean_root(&root));
        assert!(!root.exists());
        let _ = fs::remove_file(&qsrc);
    }

    #[cfg(unix)]
    #[test]
    fn sandbox_run_captures_output_and_enforces_timeout() {
        use std::os::unix::fs::PermissionsExt;
        let root = tmp_root("run");
        fs::create_dir_all(&root).unwrap();
        let qsrc = root.with_extension("qqt");
        let script = b"#!/bin/sh\necho sandbox-ok\necho err-line >&2\n";
        fs::write(&qsrc, qqt1_wrap(script, 0x33)).unwrap();
        let item = QItem {
            id: "def456".into(),
            name: "probe.sh".into(),
            origin: "/tmp/probe.sh".into(),
            size: script.len() as u64,
            time: 1,
            engine: "test".into(),
            reason: "test".into(),
            sha: sha_hex(script),
            restored: false,
        };
        let run = sandbox_run_with_timeout(&root, "def456", &item, &qsrc, 2000).expect("run");
        assert!(!run.timed_out);
        assert_eq!(run.exit_code, Some(0));
        assert!(run.stdout_tail.contains("sandbox-ok"), "stdout={}", run.stdout_tail);
        assert!(run.stderr_tail.contains("err-line"));

        // 超时用例：另一个样本，sleep 3 秒，限时 250ms
        let slow = b"#!/bin/sh\nsleep 3\n";
        let qsrc2 = root.with_extension("slow.qqt");
        fs::write(&qsrc2, qqt1_wrap(slow, 0x44)).unwrap();
        let item2 = QItem {
            id: "def456".into(),
            name: "slow.sh".into(),
            origin: "/tmp/slow.sh".into(),
            size: slow.len() as u64,
            time: 1,
            engine: "test".into(),
            reason: "test".into(),
            sha: sha_hex(slow),
            restored: false,
        };
        let root2 = tmp_root("timeout");
        fs::create_dir_all(&root2).unwrap();
        let t0 = Instant::now();
        let run2 = sandbox_run_with_timeout(&root2, "def456", &item2, &qsrc2, 250).expect("timeout run");
        assert!(run2.timed_out);
        assert!(t0.elapsed().as_millis() < 3000, "超时终止不应等满 3 秒");
        // 权限位确保样本可执行
        let p = PathBuf::from(&sandbox_read_manifest(&root2).unwrap().sample);
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o500);
        assert!(sandbox_clean_root(&root2));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_file(&qsrc);
        let _ = fs::remove_file(&qsrc2);
    }
}
