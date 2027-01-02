//! 全量配置/数据加密备份与导入。
//!
//! 设计：
//! - 导出文件 `.qwbk`：头部 + 分块 AES-256-GCM 密文（沿用隔离库 QQT2 的
//!   64KB 分块、AES-256-GCM、AAD 绑定序号/长度的做法），密钥用
//!   PBKDF2-HMAC-SHA256(密码, 随机 salt, 120000 轮) 派生。
//! - 明文载荷是标准 ZIP：`_manifest.json` 记录每个文件大小、SHA-256、分类；
//!   同时把 Flutter 的设置项（主题/语言等 SharedPreferences）写成 `flutter_prefs.json`。
//! - 覆盖配置目录下的全部数据：config.json、白名单、隔离库、规则/模型、
//!   修复/勒索/驱动等备份、密码凭据、沙盒以外的运行数据；跳过 sandbox、日志和临时文件。
//! - 导入前先解密到临时目录并校验清单，按勾选的分类（settings/security/
//!   quarantine/rules/backups/other）覆盖，失败自动回滚。

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::ffi::c_char;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::{cstr, fail, ok};

const MAGIC: [u8; 4] = *b"QWBK";
const VERSION: u32 = 1;
const KDF_PBKDF2: u32 = 1;
const ITER: u32 = 120_000;
const BLOCK: usize = 65536;
const TAG: usize = 16;
const MAX_ENTRIES: usize = 100_000;
const MAX_TOTAL: u64 = 64 * 1024 * 1024 * 1024;
const APP_VERSION: &str = "1.4.0";
const SECTIONS: [&str; 6] = [
    "settings",
    "security",
    "quarantine",
    "rules",
    "backups",
    "other",
];

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_bytes(n: usize) -> std::io::Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    getrandom::getrandom(&mut v)
        .map_err(|e| std::io::Error::other(format!("随机数生成失败: {e}")))?;
    Ok(v)
}

fn derive_key(password: &str, salt: &[u8; 16], iter: u32) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2::<HmacSha256>(password.as_bytes(), salt, iter, &mut out)
        .expect("32 字节输出长度合法");
    out
}

fn nonce_for(base: &[u8; 12], idx: u32) -> [u8; 12] {
    let mut n = *base;
    n[8..12].copy_from_slice(&idx.to_be_bytes());
    n
}

fn chunk_aad(id: &[u8; 16], idx: u32, size: u64) -> Vec<u8> {
    let mut a = id.to_vec();
    a.extend_from_slice(&idx.to_be_bytes());
    a.extend_from_slice(&size.to_le_bytes());
    a
}

fn section_of(rel: &str) -> &'static str {
    let r = rel.replace('\\', "/");
    let first = r.split('/').next().unwrap_or("");
    match first {
        "config.json" | "flutter_prefs.json" | "pwd.json" => "settings",
        "whitelist.json" | "realtime.json" | "fs_hips.json" | "wfp_ips.json"
        | "kernel_hips.json" | "cloud_cache.json" => "security",
        "quarantine" | "quarantine.json" => "quarantine",
        "rules" => "rules",
        "hvm_backup" | "ransom_backup" | "system_repair_backup" | "mbr_backup"
        | "dns_backup" | "infection_backup" | "usb_backup" => "backups",
        _ => "other",
    }
}

fn excluded(rel: &str) -> bool {
    let r = rel.replace('\\', "/");
    let parts: Vec<&str> = r.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return true;
    }
    for p in &parts {
        let low = p.to_ascii_lowercase();
        if low == "sandbox" || low == "logs" || low.starts_with(".qwbk-") {
            return true;
        }
    }
    let name = *parts.last().unwrap_or(&"");
    let low = name.to_ascii_lowercase();
    low == "bg.log"
        || low == "sensor_dump.txt"
        || low.ends_with(".log")
        || low.ends_with(".tmp")
        || low.ends_with(".lock")
        || low.ends_with(".pid")
        || low.ends_with(".part")
        || low.ends_with(".bak")
}

fn safe_rel(raw: &str) -> Option<String> {
    let r = raw.replace('\\', "/");
    let mut out: Vec<String> = Vec::new();
    for comp in Path::new(&r).components() {
        match comp {
            Component::Normal(s) => out.push(s.to_string_lossy().to_string()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out.join("/"))
    }
}

fn collect_files(dir: &Path, base: &Path, out: &mut Vec<String>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let Ok(meta) = fs::symlink_metadata(&p) else { continue };
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = match p.strip_prefix(base) {
            Ok(r) => r.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };
        if meta.is_dir() {
            if excluded(&format!("{rel}/x")) {
                continue;
            }
            collect_files(&p, base, out);
        } else if meta.is_file() && !excluded(&rel) {
            out.push(rel);
        }
    }
}

fn sha256_file(path: &Path) -> std::io::Result<(String, u64)> {
    let mut f = fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 65536];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        size += n as u64;
    }
    Ok((hex(&h.finalize()), size))
}

struct Header {
    iter: u32,
    salt: [u8; 16],
    id: [u8; 16],
    size: u64,
    nonce: [u8; 12],
}

fn write_header(out: &mut impl Write, h: &Header) -> std::io::Result<()> {
    out.write_all(&MAGIC)?;
    out.write_all(&VERSION.to_le_bytes())?;
    out.write_all(&KDF_PBKDF2.to_le_bytes())?;
    out.write_all(&h.iter.to_le_bytes())?;
    out.write_all(&h.salt)?;
    out.write_all(&h.id)?;
    out.write_all(&h.size.to_le_bytes())?;
    out.write_all(&h.nonce)?;
    Ok(())
}

struct EncryptedInfo {
    bytes: u64,
    sha256: String,
}

fn encrypt_zip(zip_path: &Path, dst: &Path, password: &str) -> Result<EncryptedInfo, String> {
    let orig = fs::metadata(zip_path).map_err(|e| format!("读取临时包失败: {e}"))?.len();
    let salt_v = random_bytes(16).map_err(|e| e.to_string())?;
    let id_v = random_bytes(16).map_err(|e| e.to_string())?;
    let nonce_v = random_bytes(12).map_err(|e| e.to_string())?;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_v);
    let mut id = [0u8; 16];
    id.copy_from_slice(&id_v);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_v);
    let header = Header { iter: ITER, salt, id, size: orig, nonce };
    let key = derive_key(password, &salt, ITER);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("初始化加密失败: {e}"))?;

    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let tmp = dst.with_extension("qwbk.part");
    {
        let mut out = fs::File::create(&tmp).map_err(|e| format!("创建备份文件失败: {e}"))?;
        let mut hasher = Sha256::new();
        let mut head_buf = Vec::with_capacity(68);
        write_header(&mut head_buf, &header).map_err(|e| e.to_string())?;
        out.write_all(&head_buf).map_err(|e| e.to_string())?;
        hasher.update(&head_buf);

        let mut src = fs::File::open(zip_path).map_err(|e| format!("打开临时包失败: {e}"))?;
        let mut buf = vec![0u8; BLOCK];
        let mut idx = 0u32;
        loop {
            let n = src.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            let nonce_i = nonce_for(&nonce, idx);
            let ct = cipher
                .encrypt(
                    aes_gcm::Nonce::from_slice(&nonce_i),
                    Payload { msg: &buf[..n], aad: &chunk_aad(&id, idx, orig) },
                )
                .map_err(|e| format!("加密失败: {e}"))?;
            out.write_all(&(ct.len() as u32).to_le_bytes()).map_err(|e| e.to_string())?;
            out.write_all(&ct).map_err(|e| e.to_string())?;
            hasher.update(&(ct.len() as u32).to_le_bytes());
            hasher.update(&ct);
            idx = idx.saturating_add(1);
        }
        out.flush().map_err(|e| e.to_string())?;
        let bytes = 68 + out.metadata().map(|m| m.len()).unwrap_or(0);
        drop(out);
        fs::rename(&tmp, dst).map_err(|e| format!("写入备份文件失败: {e}"))?;
        Ok(EncryptedInfo { bytes: bytes - 68, sha256: hex(&hasher.finalize()) })
    }
}

fn decrypt_zip(src: &Path, password: &str, dst_zip: &Path) -> Result<Header, String> {
    let mut f = fs::File::open(src).map_err(|e| format!("打开备份文件失败: {e}"))?;
    // 先读 64 字节判断，然后补读 4 字节 nonce 尾部，保持固定 68 字节头
    let mut head = [0u8; 68];
    f.read_exact(&mut head).map_err(|_| "备份文件过短或不完整".to_string())?;
    let header = read_header(&head)?;
    let orig = header.size;
    if orig > MAX_TOTAL {
        return Err("备份声明体积过大，已拒绝".into());
    }
    let key = derive_key(password, &header.salt, header.iter);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("初始化解密失败: {e}"))?;
    let mut out = fs::File::create(dst_zip).map_err(|e| format!("创建临时文件失败: {e}"))?;
    let mut buf = vec![0u8; BLOCK];
    let mut produced = 0u64;
    let mut idx = 0u32;
    loop {
        let mut len_b = [0u8; 4];
        match f.read_exact(&mut len_b) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("读取备份块失败: {e}")),
        }
        let clen = u32::from_le_bytes(len_b) as usize;
        if clen == 0 || clen > BLOCK + TAG {
            return Err("备份块长度异常，文件可能已损坏".into());
        }
        let mut ct = vec![0u8; clen];
        f.read_exact(&mut ct).map_err(|_| "备份文件被截断".to_string())?;
        let nonce_i = nonce_for(&header.nonce, idx);
        let pt = cipher
            .decrypt(
                aes_gcm::Nonce::from_slice(&nonce_i),
                Payload { msg: &ct, aad: &chunk_aad(&header.id, idx, orig) },
            )
            .map_err(|_| "密码错误或备份文件已损坏（GCM 校验失败）".to_string())?;
        produced += pt.len() as u64;
        if produced > orig {
            return Err("备份明文长度超过声明值".into());
        }
        out.write_all(&pt).map_err(|e| format!("写出临时文件失败: {e}"))?;
        idx = idx.saturating_add(1);
    }
    out.flush().map_err(|e| e.to_string())?;
    if produced != orig {
        return Err("备份文件不完整（长度不符）".into());
    }
    // 分块结束不应还有多余字节
    let mut extra = [0u8; 1];
    if matches!(f.read(&mut extra), Ok(n) if n > 0) {
        return Err("备份文件末尾包含多余数据".into());
    }
    Ok(header)
}

fn read_header(head: &[u8; 68]) -> Result<Header, String> {
    if head[0..4] != MAGIC {
        return Err("不是 QWGuard 加密配置备份（缺少 QWBK 文件头）".into());
    }
    let ver = u32::from_le_bytes(head[4..8].try_into().unwrap());
    if ver != VERSION {
        return Err(format!("不支持的备份格式版本: {ver}"));
    }
    let kdf = u32::from_le_bytes(head[8..12].try_into().unwrap());
    if kdf != KDF_PBKDF2 {
        return Err("不支持的密钥派生算法".into());
    }
    let iter = u32::from_le_bytes(head[12..16].try_into().unwrap());
    if !(10_000..=2_000_000).contains(&iter) {
        return Err("备份文件 KDF 轮数异常".into());
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&head[16..32]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&head[32..48]);
    let size = u64::from_le_bytes(head[48..56].try_into().unwrap());
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&head[56..68]);
    Ok(Header { iter, salt, id, size, nonce })
}

fn temp_work(prefix: &str) -> std::io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!(
        "qwguard-{prefix}-{}-{}",
        std::process::id(),
        hex(&random_bytes(4).unwrap_or_else(|_| vec![0; 4]))
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn extract_zip_entries(
    zip_path: &Path,
    extract_dir: &Path,
    selected: &Option<std::collections::HashSet<String>>,
    evaluate: &mut dyn FnMut(&str, u64, &str, &Path) -> Result<(), String>,
) -> Result<(Value, Vec<(String, String, u64)>), String> {
    let file = fs::File::open(zip_path).map_err(|e| format!("打开 ZIP 失败: {e}"))?;
    let mut za = zip::ZipArchive::new(file).map_err(|e| format!("备份不是有效的 ZIP 容器: {e}"))?;
    if za.len() > MAX_ENTRIES {
        return Err("备份内文件数量过多".into());
    }
    // 先读 _manifest.json
    let manifest: Value = {
        let mut mf = za.by_name("_manifest.json").map_err(|_| "备份缺少清单 _manifest.json".to_string())?;
        let mut s = String::new();
        mf.read_to_string(&mut s).map_err(|e| format!("读取清单失败: {e}"))?;
        serde_json::from_str(&s).map_err(|e| format!("备份清单格式错误: {e}"))?
    };
    if manifest.get("format").and_then(|v| v.as_u64()) != Some(1)
        || manifest.get("app").and_then(|v| v.as_str()) != Some("QWGuard")
    {
        return Err("备份清单格式/来源不匹配".into());
    }
    let mut meta_map: std::collections::HashMap<String, (String, u64)> = std::collections::HashMap::new();
    if let Some(arr) = manifest.get("entries").and_then(|v| v.as_array()) {
        for e in arr {
            let p = e.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let sha = e.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
            let sz = e.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            if let Some(safe) = safe_rel(p) {
                meta_map.insert(safe, (sha.to_string(), sz));
            }
        }
    }

    fs::create_dir_all(extract_dir).map_err(|e| format!("创建解压目录失败: {e}"))?;
    let mut total = 0u64;
    let mut extracted: Vec<(String, String, u64)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for i in 0..za.len() {
        let mut entry = za.by_index(i).map_err(|e| format!("读取 ZIP 条目失败: {e}"))?;
        let raw_name = entry.name().to_string();
        let name = raw_name.trim_end_matches('/').to_string();
        if name.is_empty() || name == "_manifest.json" {
            continue;
        }
        // 拒绝符号链接等特殊文件
        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            let kind = mode & 0o170000;
            if kind != 0 && kind != 0o100000 && kind != 0o040000 {
                return Err(format!("备份包含链接或特殊文件: {name}"));
            }
        }
        let Some(rel) = safe_rel(&name) else {
            return Err(format!("备份包含不安全路径: {name}"));
        };
        if !seen.insert(rel.clone()) {
            return Err(format!("备份包含重复路径: {rel}"));
        }
        if entry.is_dir() {
            continue;
        }
        let sec = section_of(&rel);
        let Some((want_sha, want_size)) = meta_map.get(&rel).cloned() else {
            return Err(format!("清单缺少文件记录: {rel}"));
        };
        let take = selected.as_ref().map(|s| s.contains(sec)).unwrap_or(true);
        let mut h = Sha256::new();
        let mut size = 0u64;
        let mut sink: Option<fs::File> = None;
        if take {
            let dst = extract_dir.join(&rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
            }
            sink = Some(fs::File::create(&dst).map_err(|e| format!("写入临时文件失败: {e}"))?);
        }
        let mut buf = vec![0u8; 65536];
        loop {
            let n = entry.read(&mut buf).map_err(|e| format!("读取 ZIP 条目失败: {e}"))?;
            if n == 0 {
                break;
            }
            size += n as u64;
            total += n as u64;
            if size > MAX_TOTAL || total > MAX_TOTAL {
                return Err("备份解压后体积过大".into());
            }
            if size > want_size {
                return Err(format!("文件大小超出清单声明: {rel}"));
            }
            h.update(&buf[..n]);
            if let Some(f) = sink.as_mut() {
                f.write_all(&buf[..n]).map_err(|e| format!("写入临时文件失败: {e}"))?;
            }
        }
        if size != want_size {
            return Err(format!("文件大小与清单不符: {rel}"));
        }
        if !want_sha.is_empty() && !want_sha.eq_ignore_ascii_case(&hex(&h.finalize())) {
            return Err(format!("文件 SHA-256 校验失败: {rel}"));
        }
        if take {
            extracted.push((rel.clone(), sec.to_string(), size));
            evaluate(&rel, size, sec, &extract_dir.join(&rel))?;
        }
    }
    Ok((manifest, extracted))
}

// ======================= FFI =======================

/// 导出加密配置：req = {"path": "...", "password": "...", "prefs": {...}}
#[no_mangle]
pub extern "C" fn config_backup_export(
    req: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(req_s) = cstr(req) else {
            return fail(buf, len, -1, "参数为空");
        };
        let v: Value = match serde_json::from_str(&req_s) {
            Ok(v) => v,
            Err(e) => return fail(buf, len, -1, &format!("请求格式错误: {e}")),
        };
        let path_s = v.get("path").and_then(|x| x.as_str()).unwrap_or("").trim();
        let password = v.get("password").and_then(|x| x.as_str()).unwrap_or("");
        if path_s.is_empty() {
            return fail(buf, len, -1, "请选择备份保存路径");
        }
        if password.len() < 6 {
            return fail(buf, len, -1, "备份密码至少 6 位");
        }
        let dst = PathBuf::from(path_s);
        if dst.is_dir() {
            return fail(buf, len, -1, "目标路径是目录");
        }
        if let Some(parent) = dst.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(e) = fs::create_dir_all(parent) {
                    return fail(buf, len, -3, &format!("无法创建目录: {e}"));
                }
            }
        }
        let extra_prefs = v.get("prefs").cloned().unwrap_or(Value::Null);
        let prefs_included = extra_prefs.is_object()
            && extra_prefs.as_object().map(|m| !m.is_empty()).unwrap_or(false);

        let work = match temp_work("export") {
            Ok(d) => d,
            Err(e) => return fail(buf, len, -3, &format!("创建临时目录失败: {e}")),
        };
        let zip_path = work.join("payload.zip");
        let result: Result<Value, String> = (|| {
            let cfg = crate::ext::cfg_dir();
            fs::create_dir_all(&cfg).map_err(|e| format!("配置目录不可用: {e}"))?;
            let mut files = Vec::new();
            collect_files(&cfg, &cfg, &mut files);
            // 排除导出目标本身（如果在配置目录里）
            let dst_cmp = dst.canonicalize().ok();
            let dst_parent_cmp = dst
                .parent()
                .and_then(|p| p.canonicalize().ok())
                .and_then(|p| dst.file_name().map(|n| p.join(n)));
            files.retain(|rel| {
                let p = cfg.join(rel);
                if let Some(d) = &dst_cmp {
                    if p.canonicalize().ok().as_ref() == Some(d) {
                        return false;
                    }
                }
                if let Some(d) = &dst_parent_cmp {
                    if p.canonicalize().ok().as_ref() == Some(d) {
                        return false;
                    }
                }
                true
            });
            files.sort();

            let zf = fs::File::create(&zip_path).map_err(|e| format!("创建临时 ZIP 失败: {e}"))?;
            let mut zw = zip::ZipWriter::new(zf);
            let mut entries: Vec<Value> = Vec::new();
            let mut section_stats: std::collections::BTreeMap<&'static str, (u64, u64)> =
                SECTIONS.iter().map(|s| (*s, (0u64, 0u64))).collect();
            let mut total_bytes = 0u64;

            let mut write_entry = |rel: &str, data_src: Option<&Path>, bytes: &[u8]| -> Result<(String, u64), String> {
                let opts = zip::write::SimpleFileOptions::default()
                    .compression_method(if rel.ends_with(".qqt") || rel.ends_with(".7z") || rel.ends_with(".zip") {
                        zip::CompressionMethod::Stored
                    } else {
                        zip::CompressionMethod::Deflated
                    })
                    .unix_permissions(0o644);
                zw.start_file(rel, opts).map_err(|e| format!("写 ZIP 失败: {e}"))?;
                let mut h = Sha256::new();
                let mut size = 0u64;
                if let Some(src) = data_src {
                    let mut f = fs::File::open(src).map_err(|e| format!("读取 {rel} 失败: {e}"))?;
                    let mut b = vec![0u8; 65536];
                    loop {
                        let n = f.read(&mut b).map_err(|e| format!("读取 {rel} 失败: {e}"))?;
                        if n == 0 {
                            break;
                        }
                        zw.write_all(&b[..n]).map_err(|e| format!("写 ZIP 失败: {e}"))?;
                        h.update(&b[..n]);
                        size += n as u64;
                    }
                } else {
                    zw.write_all(bytes).map_err(|e| format!("写 ZIP 失败: {e}"))?;
                    h.update(bytes);
                    size = bytes.len() as u64;
                }
                Ok((hex(&h.finalize()), size))
            };

            if prefs_included {
                let text = serde_json::to_string_pretty(&extra_prefs).unwrap_or_else(|_| "{}".into());
                let (sha, size) = write_entry("flutter_prefs.json", None, text.as_bytes())?;
                let sec = section_of("flutter_prefs.json");
                entries.push(json!({"path":"flutter_prefs.json","size":size,"sha256":sha,"section":sec}));
                if let Some(st) = section_stats.get_mut(sec) {
                    st.0 += 1;
                    st.1 += size;
                }
                total_bytes += size;
            }
            for rel in &files {
                let src = cfg.join(rel);
                let (sha, size) = match write_entry(rel, Some(&src), &[]) {
                    Ok(v) => v,
                    Err(e) => return Err(e),
                };
                let sec = section_of(rel);
                entries.push(json!({"path":rel,"size":size,"sha256":sha,"section":sec}));
                if let Some(st) = section_stats.get_mut(sec) {
                    st.0 += 1;
                    st.1 += size;
                }
                total_bytes += size;
            }
            let mut sections_json = serde_json::Map::new();
            for (k, (cnt, bytes)) in &section_stats {
                sections_json.insert(
                    (*k).to_string(),
                    json!({"count": cnt, "bytes": bytes}),
                );
            }
            let manifest = json!({
                "format": 1,
                "app": "QWGuard",
                "app_version": APP_VERSION,
                "created_at": now_secs(),
                "platform": std::env::consts::OS,
                "prefs_included": prefs_included,
                "file_count": entries.len(),
                "total_bytes": total_bytes,
                "sections": sections_json,
                "entries": entries,
            });
            let mopts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .unix_permissions(0o644);
            zw.start_file("_manifest.json", mopts).map_err(|e| format!("写入清单失败: {e}"))?;
            zw.write_all(manifest.to_string().as_bytes())
                .map_err(|e| format!("写入清单失败: {e}"))?;
            zw.finish().map_err(|e| format!("完成 ZIP 失败: {e}"))?;

            let info = encrypt_zip(&zip_path, &dst, password)?;
            Ok(json!({
                "path": dst.to_string_lossy(),
                "bytes": info.bytes,
                "sha256": info.sha256,
                "file_count": entries.len(),
                "total_bytes": total_bytes,
                "prefs_included": prefs_included,
                "created_at": now_secs(),
                "sections": section_stats.iter().map(|(k,(c,b))| json!({"key":k,"count":c,"bytes":b})).collect::<Vec<_>>(),
            }))
        })();
        let _ = fs::remove_dir_all(&work);
        match result {
            Ok(data) => ok(buf, len, "加密配置已导出", data),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 预检加密配置：req = {"path": "...", "password": "..."}
#[no_mangle]
pub extern "C" fn config_backup_inspect(
    req: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(req_s) = cstr(req) else {
            return fail(buf, len, -1, "参数为空");
        };
        let v: Value = match serde_json::from_str(&req_s) {
            Ok(v) => v,
            Err(e) => return fail(buf, len, -1, &format!("请求格式错误: {e}")),
        };
        let path_s = v.get("path").and_then(|x| x.as_str()).unwrap_or("").trim();
        let password = v.get("password").and_then(|x| x.as_str()).unwrap_or("");
        if path_s.is_empty() || password.is_empty() {
            return fail(buf, len, -1, "请填写备份路径和密码");
        }
        let src = PathBuf::from(path_s);
        if !src.is_file() {
            return fail(buf, len, -1, "备份文件不存在");
        }
        let work = match temp_work("inspect") {
            Ok(d) => d,
            Err(e) => return fail(buf, len, -3, &format!("创建临时目录失败: {e}")),
        };
        let zip_path = work.join("payload.zip");
        let result: Result<Value, String> = (|| {
            let _header = decrypt_zip(&src, password, &zip_path)?;
            let mut noop = |_rel: &str, _size: u64, _sec: &str, _p: &Path| Ok(());
            let empty_sel: Option<std::collections::HashSet<String>> = Some(std::collections::HashSet::new());
            let (manifest, _) = extract_zip_entries(&zip_path, &work.join("extract"), &empty_sel, &mut noop)?;
            let mut section_map: std::collections::BTreeMap<String, (u64, u64)> =
                SECTIONS.iter().map(|s| (s.to_string(), (0u64, 0u64))).collect();
            let mut file_count = 0u64;
            let mut total_bytes = 0u64;
            if let Some(arr) = manifest.get("entries").and_then(|x| x.as_array()) {
                for e in arr {
                    let sec = e.get("section").and_then(|x| x.as_str()).unwrap_or("other").to_string();
                    let sz = e.get("size").and_then(|x| x.as_u64()).unwrap_or(0);
                    if let Some(st) = section_map.get_mut(&sec) {
                        st.0 += 1;
                        st.1 += sz;
                    }
                    file_count += 1;
                    total_bytes += sz;
                }
            }
            let enc_bytes = fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
            Ok(json!({
                "format": manifest.get("format").cloned().unwrap_or(json!(1)),
                "app_version": manifest.get("app_version").cloned().unwrap_or(Value::Null),
                "created_at": manifest.get("created_at").cloned().unwrap_or(Value::Null),
                "platform": manifest.get("platform").cloned().unwrap_or(Value::Null),
                "file_count": file_count,
                "total_bytes": total_bytes,
                "encrypted_bytes": enc_bytes,
                "prefs_included": manifest.get("prefs_included").and_then(|x| x.as_bool()).unwrap_or(false),
                "sections": SECTIONS.iter().map(|s| {
                    let (c,b) = section_map.get(*s).cloned().unwrap_or((0,0));
                    json!({"key": s, "count": c, "bytes": b})
                }).collect::<Vec<_>>(),
            }))
        })();
        let _ = fs::remove_dir_all(&work);
        match result {
            Ok(data) => ok(buf, len, "备份校验通过", data),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

fn copy_tree_selected(
    cfg: &Path,
    rel_dir: &Path,
    selected: &std::collections::HashSet<String>,
    rollback: &Path,
    out: &mut Vec<String>,
) -> Result<(), String> {
    let dir = cfg.join(rel_dir);
    let Ok(rd) = fs::read_dir(&dir) else { return Ok(()) };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(meta) = fs::symlink_metadata(&p) else { continue };
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = match p.strip_prefix(cfg) {
            Ok(r) => r.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };
        if excluded(&rel) {
            continue;
        }
        if meta.is_dir() {
            copy_tree_selected(cfg, Path::new(&rel), selected, rollback, out)?;
        } else if meta.is_file() {
            let sec = section_of(&rel);
            if sec != "other" && selected.contains(sec) {
                let dst = rollback.join(&rel);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent).map_err(|e| format!("创建回滚目录失败: {e}"))?;
                }
                fs::copy(&p, &dst).map_err(|e| format!("备份当前文件失败 {rel}: {e}"))?;
                out.push(rel);
            }
        }
    }
    Ok(())
}

/// 导入加密配置：req = {"path": "...", "password": "...", "sections": ["settings", ...]}
#[no_mangle]
pub extern "C" fn config_backup_import(
    req: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("导入加密配置") {
            return fail(buf, len, -5, &e);
        }
        let Some(req_s) = cstr(req) else {
            return fail(buf, len, -1, "参数为空");
        };
        let v: Value = match serde_json::from_str(&req_s) {
            Ok(v) => v,
            Err(e) => return fail(buf, len, -1, &format!("请求格式错误: {e}")),
        };
        let path_s = v.get("path").and_then(|x| x.as_str()).unwrap_or("").trim();
        let password = v.get("password").and_then(|x| x.as_str()).unwrap_or("");
        if path_s.is_empty() || password.is_empty() {
            return fail(buf, len, -1, "请填写备份路径和密码");
        }
        let src = PathBuf::from(path_s);
        if !src.is_file() {
            return fail(buf, len, -1, "备份文件不存在");
        }
        let selected: std::collections::HashSet<String> = match v.get("sections").and_then(|x| x.as_array()) {
            Some(arr) if !arr.is_empty() => arr
                .iter()
                .filter_map(|x| x.as_str())
                .filter(|s| SECTIONS.contains(s))
                .map(|s| s.to_string())
                .collect(),
            _ => SECTIONS.iter().map(|s| s.to_string()).collect(),
        };
        if selected.is_empty() {
            return fail(buf, len, -1, "没有选择要导入的数据项");
        }

        let work = match temp_work("import") {
            Ok(d) => d,
            Err(e) => return fail(buf, len, -3, &format!("创建临时目录失败: {e}")),
        };
        let zip_path = work.join("payload.zip");
        let extract_dir = work.join("extract");
        let rollback_dir = work.join("rollback");
        let cfg = crate::ext::cfg_dir();
        let result: Result<Value, String> = (|| {
            fs::create_dir_all(&cfg).map_err(|e| format!("配置目录不可用: {e}"))?;
            let _header = decrypt_zip(&src, password, &zip_path)?;
            let mut noop = |_rel: &str, _size: u64, _sec: &str, _p: &Path| Ok(());
            let (manifest, extracted) = extract_zip_entries(&zip_path, &extract_dir, &Some(selected.clone()), &mut noop)?;

            // 只恢复被选中且非 other 的旧文件先备份到 rollback
            fs::create_dir_all(&rollback_dir).map_err(|e| format!("创建回滚目录失败: {e}"))?;
            let mut existing: Vec<String> = Vec::new();
            copy_tree_selected(&cfg, Path::new(""), &selected, &rollback_dir, &mut existing)?;

            // 读取 flutter_prefs.json（如果选中 settings）
            let mut prefs: Value = Value::Null;
            if selected.contains("settings") {
                let pf = extract_dir.join("flutter_prefs.json");
                if let Ok(s) = fs::read_to_string(&pf) {
                    if let Ok(j) = serde_json::from_str::<Value>(&s) {
                        prefs = j;
                    }
                }
            }

            let mut restored: Vec<String> = Vec::new();
            let mut restored_bytes = 0u64;
            let mut section_restored: std::collections::BTreeMap<String, u64> =
                selected.iter().map(|s| (s.clone(), 0)).collect();
            let apply: Result<(), String> = (|| {
                // 删除被选中分类的旧文件（other 不删，避免误删未纳入备份的运行文件）
                for rel in &existing {
                    let p = cfg.join(rel);
                    if p.is_file() {
                        let _ = fs::remove_file(&p);
                    }
                }
                for (rel, sec, size) in &extracted {
                    if rel == "flutter_prefs.json" {
                        continue;
                    }
                    let from = extract_dir.join(rel);
                    if !from.is_file() {
                        continue;
                    }
                    let to = cfg.join(rel);
                    if let Some(parent) = to.parent() {
                        fs::create_dir_all(parent).map_err(|e| format!("创建目录失败 {rel}: {e}"))?;
                    }
                    let tmp = to.with_extension("qwbk-new");
                    fs::copy(&from, &tmp).map_err(|e| format!("写入失败 {rel}: {e}"))?;
                    fs::rename(&tmp, &to).map_err(|e| format!("替换失败 {rel}: {e}"))?;
                    restored.push(rel.clone());
                    restored_bytes += *size;
                    if let Some(c) = section_restored.get_mut(sec) {
                        *c += 1;
                    }
                }
                Ok(())
            })();
            if let Err(e) = apply {
                // 回滚：删除已恢复的文件，恢复 rollback
                for rel in &restored {
                    let _ = fs::remove_file(cfg.join(rel));
                }
                for rel in &existing {
                    let from = rollback_dir.join(rel);
                    let to = cfg.join(rel);
                    if let Some(parent) = to.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if from.is_file() {
                        let _ = fs::copy(&from, &to);
                    }
                }
                return Err(format!("导入失败，已回滚：{e}"));
            }
            let sections_json: Vec<Value> = SECTIONS
                .iter()
                .map(|s| {
                    let count = *section_restored.get(*s).unwrap_or(&0);
                    let bytes = manifest
                        .get("sections")
                        .and_then(|x| x.get(*s))
                        .and_then(|x| x.get("bytes"))
                        .and_then(|x| x.as_u64())
                        .unwrap_or(0);
                    json!({"key": s, "count": count, "bytes": bytes})
                })
                .collect();
            Ok(json!({
                "restored": restored.len(),
                "bytes": restored_bytes,
                "sections": sections_json,
                "prefs": prefs,
                "created_at": manifest.get("created_at").cloned().unwrap_or(Value::Null),
                "app_version": manifest.get("app_version").cloned().unwrap_or(Value::Null),
                "restart_required": true,
            }))
        })();
        let _ = fs::remove_dir_all(&work);
        match result {
            Ok(data) => ok(buf, len, "配置导入完成，重启后全部生效", data),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_inspect_import_roundtrip() {
        let _state_guard = crate::STATE_DIR_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("qwguard-cfgtest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let cfg = base.join("cfg");
        fs::create_dir_all(cfg.join("rules")).unwrap();
        fs::create_dir_all(cfg.join("sandbox").join("x")).unwrap();
        fs::write(cfg.join("config.json"), r#"{"theme":"dark","cloud_api_key":"secret"}"#).unwrap();
        fs::write(cfg.join("whitelist.json"), r#"["C:/a.exe"]"#).unwrap();
        fs::write(cfg.join("rules").join("a.yar"), "rule a { condition: false }").unwrap();
        fs::write(cfg.join("sandbox").join("x").join("tmp.txt"), "skip me").unwrap();
        crate::set_state_dir_override(cfg.clone());
        let out = base.join("backup.qwbk");
        let req = json!({"path": out.to_string_lossy(), "password": "abc12345", "prefs": {"theme_option": "dark", "lang": "zh"}});
        let mut buf = vec![0u8; 65536];
        let rc = config_backup_export(
            std::ffi::CString::new(req.to_string()).unwrap().as_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
        );
        assert_eq!(rc, 0, "export failed: {}", String::from_utf8_lossy(&buf));
        assert!(out.is_file());
        // 错误密码应失败
        let bad = json!({"path": out.to_string_lossy(), "password": "wrongpass"});
        let rc_bad = config_backup_inspect(
            std::ffi::CString::new(bad.to_string()).unwrap().as_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
        );
        assert_ne!(rc_bad, 0);
        let ins = json!({"path": out.to_string_lossy(), "password": "abc12345"});
        let rc2 = config_backup_inspect(
            std::ffi::CString::new(ins.to_string()).unwrap().as_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
        );
        assert_eq!(rc2, 0, "inspect failed: {}", String::from_utf8_lossy(&buf));
        let v: Value = serde_json::from_slice(&buf[..buf.iter().position(|b| *b == 0).unwrap_or(buf.len())]).unwrap();
        assert_eq!(v["data"]["prefs_included"], true);
        // 改坏现有文件后导入应恢复
        fs::write(cfg.join("config.json"), "{}").unwrap();
        let imp = json!({"path": out.to_string_lossy(), "password": "abc12345"});
        let rc3 = config_backup_import(
            std::ffi::CString::new(imp.to_string()).unwrap().as_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
        );
        assert_eq!(rc3, 0, "import failed: {}", String::from_utf8_lossy(&buf));
        let restored = fs::read_to_string(cfg.join("config.json")).unwrap();
        assert!(restored.contains("secret"));
        let v: Value = serde_json::from_slice(&buf[..buf.iter().position(|b| *b == 0).unwrap_or(buf.len())]).unwrap();
        assert_eq!(v["data"]["prefs"]["lang"], "zh");
        assert!(cfg.join("rules").join("a.yar").is_file());
        crate::clear_state_dir_override();
        let _ = fs::remove_dir_all(&base);
    }
}
