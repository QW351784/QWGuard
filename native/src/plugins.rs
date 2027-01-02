//! QW 插件：`.qwp`（ZIP）导入、清单/哈希/版本校验、已安装列表与卸载。
//!
//! 包结构：
//! - `plugin.json`：format=1、id、name、version、min_app_version、author、
//!   description、files[{path,size,sha256}]；
//! - 其余文件必须与 `files` 清单逐项一致（大小 + SHA-256），不允许清单外文件。
//! - 安装后写入 `<配置目录>/plugins/<id>/manifest.json` 与 `files/`。

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::c_char;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::{cstr, fail, ok};

const APP_VERSION: &str = "1.4.0";
const MAX_ENTRIES: usize = 512;
const MAX_FILE_SIZE: u64 = 64 * 1024 * 1024;
const MAX_TOTAL: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginMeta {
    pub format: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub min_app_version: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub files: Vec<PluginFile>,
    #[serde(default)]
    pub installed_at: u64,
    #[serde(default)]
    pub package_sha256: String,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn plugins_root() -> PathBuf {
    crate::ext::cfg_dir().join("plugins")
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

fn valid_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 || id.starts_with('.') || id.contains("..") {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.trim().split(['-', '+']).next()?;
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut nums = [0u64; 3];
    for (i, p) in parts.iter().enumerate() {
        let n = p.parse::<u64>().ok()?;
        if i < 3 {
            nums[i] = n;
        }
    }
    Some((nums[0], nums[1], nums[2]))
}

fn version_cmp(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    Some(parse_version(a)?.cmp(&parse_version(b)?))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex(&h.finalize())
}

fn read_installed(id: &str) -> Option<PluginMeta> {
    let p = plugins_root().join(id).join("manifest.json");
    let s = fs::read_to_string(p).ok()?;
    let mut m: PluginMeta = serde_json::from_str(&s).ok()?;
    if m.id != id {
        return None;
    }
    m.files.clear();
    Some(m)
}

fn all_installed_meta() -> Vec<PluginMeta> {
    let root = plugins_root();
    let Ok(rd) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        if let Some(m) = read_installed(&name) {
            out.push(m);
        }
    }
    out.sort_by(|a, b| b.installed_at.cmp(&a.installed_at).then(a.name.cmp(&b.name)));
    out
}

fn meta_json(m: &PluginMeta) -> Value {
    json!({
        "id": m.id,
        "name": m.name,
        "version": m.version,
        "min_app_version": m.min_app_version,
        "author": m.author,
        "description": m.description,
        "installed_at": m.installed_at,
        "package_sha256": m.package_sha256,
    })
}

fn parse_manifest(bytes: &[u8]) -> Result<PluginMeta, String> {
    let mut m: PluginMeta = serde_json::from_slice(bytes).map_err(|e| format!("plugin.json 格式错误: {e}"))?;
    if m.format != 1 {
        return Err(format!("不支持的插件包格式版本: {}", m.format));
    }
    if !valid_id(&m.id) {
        return Err("插件 ID 非法（只允许字母、数字、点、短横、下划线）".into());
    }
    if m.name.trim().is_empty() || m.name.len() > 80 {
        return Err("插件名称不能为空且不超过 80 字".into());
    }
    if parse_version(&m.version).is_none() {
        return Err(format!("插件版本号无效: {}", m.version));
    }
    if m.min_app_version.trim().is_empty() {
        m.min_app_version = "1.0.0".into();
    }
    if parse_version(&m.min_app_version).is_none() {
        return Err(format!("最低管家版本号无效: {}", m.min_app_version));
    }
    if version_cmp(&m.min_app_version, APP_VERSION) == Some(std::cmp::Ordering::Greater) {
        return Err(format!(
            "插件要求管家版本 {} 及以上，当前为 {}",
            m.min_app_version, APP_VERSION
        ));
    }
    if m.files.is_empty() {
        return Err("插件清单 files 不能为空".into());
    }
    if m.files.len() > MAX_ENTRIES {
        return Err("插件文件数量过多".into());
    }
    let mut seen = HashSet::new();
    for f in &m.files {
        let Some(rel) = safe_rel(&f.path) else {
            return Err(format!("插件包含不安全路径: {}", f.path));
        };
        if rel != f.path.replace('\\', "/") || rel == "plugin.json" || rel == "_manifest.json" {
            return Err(format!("插件文件路径非法: {}", f.path));
        }
        if !seen.insert(rel.clone()) {
            return Err(format!("插件清单包含重复文件: {rel}"));
        }
        if f.sha256.len() != 64 || !f.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("插件文件 SHA-256 格式错误: {rel}"));
        }
        if f.size > MAX_FILE_SIZE {
            return Err(format!("插件文件过大: {rel}"));
        }
    }
    Ok(m)
}

/// 已安装插件列表
#[no_mangle]
pub extern "C" fn plugins_list(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let list = all_installed_meta();
        let items: Vec<Value> = list.iter().map(meta_json).collect();
        ok(
            buf,
            len,
            "插件列表",
            json!({"count": items.len(), "plugins": items, "app_version": APP_VERSION}),
        )
    })
}

/// 导入/安装插件：req = {"path": "...", "replace": false}
#[no_mangle]
pub extern "C" fn plugins_install(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("安装插件") {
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
        if path_s.is_empty() {
            return fail(buf, len, -1, "请选择插件包路径");
        }
        let src = PathBuf::from(path_s);
        if !src.is_file() {
            return fail(buf, len, -1, "插件包不存在");
        }
        let ext_ok = src
            .extension()
            .map(|e| e.to_string_lossy().eq_ignore_ascii_case("qwp"))
            .unwrap_or(false);
        if !ext_ok {
            return fail(buf, len, -1, "插件包必须是 .qwp 格式");
        }

        let result: Result<Value, String> = (|| {
            let bytes = fs::read(&src).map_err(|e| format!("读取插件包失败: {e}"))?;
            if bytes.len() as u64 > MAX_TOTAL {
                return Err("插件包过大".into());
            }
            let package_sha = sha256_bytes(&bytes);
            let mut za = zip::ZipArchive::new(std::io::Cursor::new(&bytes))
                .map_err(|e| format!("不是有效的 .qwp 插件包: {e}"))?;
            if za.len() > MAX_ENTRIES + 4 {
                return Err("插件包文件数量过多".into());
            }
            // 读 plugin.json
            let manifest: PluginMeta = {
                let mut mf = za
                    .by_name("plugin.json")
                    .map_err(|_| "插件包缺少 plugin.json".to_string())?;
                let mut b = Vec::new();
                mf.read_to_end(&mut b)
                    .map_err(|e| format!("读取 plugin.json 失败: {e}"))?;
                if b.len() > 1024 * 1024 {
                    return Err("plugin.json 过大".into());
                }
                parse_manifest(&b)?
            };
            let existing = read_installed(&manifest.id);
            if let Some(old) = &existing {
                match version_cmp(&manifest.version, &old.version) {
                    Some(std::cmp::Ordering::Greater) => {}
                    Some(std::cmp::Ordering::Equal) => {
                        return Err(format!("插件 {} 已安装同版本 {}", manifest.id, old.version));
                    }
                    Some(std::cmp::Ordering::Less) => {
                        return Err(format!(
                            "检测到版本回退：已安装 {}，插件包为 {}，已拒绝降级",
                            old.version, manifest.version
                        ));
                    }
                    None => return Err("版本号无法比较".into()),
                }
            }

            let want: HashMap<String, &PluginFile> = manifest
                .files
                .iter()
                .map(|f| (f.path.replace('\\', "/"), f))
                .collect();
            let mut got: HashSet<String> = HashSet::new();
            let mut total = 0u64;
            // 校验每个条目（大小 + SHA-256 + 清单必须完全覆盖）
            for i in 0..za.len() {
                let mut entry = za.by_index(i).map_err(|e| format!("读取插件包条目失败: {e}"))?;
                let raw = entry.name().to_string();
                let name = raw.trim_end_matches('/').to_string();
                if name.is_empty() || name == "plugin.json" {
                    continue;
                }
                #[cfg(unix)]
                if let Some(mode) = entry.unix_mode() {
                    let kind = mode & 0o170000;
                    if kind != 0 && kind != 0o100000 && kind != 0o040000 {
                        return Err(format!("插件包包含链接或特殊文件: {name}"));
                    }
                }
                let Some(rel) = safe_rel(&name) else {
                    return Err(format!("插件包含不安全路径: {name}"));
                };
                if entry.is_dir() {
                    continue;
                }
                if !got.insert(rel.clone()) {
                    return Err(format!("插件包包含重复路径: {rel}"));
                }
                let Some(want_f) = want.get(&rel) else {
                    return Err(format!("插件包包含清单外文件: {rel}"));
                };
                let mut h = Sha256::new();
                let mut size = 0u64;
                let mut b = vec![0u8; 65536];
                loop {
                    let n = entry.read(&mut b).map_err(|e| format!("读取插件条目失败: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    size += n as u64;
                    total += n as u64;
                    if size > want_f.size || size > MAX_FILE_SIZE || total > MAX_TOTAL {
                        return Err(format!("插件文件大小超出限制: {rel}"));
                    }
                    h.update(&b[..n]);
                }
                if size != want_f.size {
                    return Err(format!("插件文件大小与清单不符: {rel}"));
                }
                if !want_f.sha256.eq_ignore_ascii_case(&hex(&h.finalize())) {
                    return Err(format!("插件文件 SHA-256 校验失败: {rel}"));
                }
            }
            if got.len() != want.len() {
                for k in want.keys() {
                    if !got.contains(k) {
                        return Err(format!("插件清单列出的文件缺失: {k}"));
                    }
                }
            }

            // staging 解压（二次读取，逐个写盘）
            let root = plugins_root();
            fs::create_dir_all(&root).map_err(|e| format!("创建插件目录失败: {e}"))?;
            let stage = root.join(format!(".tmp-{}-{}", std::process::id(), now_secs()));
            if stage.exists() {
                let _ = fs::remove_dir_all(&stage);
            }
            fs::create_dir_all(stage.join("files")).map_err(|e| format!("创建临时目录失败: {e}"))?;
            let extract_res: Result<(), String> = (|| {
                for i in 0..za.len() {
                    let mut entry = za.by_index(i).map_err(|e| format!("读取插件包条目失败: {e}"))?;
                    let raw = entry.name().to_string();
                    let name = raw.trim_end_matches('/').to_string();
                    if name.is_empty() || name == "plugin.json" || entry.is_dir() {
                        continue;
                    }
                    let rel = safe_rel(&name).ok_or_else(|| format!("插件路径不安全: {name}"))?;
                    let dst = stage.join("files").join(&rel);
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent).map_err(|e| format!("创建插件子目录失败: {e}"))?;
                    }
                    let mut out = fs::File::create(&dst).map_err(|e| format!("写入插件文件失败: {e}"))?;
                    std::io::copy(&mut entry, &mut out).map_err(|e| format!("解压插件文件失败: {e}"))?;
                }
                Ok(())
            })();
            if let Err(e) = extract_res {
                let _ = fs::remove_dir_all(&stage);
                return Err(e);
            }
            let mut final_meta = manifest.clone();
            final_meta.files.clear();
            final_meta.installed_at = now_secs();
            final_meta.package_sha256 = package_sha.clone();
            let meta_text = serde_json::to_string_pretty(&final_meta)
                .map_err(|e| format!("序列化插件元数据失败: {e}"))?;
            fs::write(stage.join("manifest.json"), meta_text)
                .map_err(|e| format!("写入插件元数据失败: {e}"))?;
            let dest = root.join(&manifest.id);
            // 备份旧版本目录，替换成功后删除
            let old_backup = root.join(format!(".old-{}-{}", manifest.id, std::process::id()));
            let had_old = dest.exists();
            if had_old {
                let _ = fs::remove_dir_all(&old_backup);
                fs::rename(&dest, &old_backup).map_err(|e| format!("替换旧插件失败: {e}"))?;
            }
            if let Err(e) = fs::rename(&stage, &dest) {
                if had_old {
                    let _ = fs::rename(&old_backup, &dest);
                }
                let _ = fs::remove_dir_all(&stage);
                return Err(format!("安装插件失败: {e}"));
            }
            if had_old {
                let _ = fs::remove_dir_all(&old_backup);
            }
            Ok(json!({
                "plugin": meta_json(&final_meta),
                "previous_version": existing.map(|m| m.version),
                "file_count": manifest.files.len(),
                "total_bytes": total,
                "package_sha256": package_sha,
            }))
        })();
        match result {
            Ok(data) => ok(buf, len, "插件安装成功", data),
            Err(e) => fail(buf, len, -3, &e),
        }
    })
}

/// 卸载插件：req = {"id": "..."}
#[no_mangle]
pub extern "C" fn plugins_uninstall(req: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        if let Err(e) = crate::security::require_admin("卸载插件") {
            return fail(buf, len, -5, &e);
        }
        let Some(req_s) = cstr(req) else {
            return fail(buf, len, -1, "参数为空");
        };
        let v: Value = match serde_json::from_str(&req_s) {
            Ok(v) => v,
            Err(e) => return fail(buf, len, -1, &format!("请求格式错误: {e}")),
        };
        let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").trim();
        if !valid_id(id) {
            return fail(buf, len, -1, "插件 ID 非法");
        }
        let dir = plugins_root().join(id);
        if !dir.is_dir() {
            return fail(buf, len, -1, "插件未安装");
        }
        match fs::remove_dir_all(&dir) {
            Ok(()) => ok(buf, len, "插件已卸载", json!({"id": id})),
            Err(e) => fail(buf, len, -3, &format!("卸载插件失败: {e}")),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pkg(path: &Path, id: &str, version: &str, min_app: &str, payload: &[u8]) {
        let f = fs::File::create(path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        let manifest = json!({
            "format": 1,
            "id": id,
            "name": "测试插件",
            "version": version,
            "min_app_version": min_app,
            "author": "QW",
            "description": "测试",
            "files": [{"path": "main.qws", "size": payload.len(), "sha256": sha256_bytes(payload)}],
        });
        zw.start_file("plugin.json", opts).unwrap();
        zw.write_all(manifest.to_string().as_bytes()).unwrap();
        zw.start_file("main.qws", opts).unwrap();
        zw.write_all(payload).unwrap();
        zw.finish().unwrap();
    }

    use std::io::Write;

    fn call(f: extern "C" fn(*const c_char, *mut u8, usize) -> i32, req: &Value) -> Value {
        let mut buf = vec![0u8; 65536];
        let c = std::ffi::CString::new(req.to_string()).unwrap();
        let rc = f(c.as_ptr(), buf.as_mut_ptr(), buf.len());
        assert_eq!(rc, 0, "{}", String::from_utf8_lossy(&buf));
        let n = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        serde_json::from_slice(&buf[..n]).unwrap()
    }

    fn list() -> Value {
        let mut buf = vec![0u8; 65536];
        let rc = plugins_list(buf.as_mut_ptr(), buf.len());
        assert_eq!(rc, 0, "{}", String::from_utf8_lossy(&buf));
        let n = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        serde_json::from_slice(&buf[..n]).unwrap()
    }

    #[test]
    fn install_list_and_reject_downgrade() {
        let _state_guard = crate::STATE_DIR_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("qwguard-plugtest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("cfg")).unwrap();
        crate::set_state_dir_override(base.join("cfg"));
        let p1 = base.join("demo-1.0.qwp");
        make_pkg(&p1, "com.qw.demo", "1.0.0", "1.4.0", b"hello plugin");
        let v = call(plugins_install, &json!({"path": p1.to_string_lossy()}));
        assert_eq!(v["data"]["plugin"]["id"], "com.qw.demo");
        assert_eq!(v["data"]["plugin"]["version"], "1.0.0");
        let lst = list();
        assert_eq!(lst["data"]["count"], 1);
        assert_eq!(lst["data"]["plugins"][0]["name"], "测试插件");

        // 同版本与降级均拒绝
        let mut buf = vec![0u8; 65536];
        let c = std::ffi::CString::new(json!({"path": p1.to_string_lossy()}).to_string()).unwrap();
        let rc = plugins_install(c.as_ptr(), buf.as_mut_ptr(), buf.len());
        assert_ne!(rc, 0);
        let p0 = base.join("demo-0.9.qwp");
        make_pkg(&p0, "com.qw.demo", "0.9.0", "1.4.0", b"old");
        let c = std::ffi::CString::new(json!({"path": p0.to_string_lossy()}).to_string()).unwrap();
        let rc = plugins_install(c.as_ptr(), buf.as_mut_ptr(), buf.len());
        assert_ne!(rc, 0);
        let msg = String::from_utf8_lossy(&buf);
        assert!(msg.contains("降级"), "{msg}");

        // 高版本可覆盖升级
        let p2 = base.join("demo-1.1.qwp");
        make_pkg(&p2, "com.qw.demo", "1.1.0", "1.4.0", b"new");
        let v = call(plugins_install, &json!({"path": p2.to_string_lossy()}));
        assert_eq!(v["data"]["plugin"]["version"], "1.1.0");
        assert_eq!(v["data"]["previous_version"], "1.0.0");

        let v = call(plugins_uninstall, &json!({"id": "com.qw.demo"}));
        assert_eq!(v["data"]["id"], "com.qw.demo");
        let lst = list();
        assert_eq!(lst["data"]["count"], 0);
        crate::clear_state_dir_override();
        let _ = fs::remove_dir_all(&base);
    }
}
