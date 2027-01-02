//! PYAS 规则/模型本地导入器（不随 QWGuard 再分发第三方资源）。
//!
//! 用户本机若已安装 PYAS，或解包了官方安装器，可把其中的
//! `Rules_General_A1.yar`、`Rules_General_B1.yar`、`Rules_Driver_P1.json`、
//! `Pefile_General_T1.onnx`、`features.json` 导入本机规则目录：
//! - 两份 YARA 经 YARA-X 试编译通过后进入 `rules/yara_custom/` 并热重载；
//! - 驱动规则 JSON 规范化后保存到 `rules/pyas_driver_rules.json`；
//! - ONNX 模型与特征表保存到 `rules/pyas_model/` 并记录 SHA-256/大小；
//! - 生成 `rules/pyas_import.json` 清单，供状态查询与审计取证。

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::ffi::c_char;
use std::fs;
use std::path::{Path, PathBuf};

fn rules_dir() -> PathBuf {
    crate::ext::cfg_dir().join("rules")
}

fn sha256_file(path: &Path) -> Option<(String, u64)> {
    let data = fs::read(path).ok()?;
    let digest = Sha256::digest(&data);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{:02x}", b);
    }
    Some((hex, data.len() as u64))
}

fn count_yara_rules(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            let s = l.trim_start();
            s.starts_with("rule ") || s.starts_with("private rule ") || s.starts_with("global rule ")
        })
        .count()
}

/// 去掉 JSONC 风格的尾随逗号（不碰字符串内部）。
fn strip_trailing_commas(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut in_str = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == ',' {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                i += 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

fn find_file(root: &Path, rel: &str) -> Option<PathBuf> {
    let direct = root.join(rel);
    if direct.is_file() {
        return Some(direct);
    }
    // 支持用户指到安装器解包后的 `{app}` 目录、盘符根或上一级目录
    for sub in ["app", "{app}", "PYAS", "Engine/.."] {
        let p = root.join(sub).join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn candidate_roots(given: &str) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let g = given.trim();
    if !g.is_empty() {
        roots.push(PathBuf::from(g));
    } else if let Ok(home) = std::env::var("PYAS_HOME") {
        if !home.trim().is_empty() {
            roots.push(PathBuf::from(home));
        }
    }
    if cfg!(windows) {
        for base in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Ok(pf) = std::env::var(base) {
                roots.push(PathBuf::from(&pf).join("PYAS"));
                roots.push(PathBuf::from(&pf).join("PYAS Security"));
            }
        }
        if let Ok(la) = std::env::var("LOCALAPPDATA") {
            roots.push(PathBuf::from(&la).join("Programs").join("PYAS"));
            roots.push(PathBuf::from(&la).join("PYAS"));
        }
        if let Ok(ap) = std::env::var("APPDATA") {
            roots.push(PathBuf::from(ap).join("PYAS"));
        }
    }
    roots
}

fn locate_root(given: &str) -> Option<PathBuf> {
    for r in candidate_roots(given) {
        if r.is_dir() && find_file(&r, "Engine/Heuristic/Rules_General_A1.yar").is_some() {
            return Some(r);
        }
    }
    None
}

fn detect_version(root: &Path) -> String {
    for rel in ["PYAS_Version.py", "Engine/PYAS_Version.py", "{app}/PYAS_Version.py"] {
        if let Ok(t) = fs::read_to_string(root.join(rel)) {
            for line in t.lines() {
                if let Some(v) = line.split('"').nth(1) {
                    if v.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                        return v.to_string();
                    }
                }
            }
        }
    }
    "unknown".to_string()
}

/// 导入本机合法持有的 PYAS 规则/模型包。path 可为安装目录或解包后的 `{app}` 目录；
/// 留空时自动探测常见安装位置。返回导入清单 JSON。
#[no_mangle]
pub extern "C" fn pyas_import(path: *const c_char, buf: *mut u8, len: usize) -> i32 {
    let given = crate::cstr(path).unwrap_or_default();
    crate::ffi_guard!(buf, len, {
        let Some(root) = locate_root(&given) else {
            return crate::fail(
                buf,
                len,
                1,
                "未找到 PYAS 安装或解包目录（需要 Engine/Heuristic/Rules_General_A1.yar）。可在参数里指定 PYAS 目录。",
            );
        };
        let base = rules_dir().join("pyas_bundle");
        let model_dir = rules_dir().join("pyas_model");
        if let Err(e) = fs::create_dir_all(&base) {
            return crate::fail(buf, len, 2, &format!("创建导入目录失败: {e}"));
        }
        let mut yara_report: Vec<Value> = Vec::new();
        let mut yara_total = 0usize;
        for (name, rel) in [
            ("PYAS_General_A1.yar", "Engine/Heuristic/Rules_General_A1.yar"),
            ("PYAS_General_B1.yar", "Engine/Heuristic/Rules_General_B1.yar"),
        ] {
            let Some(src) = find_file(&root, rel) else {
                yara_report.push(json!({"file": name, "found": false}));
                continue;
            };
            let Ok(text) = fs::read_to_string(&src) else {
                yara_report.push(json!({"file": name, "found": true, "error": "不是 UTF-8 文本"}));
                continue;
            };
            let rules = count_yara_rules(&text);
            let saved = base.join(name);
            let _ = fs::write(&saved, text.as_bytes());
            // 经现有 import_yara 试编译并热加载到 QWGuard 的 YARA-X 引擎
            let imp = crate::engines::import_yara(&saved.to_string_lossy());
            match imp {
                Ok(v) => {
                    yara_total += rules;
                    yara_report.push(json!({
                        "file": name, "found": true, "rules": rules,
                        "imported": true, "detail": v,
                    }));
                }
                Err(e) => {
                    yara_report.push(json!({
                        "file": name, "found": true, "rules": rules,
                        "imported": false, "error": e,
                    }));
                }
            }
        }

        // 驱动防护规则 JSON（允许尾随逗号）
        let mut driver_rules = 0usize;
        let mut driver_categories: Vec<(String, usize)> = Vec::new();
        let mut driver_sha: Option<String> = None;
        if let Some(src) = find_file(&root, "Plugins/Rules/Rules_Driver_P1.json") {
            if let Ok(raw) = fs::read_to_string(&src) {
                let clean = strip_trailing_commas(raw.trim_start_matches('\u{feff}'));
                match serde_json::from_str::<Value>(&clean) {
                    Ok(v) => {
                        let arr = v.get("DynamicRules").and_then(|x| x.as_array()).cloned().unwrap_or_default();
                        driver_rules = arr.len();
                        let mut map = std::collections::BTreeMap::<String, usize>::new();
                        for r in &arr {
                            let cat = r.get("Category").and_then(|x| x.as_str()).unwrap_or("Unknown").to_string();
                            *map.entry(cat).or_insert(0) += 1;
                        }
                        driver_categories = map.into_iter().collect();
                        let out = rules_dir().join("pyas_driver_rules.json");
                        if fs::write(&out, serde_json::to_vec(&v).unwrap_or_default()).is_ok() {
                            driver_sha = sha256_file(&out).map(|x| x.0);
                        }
                    }
                    Err(e) => {
                        driver_categories.push((format!("parse_error: {e}"), 0));
                    }
                }
            }
        }

        // ONNX 机学模型与特征表
        let mut model_info = json!({"found": false});
        if let Some(src) = find_file(&root, "Engine/Properties/Pefile_General_T1.onnx") {
            let _ = fs::create_dir_all(&model_dir);
            let dst = model_dir.join("Pefile_General_T1.onnx");
            if fs::copy(&src, &dst).is_ok() {
                let feat_rel = "Engine/Properties/features.json";
                let mut feat_ok = false;
                let mut feat_count = 0usize;
                if let Some(fsrc) = find_file(&root, feat_rel) {
                    if fs::copy(&fsrc, model_dir.join("features.json")).is_ok() {
                        feat_ok = true;
                        if let Ok(t) = fs::read_to_string(model_dir.join("features.json")) {
                            if let Ok(v) = serde_json::from_str::<Value>(&t) {
                                feat_count = v.as_array().map(|a| a.len()).unwrap_or(0);
                            }
                        }
                    }
                }
                let (mh, mlen) = sha256_file(&dst).unwrap_or((String::new(), 0));
                model_info = json!({
                    "found": true,
                    "path": dst.to_string_lossy(),
                    "sha256": mh,
                    "bytes": mlen,
                    "features_saved": feat_ok,
                    "features": feat_count,
                });
            }
        }

        let manifest = json!({
            "imported": true,
            "source_root": root.to_string_lossy(),
            "version": detect_version(&root),
            "yara_files": yara_report,
            "yara_rules": yara_total,
            "driver_rules": driver_rules,
            "driver_categories": driver_categories,
            "driver_rules_sha256": driver_sha,
            "model": model_info,
            "note": "第三方规则/模型仅在本机导入使用，不随 QWGuard 再分发；请确认持有合法授权",
        });
        let mp = rules_dir().join("pyas_import.json");
        let _ = crate::write_atomic(&mp, &serde_json::to_string_pretty(&manifest).unwrap_or_default());
        let msg = if yara_total > 0 && driver_rules > 0 {
            "PYAS 规则/模型已导入本机 QWGuard"
        } else {
            "已扫描 PYAS 目录，但部分文件缺失或未能导入"
        };
        crate::ok(buf, len, msg, manifest)
    })
}

/// 查询上次 PYAS 导入结果清单；未导入过返回 imported=false。
#[no_mangle]
pub extern "C" fn pyas_import_status(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let mp = rules_dir().join("pyas_import.json");
        match fs::read_to_string(&mp).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
            Some(v) => crate::ok(buf, len, "已读取 PYAS 导入状态", v),
            None => crate::ok(buf, len, "尚未导入 PYAS 规则/模型", json!({"imported": false})),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_jsonc_trailing_commas_keeps_strings() {
        let s = r#"{"a":[1,2,],"b":"x, ]","c":{"d":1,},}"#;
        let v: Value = serde_json::from_str(&strip_trailing_commas(s)).unwrap();
        assert_eq!(v["a"][1], 2);
        assert_eq!(v["b"], "x, ]");
    }

    #[test]
    fn count_rules_handles_private_and_global() {
        let t = "private rule A {\n}\nrule B {\n}\nglobal rule C {\n}\n";
        assert_eq!(count_yara_rules(t), 3);
    }

    #[test]
    #[ignore]
    fn import_local_bundle_smoke() {
        let dir = std::env::var("PYAS_TEST_DIR").expect("set PYAS_TEST_DIR");
        let c = std::ffi::CString::new(dir).unwrap();
        let mut buf = vec![0u8; 256 * 1024];
        let rc = pyas_import(c.as_ptr(), buf.as_mut_ptr(), buf.len());
        assert_eq!(rc, 0, "{}", String::from_utf8_lossy(&buf));
        let v: Value = serde_json::from_slice(&buf[..buf.iter().position(|&b| b == 0).unwrap()]).unwrap();
        assert!(v["yara_rules"].as_u64().unwrap() >= 300, "{v}");
        assert!(v["driver_rules"].as_u64().unwrap() >= 50, "{v}");
        assert_eq!(v["model"]["features"].as_u64().unwrap(), 5414);
    }
}
