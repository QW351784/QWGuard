//! PYAS 规则/模型本地导入器（不随 QWGuard 再分发第三方资源）。
//!
//! 用户本机若已安装 PYAS，或解包了官方安装器，可把其中的
//! `Rules_General_A1.yar`、`Rules_General_B1.yar`、`Rules_Driver_P1.json`、
//! `Pefile_General_T1.onnx`、`features.json` 导入本机规则目录：
//! - 两份 YARA 经 YARA-X 试编译通过后进入 `rules/yara_custom/` 并热重载；
//! - 驱动规则 JSON 规范化后保存到 `rules/pyas_driver_rules.json`；
//! - ONNX 模型与特征表保存到 `rules/pyas_model/` 并记录 SHA-256/大小；
//! - 生成 `rules/pyas_import.json` 清单，供状态查询与审计取证；
//! - 实时进程监控按 `DynamicRules` 的 Process/Execute 规则匹配新进程并产出命中事件。

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::ffi::c_char;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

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
                    "inference": "纯 Rust TreeEnsembleClassifier + PE 特征提取（引擎 pyas_ml）",
                    "inference_ready": true,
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


// ================= 驱动规则（DynamicRules）用户态匹配 =================

/// 命中的驱动防护规则摘要。
#[derive(Clone, Debug)]
pub struct ProcessRuleHit {
    pub name: String,
    pub code: i64,
    pub priority: i64,
    pub kill: bool,
}

#[derive(Clone, Debug, Default)]
struct DriverRule {
    name: String,
    code: i64,
    category: String,
    kill: bool,
    priority: i64,
    initiator: Vec<String>,
    initiator_exclude: Vec<String>,
    target: Vec<String>,
    target_exclude: Vec<String>,
    command_line: Vec<String>,
    operations: Vec<String>,
}

fn str_vec(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default()
}

fn parse_driver_rules(v: &Value) -> Vec<DriverRule> {
    let arr = v.get("DynamicRules").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    arr.iter()
        .map(|r| DriverRule {
            name: r.get("Name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            code: r.get("Code").and_then(|x| x.as_i64()).unwrap_or(0),
            category: r.get("Category").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            kill: r.get("Kill").and_then(|x| x.as_bool()).unwrap_or(false),
            priority: r.get("Priority").and_then(|x| x.as_i64()).unwrap_or(0),
            initiator: str_vec(r, "Initiator"),
            initiator_exclude: str_vec(r, "InitiatorExclude"),
            target: str_vec(r, "Target"),
            target_exclude: str_vec(r, "TargetExclude"),
            command_line: str_vec(r, "CommandLine"),
            operations: str_vec(r, "Operations"),
        })
        .collect()
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// 把 `C:\Windows\...` 归一成 `\device\harddiskvolume0\windows\...`，
/// 使 PYAS 的 NT 设备路径规则在用户态也能匹配；通配符模式同样处理。
fn norm_win_path(s: &str) -> String {
    let low = s.replace('/', "\\").to_ascii_lowercase();
    if low.starts_with("\\device\\") {
        return low;
    }
    let b = low.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        return format!("\\device\\harddiskvolume0{}", &low[2..]);
    }
    low
}

fn any_path_match(patterns: &[String], exe_norm: &str) -> bool {
    patterns.iter().any(|p| glob_match(&norm_win_path(p), exe_norm))
}

fn evaluate_process(rules: &[DriverRule], exe: &str, cmdline: &str) -> Option<ProcessRuleHit> {
    if rules.is_empty() || exe.is_empty() {
        return None;
    }
    let exe_n = norm_win_path(exe);
    let cl_n = cmdline.to_ascii_lowercase();
    let mut best: Option<&DriverRule> = None;
    for r in rules {
        if !r.category.eq_ignore_ascii_case("process") {
            continue;
        }
        // 用户态只能观察进程创建，忽略纯句柄/终止类规则
        if !r.operations.is_empty()
            && !r.operations.iter().any(|o| {
                o.eq_ignore_ascii_case("execute") || o.eq_ignore_ascii_case("createprocess")
            })
        {
            continue;
        }
        if any_path_match(&r.initiator_exclude, &exe_n) || any_path_match(&r.target_exclude, &exe_n) {
            continue;
        }
        let has_init = !r.initiator.is_empty();
        let has_target = !r.target.is_empty();
        if has_init || has_target {
            // 进程创建时无法取得父进程，Target 或 Initiator 匹配其一即可
            let hit_target = has_target && any_path_match(&r.target, &exe_n);
            let hit_init = has_init && any_path_match(&r.initiator, &exe_n);
            if !hit_target && !hit_init {
                continue;
            }
        }
        if !r.command_line.is_empty()
            && !r.command_line.iter().any(|p| glob_match(&p.to_ascii_lowercase(), &cl_n))
        {
            continue;
        }
        if !has_init && !has_target && r.command_line.is_empty() {
            continue; // 没有任何可判定条件的规则不参与匹配
        }
        if best.map(|b| r.priority > b.priority).unwrap_or(true) {
            best = Some(r);
        }
    }
    best.map(|r| ProcessRuleHit {
        name: r.name.clone(),
        code: r.code,
        priority: r.priority,
        kill: r.kill,
    })
}

static DRIVER_CACHE: OnceLock<Mutex<(u64, Vec<DriverRule>)>> = OnceLock::new();

fn load_driver_rules() -> Vec<DriverRule> {
    let path = rules_dir().join("pyas_driver_rules.json");
    let mtime = fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let cache = DRIVER_CACHE.get_or_init(|| Mutex::new((u64::MAX, Vec::new())));
    let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
    if g.0 == mtime {
        return g.1.clone();
    }
    let rules = fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .map(|v| parse_driver_rules(&v))
        .unwrap_or_default();
    *g = (mtime, rules.clone());
    rules
}

/// 实时防护调用：匹配 PYAS 导入的 Process/Execute 驱动规则，返回命中摘要。
pub fn match_process(exe: &str, cmdline: &str) -> Option<ProcessRuleHit> {
    evaluate_process(&load_driver_rules(), exe, cmdline)
}

/// 供界面/CLI 调用的驱动规则进程匹配接口：返回 matched/name/code/priority。
#[no_mangle]
pub extern "C" fn pyas_check_process(
    exe: *const c_char,
    cmdline: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    let exe_s = crate::cstr(exe).unwrap_or_default();
    let cmd_s = crate::cstr(cmdline).unwrap_or_default();
    crate::ffi_guard!(buf, len, {
        let loaded = load_driver_rules().len();
        match match_process(&exe_s, &cmd_s) {
            Some(h) => crate::ok(
                buf,
                len,
                "命中 PYAS 驱动防护规则",
                json!({
                    "matched": true,
                    "name": h.name,
                    "code": h.code,
                    "priority": h.priority,
                    "kill": h.kill,
                    "rules_loaded": loaded,
                }),
            ),
            None => crate::ok(
                buf,
                len,
                "未命中 PYAS 驱动防护规则",
                json!({"matched": false, "rules_loaded": loaded}),
            ),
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
    #[test]
    fn driver_rule_matches_taskkill_command_and_normalizes_paths() {
        let v: Value = serde_json::from_str(r#"{
          "DynamicRules": [{
            "Name": "Self_Antivirus_Protect_Command", "Code": 1001, "Category": "Process",
            "Initiator": ["\\Device\\HarddiskVolume*\\Windows\\System32\\cmd.exe"],
            "InitiatorExclude": ["*\\PYAS.exe"],
            "Target": ["*\\taskkill.exe"],
            "CommandLine": ["*taskkill*PYAS.exe*"],
            "Operations": ["Execute"], "Priority": 170, "Kill": false
          }]
        }"#).unwrap();
        let rules = parse_driver_rules(&v);
        let hit = evaluate_process(&rules, r"C:\Windows\System32\taskkill.exe", "taskkill /F /PID 123 PYAS.exe").unwrap();
        assert_eq!(hit.name, "Self_Antivirus_Protect_Command");
        assert_eq!(hit.code, 1001);
        assert!(evaluate_process(&rules, r"C:\Windows\System32\taskkill.exe", "taskkill /F /PID 123 notepad.exe").is_none());
        assert!(evaluate_process(&rules, r"C:\PYAS.exe", "taskkill PYAS.exe").is_none());
    }

    #[test]
    fn driver_rule_skips_handle_only_operations() {
        let v: Value = serde_json::from_str(r#"{
          "DynamicRules": [{
            "Name": "HandleRule", "Code": 1002, "Category": "Process",
            "Target": ["*\\cmd.exe"], "Operations": ["Terminate", "DuplicateHandle"], "Priority": 130
          },{
            "Name": "EfiMount", "Code": 1003, "Category": "Process",
            "Target": ["*\\mountvol.exe"], "CommandLine": ["*mountvol* /S*"],
            "Operations": ["Execute"], "Priority": 170
          }]
        }"#).unwrap();
        let rules = parse_driver_rules(&v);
        assert!(evaluate_process(&rules, r"C:\Windows\System32\cmd.exe", "").is_none());
        let hit = evaluate_process(&rules, r"C:\Windows\System32\mountvol.exe", "mountvol /S").unwrap();
        assert_eq!(hit.name, "EfiMount");
    }

    #[test]
    fn glob_and_path_normalization() {
        assert!(glob_match("*.exe", "C:\\a\\b.exe"));
        assert!(glob_match("*\\taskkill.exe", "\\device\\harddiskvolume0\\windows\\system32\\taskkill.exe"));
        assert!(!glob_match("*.exe", "C:\\a\\b.dll"));
        assert_eq!(norm_win_path(r"C:\Windows\System32\cmd.exe"), r"\device\harddiskvolume0\windows\system32\cmd.exe");
        assert_eq!(norm_win_path(r"\Device\HarddiskVolume2\Windows\cmd.exe"), r"\device\harddiskvolume2\windows\cmd.exe");
    }

}
