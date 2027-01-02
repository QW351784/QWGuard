//! 鸿蒙 PC（HarmonyOS PC）适配层：稳定的 JSON 调用入口与能力矩阵。
//!
//! ArkTS/NAPI 侧只依赖一个 C ABI：`qw_ohos_invoke(action, request_json, buf, len)`。
//! 入参与返回值均为 UTF-8 JSON 信封，沿用主程序的 `success/code/message/data` 约定。
//! 所有能力按平台白名单分发；Windows 专属能力（注册表、WFP、驱动、实时防护等）
//! 在鸿蒙侧明确返回不支持，避免 ArkTS 壳直接链接缺失符号。

use serde_json::{json, Value};
use std::ffi::CString;
use std::os::raw::c_char;
use std::path::PathBuf;

pub const BRIDGE_VERSION: &str = "ohos-json-v2";
pub const HARMONYOS_PROFILE_ID: &str = "harmonyos-pc-arm64-arkui";

/// 跨平台只读动作：ArkTS 壳可直接调用，不修改系统状态。
pub const READ_ONLY_ACTIONS: &[&str] = &[
    "platform_capabilities",
    "ping",
    "hardware_info",
    "hardware_metrics",
    "gpu_capabilities",
    "process_list",
    "disk_analyze",
    "persistence_scan",
    "network_connections",
    "network_diagnose",
    "cleanup_scan",
    "cleanup_progress",
    "cleanup_scan_mode",
    "security_posture",
    "defense_audit",
    "vuln_scan",
    "os_version",
    "rules_status",
    "quarantine_list",
    "quarantine_sandbox_status",
    "ai_search",
    "scan_file",
    "usb_guard_scan",
    "usb_autoscan",
];

/// 需要用户确认的跨平台动作。
pub const USER_ACTIONS: &[&str] = &[
    "persistence_toggle",
    "process_kill",
    "execute_cleanup",
    "cleanup_execute_safe",
    "undo_last_cleanup",
    "doc_backup",
    "doc_restore",
    "usb_guard_clean",
    "quarantine_add",
    "quarantine_restore",
    "quarantine_delete",
    "quarantine_clear",
    "quarantine_sandbox_prepare",
    "quarantine_sandbox_run",
    "quarantine_sandbox_clean",
    "shredder_run",
];

/// 应用启动时的一次性初始化动作（仅允许设置可写状态目录）。
pub const INIT_ACTIONS: &[&str] = &["set_state_dir"];

/// 仅 Windows 提供的能力：鸿蒙 PC 需改用系统公开 API 或只读体检。
pub const WINDOWS_ONLY_ACTIONS: &[&str] = &[
    "registry_scan",
    "registry_clean",
    "self_protect",
    "wfp_status",
    "fs_hips_status",
    "kernel_status",
    "elam_status",
    "realtime_start",
    "system_check",
    "system_repair",
];

fn envelope_ok(message: &str, data: Value) -> String {
    json!({"success": true, "code": 0, "message": message, "data": data}).to_string()
}

fn envelope_err(code: i32, message: &str) -> String {
    json!({"success": false, "code": code, "message": message, "data": Value::Null}).to_string()
}

/// 鸿蒙 PC 能力矩阵：供 ArkTS 首页按平台隐藏/降级入口。
pub fn capabilities() -> Value {
    let host = if cfg!(target_env = "ohos") {
        "harmonyos"
    } else {
        std::env::consts::OS
    };
    json!({
        "profile": HARMONYOS_PROFILE_ID,
        "bridge": BRIDGE_VERSION,
        "platform": host,
        "target_env_ohos": cfg!(target_env = "ohos"),
        "abi": "c-json-v1",
        "read_only": READ_ONLY_ACTIONS,
        "user_actions": USER_ACTIONS,
        "init_actions": INIT_ACTIONS,
        "windows_only": WINDOWS_ONLY_ACTIONS,
        "planned": [
            "document_view_picker_file_access",
            "background_task_policy",
            "hap_signing_and_appgallery"
        ],
    })
}

const TEMP_BUF_SIZE: usize = 1024 * 1024;

fn read_temp_json(tmp: &[u8]) -> String {
    let bytes = tmp.iter().position(|b| *b == 0).unwrap_or(tmp.len());
    String::from_utf8_lossy(&tmp[..bytes]).into_owned()
}

macro_rules! call_no_arg {
    ($f:path) => {{
        let mut tmp = vec![0u8; TEMP_BUF_SIZE];
        let _rc = $f(tmp.as_mut_ptr(), tmp.len());
        let text = read_temp_json(&tmp);
        if text.is_empty() {
            envelope_err(-4, "原生接口未返回结果")
        } else {
            text
        }
    }};
}

macro_rules! call_c_arg {
    ($f:path, $arg:expr) => {{
        let mut tmp = vec![0u8; TEMP_BUF_SIZE];
        let rc = $f($arg.as_ptr(), tmp.as_mut_ptr(), tmp.len());
        if rc == -2 {
            return envelope_err(-2, "缓冲区不足");
        }
        let text = read_temp_json(&tmp);
        if text.is_empty() {
            envelope_err(-4, "原生接口未返回结果")
        } else {
            text
        }
    }};
}

macro_rules! call_c3_arg {
    ($f:path, $a:expr, $b:expr, $c:expr) => {{
        let mut tmp = vec![0u8; TEMP_BUF_SIZE];
        let rc = $f($a.as_ptr(), $b.as_ptr(), $c.as_ptr(), tmp.as_mut_ptr(), tmp.len());
        if rc == -2 {
            return envelope_err(-2, "缓冲区不足");
        }
        let text = read_temp_json(&tmp);
        if text.is_empty() {
            envelope_err(-4, "原生接口未返回结果")
        } else {
            text
        }
    }};
}

macro_rules! call_c2_arg {
    ($f:path, $a:expr, $b:expr) => {{
        let mut tmp = vec![0u8; TEMP_BUF_SIZE];
        let rc = $f($a.as_ptr(), $b.as_ptr(), tmp.as_mut_ptr(), tmp.len());
        if rc == -2 {
            return envelope_err(-2, "缓冲区不足");
        }
        let text = read_temp_json(&tmp);
        if text.is_empty() {
            envelope_err(-4, "原生接口未返回结果")
        } else {
            text
        }
    }};
}

fn req_text(req: Option<&str>) -> &str {
    req.unwrap_or("").trim()
}

fn req_json(req: Option<&str>) -> Result<Value, String> {
    let raw = req_text(req);
    if raw.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str::<Value>(raw).map_err(|e| format!("请求解析失败：{e}"))
}

fn cstring_field(raw: &str, field: &str) -> Result<CString, String> {
    CString::new(raw).map_err(|_| format!("{field} 包含非法字符（NUL）"))
}

fn path_from_request(req: Option<&str>) -> Result<String, String> {
    let v = req_json(req)?;
    Ok(v.get("path").and_then(Value::as_str).unwrap_or("").to_string())
}

fn require_path(req: Option<&str>) -> Result<String, String> {
    let path = path_from_request(req)?;
    if path.trim().is_empty() {
        return Err("请求缺少 path".into());
    }
    if !path.starts_with('/') {
        return Err("path 必须是绝对路径".into());
    }
    cstring_field(&path, "path")?;
    Ok(path)
}

fn set_state_dir(req: Option<&str>) -> String {
    let path = match path_from_request(req) {
        Ok(p) => p,
        Err(e) => return envelope_err(-1, &e),
    };
    let path = path.trim();
    if path.is_empty() || !path.starts_with('/') || path == "/" {
        return envelope_err(-1, "状态目录必须是可写的绝对路径（不能是根目录）");
    }
    if path.len() > 512 {
        return envelope_err(-1, "状态目录路径过长");
    }
    if let Err(e) = cstring_field(path, "path") {
        return envelope_err(-1, &e);
    }
    let pb = PathBuf::from(path);
    if let Err(e) = std::fs::create_dir_all(&pb) {
        return envelope_err(-3, &format!("创建状态目录失败：{e}"));
    }
    crate::set_state_dir_override(pb.clone());
    envelope_ok("状态目录已设置", json!({"state_dir": pb.to_string_lossy()}))
}

/// 从 cleanup_scan 结果中挑出默认勾选且风险为 safe 的项目。
fn select_safe_cleanup_paths(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Some(items) = v.get("data").and_then(|d| d.get("items")).and_then(Value::as_array) else {
        return out;
    };
    for item in items {
        let safe = item.get("risk").and_then(Value::as_str) == Some("safe");
        let checked = item.get("default_checked").and_then(Value::as_bool).unwrap_or(false);
        if !safe || !checked {
            continue;
        }
        if let Some(p) = item.get("path").and_then(Value::as_str) {
            if !p.is_empty() && !out.iter().any(|x| x == p) {
                out.push(p.to_string());
            }
        }
    }
    out
}

fn cleanup_execute_safe() -> String {
    let scanned = call_no_arg!(crate::scan_cleanup);
    let Ok(v) = serde_json::from_str::<Value>(&scanned) else {
        return envelope_err(-3, "清理扫描结果解析失败");
    };
    if v.get("success").and_then(Value::as_bool) != Some(true) {
        return scanned;
    }
    let paths = select_safe_cleanup_paths(&v);
    if paths.is_empty() {
        return envelope_err(-3, "没有可安全清理的项目");
    }
    let req = json!({"paths": paths, "dry_run": false, "trash": true}).to_string();
    let c = match CString::new(req) {
        Ok(c) => c,
        Err(_) => return envelope_err(-1, "请求包含非法字符"),
    };
    call_c_arg!(crate::execute_cleanup, c)
}

fn validate_execute_cleanup(raw: &str) -> Result<CString, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("请求解析失败：{e}"))?;
    let paths = v
        .get("paths")
        .and_then(Value::as_array)
        .ok_or_else(|| "请求缺少 paths 数组".to_string())?;
    if paths.is_empty() || paths.iter().any(|p| !p.is_string()) {
        return Err("paths 必须是非空字符串数组".into());
    }
    let dry_run = v
        .get("dry_run")
        .and_then(Value::as_bool)
        .ok_or_else(|| "execute_cleanup 必须显式提供 dry_run".to_string())?;
    let trash = v.get("trash").and_then(Value::as_bool).unwrap_or(true);
    if !dry_run && !trash && v.get("confirm_permanent").and_then(Value::as_bool) != Some(true) {
        return Err("永久删除需显式 confirm_permanent=true，建议使用 trash=true".into());
    }
    CString::new(raw).map_err(|_| "请求包含非法字符".to_string())
}

/// 纯 Rust 调用入口：返回 JSON 信封字符串，便于单元测试与 NAPI 复用。
pub fn invoke(action: &str, req: Option<&str>) -> String {
    let action = action.trim();
    if action.is_empty() {
        return envelope_err(-1, "操作名称为空");
    }
    if WINDOWS_ONLY_ACTIONS.contains(&action) {
        return envelope_err(
            -5,
            &format!("该能力仅 Windows 支持：{action}；鸿蒙 PC 版请使用系统公开 API 或只读体检"),
        );
    }
    match action {
        "platform_capabilities" => envelope_ok("鸿蒙 PC 适配能力", capabilities()),
        "ping" => {
            let pong = crate::ping();
            if pong == 20261120 {
                envelope_ok("OK", json!({"pong": pong}))
            } else {
                envelope_err(-3, "ping 失败")
            }
        }
        "set_state_dir" => set_state_dir(req),
        "hardware_info" => call_no_arg!(crate::get_hardware_info),
        "hardware_metrics" => call_no_arg!(crate::get_hardware_metrics),
        "gpu_capabilities" => call_no_arg!(crate::gpu_capabilities),
        "process_list" => call_no_arg!(crate::process_list),
        "persistence_scan" => call_no_arg!(crate::persistence_scan),
        "network_connections" => call_no_arg!(crate::network_connections),
        "cleanup_scan" => call_no_arg!(crate::scan_cleanup),
        "cleanup_progress" => call_no_arg!(crate::cleanup_progress),
        "security_posture" => call_no_arg!(crate::security_posture),
        "defense_audit" => call_no_arg!(crate::ext::defense_audit),
        "vuln_scan" => call_no_arg!(crate::tools::vuln_scan),
        "os_version" => call_no_arg!(crate::tools::os_version),
        "rules_status" => call_no_arg!(crate::rules_status),
        "quarantine_list" => call_no_arg!(crate::quarantine::quarantine_list),
        "usb_autoscan" => call_no_arg!(crate::tools::usb_autoscan),
        "doc_backup" => call_no_arg!(crate::tools::doc_backup),
        "doc_restore" => {
            let empty = CString::new("").unwrap();
            call_c_arg!(crate::tools::doc_restore, empty)
        }
        "undo_last_cleanup" => call_no_arg!(crate::undo_last_cleanup),
        "quarantine_clear" => call_no_arg!(crate::quarantine::quarantine_clear),
        "disk_analyze" => {
            let path = match path_from_request(req) {
                Ok(p) => p,
                Err(e) => return envelope_err(-1, &e),
            };
            let c = match CString::new(path) {
                Ok(c) => c,
                Err(_) => return envelope_err(-1, "路径包含非法字符"),
            };
            call_c_arg!(crate::disk_analyze, c)
        }
        "ai_search" => {
            let path = match require_path(req) {
                Ok(p) => p,
                Err(e) => return envelope_err(-1, &e),
            };
            let c = match CString::new(path) {
                Ok(c) => c,
                Err(_) => return envelope_err(-1, "路径包含非法字符"),
            };
            call_c_arg!(crate::ai_search, c)
        }
        "scan_file" => {
            let v = match req_json(req) {
                Ok(v) => v,
                Err(e) => return envelope_err(-1, &e),
            };
            let path = match require_path(req) {
                Ok(p) => p,
                Err(e) => return envelope_err(-1, &e),
            };
            let engine = v.get("engine").and_then(Value::as_str).unwrap_or("heuristic");
            if !matches!(engine, "heuristic" | "signature" | "yara" | "cloud") {
                return envelope_err(-1, "不支持的扫描引擎（可选 heuristic/signature/yara/cloud）");
            }
            let (Ok(e), Ok(t)) = (CString::new(engine), CString::new(path)) else {
                return envelope_err(-1, "参数包含非法字符");
            };
            call_c2_arg!(crate::scan_file, e, t)
        }
        "cleanup_scan_mode" => {
            let v = match req_json(req) {
                Ok(v) => v,
                Err(e) => return envelope_err(-1, &e),
            };
            let mode = v.get("mode").and_then(Value::as_str).unwrap_or("quick");
            if !matches!(
                mode,
                "quick" | "full" | "custom" | "projects" | "tree" | "emptydirs"
                    | "badlinks" | "bigfiles" | "duplicates"
            ) {
                return envelope_err(-1, "不支持的清理扫描模式");
            }
            let path = v.get("path").and_then(Value::as_str).unwrap_or("");
            if matches!(mode, "custom" | "projects" | "tree" | "bigfiles" | "duplicates")
                && path.trim().is_empty()
            {
                return envelope_err(-1, "该模式需要提供绝对路径 path");
            }
            if !path.is_empty() && !path.starts_with('/') {
                return envelope_err(-1, "path 必须是绝对路径");
            }
            let (Ok(m), Ok(p)) = (CString::new(mode), CString::new(path)) else {
                return envelope_err(-1, "参数包含非法字符");
            };
            call_c2_arg!(crate::cleanup_scan_mode, m, p)
        }
        "usb_guard_scan" => {
            let m = CString::new("scan").unwrap();
            call_c_arg!(crate::tools::usb_guard, m)
        }
        "usb_guard_clean" => {
            let m = CString::new("clean").unwrap();
            call_c_arg!(crate::tools::usb_guard, m)
        }
        "quarantine_add" => {
            let v = match req_json(req) {
                Ok(v) => v,
                Err(e) => return envelope_err(-1, &e),
            };
            let path = match require_path(req) {
                Ok(p) => p,
                Err(e) => return envelope_err(-1, &e),
            };
            let engine = v.get("engine").and_then(Value::as_str).unwrap_or("user");
            let reason = v
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("用户确认隔离");
            let (Ok(p), Ok(e), Ok(r)) = (
                CString::new(path),
                CString::new(engine),
                CString::new(reason),
            ) else {
                return envelope_err(-1, "参数包含非法字符");
            };
            call_c3_arg!(crate::quarantine::quarantine_add, p, e, r)
        }
        "quarantine_sandbox_status"
        | "quarantine_sandbox_prepare"
        | "quarantine_sandbox_run"
        | "quarantine_sandbox_clean" => {
            let v = match req_json(req) {
                Ok(v) => v,
                Err(e) => return envelope_err(-1, &e),
            };
            let id = v.get("id").and_then(Value::as_str).unwrap_or("").trim();
            if id.is_empty() {
                return envelope_err(-1, "请求缺少隔离项 id");
            }
            let c = match CString::new(id) {
                Ok(c) => c,
                Err(_) => return envelope_err(-1, "id 包含非法字符"),
            };
            match action {
                "quarantine_sandbox_status" => {
                    call_c_arg!(crate::quarantine::quarantine_sandbox_status, c)
                }
                "quarantine_sandbox_prepare" => {
                    call_c_arg!(crate::quarantine::quarantine_sandbox_prepare, c)
                }
                "quarantine_sandbox_run" => {
                    call_c_arg!(crate::quarantine::quarantine_sandbox_run, c)
                }
                _ => call_c_arg!(crate::quarantine::quarantine_sandbox_clean, c),
            }
        }
        "quarantine_restore" | "quarantine_delete" => {
            let v = match req_json(req) {
                Ok(v) => v,
                Err(e) => return envelope_err(-1, &e),
            };
            let id = v.get("id").and_then(Value::as_str).unwrap_or("").trim();
            if id.is_empty() {
                return envelope_err(-1, "请求缺少隔离项 id");
            }
            let c = match CString::new(id) {
                Ok(c) => c,
                Err(_) => return envelope_err(-1, "id 包含非法字符"),
            };
            if action == "quarantine_restore" {
                call_c_arg!(crate::quarantine::quarantine_restore, c)
            } else {
                call_c_arg!(crate::quarantine::quarantine_delete, c)
            }
        }
        "execute_cleanup" => {
            let raw = req_text(req);
            if raw.is_empty() {
                return envelope_err(-1, "请求为空");
            }
            let c = match validate_execute_cleanup(raw) {
                Ok(c) => c,
                Err(e) => return envelope_err(-1, &e),
            };
            call_c_arg!(crate::execute_cleanup, c)
        }
        "cleanup_execute_safe" => cleanup_execute_safe(),
        "shredder_run" => {
            let v = match req_json(req) {
                Ok(v) => v,
                Err(e) => return envelope_err(-1, &e),
            };
            let Some(arr) = v.get("paths").and_then(Value::as_array) else {
                return envelope_err(-1, "请求缺少 paths 数组");
            };
            if arr.is_empty() {
                return envelope_err(-1, "没有选中任何文件");
            }
            let mut paths: Vec<String> = Vec::new();
            for item in arr {
                let Some(p) = item.as_str() else {
                    return envelope_err(-1, "paths 必须全部是字符串");
                };
                if !p.starts_with('/') {
                    return envelope_err(-1, "粉碎路径必须是绝对路径");
                }
                paths.push(p.to_string());
            }
            let passes = v.get("passes").and_then(Value::as_i64).unwrap_or(3).clamp(1, 7) as i32;
            let dry_run = v.get("dry_run").and_then(Value::as_bool).unwrap_or(true);
            if !dry_run && v.get("confirm_shred").and_then(Value::as_bool) != Some(true) {
                return envelope_err(-1, "真实粉碎需显式 confirm_shred=true");
            }
            let raw_paths = match serde_json::to_string(&paths) {
                Ok(s) => s,
                Err(_) => return envelope_err(-1, "路径序列化失败"),
            };
            let c = match CString::new(raw_paths) {
                Ok(c) => c,
                Err(_) => return envelope_err(-1, "路径包含非法字符"),
            };
            let mut tmp = vec![0u8; TEMP_BUF_SIZE];
            let rc = crate::tools::shredder_run(
                c.as_ptr(),
                passes,
                if dry_run { 1 } else { 0 },
                tmp.as_mut_ptr(),
                tmp.len(),
            );
            if rc == -2 {
                return envelope_err(-2, "缓冲区不足");
            }
            let text = read_temp_json(&tmp);
            if text.is_empty() {
                envelope_err(-4, "原生接口未返回结果")
            } else {
                text
            }
        }
        "network_diagnose" | "persistence_toggle" | "process_kill" => {
            let raw = req_text(req);
            if raw.is_empty() {
                return envelope_err(-1, "请求为空");
            }
            let c = match CString::new(raw) {
                Ok(c) => c,
                Err(_) => return envelope_err(-1, "请求包含非法字符"),
            };
            match action {
                "network_diagnose" => call_c_arg!(crate::network_diagnose, c),
                "persistence_toggle" => call_c_arg!(crate::persistence_toggle, c),
                "process_kill" => call_c_arg!(crate::process_kill, c),
                _ => unreachable!(),
            }
        }
        _ => envelope_err(-1, &format!("不支持的操作：{action}")),
    }
}

/// 鸿蒙 PC NAPI 唯一 C ABI 入口：返回 0 表示 JSON 信封已写入 buf；
/// 参数/缓冲区错误返回负值，业务成功与否看信封内 `success` 字段。
pub extern "C" fn qw_ohos_invoke(
    action: *const c_char,
    req: *const c_char,
    buf: *mut u8,
    len: usize,
) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(action_raw) = crate::cstr(action) else {
            return crate::fail(buf, len, -1, "操作名称为空");
        };
        let req_raw = if req.is_null() {
            None
        } else {
            crate::cstr(req)
        };
        let text = invoke(&action_raw, req_raw.as_deref());
        let bytes = text.as_bytes();
        if bytes.len() + 1 > len {
            return -2;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
            *buf.add(bytes.len()) = 0;
        }
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Value {
        serde_json::from_str(s).expect("bridge must always return valid JSON")
    }

    #[test]
    fn ping_and_capabilities_are_ready() {
        let p = parse(&invoke("ping", None));
        assert_eq!(p["success"], true);
        assert_eq!(p["data"]["pong"], 20261120);

        let c = parse(&invoke("platform_capabilities", None));
        assert_eq!(c["success"], true);
        assert_eq!(c["data"]["profile"], HARMONYOS_PROFILE_ID);
        assert_eq!(c["data"]["bridge"], BRIDGE_VERSION);
        let ro = c["data"]["read_only"].as_array().unwrap();
        assert!(ro.contains(&json!("disk_analyze")));
        assert!(ro.contains(&json!("security_posture")));
        assert!(ro.contains(&json!("vuln_scan")));
        assert!(ro.contains(&json!("cleanup_scan_mode")));
        let ua = c["data"]["user_actions"].as_array().unwrap();
        assert!(ua.contains(&json!("doc_backup")));
        assert!(ua.contains(&json!("cleanup_execute_safe")));
        assert!(ua.contains(&json!("quarantine_add")));
        assert!(ua.contains(&json!("quarantine_restore")));
        assert!(c["data"]["windows_only"]
            .as_array()
            .unwrap()
            .contains(&json!("registry_clean")));
    }

    #[test]
    fn windows_only_actions_are_rejected_with_reason() {
        for action in ["registry_scan", "registry_clean", "wfp_status", "realtime_start"] {
            let v = parse(&invoke(action, None));
            assert_eq!(v["success"], false, "{action}");
            assert_eq!(v["code"], -5, "{action}");
            assert!(v["message"].as_str().unwrap().contains("仅 Windows"), "{action}");
        }
    }

    #[test]
    fn unknown_or_empty_action_is_rejected() {
        let empty = parse(&invoke("  ", None));
        assert_eq!(empty["success"], false);
        let unknown = parse(&invoke("not_a_real_action", None));
        assert_eq!(unknown["success"], false);
        assert_eq!(unknown["code"], -1);
    }

    #[test]
    fn bad_requests_are_rejected_before_touching_system() {
        let bad_json = parse(&invoke("network_diagnose", Some("{bad")));
        assert_eq!(bad_json["success"], false);
        let missing = parse(&invoke("process_kill", Some("{}")));
        assert_eq!(missing["success"], false);
        // 不存在的目录只返回结构化错误，不崩溃
        let missing_dir = parse(&invoke(
            "disk_analyze",
            Some("{\"path\":\"/tmp/qwguard-ohos-not-exist-12345\"}"),
        ));
        assert_eq!(missing_dir["success"], false);

        let bad_mode = parse(&invoke(
            "cleanup_scan_mode",
            Some("{\"mode\":\"../etc\"}"),
        ));
        assert_eq!(bad_mode["success"], false);
        let no_path = parse(&invoke(
            "cleanup_scan_mode",
            Some("{\"mode\":\"duplicates\",\"path\":\"\"}"),
        ));
        assert_eq!(no_path["success"], false);
        let no_dry_run = parse(&invoke(
            "execute_cleanup",
            Some("{\"paths\":[\"/tmp/x\"]}"),
        ));
        assert_eq!(no_dry_run["success"], false);
        let perm = parse(&invoke(
            "execute_cleanup",
            Some("{\"paths\":[\"/tmp/x\"],\"dry_run\":false,\"trash\":false}"),
        ));
        assert_eq!(perm["success"], false);
        let shred = parse(&invoke(
            "shredder_run",
            Some("{\"paths\":[\"/tmp/qwguard-nonexistent\"],\"dry_run\":false}"),
        ));
        assert_eq!(shred["success"], false);
        let bad_engine = parse(&invoke(
            "scan_file",
            Some("{\"path\":\"/tmp/x\",\"engine\":\"rm-rf\"}"),
        ));
        assert_eq!(bad_engine["success"], false);
        let missing_id = parse(&invoke("quarantine_restore", Some("{}")));
        assert_eq!(missing_id["success"], false);
        let missing_path = parse(&invoke("quarantine_add", Some("{}")));
        assert_eq!(missing_path["success"], false);
    }

    #[test]
    fn state_dir_uses_sandbox_override_and_validates_input() {
        let _state_guard = crate::STATE_DIR_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let bad = parse(&invoke("set_state_dir", Some("{\"path\":\"relative\"}")));
        assert_eq!(bad["success"], false);
        let root = parse(&invoke("set_state_dir", Some("{\"path\":\"/\"}")));
        assert_eq!(root["success"], false);

        let dir = std::env::temp_dir().join(format!("qwguard-ohos-state-{}", std::process::id()));
        let req = json!({"path": dir.to_string_lossy()}).to_string();
        let ok = parse(&invoke("set_state_dir", Some(&req)));
        assert_eq!(ok["success"], true);
        assert_eq!(crate::state_dir_override(), Some(dir.clone()));
        assert_eq!(crate::ext::cfg_dir(), dir);
        assert!(dir.is_dir());
        crate::clear_state_dir_override();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_cleanup_selection_only_keeps_checked_safe_items() {
        let v = json!({
            "success": true,
            "data": {
                "items": [
                    {"path": "/tmp/a", "risk": "safe", "default_checked": true},
                    {"path": "/tmp/b", "risk": "review", "default_checked": true},
                    {"path": "/tmp/c", "risk": "safe", "default_checked": false},
                    {"path": "/tmp/a", "risk": "safe", "default_checked": true}
                ]
            }
        });
        assert_eq!(select_safe_cleanup_paths(&v), vec!["/tmp/a".to_string()]);
    }

    #[test]
    fn c_abi_writes_envelope_and_guards_buffer() {
        let action = CString::new("ping").unwrap();
        let mut buf = vec![0u8; 512];
        let rc = qw_ohos_invoke(action.as_ptr(), std::ptr::null(), buf.as_mut_ptr(), buf.len());
        assert_eq!(rc, 0);
        let text = read_temp_json(&buf);
        assert!(parse(&text)["success"].as_bool().unwrap());

        let mut tiny = vec![0u8; 8];
        let rc = qw_ohos_invoke(action.as_ptr(), std::ptr::null(), tiny.as_mut_ptr(), tiny.len());
        assert_eq!(rc, -2);
    }
}