//! 鸿蒙 PC（HarmonyOS PC）适配层：稳定的 JSON 调用入口与能力矩阵。
//!
//! ArkTS/NAPI 侧只依赖一个 C ABI：`qw_ohos_invoke(action, request_json, buf, len)`。
//! 入参与返回值均为 UTF-8 JSON 信封，沿用主程序的 `success/code/message/data` 约定。
//! 所有能力按平台白名单分发；Windows 专属能力（注册表、WFP、驱动、实时防护等）
//! 在鸿蒙侧明确返回不支持，避免 ArkTS 壳直接链接缺失符号。

use serde_json::{json, Value};
use std::ffi::CString;
use std::os::raw::c_char;

pub const BRIDGE_VERSION: &str = "ohos-json-v1";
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
];

/// 需要用户确认的跨平台动作。
pub const USER_ACTIONS: &[&str] = &["persistence_toggle", "process_kill"];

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

fn req_text(req: Option<&str>) -> &str {
    req.unwrap_or("").trim()
}

fn path_from_request(req: Option<&str>) -> Result<String, String> {
    let raw = req_text(req);
    if raw.is_empty() {
        return Ok(String::new());
    }
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("请求解析失败：{e}"))?;
    Ok(v.get("path").and_then(Value::as_str).unwrap_or("").to_string())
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
        "hardware_info" => call_no_arg!(crate::get_hardware_info),
        "hardware_metrics" => call_no_arg!(crate::get_hardware_metrics),
        "gpu_capabilities" => call_no_arg!(crate::gpu_capabilities),
        "process_list" => call_no_arg!(crate::process_list),
        "persistence_scan" => call_no_arg!(crate::persistence_scan),
        "network_connections" => call_no_arg!(crate::network_connections),
        "cleanup_scan" => call_no_arg!(crate::scan_cleanup),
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
        assert!(c["data"]["read_only"]
            .as_array()
            .unwrap()
            .contains(&json!("disk_analyze")));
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
