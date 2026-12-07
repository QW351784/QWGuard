//! Rust 核心 FFI 绑定：与 Flutter 主版共用同一个 toolkit_native。
//! 约定与主版一致：返回 UTF-8 JSON { success, code, message, data }。
use serde_json::Value;
use std::ffi::{c_char, CString};

const BUF: usize = 4 * 1024 * 1024;

unsafe extern "C" {
    #[link_name = "ping"]
    fn ffi_ping() -> i32;
    #[link_name = "get_hardware_info"]
    fn ffi_get_hardware_info(buf: *mut u8, len: usize) -> i32;
    #[link_name = "get_hardware_metrics"]
    fn ffi_get_hardware_metrics(buf: *mut u8, len: usize) -> i32;
    #[link_name = "cleanup_scan_mode"]
    fn ffi_cleanup_scan_mode(mode: *const c_char, path: *const c_char, buf: *mut u8, len: usize) -> i32;
    #[link_name = "cleanup_progress"]
    fn ffi_cleanup_progress(buf: *mut u8, len: usize) -> i32;
    #[link_name = "execute_cleanup"]
    fn ffi_execute_cleanup(req: *const c_char, buf: *mut u8, len: usize) -> i32;
    #[link_name = "scan_file"]
    fn ffi_scan_file(engine: *const c_char, target: *const c_char, buf: *mut u8, len: usize) -> i32;
    #[link_name = "rules_status"]
    fn ffi_rules_status(buf: *mut u8, len: usize) -> i32;
    #[link_name = "launch_external"]
    fn ffi_launch_external(name: *const c_char, buf: *mut u8, len: usize) -> i32;
    #[link_name = "env_check"]
    fn ffi_env_check(buf: *mut u8, len: usize) -> i32;
    #[link_name = "os_version"]
    fn ffi_os_version(buf: *mut u8, len: usize) -> i32;
    #[link_name = "autostart_list"]
    fn ffi_autostart_list(buf: *mut u8, len: usize) -> i32;
    #[link_name = "autostart_set"]
    fn ffi_autostart_set(name: *const c_char, enable: i32, buf: *mut u8, len: usize) -> i32;
    #[link_name = "shortcut_arrow"]
    fn ffi_shortcut_arrow(on: i32, buf: *mut u8, len: usize) -> i32;
    #[link_name = "file_ext_show"]
    fn ffi_file_ext_show(show: i32, buf: *mut u8, len: usize) -> i32;
    #[link_name = "runtime_status"]
    fn ffi_runtime_status(buf: *mut u8, len: usize) -> i32;
}

fn parse(buf: Vec<u8>, code: i32) -> Value {
    if code == -2 {
        return serde_json::json!({"success": false, "code": -2, "message": "缓冲区不足"});
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    serde_json::from_slice(&buf[..end]).unwrap_or_else(|_| {
        serde_json::json!({"success": false, "code": code, "message": "核心返回了无法解析的数据"})
    })
}

fn call(f: impl FnOnce(*mut u8, usize) -> i32) -> Value {
    let mut buf = vec![0u8; BUF];
    let code = f(buf.as_mut_ptr(), buf.len());
    parse(buf, code)
}

fn c(s: &str) -> CString {
    CString::new(s.replace('\0', "")).unwrap_or_default()
}

pub fn ping_core() -> bool {
    unsafe { ffi_ping() == 0 }
}

pub fn hardware_info() -> Value {
    call(|b, l| unsafe { ffi_get_hardware_info(b, l) })
}

pub fn hardware_metrics() -> Value {
    call(|b, l| unsafe { ffi_get_hardware_metrics(b, l) })
}

pub fn cleanup_scan(mode: &str, path: &str) -> Value {
    let (m, p) = (c(mode), c(path));
    call(|b, l| unsafe { ffi_cleanup_scan_mode(m.as_ptr(), p.as_ptr(), b, l) })
}

pub fn cleanup_progress() -> Value {
    call(|b, l| unsafe { ffi_cleanup_progress(b, l) })
}

pub fn cleanup_execute(req: &Value) -> Value {
    let r = c(&req.to_string());
    call(|b, l| unsafe { ffi_execute_cleanup(r.as_ptr(), b, l) })
}

pub fn scan(engine: &str, target: &str) -> Value {
    let (e, t) = (c(engine), c(target));
    call(|b, l| unsafe { ffi_scan_file(e.as_ptr(), t.as_ptr(), b, l) })
}

pub fn rules() -> Value {
    call(|b, l| unsafe { ffi_rules_status(b, l) })
}

pub fn external(name: &str) -> Value {
    let n = c(name);
    call(|b, l| unsafe { ffi_launch_external(n.as_ptr(), b, l) })
}

pub fn env_check() -> Value {
    call(|b, l| unsafe { ffi_env_check(b, l) })
}

pub fn os_version() -> Value {
    call(|b, l| unsafe { ffi_os_version(b, l) })
}

pub fn autostart_list() -> Value {
    call(|b, l| unsafe { ffi_autostart_list(b, l) })
}

pub fn autostart_set(name: &str, enable: bool) -> Value {
    let n = c(name);
    call(|b, l| unsafe { ffi_autostart_set(n.as_ptr(), enable as i32, b, l) })
}

pub fn shortcut_arrow(on: bool) -> Value {
    call(|b, l| unsafe { ffi_shortcut_arrow(on as i32, b, l) })
}

pub fn file_ext_show(show: bool) -> Value {
    call(|b, l| unsafe { ffi_file_ext_show(show as i32, b, l) })
}

pub fn runtime_status() -> Value {
    call(|b, l| unsafe { ffi_runtime_status(b, l) })
}

pub fn msg(v: &Value) -> String {
    v.get("message").and_then(Value::as_str).unwrap_or("").to_string()
}

pub fn ok(v: &Value) -> bool {
    v.get("success").and_then(Value::as_bool).unwrap_or(false)
}

pub fn data(v: &Value) -> Value {
    v.get("data").cloned().unwrap_or(Value::Null)
}
