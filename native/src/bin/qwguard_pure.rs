//! QWGuard 纯 Rust 版（单文件控制台 / 交互菜单）
//!
//! 与多语言 GUI 版共用 Rust 核心（toolkit_native），但完全不依赖 Flutter/Dart、
//! C++ runner、C# 或 ArkTS，适合作为独立 exe/ELF/Mach-O 分发与排障。

use serde_json::{json, Value};
use std::ffi::{c_char, CStr, CString};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const VERSION: &str = "1.4.0";

const DICT: &[(&str, [&str; 5])] = &[
    ("title", ["QWGuard 纯 Rust 版", "QWGuard 純 Rust 版", "QWGuard Pure Rust Edition", "QWGuard 純Rust版", "QWGuard 순수 Rust 버전"]),
    ("menu", ["主菜单", "主選單", "Main menu", "メインメニュー", "메인 메뉴"]),
    ("m_info", ["1. 硬件与系统概览", "1. 硬體與系統概覽", "1. Hardware & system overview", "1. ハードウェアとシステム概要", "1. 하드웨어 및 시스템 개요"]),
    ("m_scan", ["2. 扫描文件/目录", "2. 掃描檔案/目錄", "2. Scan file/directory", "2. ファイル/ディレクトリをスキャン", "2. 파일/디렉터리 검사"]),
    ("m_clean", ["3. 清理扫描（仅预览）", "3. 清理掃描（僅預覽）", "3. Cleanup scan (preview only)", "3. クリーンアップスキャン（プレビューのみ）", "3. 정리 검사(미리보기만)"]),
    ("m_proc", ["4. 进程列表", "4. 處理程序清單", "4. Process list", "4. プロセス一覧", "4. 프로세스 목록"]),
    ("m_net", ["5. 网络连接", "5. 網路連線", "5. Network connections", "5. ネットワーク接続", "5. 네트워크 연결"]),
    ("m_sec", ["6. 安全体检", "6. 安全體檢", "6. Security posture", "6. セキュリティ診断", "6. 보안 점검"]),
    ("m_kernel", ["7. 内核 / HVM 状态", "7. 核心 / HVM 狀態", "7. Kernel / HVM status", "7. カーネル / HVM ステータス", "7. 커널 / HVM 상태"]),
    ("m_exit", ["0. 退出", "0. 結束", "0. Exit", "0. 終了", "0. 종료"]),
    ("prompt", ["请输入编号：", "請輸入編號：", "Select: ", "番号を入力: ", "번호 입력: "]),
    ("path", ["路径：", "路徑：", "Path: ", "パス: ", "경로: "]),
    ("unknown", ["未知命令，使用 help 查看用法", "未知命令，使用 help 查看用法", "Unknown command; run help", "不明なコマンドです。help を実行してください", "알 수 없는 명령입니다. help를 실행하세요"]),
    ("ok", ["完成", "完成", "Done", "完了", "완료"]),
    ("failed", ["失败", "失敗", "Failed", "失敗", "실패"]),
    ("pure_note", ["说明：纯 Rust 单文件版，无 Flutter/Dart 依赖；清理默认只预览，实际删除需显式 --apply。", "說明：純 Rust 單檔案版，無 Flutter/Dart 相依；清理預設只預覽，實際刪除需明確加 --apply。", "Note: standalone pure Rust binary with no Flutter/Dart dependency; cleanup previews by default, use --apply to delete.", "注：Flutter/Dart 非依存の純Rust単体版です。クリーンアップは既定でプレビューのみ、実行には --apply が必要です。", "참고: Flutter/Dart 의존성이 없는 순수 Rust 단일 파일 버전입니다. 정리는 기본 미리보기이며 삭제에는 --apply가 필요합니다."]),
];

fn norm_lang(raw: &str) -> &'static str {
    let s = raw.to_ascii_lowercase();
    if s.starts_with("ja") { "ja" }
    else if s.starts_with("ko") { "ko" }
    else if s.starts_with("en") { "en" }
    else if s.contains("hant") || s.contains("tw") || s.contains("hk") || s.contains("mo") || s.contains("繁體") { "hant" }
    else { "zh" }
}

fn lang_index(lang: &str) -> usize {
    match lang { "hant" => 1, "en" => 2, "ja" => 3, "ko" => 4, _ => 0 }
}

fn detect_lang() -> &'static str {
    let raw = std::env::var("QWG_LANG").or_else(|_| std::env::var("LC_ALL")).or_else(|_| std::env::var("LANG")).unwrap_or_default();
    norm_lang(&raw)
}

fn t(lang: &str, key: &str) -> &'static str {
    let i = lang_index(lang);
    DICT.iter().find(|(k, _)| *k == key).map(|(_, v)| v[i]).unwrap_or("")
}

type FnBuf = extern "C" fn(*mut u8, usize) -> i32;
type FnArg = extern "C" fn(*const c_char, *mut u8, usize) -> i32;
type FnTwoArg = extern "C" fn(*const c_char, *const c_char, *mut u8, usize) -> i32;

fn call_buf(f: FnBuf) -> Result<Value, String> {
    let mut cap = 1usize << 20;
    loop {
        let mut buf = vec![0u8; cap];
        let rc = f(buf.as_mut_ptr(), cap);
        if rc == -2 { cap <<= 1; if cap > 64 << 20 { return Err("输出过大".into()); } continue; }
        let text = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }.to_string_lossy().into_owned();
        let v: Value = serde_json::from_str(&text).unwrap_or(json!({"success": rc == 0, "message": text, "data": null}));
        if rc == 0 { return Ok(v); }
        return Err(v["message"].as_str().unwrap_or("核心调用失败").to_string());
    }
}

fn call_two(f: FnTwoArg, a: &str, b: &str) -> Result<Value, String> {
    let ca = CString::new(a).map_err(|_| "参数包含 NUL".to_string())?;
    let cb = CString::new(b).map_err(|_| "参数包含 NUL".to_string())?;
    let mut cap = 1usize << 20;
    loop {
        let mut buf = vec![0u8; cap];
        let rc = f(ca.as_ptr(), cb.as_ptr(), buf.as_mut_ptr(), cap);
        if rc == -2 { cap <<= 1; if cap > 64 << 20 { return Err("输出过大".into()); } continue; }
        let text = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }.to_string_lossy().into_owned();
        let v: Value = serde_json::from_str(&text).unwrap_or(json!({"success": rc == 0, "message": text, "data": null}));
        if rc == 0 { return Ok(v); }
        return Err(v["message"].as_str().unwrap_or("核心调用失败").to_string());
    }
}

fn call_arg_owned(f: FnArg, arg: &str) -> Result<Value, String> {
    let c = CString::new(arg).map_err(|_| "参数包含 NUL".to_string())?;
    let mut cap = 1usize << 20;
    loop {
        let mut buf = vec![0u8; cap];
        let rc = f(c.as_ptr(), buf.as_mut_ptr(), cap);
        if rc == -2 { cap <<= 1; if cap > 64 << 20 { return Err("输出过大".into()); } continue; }
        let text = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }.to_string_lossy().into_owned();
        let v: Value = serde_json::from_str(&text).unwrap_or(json!({"success": rc == 0, "message": text, "data": null}));
        if rc == 0 { return Ok(v); }
        return Err(v["message"].as_str().unwrap_or("核心调用失败").to_string());
    }
}

fn print_val_compact(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string()));
}

fn cmd_info(lang: &str) -> Result<(), String> {
    let v = call_buf(toolkit_native::get_hardware_info)?;
    let d = &v["data"];
    println!("{} — {}", t(lang, "title"), VERSION);
    println!("CPU: {} ({} cores, load {}%)", d["cpu_name"].as_str().unwrap_or("—"), d["cpu_cores"].as_u64().unwrap_or(0), d["cpu_load"].as_f64().unwrap_or(0.0));
    println!("RAM: {:.1} / {:.1} GB", d["mem_used_gb"].as_f64().unwrap_or(0.0), d["mem_total_gb"].as_f64().unwrap_or(0.0));
    if let Some(gpus) = d["gpus"].as_array() {
        for g in gpus {
            println!("GPU: {} ({} MB)", g["name"].as_str().unwrap_or("—"), g["vram_mb"].as_u64().unwrap_or(0));
        }
    }
    if let Some(disks) = d["disks"].as_array() {
        for disk in disks {
            println!("Disk {}: {:.1} / {:.1} GB free", disk["name"].as_str().unwrap_or("—"), disk["free_gb"].as_f64().unwrap_or(0.0), disk["total_gb"].as_f64().unwrap_or(0.0));
        }
    }
    Ok(())
}

fn collect_files(root: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if out.len() >= 2000 || depth > 8 { return; }
    let Ok(rd) = fs::read_dir(root) else { return; };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() { collect_files(&p, out, depth + 1); }
        else if p.is_file() { out.push(p); }
    }
}

fn cmd_scan(path: &str, engine: &str) -> Result<(), String> {
    let root = Path::new(path);
    if !root.exists() { return Err(format!("路径不存在：{path}")); }
    let mut files = Vec::new();
    if root.is_file() { files.push(root.to_path_buf()); }
    else { collect_files(root, &mut files, 0); }
    let total = files.len();
    let mut infected = 0usize;
    let mut errors = 0usize;
    for f in &files {
        match call_two(toolkit_native::scan_file, engine, &f.to_string_lossy()) {
            Ok(v) => {
                if v["data"]["infected"].as_bool().unwrap_or(false) {
                    infected += 1;
                    println!("[HIT] {} => {}", f.display(), v["data"]["threats"]);
                }
            }
            Err(e) => { errors += 1; if errors <= 3 { eprintln!("[ERROR] {}: {}", f.display(), e); } }
        }
    }
    println!("Scan {} files with engine={} — hit={} error={}", total, engine, infected, errors);
    Ok(())
}

fn cmd_clean(apply: bool) -> Result<(), String> {
    let v = call_buf(toolkit_native::scan_cleanup)?;
    let d = &v["data"];
    let items = d["items"].as_array().cloned().unwrap_or_default();
    let total = d["total_bytes"].as_u64().unwrap_or(0);
    let mut paths: Vec<String> = Vec::new();
    let mut selected = 0usize;
    let mut selected_bytes = 0u64;
    for it in &items {
        if it["default_checked"].as_bool().unwrap_or(false) {
            selected += 1;
            selected_bytes += it["size_bytes"].as_u64().unwrap_or(0);
            if let Some(p) = it["path"].as_str() { paths.push(p.to_string()); }
        }
    }
    println!("Cleanup scan: items={} total={:.1} MB selected={} ({:.1} MB)", items.len(), total as f64 / 1048576.0, selected, selected_bytes as f64 / 1048576.0);
    for it in items.iter().take(20) {
        println!("  [{}] {} ({:.1} MB) {}", it["category"].as_str().unwrap_or(""), it["path"].as_str().unwrap_or(""), it["size_bytes"].as_u64().unwrap_or(0) as f64 / 1048576.0, it["reason"].as_str().unwrap_or(""));
    }
    if !apply {
        println!("Preview only. Add --apply to execute cleanup (trash=true).");
        return Ok(());
    }
    let req = json!({"paths": paths, "dry_run": false, "trash": true}).to_string();
    let r = call_arg_owned(toolkit_native::execute_cleanup, &req)?;
    println!("Cleanup result: {}", r["message"].as_str().unwrap_or("done"));
    print_val_compact(&r["data"]);
    Ok(())
}

fn cmd_processes() -> Result<(), String> {
    let v = call_buf(toolkit_native::process_list)?;
    let d = &v["data"];
    println!("Processes: total={} shown={} CPU={} RAM={:.1}/{:.1} MB", d["total"].as_u64().unwrap_or(0), d["items"].as_array().map(|a| a.len()).unwrap_or(0), d["cpu_count"].as_u64().unwrap_or(0), d["memory_used_mb"].as_f64().unwrap_or(0.0), d["memory_total_mb"].as_f64().unwrap_or(0.0));
    if let Some(items) = d["items"].as_array() {
        for p in items.iter().take(30) {
            println!("  {:>6}  {:>6.1}%  {:>8.1} MB  {}{}", p["pid"].as_u64().unwrap_or(0), p["cpu"].as_f64().unwrap_or(0.0), p["memory_mb"].as_f64().unwrap_or(0.0), p["name"].as_str().unwrap_or(""), if p["protected"].as_bool().unwrap_or(false) { " [protected]" } else { "" });
        }
    }
    Ok(())
}

fn cmd_network() -> Result<(), String> {
    let v = call_buf(toolkit_native::network_connections)?;
    print_val_compact(&v["data"]);
    Ok(())
}

fn cmd_security() -> Result<(), String> {
    let v = call_buf(toolkit_native::security_posture)?;
    print_val_compact(&v["data"]);
    Ok(())
}

fn cmd_kernel() -> Result<(), String> {
    for (name, f) in [("kernel_status", toolkit_native::kernel_status as FnBuf), ("hvm_status", toolkit_native::hvm_status as FnBuf)] {
        match call_buf(f) {
            Ok(v) => { println!("== {name} =="); print_val_compact(&v); }
            Err(e) => eprintln!("{name}: {e}"),
        }
    }
    Ok(())
}

fn print_help(lang: &str) {
    println!("{} {}\n{}", t(lang, "title"), VERSION, t(lang, "pure_note"));
    println!("Usage: QWGuardPure [--lang zh|hant|en|ja|ko] [command]");
    println!("  (no command)           interactive menu");
    println!("  info                   hardware/system overview");
    println!("  scan <path> [engine]   scan file/dir (engine: heuristic|yara|signature|cloud|defender)");
    println!("  clean [--apply]        cleanup scan; preview by default");
    println!("  processes              list processes");
    println!("  network                list network connections");
    println!("  security               security posture");
    println!("  kernel                 kernel/HVM status");
    println!("  version | help");
}

fn interactive(lang: &str) {
    println!("{} — {}", t(lang, "title"), VERSION);
    println!("{}", t(lang, "pure_note"));
    loop {
        println!("\n== {} ==", t(lang, "menu"));
        for k in ["m_info", "m_scan", "m_clean", "m_proc", "m_net", "m_sec", "m_kernel", "m_exit"] {
            println!("{}", t(lang, k));
        }
        print!("{}", t(lang, "prompt"));
        let _ = io::stdout().flush();
        let mut line = String::new();
        if io::stdin().read_line(&mut line).unwrap_or(0) == 0 { break; }
        let result = match line.trim() {
            "0" | "q" | "exit" => break,
            "1" => cmd_info(lang),
            "2" => {
                print!("{}", t(lang, "path"));
                let _ = io::stdout().flush();
                let mut p = String::new();
                let _ = io::stdin().read_line(&mut p);
                cmd_scan(p.trim(), "heuristic")
            }
            "3" => cmd_clean(false),
            "4" => cmd_processes(),
            "5" => cmd_network(),
            "6" => cmd_security(),
            "7" => cmd_kernel(),
            _ => { println!("{}", t(lang, "unknown")); Ok(()) }
        };
        if let Err(e) = result { eprintln!("{}: {}", t(lang, "failed"), e); }
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut lang = detect_lang().to_string();
    if let Some(pos) = args.iter().position(|a| a == "--lang") {
        if let Some(v) = args.get(pos + 1) { lang = norm_lang(v).to_string(); }
        args.drain(pos..=(pos + 1).min(args.len() - 1));
    }
    let lang = lang.as_str();
    if args.is_empty() || args[0] == "menu" || args[0] == "tui" {
        interactive(lang);
        return;
    }
    let result = match args[0].as_str() {
        "version" | "--version" | "-V" => { println!("{} {} (pure Rust, single binary)", t(lang, "title"), VERSION); Ok(()) }
        "help" | "--help" | "-h" => { print_help(lang); Ok(()) }
        "info" => cmd_info(lang),
        "scan" => {
            let path = args.get(1).map(|s| s.as_str()).unwrap_or(".");
            let engine = args.get(2).map(|s| s.as_str()).unwrap_or("heuristic");
            cmd_scan(path, engine)
        }
        "clean" | "cleanup" => cmd_clean(args.iter().any(|a| a == "--apply")),
        "processes" | "ps" => cmd_processes(),
        "network" | "net" => cmd_network(),
        "security" | "sec" => cmd_security(),
        "kernel" | "hvm" => cmd_kernel(),
        _ => { eprintln!("{}", t(lang, "unknown")); std::process::exit(2); }
    };
    if let Err(e) = result {
        eprintln!("{}: {}", t(lang, "failed"), e);
        std::process::exit(1);
    }
}
