//! QWGuard MCP 服务端（v2）。
//!
//! 两种接入方式：
//!   - stdio（默认）：Claude Desktop / Cursor 直接拉起本进程，一行一条 JSON-RPC
//!   - HTTP：`qw_mcp.exe --port=39301`，监听 `http://127.0.0.1:39301/mcp`
//!     默认只监听回环；局域网/公网访问必须显式加 `--allow-remote`，
//!     且每次请求都要带 `Authorization: Bearer <令牌>`。
//!
//! 工具分两类：
//!   - 只读：安全状态、硬件、清理预览、隔离库、白名单、单文件扫描、
//!     扫描进度、规则库状态、环境自检、系统版本、联网检查更新
//!   - 写操作：清理、隔离区恢复/删除、白名单增删、改设置、运行库补全、
//!     下载更新包。全部两段式确认：第一次只生成确认令牌，第二次才执行；
//!     严格模式开启时还要带密码。
//!
//! 底线：AI 不能一次调用就把用户文件删掉。

#![cfg_attr(windows, windows_subsystem = "windows")]

use libloading::Library;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::{c_char, CString};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PROTOCOL: &str = "2024-11-05";
const MAX_MSG: usize = 8 * 1024 * 1024;
const VERSION: &str = "1.2.0";
const DEFAULT_PORT: u16 = 39301;
/// 确认令牌有效期：两分钟内不确认就作废
const CONFIRM_TTL_SECS: u64 = 120;
/// 同时挂着的待确认项上限
const MAX_PENDING: usize = 256;
/// 单行请求头上限
const MAX_HEADER: usize = 8 * 1024;
/// 同时处理的 HTTP 连接数上限
const MAX_CONNS: usize = 16;

// ================= 启动参数 =================

struct Opts {
    port: Option<u16>,
    bind: String,
    token: Option<String>,
    allow_remote: bool,
}

fn parse_args() -> Result<Opts, String> {
    let mut o = Opts {
        port: None,
        bind: "127.0.0.1".into(),
        token: None,
        allow_remote: false,
    };
    for a in std::env::args().skip(1) {
        if a == "--help" || a == "-h" {
            return Err(format!(
                "用法：qw_mcp [--http] [--port={DEFAULT_PORT}] [--bind=127.0.0.1] [--token=xxx] [--allow-remote]\n\
不带 --http/--port 时走 stdio（Claude Desktop / Cursor 默认方式）。"
            ));
        } else if a == "--http" {
            o.port = Some(DEFAULT_PORT);
        } else if let Some(v) = a.strip_prefix("--port=") {
            o.port = Some(v.parse::<u16>().map_err(|_| "端口不是数字")?);
        } else if let Some(v) = a.strip_prefix("--bind=") {
            o.bind = v.to_string();
        } else if let Some(v) = a.strip_prefix("--token=") {
            o.token = Some(v.to_string());
        } else if a == "--allow-remote" {
            o.allow_remote = true;
        } else {
            return Err(format!("未知参数：{a}"));
        }
    }
    if o.port.is_some() && o.bind == "0.0.0.0" && !o.allow_remote {
        return Err("要监听 0.0.0.0 必须同时加 --allow-remote".into());
    }
    Ok(o)
}

fn main() {
    let opts = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let r = match opts.port {
        Some(p) => {
            if opts.token.is_some() {
                eprintln!("提示：--token 会出现在进程列表里，正式使用建议删掉它，用 mcp_token.txt");
            }
            let token = opts.token.unwrap_or_else(load_or_make_token);
            serve_http(p, &opts.bind, &token)
        }
        None => serve_stdio(),
    };
    if let Err(e) = r {
        eprintln!("qw_mcp: {e}");
        std::process::exit(1);
    }
}

// ================= stdio 传输 =================

fn serve_stdio() -> io::Result<()> {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let stdout = io::stdout();
    let mut out = stdout.lock();

    loop {
        let Some(msg) = read_message(&mut reader)? else {
            break;
        };
        let parsed: Value = match serde_json::from_slice(&msg) {
            Ok(v) => v,
            Err(e) => {
                write_msg(
                    &mut out,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {"code": -32700, "message": format!("JSON 解析失败: {e}")}
                    }),
                )?;
                continue;
            }
        };
        if let Some(resp) = handle(parsed) {
            write_msg(&mut out, &resp)?;
        }
    }
    Ok(())
}

/// 读取一条消息。返回 None 表示 stdin 已关闭。
/// 兼容一行一条 JSON（MCP stdio 默认）和 `Content-Length: N`（旧式 LSP）。
fn read_message<R: BufRead>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let first = loop {
        let Some(l) = read_line_capped(reader, MAX_MSG)? else {
            return Ok(None);
        };
        if !l.trim().is_empty() {
            break l;
        }
    };
    let lower = first.to_ascii_lowercase();
    if lower.starts_with("content-length:") {
        let n: usize = first
            .split(':')
            .nth(1)
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        if n == 0 || n > MAX_MSG {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "消息长度不合法"));
        }
        loop {
            let Some(h) = read_line_capped(reader, MAX_HEADER)? else {
                return Ok(None);
            };
            if h.trim().is_empty() {
                break;
            }
        }
        let mut buf = vec![0u8; n];
        reader.read_exact(&mut buf)?;
        return Ok(Some(buf));
    }
    Ok(Some(first.into_bytes()))
}

fn write_msg<W: Write>(out: &mut W, v: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *out, v)?;
    out.write_all(b"\n")?;
    out.flush()
}

// ================= HTTP 传输 =================

static HTTP_CONNS: AtomicUsize = AtomicUsize::new(0);

/// 连接计数守卫：线程退出（含 panic）时自动减一
struct ConnGuard;
impl Drop for ConnGuard {
    fn drop(&mut self) {
        HTTP_CONNS.fetch_sub(1, Ordering::SeqCst);
    }
}

fn serve_http(port: u16, bind: &str, token: &str) -> io::Result<()> {
    let listener = TcpListener::bind((bind, port))?;
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| format!("{bind}:{port}"));
    // 启动信息走 stderr：stdout 留给可能重定向的客户端
    eprintln!("QWGuard MCP 已监听 http://{local}/mcp");
    eprintln!("令牌文件：{}", token_path().display());
    if bind != "127.0.0.1" && bind != "::1" {
        eprintln!("警告：正在监听非回环地址 {bind}，请确认网络环境可信");
    }
    for conn in listener.incoming() {
        let mut s = match conn {
            Ok(s) => s,
            Err(_) => continue,
        };
        // 超过并发上限直接回 503 并关掉，不无限开线程
        if HTTP_CONNS.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
            HTTP_CONNS.fetch_sub(1, Ordering::SeqCst);
            let _ = respond(&mut s, 503, json!({"error": "连接数已满，稍后再试"}));
            continue;
        }
        let t = token.to_string();
        std::thread::spawn(move || {
            let _g = ConnGuard;
            let _ = handle_conn(s, &t);
        });
    }
    Ok(())
}

fn handle_conn(mut s: TcpStream, token: &str) -> io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(15)))?;
    s.set_write_timeout(Some(Duration::from_secs(15)))?;
    let mut reader = BufReader::new(s.try_clone()?);

    let line = match read_line_capped(&mut reader, MAX_HEADER) {
        Ok(Some(l)) => l,
        Ok(None) => return Ok(()),
        Err(_) => return respond(&mut s, 431, json!({"error": "请求行过长"})),
    };
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let mut len = 0usize;
    let mut auth = String::new();
    let mut heads = 0usize;
    loop {
        let h = match read_line_capped(&mut reader, MAX_HEADER) {
            Ok(Some(h)) => h,
            Ok(None) => break,
            Err(_) => return respond(&mut s, 431, json!({"error": "请求头过长"})),
        };
        if h.is_empty() {
            break;
        }
        heads += 1;
        if heads > 64 {
            return respond(&mut s, 431, json!({"error": "请求头过多"}));
        }
        let lower = h.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
        if lower.starts_with("authorization:") {
            auth = h.splitn(2, ':').nth(1).unwrap_or("").trim().to_string();
        }
    }
    if len > MAX_MSG {
        return respond(&mut s, 413, json!({"error": "消息过长"}));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut body)?;
    }

    // 令牌只认 Authorization 头。不放 URL 查询串：URL 会进代理日志、浏览器历史。
    let bearer_ok = auth
        .strip_prefix("Bearer ")
        .map(|t| ct_eq(t.trim().as_bytes(), token.as_bytes()))
        .unwrap_or(false);

    // 健康检查：不带令牌只回一个 ok，不报版本号和工具数，免得被当成指纹
    if method == "GET" && path.starts_with("/health") {
        if !bearer_ok {
            return respond(&mut s, 200, json!({"ok": true}));
        }
        return respond(
            &mut s,
            200,
            json!({
                "ok": true,
                "name": "qwguard-mcp",
                "version": VERSION,
                "transport": "http",
                "tools": tool_defs().as_array().map(|a| a.len()).unwrap_or(0),
            }),
        );
    }
    if !path.starts_with("/mcp") {
        return respond(&mut s, 404, json!({"error": "只提供 /mcp 和 /health"}));
    }
    if method != "POST" {
        return respond(&mut s, 405, json!({"error": "/mcp 只接受 POST"}));
    }
    if !bearer_ok {
        return respond(
            &mut s,
            401,
            json!({"error": "令牌无效", "hint": "请求头要带 Authorization: Bearer <令牌>"}),
        );
    }
    let req: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return respond(&mut s, 400, json!({"error": format!("JSON 解析失败: {e}")})),
    };
    match handle(req) {
        Some(resp) => respond(&mut s, 200, resp),
        None => respond(&mut s, 202, json!({"ok": true})),
    }
}

/// 定长读取一行：超过 max 直接报错，不会因为对端不换行把内存吃满。
fn read_line_capped<R: BufRead>(reader: &mut R, max: usize) -> io::Result<Option<String>> {
    let mut out: Vec<u8> = Vec::new();
    loop {
        let (chunk, used, done) = {
            let buf = reader.fill_buf()?;
            if buf.is_empty() {
                (Vec::new(), 0usize, true)
            } else if let Some(i) = buf.iter().position(|&b| b == b'\n') {
                (buf[..=i].to_vec(), i + 1, true)
            } else {
                (buf.to_vec(), buf.len(), false)
            }
        };
        reader.consume(used);
        if out.len() + chunk.len() > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "请求头过长"));
        }
        out.extend_from_slice(&chunk);
        if done {
            break;
        }
    }
    if out.is_empty() {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&out);
    Ok(Some(text.trim_end_matches(['\r', '\n']).to_string()))
}

/// 定长比较，避免按字节短路泄露令牌前缀
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

fn respond(s: &mut TcpStream, code: u16, body: Value) -> io::Result<()> {
    let text = body.to_string();
    let reason = match code {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "ERR",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json; charset=utf-8\r\n\
Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
Content-Length: {}\r\nConnection: close\r\n\r\n",
        text.len()
    );
    s.write_all(head.as_bytes())?;
    s.write_all(text.as_bytes())?;
    s.flush()
}

// ================= 令牌 =================

fn token_path() -> PathBuf {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    base.join("QWGuard").join("mcp_token.txt")
}

fn load_or_make_token() -> String {
    let p = token_path();
    if let Ok(s) = std::fs::read_to_string(&p) {
        let t = s.trim().to_string();
        if t.len() >= 16 {
            return t;
        }
    }
    let seed = format!("{}|{}|{}", now_nanos(), std::process::id(), VERSION);
    let t = hex_sha256(seed.as_bytes())[..32].to_string();
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(&p, &t);
    lock_down(&p);
    t
}

/// 令牌文件只给当前用户读：Unix 设 600，Windows 用 icacls 去掉继承权限。
/// 失败不影响启动，只是沿用目录默认权限。
fn lock_down(p: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const NO_WINDOW: u32 = 0x0800_0000;
        let user = std::env::var("USERNAME").unwrap_or_default();
        if user.is_empty() {
            return;
        }
        let _ = std::process::Command::new("icacls")
            .arg(p)
            .args(["/inheritance:r", "/grant:r", &format!("{user}:F")])
            .creation_flags(NO_WINDOW)
            .output();
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = p;
    }
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn hex_sha256(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

// ================= 待确认队列 =================

struct Pending {
    tool: String,
    args: String,
    expire: Instant,
}

fn pending() -> &'static Mutex<HashMap<String, Pending>> {
    static P: OnceLock<Mutex<HashMap<String, Pending>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 参数指纹：去掉确认令牌和密码，按键序列化。两次调用的业务参数必须一致。
fn arg_key(args: &Value) -> String {
    let mut m = Map::new();
    if let Some(o) = args.as_object() {
        for (k, v) in o {
            if k == "confirm_token" || k == "password" {
                continue;
            }
            m.insert(k.clone(), v.clone());
        }
    }
    Value::Object(m).to_string()
}

fn new_token(tool: &str, args_key: &str) -> String {
    let seed = format!(
        "{}|{}|{}|{}|{}",
        now_nanos(),
        std::process::id(),
        tool,
        args_key,
        VERSION
    );
    hex_sha256(seed.as_bytes())[..32].to_string()
}

// ================= JSON-RPC 分发 =================

/// 客户端声明的协议版本，认识就照它回，不认识回默认
fn negotiated(req: &Value) -> &str {
    const KNOWN: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-06-18"];
    let v = req
        .get("params")
        .and_then(|p| p.get("protocolVersion"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if KNOWN.contains(&v) {
        v
    } else {
        PROTOCOL
    }
}

fn handle(req: Value) -> Option<Value> {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    // 通知没有 id，按 MCP 规范不回包
    if req.get("id").is_none() {
        return None;
    }

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": negotiated(&req),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "qwguard-mcp", "version": VERSION},
            "instructions": "QWGuard MCP。只读工具可直接调用；写操作先调用一次拿确认令牌，\
        再带 confirm_token 调用第二次才会执行；严格模式开启时还要带 password。\
        检查更新和下载更新包会访问 GitHub。"
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tool_defs()})),
        "tools/call" => call_tool(req.get("params").cloned().unwrap_or(Value::Null)),
        _ => Err((-32601, format!("未知方法: {method}"))),
    };

    Some(match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err((code, message)) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": code, "message": message}
        }),
    })
}

// ================= 工具定义 =================

fn schema(props: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": true
    })
}

/// 写操作的 schema 统一补上确认令牌和密码
fn write_schema(props: Value, required: &[&str]) -> Value {
    let mut m = props.as_object().cloned().unwrap_or_default();
    m.insert(
        "confirm_token".into(),
        json!({
            "type": "string",
            "description": "第一次调用返回的确认令牌。不带它调用只生成待确认项，不会执行"
        }),
    );
    m.insert(
        "password".into(),
        json!({
            "type": "string",
            "description": "严格模式（密码保护）开启时必填：验证通过后本次写操作才执行"
        }),
    );
    schema(Value::Object(m), required)
}

fn tool_defs() -> Value {
    json!([
        // ---------- 只读 ----------
        {
            "name": "qwguard_status",
            "description": "读取安全设置：密码保护、严格模式、查杀性能模式、后台清理/查杀频率、发现病毒处理方式、信任目录数量。只读。",
            "inputSchema": schema(json!({}), &[])
        },
        {
            "name": "qwguard_hardware",
            "description": "读取当前硬件实时指标：CPU、内存、磁盘、温度等。只读。",
            "inputSchema": schema(json!({}), &[])
        },
        {
            "name": "qwguard_cleanup_preview",
            "description": "预览可清理的垃圾文件与预计释放空间，只扫描不删除。",
            "inputSchema": schema(json!({}), &[])
        },
        {
            "name": "qwguard_quarantine_list",
            "description": "列出隔离库项目（编号、原路径、大小、威胁名、隔离时间）。只读。",
            "inputSchema": schema(json!({}), &[])
        },
        {
            "name": "qwguard_whitelist_list",
            "description": "列出扫描白名单/信任目录。只读。",
            "inputSchema": schema(json!({}), &[])
        },
        {
            "name": "qwguard_scan_file",
            "description": "用本机引擎扫描单个文件并返回结果，不隔离、不删除。",
            "inputSchema": schema(
                json!({
                    "path": {"type": "string", "description": "文件的绝对路径"},
                    "engine": {
                        "type": "string",
                        "enum": ["signature", "heuristic", "yara", "defender"],
                        "description": "扫描引擎，默认 signature"
                    }
                }),
                &["path"]
            )
        },
        {
            "name": "qwguard_scan_status",
            "description": "读取当前扫描进度：总数、已完成、当前文件、百分比、是否在跑。只读。",
            "inputSchema": schema(json!({}), &[])
        },
        {
            "name": "qwguard_rules_status",
            "description": "读取本地病毒特征库/规则库状态（条数、更新时间）。只读。",
            "inputSchema": schema(json!({}), &[])
        },
        {
            "name": "qwguard_env_check",
            "description": "安装环境自检：缺失文件、注册表项、运行库等。只读。",
            "inputSchema": schema(json!({}), &[])
        },
        {
            "name": "qwguard_os_info",
            "description": "读取 Windows 版本与内部版本号，判断是否满足最低要求。只读。",
            "inputSchema": schema(json!({}), &[])
        },
        {
            "name": "qwguard_update_check",
            "description": "联网检查 GitHub 上有没有新版本（需要互联网访问）。只读，不会下载或安装。",
            "inputSchema": schema(
                json!({
                    "repo": {"type": "string", "description": "GitHub 仓库，默认 QW351784/QWGuard"},
                    "current": {"type": "string", "description": "当前版本，默认 1.2.0"}
                }),
                &[]
            )
        },

        // ---------- 写操作（两段式确认） ----------
        {
            "name": "qwguard_clean_run",
            "description": "执行清理：删除给定路径。写操作，第一次调用只返回确认令牌和摘要，第二次带 confirm_token 才真正删除。",
            "inputSchema": write_schema(
                json!({
                    "paths": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "要清理的绝对路径列表，建议先调 qwguard_cleanup_preview"
                    }
                }),
                &["paths"]
            )
        },
        {
            "name": "qwguard_quarantine_restore",
            "description": "把隔离项恢复回原路径。写操作，需要两段式确认；严格模式下还要密码。",
            "inputSchema": write_schema(
                json!({"id": {"type": "string", "description": "隔离项编号，来自 qwguard_quarantine_list"}}),
                &["id"]
            )
        },
        {
            "name": "qwguard_quarantine_delete",
            "description": "彻底删除隔离项（不可恢复）。写操作，需要两段式确认；严格模式下还要密码。",
            "inputSchema": write_schema(
                json!({"id": {"type": "string", "description": "隔离项编号"}}),
                &["id"]
            )
        },
        {
            "name": "qwguard_whitelist_add",
            "description": "把路径加入信任区/白名单。写操作，需要两段式确认。",
            "inputSchema": write_schema(
                json!({"path": {"type": "string", "description": "绝对路径，不能是盘符根目录"}}),
                &["path"]
            )
        },
        {
            "name": "qwguard_whitelist_remove",
            "description": "从信任区/白名单移除路径。写操作，需要两段式确认。",
            "inputSchema": write_schema(
                json!({"path": {"type": "string", "description": "已存在的白名单路径"}}),
                &["path"]
            )
        },
        {
            "name": "qwguard_setting_set",
            "description": "修改安全设置（清理/查杀频率、空闲才执行、病毒处理方式、严格模式、性能模式）。写操作，需要两段式确认。",
            "inputSchema": write_schema(
                json!({
                    "key": {
                        "type": "string",
                        "enum": [
                            "clean_interval_min", "scan_interval_min", "idle_only",
                            "silent_update", "autostart_enabled", "scan_full_speed",
                            "strict_mode", "virus_action", "trust_dir"
                        ]
                    },
                    "value": {"description": "布尔/数字/字符串，按 key 决定，例如 true、60、\"ask\""}
                }),
                &["key", "value"]
            )
        },
        {
            "name": "qwguard_runtime_fix",
            "description": "运行库补全：检查并安装 VC++ / DirectX。写操作，会提权执行安装器，需要两段式确认，严格模式下还要密码。",
            "inputSchema": write_schema(
                json!({"mode": {"type": "string", "enum": ["vc", "dx", "all"], "description": "默认 all"}}),
                &[]
            )
        },
        {
            "name": "qwguard_download_update",
            "description": "下载更新安装包到本机（需要互联网访问，只接受 GitHub 域名）。写操作，需要两段式确认，不会自动安装。",
            "inputSchema": write_schema(
                json!({
                    "url": {"type": "string", "description": "Release 资产下载地址，必须 https://github.com/ 开头"},
                    "dst": {"type": "string", "description": "保存路径，默认临时目录"}
                }),
                &["url"]
            )
        }
    ])
}

fn is_write(name: &str) -> bool {
    matches!(
        name,
        "qwguard_clean_run"
            | "qwguard_quarantine_restore"
            | "qwguard_quarantine_delete"
            | "qwguard_whitelist_add"
            | "qwguard_whitelist_remove"
            | "qwguard_setting_set"
            | "qwguard_runtime_fix"
            | "qwguard_download_update"
    )
}

// ================= 工具调用 =================

fn call_tool(params: Value) -> Result<Value, (i32, String)> {
    let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    if is_write(name) {
        return Ok(write_tool(name, args));
    }

    let result = match name {
        "qwguard_status" => call0("security_settings"),
        "qwguard_hardware" => call0("get_hardware_metrics"),
        "qwguard_cleanup_preview" => call0("scan_cleanup"),
        "qwguard_quarantine_list" => call0("quarantine_list"),
        "qwguard_whitelist_list" => call0("whitelist_list"),
        "qwguard_scan_status" => call0("scan_progress"),
        "qwguard_rules_status" => call0("rules_status"),
        "qwguard_env_check" => call0("env_check"),
        "qwguard_os_info" => call0("os_version"),
        "qwguard_scan_file" => scan_file(&args),
        "qwguard_update_check" => update_check(&args),
        _ => return Err((-32602, format!("未知工具: {name}"))),
    };
    Ok(wrap(result))
}

fn scan_file(args: &Value) -> Value {
    let path = match args.get("path").and_then(|v| v.as_str()) {
        Some(p) if !p.trim().is_empty() => p,
        _ => return json!({"success": false, "message": "path 不能为空"}),
    };
    let engine = args
        .get("engine")
        .and_then(|v| v.as_str())
        .unwrap_or("signature");
    if !matches!(engine, "signature" | "heuristic" | "yara" | "defender") {
        return json!({"success": false, "message": "engine 只支持 signature/heuristic/yara/defender"});
    }
    call2("scan_file", engine, path)
}

fn update_check(args: &Value) -> Value {
    let repo = args
        .get("repo")
        .and_then(|v| v.as_str())
        .unwrap_or("QW351784/QWGuard");
    let current = args
        .get("current")
        .and_then(|v| v.as_str())
        .unwrap_or(VERSION);
    // 只接受 拥有者/仓库 形式，避免被当成任意 URL 转发器
    let ok_repo = repo.split('/').count() == 2
        && repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'));
    if !ok_repo {
        return json!({"success": false, "message": "repo 必须是 拥有者/仓库 的形式"});
    }
    call2("check_update", repo, current)
}

// ================= 写操作：两段式确认 =================

fn write_tool(name: &str, args: Value) -> Value {
    let key = arg_key(&args);
    let token = args
        .get("confirm_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    if token.is_empty() {
        let t = new_token(name, &key);
        let summary = describe(name, &args);
        if let Ok(mut g) = pending().lock() {
            // 顺手清掉过期的，别让内存里堆死令牌
            g.retain(|_, p| p.expire > Instant::now());
            // 上限兜底：真被刷就丢掉最早的几条，宁可让确认失效也不吃内存
            while g.len() >= MAX_PENDING {
                let Some(k) = g
                    .iter()
                    .min_by_key(|(_, p)| p.expire)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                g.remove(&k);
            }
            g.insert(
                t.clone(),
                Pending {
                    tool: name.to_string(),
                    args: key,
                    expire: Instant::now() + Duration::from_secs(CONFIRM_TTL_SECS),
                },
            );
        }
        return wrap(json!({
            "success": true,
            "pending": true,
            "confirm_token": t,
            "summary": summary,
            "expires_in": CONFIRM_TTL_SECS,
            "next": "这次没有执行任何操作。把要做的事告诉用户，确认后再带 confirm_token 调用一次；严格模式开启时还要带 password。"
        }));
    }

    // 第二段：核销令牌
    let entry = pending().lock().ok().and_then(|mut g| g.remove(&token));
    let Some(e) = entry else {
        return wrap(json!({
            "success": false,
            "message": "确认令牌不存在或已使用。写操作必须重新发起并再次确认。"
        }));
    };
    if e.tool != name || e.args != key {
        return wrap(json!({
            "success": false,
            "message": "确认令牌与本次工具/参数不匹配，已作废。参数变了必须重新确认。"
        }));
    }
    if Instant::now() > e.expire {
        return wrap(json!({
            "success": false,
            "message": format!("确认令牌已超过 {CONFIRM_TTL_SECS} 秒有效期，请重新发起。")
        }));
    }

    // 严格模式：还要密码。验证成功会写一次性授权，紧接着的原生闸门会核销它。
    if pwd_enabled() {
        let pw = args
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if pw.trim().is_empty() {
            return wrap(json!({
                "success": false,
                "message": "严格模式已开启：写操作第二次调用必须带 password（密码保护密码）"
            }));
        }
        let st = call1("password_verify", &pw);
        if st.get("success").and_then(|v| v.as_bool()) != Some(true) {
            return wrap(json!({
                "success": false,
                "message": st.get("message").and_then(|v| v.as_str()).unwrap_or("密码验证失败")
            }));
        }
    }

    wrap(exec_write(name, &args))
}

fn pwd_enabled() -> bool {
    let st = call0("password_state");
    st.get("data")
        .and_then(|d| d.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn describe(name: &str, args: &Value) -> String {
    let s = |k: &str| {
        args.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    match name {
        "qwguard_clean_run" => {
            let n = args
                .get("paths")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            format!("删除 {n} 个文件/目录（不可撤销）")
        }
        "qwguard_quarantine_restore" => format!("把隔离项 {} 恢复回原路径", s("id")),
        "qwguard_quarantine_delete" => format!("彻底删除隔离项 {}（不可恢复）", s("id")),
        "qwguard_whitelist_add" => format!("把 {} 加入信任区（之后不再扫描它）", s("path")),
        "qwguard_whitelist_remove" => format!("把 {} 从信任区移除", s("path")),
        "qwguard_setting_set" => format!(
            "修改安全设置 {} = {}",
            s("key"),
            args.get("value").map(|v| v.to_string()).unwrap_or_default()
        ),
        "qwguard_runtime_fix" => format!(
            "运行库补全（{}），会下载并提权执行安装器",
            if s("mode").is_empty() {
                "all".to_string()
            } else {
                s("mode")
            }
        ),
        "qwguard_download_update" => format!("下载安装包到本机：{}", s("url")),
        _ => "写操作".to_string(),
    }
}

fn exec_write(name: &str, args: &Value) -> Value {
    match name {
        "qwguard_clean_run" => {
            let paths: Vec<String> = args
                .get("paths")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            if paths.is_empty() {
                return json!({"success": false, "message": "paths 不能为空"});
            }
            call1(
                "execute_cleanup",
                &json!({"paths": paths, "dry_run": false}).to_string(),
            )
        }
        "qwguard_quarantine_restore" => one_arg(args, "id", "quarantine_restore"),
        "qwguard_quarantine_delete" => one_arg(args, "id", "quarantine_delete"),
        "qwguard_whitelist_add" => one_arg(args, "path", "whitelist_add"),
        "qwguard_whitelist_remove" => one_arg(args, "path", "whitelist_remove"),
        "qwguard_setting_set" => {
            let key = args.get("key").and_then(|v| v.as_str()).unwrap_or("");
            if key.is_empty() {
                return json!({"success": false, "message": "key 不能为空"});
            }
            let Some(v) = args.get("value") else {
                return json!({"success": false, "message": "value 不能为空"});
            };
            // 字符串按原文传，其余按 JSON 传；原生层两种都能解析
            let vs = v
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| v.to_string());
            call2("security_set", key, &vs)
        }
        "qwguard_runtime_fix" => {
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("all");
            if !matches!(mode, "vc" | "dx" | "all") {
                return json!({"success": false, "message": "mode 只能是 vc / dx / all"});
            }
            call1("runtime_fix", mode)
        }
        "qwguard_download_update" => {
            let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("");
            if !url.starts_with("https://github.com/") {
                return json!({"success": false, "message": "只接受 https://github.com/ 开头的地址"});
            }
            let dst = args
                .get("dst")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    std::env::temp_dir()
                        .join(format!("QWGuard-Setup-{}.exe", now_nanos()))
                        .to_string_lossy()
                        .to_string()
                });
            call2("download_update", url, &dst)
        }
        _ => json!({"success": false, "message": "未知写操作"}),
    }
}

/// 取一个必填字符串参数并调用单参数原生函数
fn one_arg(args: &Value, key: &str, func: &str) -> Value {
    let v = args.get(key).and_then(|x| x.as_str()).unwrap_or("");
    if v.trim().is_empty() {
        return json!({"success": false, "message": format!("{key} 不能为空")});
    }
    call1(func, v)
}

// ================= 原生库：运行时加载 =================
//
// 以前这里 `use toolkit_native::...` 静态链接：一个只调十几个函数的小工具，
// 把整个引擎（YARA-X / zip / AES / sysinfo）全带上了，release 出来 19MB，
// 跟 20MB 的 DLL 几乎一样大，安装包里等于白塞一整份引擎。
// 现在改成运行时加载旁边的 toolkit_native.dll / .so，exe 只剩几百 KB。

type FnBuf = unsafe extern "C" fn(*mut u8, usize) -> i32;
type Fn1 = unsafe extern "C" fn(*const c_char, *mut u8, usize) -> i32;
type Fn2 = unsafe extern "C" fn(*const c_char, *const c_char, *mut u8, usize) -> i32;

const BUF_CAP: usize = 4 * 1024 * 1024;

fn dll_path() -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    [
        "toolkit_native.dll",
        "libtoolkit_native.so",
        "libtoolkit_native.dylib",
    ]
    .iter()
    .map(|n| dir.join(n))
    .find(|p| p.exists())
}

fn native() -> Result<&'static Library, String> {
    static LIB: OnceLock<Result<Library, String>> = OnceLock::new();
    LIB.get_or_init(|| {
        let p = dll_path()
            .ok_or_else(|| "找不到 toolkit_native.dll（应与 qw_mcp.exe 同目录）".to_string())?;
        unsafe { Library::new(&p) }.map_err(|e| format!("加载 {} 失败: {e}", p.display()))
    })
    .as_ref()
    .map_err(|e| e.clone())
}

fn fail_json(msg: String) -> Value {
    json!({"success": false, "message": msg})
}

fn read_buf(buf: &[u8], rc: i32) -> Value {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    match serde_json::from_slice::<Value>(&buf[..end]) {
        Ok(v) => v,
        Err(e) => fail_json(format!("原生层返回无法解析（rc={rc}）: {e}")),
    }
}

fn call0(name: &str) -> Value {
    let lib = match native() {
        Ok(l) => l,
        Err(e) => return fail_json(e),
    };
    let f: libloading::Symbol<FnBuf> = match unsafe { lib.get(name.as_bytes()) } {
        Ok(f) => f,
        Err(e) => return fail_json(format!("原生函数 {name} 不可用: {e}")),
    };
    let mut buf = vec![0u8; BUF_CAP];
    let rc = unsafe { f(buf.as_mut_ptr(), buf.len()) };
    read_buf(&buf, rc)
}

fn call1(name: &str, a: &str) -> Value {
    let lib = match native() {
        Ok(l) => l,
        Err(e) => return fail_json(e),
    };
    let f: libloading::Symbol<Fn1> = match unsafe { lib.get(name.as_bytes()) } {
        Ok(f) => f,
        Err(e) => return fail_json(format!("原生函数 {name} 不可用: {e}")),
    };
    let Ok(ca) = CString::new(a) else {
        return fail_json("参数含非法字符".into());
    };
    let mut buf = vec![0u8; BUF_CAP];
    let rc = unsafe { f(ca.as_ptr(), buf.as_mut_ptr(), buf.len()) };
    read_buf(&buf, rc)
}

fn call2(name: &str, a: &str, b: &str) -> Value {
    let lib = match native() {
        Ok(l) => l,
        Err(e) => return fail_json(e),
    };
    let f: libloading::Symbol<Fn2> = match unsafe { lib.get(name.as_bytes()) } {
        Ok(f) => f,
        Err(e) => return fail_json(format!("原生函数 {name} 不可用: {e}")),
    };
    let (Ok(ca), Ok(cb)) = (CString::new(a), CString::new(b)) else {
        return fail_json("参数含非法字符".into());
    };
    let mut buf = vec![0u8; BUF_CAP];
    let rc = unsafe { f(ca.as_ptr(), cb.as_ptr(), buf.as_mut_ptr(), buf.len()) };
    read_buf(&buf, rc)
}

fn wrap(v: Value) -> Value {
    let is_error = v.get("success").and_then(|x| x.as_bool()) == Some(false);
    json!({
        "content": [{
            "type": "text",
            "text": serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into())
        }],
        "isError": is_error
    })
}
