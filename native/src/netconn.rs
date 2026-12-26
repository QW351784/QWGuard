//! 跨平台网络连接盘点：Linux `/proc/net/*`、macOS `lsof`、Windows PowerShell/netstat。
//! 只读枚举，不修改任何连接；解析函数保持纯函数便于单测。

use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Default)]
pub(crate) struct Conn {
    pub proto: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub pid: u32,
    pub process: String,
    pub inode: u64,
}

fn tcp_state(code: u8) -> &'static str {
    match code {
        1 => "ESTABLISHED",
        2 => "SYN_SENT",
        3 => "SYN_RECV",
        4 => "FIN_WAIT1",
        5 => "FIN_WAIT2",
        6 => "TIME_WAIT",
        7 => "CLOSE",
        8 => "CLOSE_WAIT",
        9 => "LAST_ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        12 => "NEW_SYN_RECV",
        _ => "UNKNOWN",
    }
}

fn decode_proc_addr(raw: &str, ipv6: bool) -> Option<String> {
    let (addr, port_hex) = raw.rsplit_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if ipv6 {
        if addr.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&addr[i * 8..i * 8 + 8], 16).ok()?;
            octets[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        Some(format!("[{}]:{}", std::net::Ipv6Addr::from(octets), port))
    } else {
        if addr.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(addr, 16).ok()?;
        let b = word.to_le_bytes();
        Some(format!("{}.{}.{}.{}:{}", b[0], b[1], b[2], b[3], port))
    }
}

/// 解析 Linux `/proc/net/tcp[6]` 或 `/proc/net/udp[6]`。
pub(crate) fn parse_proc_net_table(text: &str, proto: &str) -> Vec<Conn> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("sl") || t.starts_with("local_address") {
            continue;
        }
        let f: Vec<&str> = t.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let ipv6 = f[1].split(':').next().map(|s| s.len() == 32).unwrap_or(false);
        let Some(local) = decode_proc_addr(f[1], ipv6) else { continue };
        let Some(remote) = decode_proc_addr(f[2], ipv6) else { continue };
        let Ok(st) = u8::from_str_radix(f[3], 16) else { continue };
        let state = if proto.eq_ignore_ascii_case("UDP") {
            "UDP".to_string()
        } else {
            tcp_state(st).to_string()
        };
        let inode = f[9].parse::<u64>().unwrap_or(0);
        out.push(Conn {
            proto: proto.to_ascii_uppercase(),
            local,
            remote,
            state,
            pid: 0,
            process: String::new(),
            inode,
        });
    }
    out
}

/// 解析 macOS `lsof -nP -iTCP -iUDP` 输出。
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_lsof(text: &str) -> Vec<Conn> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let tok: Vec<&str> = t.split_whitespace().collect();
        if tok.len() < 9 || (tok[0] == "COMMAND" && tok[1] == "PID") {
            continue;
        }
        let Ok(pid) = tok[1].parse::<u32>() else { continue };
        let mut proto = String::new();
        for cand in &tok[3..tok.len().min(8)] {
            let up = cand.to_ascii_uppercase();
            if up == "TCP" || up == "UDP" {
                proto = up;
                break;
            }
        }
        if proto.is_empty() {
            continue;
        }
        let mut name_end = tok.len();
        let mut state = String::new();
        if let Some(last) = tok.last() {
            if last.starts_with('(') && last.ends_with(')') && last.len() > 2 {
                state = last[1..last.len() - 1].to_ascii_uppercase();
                name_end -= 1;
            }
        }
        if name_end <= 8 {
            continue;
        }
        let name = tok[8..name_end].join(" ");
        let (local, remote) = match name.split_once("->") {
            Some((l, r)) => (l.to_string(), r.to_string()),
            None => (name.clone(), "*".to_string()),
        };
        if state.is_empty() && proto == "UDP" {
            state = "UDP".to_string();
        }
        out.push(Conn {
            proto,
            local,
            remote,
            state,
            pid,
            process: tok[0].to_string(),
            inode: 0,
        });
    }
    out
}

fn json_field<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    for k in keys {
        if let Some(x) = v.get(*k) {
            return Some(x);
        }
    }
    None
}

fn text_field(v: &Value, keys: &[&str]) -> String {
    match json_field(v, keys) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(x) if x.is_number() || x.is_boolean() => x.to_string(),
        _ => String::new(),
    }
}

/// 解析 Windows PowerShell `Get-NetTCPConnection` / `Get-NetUDPEndpoint` 的 JSON。
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_windows_json(text: &str) -> Result<Vec<Conn>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value: Value = serde_json::from_str(trimmed).map_err(|e| format!("解析连接 JSON 失败: {e}"))?;
    let arr = match value {
        Value::Array(a) => a,
        Value::Object(_) => vec![value],
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for item in arr {
        let proto = text_field(&item, &["proto", "Proto"]).to_ascii_uppercase();
        if proto != "TCP" && proto != "UDP" {
            continue;
        }
        let state = text_field(&item, &["state", "State"]).to_ascii_uppercase();
        let state = if state.is_empty() || (proto == "UDP" && state.chars().all(|c| c.is_ascii_digit())) {
            if proto == "UDP" { "UDP".to_string() } else { "UNKNOWN".to_string() }
        } else {
            state
        };
        let pid = text_field(&item, &["pid", "Pid", "PID", "owningprocess", "OwningProcess"])
            .parse::<u32>()
            .unwrap_or(0);
        out.push(Conn {
            proto,
            local: text_field(&item, &["local", "Local", "localaddr"]),
            remote: text_field(&item, &["remote", "Remote", "remoteaddr"]),
            state,
            pid,
            process: text_field(&item, &["process", "Process", "ProcessName"]),
            inode: 0,
        });
    }
    Ok(out)
}

/// 解析 `netstat -ano`（Windows 兜底，兼容英文状态）。
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_netstat(text: &str) -> Vec<Conn> {
    let mut out = Vec::new();
    for line in text.lines() {
        let tok: Vec<&str> = line.split_whitespace().collect();
        if tok.len() < 4 {
            continue;
        }
        let proto = tok[0].to_ascii_uppercase();
        if proto != "TCP" && proto != "UDP" {
            continue;
        }
        let pid = tok.last().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        let state = if proto == "TCP" {
            tok.get(3).map(|s| s.to_ascii_uppercase()).unwrap_or_default()
        } else {
            "UDP".to_string()
        };
        out.push(Conn {
            proto,
            local: tok[1].to_string(),
            remote: tok[2].to_string(),
            state,
            pid,
            process: String::new(),
            inode: 0,
        });
    }
    out
}

fn is_listening(c: &Conn) -> bool {
    c.state == "LISTEN"
        || c.state == "LISTENING"
        || (c.proto == "UDP" && (c.remote == "*" || c.remote.ends_with(":0")))
}

fn state_rank(c: &Conn) -> u8 {
    if is_listening(c) {
        0
    } else if c.state == "ESTABLISHED" {
        1
    } else {
        2
    }
}

fn build_json(platform: &str, mut entries: Vec<Conn>) -> Value {
    let total = entries.len();
    let listening = entries.iter().filter(|c| is_listening(c)).count();
    let established = entries.iter().filter(|c| c.state == "ESTABLISHED").count();
    let tcp = entries.iter().filter(|c| c.proto == "TCP").count();
    let udp = entries.iter().filter(|c| c.proto == "UDP").count();
    entries.sort_by(|a, b| {
        state_rank(a)
            .cmp(&state_rank(b))
            .then_with(|| a.local.cmp(&b.local))
            .then_with(|| a.pid.cmp(&b.pid))
            .then_with(|| a.remote.cmp(&b.remote))
    });
    let truncated = entries.len() > 400;
    entries.truncate(400);
    let items: Vec<Value> = entries
        .iter()
        .map(|c| {
            json!({
                "proto": c.proto,
                "local": c.local,
                "remote": c.remote,
                "state": c.state,
                "pid": c.pid,
                "process": c.process,
            })
        })
        .collect();
    json!({
        "platform": platform,
        "total": total,
        "listening": listening,
        "established": established,
        "tcp": tcp,
        "udp": udp,
        "truncated": truncated,
        "items": items,
    })
}

#[cfg(target_os = "linux")]
fn proc_socket_owners(needed: &HashSet<u64>) -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    if needed.is_empty() {
        return map;
    }
    let Ok(proc_root) = std::fs::read_dir("/proc") else { return map };
    for ent in proc_root.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        let Ok(pid) = name.parse::<u32>() else { continue };
        let fd_dir = ent.path().join("fd");
        let Ok(fds) = std::fs::read_dir(fd_dir) else { continue };
        let mut comm: Option<String> = None;
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else { continue };
            let s = target.to_string_lossy();
            if let Some(rest) = s.strip_prefix("socket:[") {
                if let Some(num) = rest.strip_suffix(']') {
                    if let Ok(inode) = num.parse::<u64>() {
                        if needed.contains(&inode) && !map.contains_key(&inode) {
                            let pname = comm.get_or_insert_with(|| {
                                std::fs::read_to_string(format!("/proc/{pid}/comm"))
                                    .map(|x| x.trim().to_string())
                                    .unwrap_or_default()
                            });
                            map.insert(inode, (pid, pname.clone()));
                        }
                    }
                }
            }
        }
    }
    map
}

#[cfg(target_os = "linux")]
fn collect() -> Result<Value, String> {
    let mut entries = Vec::new();
    for (path, proto) in [
        ("/proc/net/tcp", "TCP"),
        ("/proc/net/tcp6", "TCP"),
        ("/proc/net/udp", "UDP"),
        ("/proc/net/udp6", "UDP"),
    ] {
        if let Ok(text) = std::fs::read_to_string(path) {
            entries.extend(parse_proc_net_table(&text, proto));
        }
    }
    let needed: HashSet<u64> = entries.iter().filter(|c| c.inode != 0).map(|c| c.inode).collect();
    let owners = proc_socket_owners(&needed);
    for c in &mut entries {
        if let Some((pid, name)) = owners.get(&c.inode) {
            c.pid = *pid;
            c.process = name.clone();
        }
    }
    Ok(build_json("linux", entries))
}

#[cfg(target_os = "macos")]
fn collect() -> Result<Value, String> {
    let bin = if std::path::Path::new("/usr/sbin/lsof").exists() {
        "/usr/sbin/lsof"
    } else {
        "lsof"
    };
    let out = crate::proc::cmd(bin)
        .args(["-nP", "-iTCP", "-iUDP"])
        .output()
        .map_err(|e| format!("调用 lsof 失败: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(build_json("macos", parse_lsof(&text)))
}

#[cfg(windows)]
fn collect() -> Result<Value, String> {
    let script = r#"$ErrorActionPreference='SilentlyContinue'
$p=@{}; Get-Process | ForEach-Object { $p[[int]$_.Id]=$_.ProcessName }
function Fmt($a,$port){ if("$a" -like '*:*'){ return "[$a]:$port" } else { return "${a}:$port" } }
$rows=@()
Get-NetTCPConnection | ForEach-Object { $rows += [pscustomobject]@{ proto='TCP'; local=(Fmt $_.LocalAddress $_.LocalPort); remote=(Fmt $_.RemoteAddress $_.RemotePort); state=[string]$_.State; pid=[int]$_.OwningProcess; process=$p[[int]$_.OwningProcess] } }
Get-NetUDPEndpoint | ForEach-Object { $rows += [pscustomobject]@{ proto='UDP'; local=(Fmt $_.LocalAddress $_.LocalPort); remote='*'; state='UDP'; pid=[int]$_.OwningProcess; process=$p[[int]$_.OwningProcess] } }
if($rows.Count -gt 0){ $rows | ConvertTo-Json -Compress -Depth 3 }"#;
    if let Ok(out) = crate::proc::ps(script).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Ok(v) = parse_windows_json(&text) {
                return Ok(build_json("windows", v));
            }
        }
    }
    let out = crate::proc::cmd("netstat")
        .args(["-ano"])
        .output()
        .map_err(|e| format!("调用 netstat 失败: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(build_json("windows", parse_netstat(&text)))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn collect() -> Result<Value, String> {
    Err("当前平台不支持网络连接读取".to_string())
}

pub(crate) fn collect_connections() -> Result<Value, String> {
    collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_net_parses_ipv4_ipv6_and_states() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0 100 0 0 10 0
   1: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 22222 1 0 100 0 0 10 0
   2: 0100007F:9C40 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 33333 1 0 100 0 0 10 0
";
        let got = parse_proc_net_table(sample, "TCP");
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].local, "127.0.0.1:8080");
        assert_eq!(got[0].remote, "0.0.0.0:0");
        assert_eq!(got[0].state, "LISTEN");
        assert_eq!(got[0].inode, 11111);
        assert_eq!(got[1].local, "[::1]:80");
        assert_eq!(got[1].state, "LISTEN");
        assert_eq!(got[2].local, "127.0.0.1:40000");
        assert_eq!(got[2].remote, "8.8.8.8:443");
        assert_eq!(got[2].state, "ESTABLISHED");
    }

    #[test]
    fn lsof_parses_ipv4_ipv6_and_udp_lines() {
        let sample = "\
COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
sshd 443 root 3u IPv4 0x1 0t0 TCP *:22 (LISTEN)
Safari 777 me 25u IPv6 0x2 0t0 TCP [::1]:5000->[::1]:443 (ESTABLISHED)
mDNSResponder 88 _mdnsresponder 19u IPv4 0x3 0t0 UDP *:5353
";
        let got = parse_lsof(sample);
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].proto, "TCP");
        assert_eq!(got[0].pid, 443);
        assert_eq!(got[0].local, "*:22");
        assert_eq!(got[0].remote, "*");
        assert_eq!(got[0].state, "LISTEN");
        assert_eq!(got[1].process, "Safari");
        assert_eq!(got[1].local, "[::1]:5000");
        assert_eq!(got[1].remote, "[::1]:443");
        assert_eq!(got[1].state, "ESTABLISHED");
        assert_eq!(got[2].proto, "UDP");
        assert_eq!(got[2].state, "UDP");
    }

    #[test]
    fn windows_json_and_netstat_parse() {
        let js = r#"[{"proto":"TCP","local":"0.0.0.0:135","remote":"0.0.0.0:0","state":"Listen","pid":4,"process":"System"},{"proto":"UDP","local":"[::]:5353","remote":"*","state":"UDP","pid":88,"process":"svchost"}]"#;
        let got = parse_windows_json(js).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].state, "LISTEN");
        assert_eq!(got[0].pid, 4);
        assert_eq!(got[1].local, "[::]:5353");
        let single = parse_windows_json(r#"{"proto":"TCP","local":"127.0.0.1:80","remote":"*","state":"Established","pid":"123","process":"x"}"#).unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].pid, 123);

        let ns = "\
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       4
  UDP    0.0.0.0:5353           *:*                            88
  TCP    127.0.0.1:50000        8.8.8.8:443            ESTABLISHED     999
";
        let got2 = parse_netstat(ns);
        assert_eq!(got2.len(), 3);
        assert_eq!(got2[0].state, "LISTENING");
        assert_eq!(got2[0].pid, 4);
        assert_eq!(got2[1].proto, "UDP");
        assert_eq!(got2[2].pid, 999);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_collect_returns_summary_from_proc() {
        let v = collect_connections().expect("linux collect");
        assert_eq!(v["platform"], "linux");
        assert!(v["items"].is_array());
        assert!(v["total"].as_u64().unwrap() >= v["items"].as_array().unwrap().len() as u64);
        for it in v["items"].as_array().unwrap() {
            assert!(it["proto"] == "TCP" || it["proto"] == "UDP");
            assert!(it["local"].as_str().unwrap().contains(':'));
            assert!(it["pid"].is_u64());
        }
    }

    #[test]
    fn build_json_counts_and_sorts_listening_first() {
        let entries = vec![
            Conn { proto: "TCP".into(), local: "127.0.0.1:50000".into(), remote: "8.8.8.8:443".into(), state: "ESTABLISHED".into(), pid: 9, process: "curl".into(), inode: 0 },
            Conn { proto: "TCP".into(), local: "0.0.0.0:22".into(), remote: "0.0.0.0:0".into(), state: "LISTEN".into(), pid: 1, process: "sshd".into(), inode: 0 },
            Conn { proto: "UDP".into(), local: "0.0.0.0:5353".into(), remote: "*".into(), state: "UDP".into(), pid: 2, process: "mdns".into(), inode: 0 },
        ];
        let v = build_json("linux", entries);
        assert_eq!(v["total"], 3);
        assert_eq!(v["listening"], 2);
        assert_eq!(v["established"], 1);
        assert_eq!(v["tcp"], 2);
        assert_eq!(v["udp"], 1);
        assert_eq!(v["items"][0]["state"], "LISTEN");
        assert_eq!(v["items"][1]["state"], "UDP");
        assert_eq!(v["items"][2]["state"], "ESTABLISHED");
    }
}