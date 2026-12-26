//! 网络诊断：本机接口/网关/DNS + 目标 DNS/TCP 连通性 + 指定本地端口占用。
//! 全部只读；外部主机通过 Command 参数传入，不经 shell，避免注入。

use serde_json::{json, Value};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
fn parse_ip_addr(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in text.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 4 || toks[0].ends_with(':') == false {
            continue;
        }
        let name = toks[1].split('@').next().unwrap_or(toks[1]).to_string();
        let (family, cidr) = match toks[2] {
            "inet" => ("IPv4", toks[3]),
            "inet6" => ("IPv6", toks[3]),
            _ => continue,
        };
        let addr = cidr.split('/').next().unwrap_or(cidr).to_string();
        if addr.is_empty() || !seen.insert((name.clone(), addr.clone())) {
            continue;
        }
        out.push(json!({"name": name, "address": addr, "family": family}));
    }
    out
}

#[cfg(target_os = "linux")]
fn parse_default_route(text: &str) -> Option<String> {
    for line in text.lines() {
        let t = line.trim();
        if !t.starts_with("default") {
            continue;
        }
        let toks: Vec<&str> = t.split_whitespace().collect();
        if let Some(i) = toks.iter().position(|x| *x == "via") {
            if let Some(gw) = toks.get(i + 1) {
                return Some((*gw).to_string());
            }
        }
    }
    None
}

fn parse_resolv_conf(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        let mut it = t.split_whitespace();
        if it.next() == Some("nameserver") {
            if let Some(addr) = it.next() {
                if !out.iter().any(|x| x == addr) {
                    out.push(addr.to_string());
                }
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn parse_macos_ifconfig(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut cur = String::new();
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) {
            cur = line
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 2 || cur.is_empty() {
            continue;
        }
        let (family, addr) = match toks[0] {
            "inet" => ("IPv4", toks[1].to_string()),
            "inet6" => ("IPv6", toks[1].split('%').next().unwrap_or(toks[1]).to_string()),
            _ => continue,
        };
        if seen.insert((cur.clone(), addr.clone())) {
            out.push(json!({"name": cur, "address": addr, "family": family}));
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn parse_macos_gateway(text: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let t = l.trim();
        t.strip_prefix("gateway:").map(|x| x.trim().to_string()).filter(|x| !x.is_empty())
    })
}

#[cfg(target_os = "macos")]
fn parse_macos_dns(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if !t.starts_with("nameserver[") {
            continue;
        }
        if let Some((_, rhs)) = t.split_once(':') {
            let addr = rhs.trim().trim_end_matches("%0").to_string();
            if !addr.is_empty() && !out.iter().any(|x| x == &addr) {
                out.push(addr);
            }
        }
    }
    out
}

#[cfg_attr(not(windows), allow(dead_code))]
fn parse_windows_net_json(text: &str) -> (Vec<Value>, String, Vec<String>) {
    let mut interfaces = Vec::new();
    let mut gateway = String::new();
    let mut dns: Vec<String> = Vec::new();
    let Ok(v) = serde_json::from_str::<Value>(text.trim()) else {
        return (interfaces, gateway, dns);
    };
    let arr = match v {
        Value::Array(a) => a,
        Value::Object(_) => vec![v],
        _ => Vec::new(),
    };
    for item in arr {
        let name = item["name"].as_str().unwrap_or("").to_string();
        if let Some(ips) = item["ips"].as_array() {
            for ip in ips {
                if let Some(a) = ip.as_str() {
                    let family = if a.contains(':') { "IPv6" } else { "IPv4" };
                    interfaces.push(json!({"name": name, "address": a, "family": family}));
                }
            }
        } else if let Some(a) = item["ips"].as_str() {
            let family = if a.contains(':') { "IPv6" } else { "IPv4" };
            interfaces.push(json!({"name": name, "address": a, "family": family}));
        }
        if gateway.is_empty() {
            let g = item["gateway"].as_str().unwrap_or("");
            if !g.is_empty() {
                gateway = g.to_string();
            }
        }
        if let Some(ds) = item["dns"].as_array() {
            for d in ds {
                if let Some(a) = d.as_str() {
                    if !dns.iter().any(|x| x == a) {
                        dns.push(a.to_string());
                    }
                }
            }
        } else if let Some(a) = item["dns"].as_str() {
            if !a.is_empty() && !dns.iter().any(|x| x == a) {
                dns.push(a.to_string());
            }
        }
    }
    (interfaces, gateway, dns)
}

#[cfg(target_os = "linux")]
fn collect_network_context() -> (Vec<Value>, String, Vec<String>) {
    let mut interfaces = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for args in [vec!["-o", "-4", "addr", "show"], vec!["-o", "-6", "addr", "show", "scope", "global"]] {
        if let Ok(o) = crate::proc::cmd("ip").args(args).output() {
            let text = String::from_utf8_lossy(&o.stdout);
            for it in parse_ip_addr(&text) {
                let key = (it["name"].to_string(), it["address"].to_string());
                if seen.insert(key) {
                    interfaces.push(it);
                }
            }
        }
    }
    if interfaces.is_empty() {
        if let Ok(o) = crate::proc::cmd("ifconfig").output() {
            // 复用 macOS 解析器对 Linux net-tools 的 inet/inet6 行也基本适用
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            let text = String::from_utf8_lossy(&o.stdout);
            #[cfg(target_os = "linux")]
            {
                let mut cur = String::new();
                for line in text.lines() {
                    if !line.starts_with(char::is_whitespace) && !line.is_empty() {
                        cur = line.split_whitespace().next().unwrap_or("").trim_end_matches(':').to_string();
                    } else if let Some(addr) = line.trim().strip_prefix("inet ") {
                        let a = addr.split_whitespace().next().unwrap_or("");
                        if !a.is_empty() {
                            interfaces.push(json!({"name": cur, "address": a, "family": "IPv4"}));
                        }
                    } else if let Some(addr) = line.trim().strip_prefix("inet6 ") {
                        let a = addr.split_whitespace().next().unwrap_or("");
                        if !a.is_empty() {
                            interfaces.push(json!({"name": cur, "address": a, "family": "IPv6"}));
                        }
                    }
                }
            }
        }
    }
    let gateway = crate::proc::cmd("ip")
        .args(["route", "show", "default"])
        .output()
        .ok()
        .and_then(|o| parse_default_route(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    let dns = std::fs::read_to_string("/etc/resolv.conf")
        .map(|s| parse_resolv_conf(&s))
        .unwrap_or_default();
    (interfaces, gateway, dns)
}

#[cfg(target_os = "macos")]
fn collect_network_context() -> (Vec<Value>, String, Vec<String>) {
    let interfaces = crate::proc::cmd("ifconfig")
        .output()
        .map(|o| parse_macos_ifconfig(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    let gateway = crate::proc::cmd("route")
        .args(["-n", "get", "default"])
        .output()
        .map(|o| parse_macos_gateway(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
        .unwrap_or_default();
    let dns = crate::proc::cmd("scutil")
        .args(["--dns"])
        .output()
        .map(|o| parse_macos_dns(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    (interfaces, gateway, dns)
}

#[cfg(windows)]
fn collect_network_context() -> (Vec<Value>, String, Vec<String>) {
    let script = r#"
$ErrorActionPreference='SilentlyContinue'
$out = @()
Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.NetAdapter.Status -eq 'Up' } | ForEach-Object {
  $ips = @()
  if ($_.IPv4Address) { $ips += @($_.IPv4Address | ForEach-Object { $_.IPAddress }) }
  if ($_.IPv6Address) { $ips += @($_.IPv6Address | ForEach-Object { $_.IPAddress }) }
  $dns = @()
  foreach ($d in @($_.DNSServer)) {
    if ($d.ServerAddresses) { $dns += @($d.ServerAddresses) }
  }
  $gw = ''
  if ($_.IPv4DefaultGateway) { $gw = $_.IPv4DefaultGateway.NextHop }
  elseif ($_.IPv6DefaultGateway) { $gw = $_.IPv6DefaultGateway.NextHop }
  $out += [pscustomobject]@{ name = $_.InterfaceAlias; ips = $ips; gateway = $gw; dns = $dns }
}
if ($out.Count -eq 0) { '[]' } else { $out | ConvertTo-Json -Compress -Depth 4 }
"#;
    let text = crate::proc::ps(script)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    parse_windows_net_json(&text)
}

fn local_port_from_addr(addr: &str) -> Option<u16> {
    let (_, port) = addr.rsplit_once(':')?;
    port.parse::<u16>().ok()
}

fn port_diagnosis(port: u16) -> Value {
    let found = crate::netconn::collect_connections();
    let mut items: Vec<Value> = Vec::new();
    let mut listeners = 0usize;
    if let Ok(v) = found {
        if let Some(arr) = v["items"].as_array() {
            for c in arr {
                let local = c["local"].as_str().unwrap_or("");
                if local_port_from_addr(local) != Some(port) {
                    continue;
                }
                let state = c["state"].as_str().unwrap_or("");
                if state == "LISTEN" || state == "LISTENING" || c["proto"] == "UDP" {
                    listeners += 1;
                }
                if items.len() < 30 {
                    items.push(c.clone());
                }
            }
        }
    }
    json!({
        "port": port,
        "count": items.len(),
        "listeners": listeners,
        "items": items,
    })
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with('-')
        && host.len() <= 255
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

fn ping_args(host: &str) -> Vec<String> {
    if cfg!(windows) {
        vec!["-n".into(), "1".into(), "-w".into(), "1500".into(), host.into()]
    } else if cfg!(target_os = "macos") {
        vec!["-c".into(), "1".into(), "-W".into(), "1500".into(), host.into()]
    } else {
        vec!["-c".into(), "1".into(), "-W".into(), "2".into(), host.into()]
    }
}

fn parse_ping_latency(text: &str) -> Option<f64> {
    let low = text.to_lowercase();
    for marker in ["time=", "time<", "時間=", "时间="] {
        if let Some(i) = low.find(marker) {
            let rest = &low[i + marker.len()..];
            let digits: String = rest
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Ok(v) = digits.parse::<f64>() {
                return Some(v);
            }
        }
    }
    None
}

fn ping_host(host: &str) -> Value {
    if host.is_empty() {
        return json!({"attempted": false, "ok": false, "latency_ms": null});
    }
    if !valid_host(host) {
        return json!({"attempted": false, "ok": false, "latency_ms": null, "error": "网关地址不合法"});
    }
    let started = Instant::now();
    match crate::proc::cmd("ping").args(ping_args(host)).output() {
        Ok(o) => {
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            let latency = parse_ping_latency(&text);
            json!({
                "attempted": true,
                "ok": o.status.success(),
                "latency_ms": latency.map(|x| (x * 10.0).round() / 10.0),
                "elapsed_ms": started.elapsed().as_millis() as u64,
            })
        }
        Err(e) => json!({"attempted": true, "ok": false, "latency_ms": null, "error": e.to_string()}),
    }
}

fn resolve_host(host: &str, port: u16) -> (Vec<String>, Option<String>, u128) {
    let started = Instant::now();
    let (tx, rx) = mpsc::channel();
    let target = host.to_string();
    std::thread::spawn(move || {
        let res = (target.as_str(), port)
            .to_socket_addrs()
            .map(|it| it.map(|a| a.ip().to_string()).collect::<Vec<_>>())
            .map_err(|e| e.to_string());
        let _ = tx.send(res);
    });
    match rx.recv_timeout(Duration::from_secs(3)) {
        Ok(Ok(addrs)) => {
            let mut uniq = Vec::new();
            for a in addrs {
                if !uniq.contains(&a) {
                    uniq.push(a);
                }
            }
            let ms = started.elapsed().as_millis();
            if uniq.is_empty() {
                (Vec::new(), Some("没有解析到地址".into()), ms)
            } else {
                (uniq, None, ms)
            }
        }
        Ok(Err(e)) => (Vec::new(), Some(e), started.elapsed().as_millis()),
        Err(_) => (Vec::new(), Some("DNS 解析超时".into()), started.elapsed().as_millis()),
    }
}

fn tcp_probe(addrs: &[String], port: u16) -> Value {
    let started = Instant::now();
    let mut last_err = String::new();
    for ip in addrs.iter().take(3) {
        let addr = format!("{ip}:{port}");
        let sock = if ip.contains(':') {
            format!("[{ip}]:{port}")
        } else {
            addr
        };
        let Ok(sa) = sock.parse::<std::net::SocketAddr>() else {
            last_err = format!("地址无效：{sock}");
            continue;
        };
        match TcpStream::connect_timeout(&sa, Duration::from_millis(2500)) {
            Ok(_) => {
                let ms = started.elapsed().as_millis();
                return json!({
                    "ok": true,
                    "address": sa.ip().to_string(),
                    "port": port,
                    "ms": ms,
                    "error": null,
                });
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    json!({
        "ok": false,
        "address": addrs.first().cloned().unwrap_or_default(),
        "port": port,
        "ms": started.elapsed().as_millis(),
        "error": if last_err.is_empty() { "无法连接".to_string() } else { last_err },
    })
}

/// 网络诊断入口；host 必填，port 默认 443，local_port 可选（0 表示不查）。
pub fn diagnose(req_json: &str) -> Result<Value, String> {
    let req: Value = serde_json::from_str(req_json).map_err(|e| format!("请求解析失败：{e}"))?;
    let host = req["host"].as_str().unwrap_or("").trim().to_string();
    if !valid_host(&host) {
        return Err("目标主机格式无效".into());
    }
    let port = req["port"].as_u64().unwrap_or(443) as u16;
    if port == 0 {
        return Err("端口必须在 1-65535 之间".into());
    }
    let local_port = req["local_port"].as_u64().unwrap_or(0) as u16;
    let (interfaces, gateway, dns) = collect_network_context();
    let gateway_ping = ping_host(&gateway);
    let (addrs, dns_err, dns_ms) = resolve_host(&host, port);
    let dns_lookup = json!({
        "ok": dns_err.is_none(),
        "ms": dns_ms,
        "addresses": addrs,
        "error": dns_err,
    });
    let tcp = if addrs.is_empty() {
        json!({"ok": false, "address": "", "port": port, "ms": 0, "error": dns_err.clone().unwrap_or_else(|| "未解析到地址".into())})
    } else {
        tcp_probe(&addrs, port)
    };
    let hostname = sysinfo::System::host_name().unwrap_or_default();
    let mut out = json!({
        "platform": std::env::consts::OS,
        "hostname": hostname,
        "target": {"host": host, "port": port},
        "interfaces": interfaces,
        "gateway": gateway,
        "dns": dns,
        "gateway_ping": gateway_ping,
        "dns_lookup": dns_lookup,
        "tcp": tcp,
        "checked_at_ms": crate::util::now_millis(),
    });
    if local_port > 0 {
        out["local_port"] = port_diagnosis(local_port);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_ip_addr_and_default_route() {
        let s = "2: eth0@if7    inet 172.17.0.2/16 brd 172.17.255.255 scope global eth0\n1: lo    inet 127.0.0.1/8 scope host lo\n";
        let v = parse_ip_addr(s);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0]["name"], "eth0");
        assert_eq!(v[0]["address"], "172.17.0.2");
        let r = "default via 172.17.0.1 dev eth0 proto dhcp src 172.17.0.2 metric 100\n";
        assert_eq!(parse_default_route(r).as_deref(), Some("172.17.0.1"));
    }

    #[test]
    fn resolv_conf_dedup_and_ignores_comments() {
        let got = parse_resolv_conf("# c\nnameserver 1.1.1.1\nnameserver 8.8.8.8\nnameserver 1.1.1.1\nsearch local\n");
        assert_eq!(got, vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]);
    }

    #[test]
    fn local_port_parse_handles_ipv4_ipv6_and_wildcard() {
        assert_eq!(local_port_from_addr("0.0.0.0:22"), Some(22));
        assert_eq!(local_port_from_addr("127.0.0.1:50000"), Some(50000));
        assert_eq!(local_port_from_addr("[::]:5353"), Some(5353));
        assert_eq!(local_port_from_addr("*:443"), Some(443));
        assert_eq!(local_port_from_addr("*"), None);
    }

    #[test]
    fn parse_windows_net_json_handles_single_and_array() {
        let s = r#"[{"name":"以太网","ips":["192.168.1.5"],"gateway":"192.168.1.1","dns":["223.5.5.5","223.5.5.5"]}]"#;
        let (ifaces, gw, dns) = parse_windows_net_json(s);
        assert_eq!(ifaces.len(), 1);
        assert_eq!(ifaces[0]["family"], "IPv4");
        assert_eq!(gw, "192.168.1.1");
        assert_eq!(dns.len(), 1);
        let (ifaces2, _, _) = parse_windows_net_json(r#"{"name":"WLAN","ips":"fe80::1","gateway":"","dns":"1.1.1.1"}"#);
        assert_eq!(ifaces2.len(), 1);
        assert_eq!(ifaces2[0]["family"], "IPv6");
    }

    #[test]
    fn ping_latency_parser_handles_common_formats() {
        assert_eq!(parse_ping_latency("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.3 ms"), Some(12.3));
        assert_eq!(parse_ping_latency("Reply from 1.1.1.1: bytes=32 time=5ms TTL=57"), Some(5.0));
        assert_eq!(parse_ping_latency("time<1ms"), Some(1.0));
        assert_eq!(parse_ping_latency("Request timed out."), None);
    }

    #[test]
    fn host_validation_blocks_option_injection() {
        assert!(valid_host("www.baidu.com"));
        assert!(valid_host("::1"));
        assert!(!valid_host("-oProxyCommand=id"));
        assert!(!valid_host("bad host"));
        assert!(!valid_host(""));
    }
}
