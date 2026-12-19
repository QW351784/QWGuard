//! 系统加固体检：参考腾讯电脑管家 `SafeScanPluginConf.xml` 的安全体检表、
//! 360 `ExaminCloudScan_KeyPos.ini` 关键位置检查与 PYAS 系统修复项。
//!
//! 只做用户态只读探测：hosts / 代理 / Winlogon Notify / AppInit / IFEO /
//! WMI 事件订阅 / .exe 文件关联 / DNS / BootExecute。不自动改注册表、不删文件，
//! 只给出状态与修复建议，具体处理交给用户确认。

use serde_json::{json, Value};

fn push_check(
    checks: &mut Vec<Value>,
    id: &str,
    name: &str,
    status: &str,
    severity: &str,
    weight: u32,
    detail: String,
    recommendation: &str,
) {
    checks.push(json!({
        "id": id,
        "name": name,
        "status": status,
        "severity": severity,
        "weight": weight,
        "detail": detail,
        "recommendation": recommendation,
    }));
}

fn finish(checks: Vec<Value>, note: &str) -> Value {
    let mut total = 0u32;
    let mut earned = 0u32;
    let mut pass = 0u32;
    let mut warn = 0u32;
    let mut fail = 0u32;
    let mut unknown = 0u32;
    for c in &checks {
        let w = c.get("weight").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
        let st = c.get("status").and_then(|x| x.as_str()).unwrap_or("unknown");
        total += w;
        match st {
            "pass" => {
                pass += 1;
                earned += w;
            }
            "warn" => warn += 1,
            "fail" => fail += 1,
            _ => unknown += 1,
        }
    }
    let score = if total > 0 { (earned as f64 * 100.0 / total as f64).round() as u32 } else { 0 };
    let summary = match score {
        90..=100 => "系统关键位置正常",
        70..=89 => "发现可加固项",
        40..=69 => "存在明显劫持风险",
        _ => "高风险，请立即检查",
    };
    json!({
        "platform": std::env::consts::OS,
        "score": score,
        "summary": summary,
        "pass": pass,
        "warn": warn,
        "fail": fail,
        "unknown": unknown,
        "checks": checks,
        "note": note,
    })
}

fn is_local_ip(ip: &str) -> bool {
    matches!(ip, "127.0.0.1" | "::1" | "0.0.0.0" | "::")
}

fn sensitive_domain(domain: &str) -> bool {
    let d = domain.to_ascii_lowercase();
    const KEYS: [&str; 28] = [
        "360", "tencent", "qq.com", "weixin", "wechat", "huorong", "windowsupdate",
        "microsoft", "defender", "msftncsi", "bank", "icbc", "ccb", "abchina", "boc.cn",
        "alipay", "taobao", "jd.com", "paypal", "steam", "github", "apple", "icloud",
        "baidu", "sogou", "bing", "avast", "kaspersky",
    ];
    KEYS.iter().any(|k| d == *k || d.ends_with(&format!(".{k}")) || d.contains(k))
}

/// 解析 hosts 活动行，返回（高风险敏感域名重定向、其他自定义、屏蔽条目）。
fn analyze_hosts(lines: &[String]) -> (Vec<String>, Vec<String>, usize) {
    let mut dangerous = Vec::new();
    let mut custom = Vec::new();
    let mut blocked = 0usize;
    for line in lines {
        let body = line.split('#').next().unwrap_or("").trim();
        if body.is_empty() {
            continue;
        }
        let mut it = body.split_whitespace();
        let Some(ip) = it.next() else { continue };
        let domains: Vec<&str> = it.collect();
        if domains.is_empty() {
            continue;
        }
        let all_local_names = domains
            .iter()
            .all(|d| matches!(d.to_ascii_lowercase().as_str(), "localhost" | "localhost.localdomain" | "broadcasthost" | "ip6-localhost" | "ip6-loopback"));
        if all_local_names {
            continue;
        }
        let sensitive = domains.iter().any(|d| sensitive_domain(d));
        if sensitive {
            dangerous.push(format!("{} -> {}", ip, domains.join(",")));
        } else if !is_local_ip(ip) {
            custom.push(format!("{} -> {}", ip, domains.join(",")));
        } else {
            blocked += 1;
        }
    }
    (dangerous, custom, blocked)
}

fn check_hosts_text(checks: &mut Vec<Value>, lines: &[String]) {
    let (dangerous, custom, blocked) = analyze_hosts(lines);
    if !dangerous.is_empty() {
        push_check(
            checks,
            "hosts",
            "hosts 文件劫持检查",
            "fail",
            "high",
            20,
            format!("关键域名被 hosts 映射（{} 条）：{}", dangerous.len(), dangerous.iter().take(3).cloned().collect::<Vec<_>>().join("；")),
            "逐条确认后在 hosts 文件中删除对应行；只保留本机 localhost 映射",
        );
    } else if !custom.is_empty() {
        push_check(
            checks,
            "hosts",
            "hosts 文件劫持检查",
            "warn",
            "medium",
            20,
            format!("hosts 存在 {} 条自定义映射：{}", custom.len(), custom.iter().take(3).cloned().collect::<Vec<_>>().join("；")),
            "确认这些映射是自己配置的；不是的话删除对应行",
        );
    } else if blocked > 0 {
        push_check(
            checks,
            "hosts",
            "hosts 文件劫持检查",
            "pass",
            "low",
            20,
            format!("hosts 仅包含本机/屏蔽条目 {blocked} 条"),
            "如出现未知域名映射，重新运行系统体检",
        );
    } else {
        push_check(
            checks,
            "hosts",
            "hosts 文件劫持检查",
            "pass",
            "low",
            20,
            "hosts 无自定义域名映射".into(),
            "保持默认",
        );
    }
}

#[cfg(windows)]
pub fn scan() -> Value {
    let script = r#"
$ProgressPreference='SilentlyContinue'
$o=[ordered]@{}
try {
  $hp=Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
  $lines=@()
  if(Test-Path -LiteralPath $hp){
    foreach($l in Get-Content -LiteralPath $hp -ErrorAction SilentlyContinue){
      $t=$l.Trim()
      if($t -and -not $t.StartsWith('#')){ $lines += $t }
    }
  }
  $o.hosts=@($lines | Select-Object -First 120)
} catch { $o.hosts=@() }
try {
  $p=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
  $o.proxy=[ordered]@{ enable=[int]($p.ProxyEnable); server=[string]($p.ProxyServer); pac=[string]($p.AutoConfigURL) }
} catch { $o.proxy=$null }
try { $o.winlogon_notify=@(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify' -ErrorAction Stop | Select-Object -ExpandProperty PSChildName) } catch { $o.winlogon_notify=@() }
try {
  $a=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -ErrorAction Stop
  $o.appinit=[ordered]@{ dlls=[string]($a.AppInit_DLLs); load=[int]($a.LoadAppInit_DLLs) }
} catch { $o.appinit=$null }
$ifeo=@()
foreach($root in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')){
  try {
    foreach($k in Get-ChildItem $root -ErrorAction Stop){
      $d=(Get-ItemProperty $k.PSPath -Name Debugger -ErrorAction SilentlyContinue).Debugger
      if($d){ $ifeo += [pscustomobject]@{ name=[string]$k.PSChildName; debugger=[string]$d } }
    }
  } catch {}
}
$o.ifeo=@($ifeo | Select-Object -First 40)
try {
  $w=[ordered]@{}
  $w.cmd=@(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.CommandLineTemplate } | Select-Object -First 20)
  $w.script=@(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name } | Select-Object -First 20)
  $w.filters=@(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name } | Select-Object -First 20)
  $w.bindings=@(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Filter + ' -> ' + [string]$_.Consumer } | Select-Object -First 20)
  $o.wmi=$w
} catch { $o.wmi=$null }
try {
  $e=(Get-ItemProperty 'Registry::HKEY_CLASSES_ROOT\.exe' -ErrorAction Stop).'(default)'
  $c=(Get-ItemProperty 'Registry::HKEY_CLASSES_ROOT\exefile\shell\open\command' -ErrorAction Stop).'(default)'
  $o.exe_assoc=[ordered]@{ ext=[string]$e; command=[string]$c }
} catch { $o.exe_assoc=$null }
try { $o.dns=@(Get-DnsClientServerAddress -ErrorAction Stop | Where-Object { $_.ServerAddresses } | ForEach-Object { [string]$_.InterfaceAlias + ': ' + ($_.ServerAddresses -join ',') } | Select-Object -First 20) } catch { $o.dns=@() }
try { $o.boot=@((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name BootExecute -ErrorAction Stop).BootExecute) } catch { $o.boot=@() }
$o | ConvertTo-Json -Depth 6 -Compress
"#;

    let mut checks = Vec::new();
    let v = match crate::proc::ps_json(script) {
        Ok(v) => v,
        Err(e) => {
            push_check(
                &mut checks,
                "probe",
                "系统关键位置读取",
                "unknown",
                "medium",
                0,
                format!("PowerShell 探测失败：{e}"),
                "以管理员身份重新运行系统体检",
            );
            return finish(checks, "未能读取系统关键位置；QWGuard 只读体检，不会修改系统");
        }
    };

    let hosts: Vec<String> = v
        .get("hosts")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    check_hosts_text(&mut checks, &hosts);

    // 系统代理 / PAC
    if let Some(p) = v.get("proxy").filter(|x| x.is_object()) {
        let enable = p.get("enable").and_then(|x| x.as_i64()).unwrap_or(0) != 0;
        let server = p.get("server").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let pac = p.get("pac").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        if !pac.is_empty() {
            push_check(
                &mut checks,
                "proxy",
                "系统代理 / 自动配置脚本",
                "fail",
                "high",
                15,
                format!("AutoConfigURL={pac}（ProxyEnable={enable}，ProxyServer={server}）"),
                "若不是自己配置的 PAC，打开「设置 > 网络和 Internet > 代理」关闭自动脚本",
            );
        } else if enable && !server.is_empty() {
            push_check(
                &mut checks,
                "proxy",
                "系统代理设置",
                "warn",
                "medium",
                15,
                format!("系统代理已启用：{server}"),
                "确认代理为自己使用；未知代理请关闭，防止流量被劫持",
            );
        } else {
            push_check(
                &mut checks,
                "proxy",
                "系统代理设置",
                "pass",
                "low",
                15,
                "未启用系统代理或 PAC".into(),
                "保持默认",
            );
        }
    } else {
        push_check(&mut checks, "proxy", "系统代理设置", "unknown", "low", 15, "读取 Internet Settings 失败".into(), "手动打开代理设置确认");
    }

    // Winlogon Notify
    let notify: Vec<String> = v
        .get("winlogon_notify")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    if notify.is_empty() {
        push_check(&mut checks, "winlogon_notify", "Winlogon Notify 启动项", "pass", "low", 10, "未注册 Notify 子项".into(), "保持默认");
    } else {
        push_check(
            &mut checks,
            "winlogon_notify",
            "Winlogon Notify 启动项",
            "fail",
            "high",
            10,
            format!("发现 Notify 子项：{}", notify.join(" / ")),
            "正常系统很少使用 Notify；确认来源后删除对应注册表项",
        );
    }

    // AppInit_DLLs
    if let Some(a) = v.get("appinit").filter(|x| x.is_object()) {
        let dlls = a.get("dlls").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let load = a.get("load").and_then(|x| x.as_i64()).unwrap_or(0) != 0;
        if !dlls.is_empty() && load {
            push_check(
                &mut checks,
                "appinit",
                "AppInit_DLLs 全局注入",
                "fail",
                "high",
                15,
                format!("LoadAppInit_DLLs=1，DLL={dlls}"),
                "确认 DLL 来源；未知 DLL 删除 AppInit_DLLs 并关闭 LoadAppInit_DLLs",
            );
        } else if !dlls.is_empty() {
            push_check(&mut checks, "appinit", "AppInit_DLLs 全局注入", "warn", "medium", 15, format!("AppInit_DLLs={dlls}（LoadAppInit_DLLs=0）"), "确认是否仍需该配置");
        } else {
            push_check(&mut checks, "appinit", "AppInit_DLLs 全局注入", "pass", "low", 15, "未配置 AppInit_DLLs".into(), "保持默认");
        }
    } else {
        push_check(&mut checks, "appinit", "AppInit_DLLs 全局注入", "unknown", "low", 15, "读取失败".into(), "手动检查注册表");
    }

    // IFEO Debugger 劫持
    let mut ifeo_bad = Vec::new();
    let mut ifeo_ok = Vec::new();
    if let Some(arr) = v.get("ifeo").and_then(|x| x.as_array()) {
        for e in arr {
            let name = e.get("name").and_then(|x| x.as_str()).unwrap_or("?");
            let dbg = e.get("debugger").and_then(|x| x.as_str()).unwrap_or("");
            if dbg.is_empty() {
                continue;
            }
            let low = dbg.replace('/', "\\").to_ascii_lowercase();
            let tempy = low.contains("\\temp\\") || low.contains("\\downloads\\") || low.contains("\\appdata\\") || low.contains("\\users\\public\\");
            let missing = !std::path::Path::new(dbg.trim_matches('"')).exists();
            let item = format!("{name} -> {dbg}");
            if tempy || missing {
                ifeo_bad.push(item);
            } else {
                ifeo_ok.push(item);
            }
        }
    }
    if !ifeo_bad.is_empty() {
        push_check(
            &mut checks,
            "ifeo",
            "映像劫持 IFEO 检查",
            "fail",
            "high",
            15,
            format!("发现可疑 Debugger 劫持：{}", ifeo_bad.iter().take(3).cloned().collect::<Vec<_>>().join("；")),
            "确认不是自己设置的调试器后，删除 IFEO 下对应子项的 Debugger 值",
        );
    } else if !ifeo_ok.is_empty() {
        push_check(
            &mut checks,
            "ifeo",
            "映像劫持 IFEO 检查",
            "warn",
            "medium",
            15,
            format!("存在 IFEO Debugger：{}", ifeo_ok.iter().take(3).cloned().collect::<Vec<_>>().join("；")),
            "若为调试工具/兼容性设置可保留，否则删除对应 Debugger",
        );
    } else {
        push_check(&mut checks, "ifeo", "映像劫持 IFEO 检查", "pass", "low", 15, "未发现 IFEO Debugger 劫持".into(), "保持默认");
    }

    // WMI 事件订阅持久化
    if let Some(w) = v.get("wmi").filter(|x| x.is_object()) {
        let arr_of = |k: &str| -> Vec<String> {
            w.get(k)
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default()
        };
        let cmd = arr_of("cmd");
        let script = arr_of("script");
        let bindings = arr_of("bindings");
        let filters = arr_of("filters");
        if !cmd.is_empty() || !script.is_empty() || !bindings.is_empty() {
            let mut parts = Vec::new();
            if !cmd.is_empty() { parts.push(format!("CommandLine={}", cmd.iter().take(2).cloned().collect::<Vec<_>>().join("；"))); }
            if !script.is_empty() { parts.push(format!("ActiveScript={}", script.iter().take(2).cloned().collect::<Vec<_>>().join("；"))); }
            if !bindings.is_empty() { parts.push(format!("绑定={}", bindings.len())); }
            push_check(
                &mut checks,
                "wmi",
                "WMI 事件订阅持久化",
                "fail",
                "high",
                15,
                format!("发现 WMI 消费者/绑定：{}", parts.join(" · ")),
                "正常客户端很少有 WMI 事件消费者；确认来源后用 WMI 工具删除对应 Filter/Consumer/Binding",
            );
        } else if !filters.is_empty() {
            push_check(&mut checks, "wmi", "WMI 事件订阅持久化", "warn", "low", 15, format!("存在 WMI 事件过滤器 {} 个但无消费者", filters.len()), "可留观，出现消费者后重点检查");
        } else {
            push_check(&mut checks, "wmi", "WMI 事件订阅持久化", "pass", "low", 15, "未发现 WMI 事件订阅".into(), "保持默认");
        }
    } else {
        push_check(&mut checks, "wmi", "WMI 事件订阅持久化", "unknown", "low", 15, "查询 root/subscription 失败".into(), "管理员运行 WMI 查询复核");
    }

    // .exe 文件关联
    if let Some(a) = v.get("exe_assoc").filter(|x| x.is_object()) {
        let ext = a.get("ext").and_then(|x| x.as_str()).unwrap_or("").trim();
        let cmd = a.get("command").and_then(|x| x.as_str()).unwrap_or("").trim();
        let ok = ext.eq_ignore_ascii_case("exefile") && cmd.contains("%1");
        if ok {
            push_check(&mut checks, "exe_assoc", ".exe 文件关联", "pass", "low", 10, format!(".exe={ext}，command={cmd}"), "保持默认");
        } else {
            push_check(
                &mut checks,
                "exe_assoc",
                ".exe 文件关联",
                "fail",
                "high",
                10,
                format!(".exe={ext}，command={cmd}"),
                "文件关联可能被劫持；在管理员命令行执行 assoc .exe=exefile 与 ftype exefile=\"%1\" %* 后复核",
            );
        }
    } else {
        push_check(&mut checks, "exe_assoc", ".exe 文件关联", "unknown", "low", 10, "读取 HKCR 关联失败".into(), "手动确认 .exe 默认打开方式");
    }

    // DNS 配置（只展示，不武断判劫持）
    let dns: Vec<String> = v
        .get("dns")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    if dns.is_empty() {
        push_check(&mut checks, "dns", "DNS 服务器配置", "unknown", "low", 5, "未读取到 DNS 配置".into(), "在网卡属性中确认 DNS 为自己/运营商设置");
    } else {
        push_check(&mut checks, "dns", "DNS 服务器配置", "pass", "low", 5, dns.iter().take(4).cloned().collect::<Vec<_>>().join("；"), "若 DNS 不是自己设置，改为自动获取或可信 DNS");
    }

    // BootExecute
    let boot: Vec<String> = v
        .get("boot")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    let suspicious_boot: Vec<String> = boot
        .iter()
        .filter(|s| {
            let t = s.trim().to_ascii_lowercase();
            !t.is_empty() && !t.starts_with("autocheck autochk")
        })
        .cloned()
        .collect();
    if !suspicious_boot.is_empty() {
        push_check(
            &mut checks,
            "bootexecute",
            "BootExecute 启动前执行项",
            "fail",
            "high",
            10,
            format!("存在非系统自检项：{}", suspicious_boot.iter().take(3).cloned().collect::<Vec<_>>().join("；")),
            "确认不是自己安装的磁盘工具后，删除 Session Manager\\BootExecute 中的异常项",
        );
    } else {
        push_check(&mut checks, "bootexecute", "BootExecute 启动前执行项", "pass", "low", 10, "仅系统自检或未配置".into(), "保持默认");
    }

    finish(checks, "只读体检，不会修改 hosts/注册表；修复建议需用户手动确认或使用系统工具")
}

#[cfg(not(windows))]
pub fn scan() -> Value {
    use std::fs;
    let mut checks = Vec::new();
    let hosts_path = "/etc/hosts";
    let lines: Vec<String> = fs::read_to_string(hosts_path)
        .map(|t| t.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty() && !l.starts_with('#')).collect())
        .unwrap_or_default();
    check_hosts_text(&mut checks, &lines);

    let proxy: Vec<&str> = ["http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"]
        .into_iter()
        .filter(|k| std::env::var(k).map(|v| !v.trim().is_empty()).unwrap_or(false))
        .collect();
    if proxy.is_empty() {
        push_check(&mut checks, "proxy_env", "代理环境变量", "pass", "low", 15, "未设置 HTTP(S)_PROXY 环境变量".into(), "保持默认");
    } else {
        push_check(&mut checks, "proxy_env", "代理环境变量", "warn", "low", 15, format!("已设置：{}", proxy.join(" / ")), "确认代理为自己配置");
    }

    let preload = std::env::var("LD_PRELOAD").unwrap_or_default();
    if preload.trim().is_empty() {
        push_check(&mut checks, "ld_preload", "LD_PRELOAD 注入", "pass", "low", 15, "LD_PRELOAD 为空".into(), "保持默认");
    } else {
        push_check(&mut checks, "ld_preload", "LD_PRELOAD 注入", "warn", "medium", 15, format!("LD_PRELOAD={preload}"), "确认预加载库来源，未知库请移除");
    }

    let resolv = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let dns: Vec<&str> = resolv
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver "))
        .map(|s| s.trim())
        .collect();
    if dns.is_empty() {
        push_check(&mut checks, "dns", "DNS 服务器配置", "unknown", "low", 5, "未读取到 nameserver".into(), "确认 /etc/resolv.conf");
    } else {
        push_check(&mut checks, "dns", "DNS 服务器配置", "pass", "low", 5, format!("nameserver {}", dns.join(", ")), "若 DNS 不是自己设置，检查网络配置");
    }

    finish(checks, "非 Windows 平台只检查 hosts / 代理环境变量 / LD_PRELOAD / DNS；不修改系统")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_hosts_hijack() {
        let lines = vec![
            "127.0.0.1 localhost".into(),
            "1.2.3.4 windowsupdate.microsoft.com".into(),
            "0.0.0.0 ads.example.com".into(),
        ];
        let (danger, custom, blocked) = analyze_hosts(&lines);
        assert_eq!(danger.len(), 1);
        assert!(custom.is_empty());
        assert_eq!(blocked, 1);
    }

    #[test]
    fn ignores_localhost_only() {
        let lines = vec!["127.0.0.1 localhost".into(), "::1 ip6-localhost".into()];
        let (danger, custom, blocked) = analyze_hosts(&lines);
        assert!(danger.is_empty());
        assert!(custom.is_empty());
        assert_eq!(blocked, 0);
    }

    #[test]
    fn scan_is_structured() {
        let v = scan();
        assert!(v.get("checks").and_then(|x| x.as_array()).map(|a| !a.is_empty()).unwrap_or(false));
        assert!(v.get("score").and_then(|x| x.as_u64()).is_some());
    }
}
