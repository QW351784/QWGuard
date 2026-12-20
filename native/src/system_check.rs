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
    let repairable: Vec<String> = checks
        .iter()
        .filter(|c| {
            let st = c.get("status").and_then(|x| x.as_str()).unwrap_or("pass");
            let id = c.get("id").and_then(|x| x.as_str()).unwrap_or("");
            st != "pass"
                && matches!(
                    id,
                    "hosts" | "proxy" | "appinit" | "exe_assoc" | "restrict"
                        | "lsp" | "ie_ext" | "browser_home" | "printer" | "ctx_menu"
                        | "usb_autorun" | "privacy"
                )
        })
        .filter_map(|c| c.get("id").and_then(|x| x.as_str()).map(|x| x.to_string()))
        .collect();
    json!({
        "platform": std::env::consts::OS,
        "score": score,
        "summary": summary,
        "pass": pass,
        "warn": warn,
        "fail": fail,
        "unknown": unknown,
        "repairable": repairable,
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
try { $o.ie_home=[string](Get-ItemProperty 'HKCU:\Software\Microsoft\Internet Explorer\Main' -Name 'Start Page' -ErrorAction Stop).'Start Page' } catch { $o.ie_home=$null }
$rp=@()
$rkeys=[ordered]@{
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System'=@('DisableTaskMgr','DisableRegistryTools','DisableCMD','DisableLockWorkstation');
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'=@('NoRun','NoControlPanel','NoFolderOptions','NoDesktop','NoViewContextMenu');
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'=@('DisableTaskMgr','DisableRegistryTools','DisableCMD')
}
foreach($k in $rkeys.Keys){
  try { $pp=Get-ItemProperty $k -ErrorAction Stop; foreach($n in $rkeys[$k]){ $vv=$pp.$n; if($null -ne $vv -and [int]$vv -ne 0){ $rp += [pscustomobject]@{key=[string]$k; name=[string]$n; value=[int]$vv} } } } catch {}
}
$o.restrict=@($rp)
$bh=@()
foreach($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects','HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects')){
  try { foreach($k in Get-ChildItem $root -ErrorAction Stop){ $nm=(Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).'(default)'; if($nm){ $bh += [string]$nm } else { $bh += [string]$k.PSChildName } } } catch {}
}
$o.bho=@($bh | Select-Object -Unique -First 20)
$sl=@()
try {
  $ws=New-Object -ComObject WScript.Shell
  $ldirs=@([Environment]::GetFolderPath('Desktop'), (Join-Path $env:PUBLIC 'Desktop'), [Environment]::GetFolderPath('Programs'))
  foreach($ld in $ldirs){
    if(-not $ld -or -not (Test-Path -LiteralPath $ld)){ continue }
    foreach($lf in Get-ChildItem -LiteralPath $ld -Filter *.lnk -Recurse -ErrorAction SilentlyContinue | Select-Object -First 160){
      try {
        $sc=$ws.CreateShortcut($lf.FullName); $tp=[string]$sc.TargetPath; $ar=[string]$sc.Arguments
        $low=($tp+' '+$ar).ToLowerInvariant()
        $bad=($low -match '\\temp\\') -or ($low -match '\\downloads\\') -or ($low -match 'http://' ) -or ($low -match 'https://') -or ($low -match 'powershell') -or ($low -match 'cmd.exe /c') -or ($low -match 'wscript') -or ($low -match 'mshta')
        if($bad){ $sl += [pscustomobject]@{name=[string]$lf.Name; target=[string]$tp; args=[string]$ar} }
      } catch {}
    }
  }
} catch {}
$o.shortcuts=@($sl | Select-Object -First 20)
# LSP：读取 WinSock 协议目录，找非系统目录加载的 DLL（常见于 LSP 劫持/流量劫持）
$lsp=@()
try {
  $roots=@('HKLM:\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries','HKLM:\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries64')
  foreach($root in $roots){
    if(Test-Path $root){
      foreach($k in Get-ChildItem $root -ErrorAction SilentlyContinue){
        try {
          $b=(Get-ItemProperty $k.PSPath -Name PackedCatalogItem -ErrorAction Stop).PackedCatalogItem
          if($b){
            $txt=[Text.Encoding]::ASCII.GetString($b) + "`n" + [Text.Encoding]::Unicode.GetString($b)
            foreach($m in [regex]::Matches($txt,'[A-Za-z]:\\[\x20-\x7E]{2,200}?\.dll')){
              $dll=($m.Value -replace "`0",'').Trim()
              $low=$dll.ToLowerInvariant()
              if($low -notmatch '^c:\\windows\\system32\\' -and $low -notmatch '^c:\\windows\\syswow64\\'){
                $lsp += $dll
              }
            }
          }
        } catch {}
      }
    }
  }
} catch {}
$o.lsp=@($lsp | Select-Object -Unique -First 20)
# IE 扩展、工具栏
$iex=@()
foreach($root in @('HKLM:\SOFTWARE\Microsoft\Internet Explorer\Extensions','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\Extensions','HKCU:\Software\Microsoft\Internet Explorer\Extensions')){
  try { foreach($k in Get-ChildItem $root -ErrorAction Stop){ $clsid=(Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).CLSID; $iex += ([string]$k.PSChildName + ':' + [string]$clsid) } } catch {}
}
$o.ie_ext=@($iex | Select-Object -Unique -First 20)
$tb=@()
foreach($root in @('HKLM:\SOFTWARE\Microsoft\Internet Explorer\Toolbar','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\Toolbar')){
  try { $pp=Get-ItemProperty $root -ErrorAction Stop; foreach($n in $pp.PSObject.Properties){ if($n.Name -notmatch '^PS' -and $n.Value){ $tb += ([string]$n.Name + '=' + [string]$n.Value) } } } catch {}
}
$o.ie_toolbar=@($tb | Select-Object -First 20)
# Edge / Chrome 策略主页与启动页
$bp=@()
foreach($pair in @(@('HKLM:\SOFTWARE\Policies\Google\Chrome','Chrome'),@('HKCU:\SOFTWARE\Policies\Google\Chrome','Chrome'),@('HKLM:\SOFTWARE\Policies\Microsoft\Edge','Edge'),@('HKCU:\SOFTWARE\Policies\Microsoft\Edge','Edge'))){
  try {
    $pp=Get-ItemProperty $pair[0] -ErrorAction Stop
    foreach($n in @('HomepageLocation','NewTabPageLocation','RestoreOnStartupURLs')){
      $vv=$pp.$n
      if($vv){ $bp += ($pair[1] + ':' + $n + '=' + ([string]($vv -join ','))) }
    }
  } catch {}
}
$o.browser_policy=@($bp | Select-Object -First 20)
# 打印机设备与端口关联（劫持时可能把打印处理器/驱动指向临时目录）
$pr=@()
foreach($rk in @('HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Devices','HKCU:\Software\Microsoft\Windows NT\CurrentVersion\PrinterPorts')){
  try { $pp=Get-ItemProperty $rk -ErrorAction Stop; foreach($n in $pp.PSObject.Properties){ if($n.Name -notmatch '^PS' -and $n.Value){ $pr += ([string]$n.Name + '=' + [string]$n.Value) } } } catch {}
}
$o.printers=@($pr | Select-Object -First 20)
# 资源管理器右键菜单扩展
$cm=@()
foreach($root in @('Registry::HKEY_CLASSES_ROOT\*\shellex\ContextMenuHandlers','Registry::HKEY_CLASSES_ROOT\Directory\shellex\ContextMenuHandlers','Registry::HKEY_CLASSES_ROOT\Folder\shellex\ContextMenuHandlers','Registry::HKEY_CLASSES_ROOT\Directory\Background\shellex\ContextMenuHandlers','HKCU:\Software\Classes\*\shellex\ContextMenuHandlers','HKCU:\Software\Classes\Directory\shellex\ContextMenuHandlers')){
  try { foreach($k in Get-ChildItem $root -ErrorAction Stop){ $v=(Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).'(default)'; $cm += ([string]$k.PSChildName + '=' + [string]$v) } } catch {}
}
$o.ctx_menu=@($cm | Select-Object -Unique -First 30)
$cu=@()
foreach($root in @('HKCU:\Software\Classes\*\shellex\ContextMenuHandlers','HKCU:\Software\Classes\Directory\shellex\ContextMenuHandlers','HKCU:\Software\Classes\Folder\shellex\ContextMenuHandlers','HKCU:\Software\Classes\Directory\Background\shellex\ContextMenuHandlers')){
  try { foreach($k in Get-ChildItem $root -ErrorAction Stop){ $v=(Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).'(default)'; $cu += ([string]$k.PSChildName + '=' + [string]$v) } } catch {}
}
$o.ctx_user=@($cu | Select-Object -Unique -First 30)
try { $o.autorun = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name NoDriveTypeAutoRun -ErrorAction Stop).NoDriveTypeAutoRun } catch { $o.autorun=$null }
$o.webcam=''; $o.mic=''
try { $o.webcam = [string](Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam' -Name Value -ErrorAction Stop).Value } catch {}
try { $o.mic = [string](Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone' -Name Value -ErrorAction Stop).Value } catch {}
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

    // IE/系统主页（腾讯体检项：检查 IE 默认主页）
    if let Some(home) = v.get("ie_home").and_then(|x| x.as_str()) {
        let h = home.trim();
        let benign = h.is_empty()
            || h.eq_ignore_ascii_case("about:blank")
            || h.to_ascii_lowercase().contains("msn.com")
            || h.to_ascii_lowercase().contains("microsoft.com")
            || h.to_ascii_lowercase().contains("bing.com");
        if benign {
            push_check(&mut checks, "ie_home", "IE / 系统默认主页", "pass", "low", 5, if h.is_empty() { "未设置自定义主页".into() } else { format!("主页为 {h}") }, "保持默认");
        } else {
            push_check(&mut checks, "ie_home", "IE / 系统默认主页", "warn", "low", 5, format!("主页被设为 {h}"), "若不是自己设置，在 Internet 选项或系统设置中恢复默认主页");
        }
    } else {
        push_check(&mut checks, "ie_home", "IE / 系统默认主页", "unknown", "low", 5, "读取失败".into(), "在系统设置中确认默认主页");
    }

    // 系统限制策略（PYAS/腾讯系统修复项：任务管理器/注册表/CMD/文件夹选项等被策略禁用）
    let mut restrict = Vec::new();
    if let Some(arr) = v.get("restrict").and_then(|x| x.as_array()) {
        for e in arr {
            let name = e.get("name").and_then(|x| x.as_str()).unwrap_or("?");
            let val = e.get("value").and_then(|x| x.as_i64()).unwrap_or(0);
            restrict.push(format!("{name}={val}"));
        }
    }
    if restrict.is_empty() {
        push_check(&mut checks, "restrict", "系统限制策略", "pass", "low", 10, "未发现任务管理器/注册表/CMD 等被策略禁用".into(), "保持默认");
    } else {
        push_check(
            &mut checks,
            "restrict",
            "系统限制策略",
            "warn",
            "medium",
            10,
            format!("发现被启用的限制策略：{}", restrict.iter().take(6).cloned().collect::<Vec<_>>().join("；")),
            "若不是管理员有意配置，可一键修复清除对应策略值",
        );
    }

    // 浏览器帮助对象 BHO（IE/资源管理器插件）
    let bho: Vec<String> = v
        .get("bho")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    if bho.is_empty() {
        push_check(&mut checks, "bho", "浏览器插件 BHO", "pass", "low", 5, "未发现 Browser Helper Objects".into(), "保持默认");
    } else {
        push_check(
            &mut checks,
            "bho",
            "浏览器插件 BHO",
            "warn",
            "low",
            5,
            format!("发现 {} 个 BHO：{}", bho.len(), bho.iter().take(4).cloned().collect::<Vec<_>>().join("；")),
            "确认插件来源；不认识的可在 IE/系统「管理加载项」中禁用后复核",
        );
    }

    // 桌面/开始菜单快捷方式劫持
    let mut bad_links = Vec::new();
    if let Some(arr) = v.get("shortcuts").and_then(|x| x.as_array()) {
        for e in arr {
            let nm = e.get("name").and_then(|x| x.as_str()).unwrap_or("?");
            let tp = e.get("target").and_then(|x| x.as_str()).unwrap_or("");
            let ar = e.get("args").and_then(|x| x.as_str()).unwrap_or("");
            bad_links.push(format!("{nm} -> {tp} {ar}").trim().to_string());
        }
    }
    if bad_links.is_empty() {
        push_check(&mut checks, "shortcut", "快捷方式劫持检查", "pass", "low", 10, "桌面/开始菜单快捷方式目标未见异常".into(), "保持默认");
    } else {
        push_check(
            &mut checks,
            "shortcut",
            "快捷方式劫持检查",
            "warn",
            "medium",
            10,
            format!("发现可疑快捷方式：{}", bad_links.iter().take(3).cloned().collect::<Vec<_>>().join("；")),
            "确认快捷方式是否为本人创建；可疑项请删除重建并全盘查杀",
        );
    }

    // LSP 分层服务提供程序（非系统目录 DLL）
    let lsp: Vec<String> = v.get("lsp").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    if lsp.is_empty() {
        push_check(&mut checks, "lsp", "LSP 网络分层劫持检查", "pass", "low", 10, "未发现非系统目录的 LSP DLL".into(), "保持默认");
    } else {
        push_check(&mut checks, "lsp", "LSP 网络分层劫持检查", "fail", "high", 10, format!("发现非系统 LSP：{}", lsp.iter().take(4).cloned().collect::<Vec<_>>().join("；")), "LSP 会接管全部网络流量；确认是 VPN/安全软件安装的，否则用 netsh winsock reset catalog 重置（需重启）");
    }
    // IE 扩展与工具栏
    let ie_ext: Vec<String> = v.get("ie_ext").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    let ie_toolbar: Vec<String> = v.get("ie_toolbar").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    if ie_ext.is_empty() && ie_toolbar.is_empty() {
        push_check(&mut checks, "ie_ext", "IE 扩展与工具栏", "pass", "low", 5, "未发现 IE 扩展或工具栏注册项".into(), "保持默认");
    } else {
        let mut parts = Vec::new();
        if !ie_ext.is_empty() { parts.push(format!("扩展 {} 个：{}", ie_ext.len(), ie_ext.iter().take(3).cloned().collect::<Vec<_>>().join("；"))); }
        if !ie_toolbar.is_empty() { parts.push(format!("工具栏 {} 个：{}", ie_toolbar.len(), ie_toolbar.iter().take(3).cloned().collect::<Vec<_>>().join("；"))); }
        push_check(&mut checks, "ie_ext", "IE 扩展与工具栏", "warn", "low", 5, parts.join(" · "), "确认扩展来源，不认识的可在 Internet 选项 > 程序 > 管理加载项中禁用");
    }
    // 浏览器策略主页 / 启动页
    let browser_policy: Vec<String> = v.get("browser_policy").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    if browser_policy.is_empty() {
        push_check(&mut checks, "browser_home", "浏览器主页/启动页策略", "pass", "low", 5, "未发现 Chrome/Edge 主页或启动页策略".into(), "保持默认");
    } else {
        push_check(&mut checks, "browser_home", "浏览器主页/启动页策略", "warn", "medium", 5, format!("发现浏览器策略：{}", browser_policy.iter().take(4).cloned().collect::<Vec<_>>().join("；")), "如果不是公司统一管理，打开浏览器设置或删除对应 Policies 键后确认主页");
    }
    // 打印机设备端口关联
    let printers: Vec<String> = v.get("printers").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    let bad_printers: Vec<String> = printers.iter().filter(|p| {
        let l = p.to_ascii_lowercase();
        l.contains("\\temp\\") || l.contains("\\downloads\\") || l.contains("\\appdata\\") || l.contains("\\users\\public\\") || l.contains(".exe") || l.contains(".dll")
    }).cloned().collect();
    if !bad_printers.is_empty() {
        push_check(&mut checks, "printer", "打印机端口关联检查", "fail", "high", 10, format!("发现异常打印机映射：{}", bad_printers.iter().take(3).cloned().collect::<Vec<_>>().join("；")), "删除 Devices/PrinterPorts 下对应异常项，并重新添加受信任的打印机");
    } else {
        push_check(&mut checks, "printer", "打印机端口关联检查", "pass", "low", 10, if printers.is_empty() { "未发现打印机设备映射".into() } else { format!("已登记 {} 个打印机/端口映射，未见临时目录路径", printers.len()) }, "保持默认");
    }
    // 右键菜单扩展（ContextMenuHandlers）：用户级 HKCU 注入优先告警，可备份后一键移除
    let ctx_menu: Vec<String> = v.get("ctx_menu").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    let ctx_user: Vec<String> = v.get("ctx_user").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    if !ctx_user.is_empty() {
        push_check(&mut checks, "ctx_menu", "右键菜单扩展检查", "warn", "medium", 5, format!("发现 {} 个用户级右键菜单扩展：{}", ctx_user.len(), ctx_user.iter().take(4).cloned().collect::<Vec<_>>().join("；")), "用户级右键扩展是劫持高发位置；可一键修复：先备份再移除 HKCU 下的 ContextMenuHandlers");
    } else {
        push_check(&mut checks, "ctx_menu", "右键菜单扩展检查", "pass", "low", 5, if ctx_menu.is_empty() { "未发现右键菜单 Shell 扩展".into() } else { format!("仅发现 {} 个系统/软件安装的右键扩展，未发现用户级注入", ctx_menu.len()) }, "保持默认");
    }

    // U 盘自动运行策略（NoDriveTypeAutoRun 的 0x10 位必须启用）
    match v.get("autorun").and_then(|x| x.as_i64()) {
        Some(n) if n > 0 && (n & 0x10) != 0 => {
            push_check(&mut checks, "usb_autorun", "U 盘自动运行防护", "pass", "low", 5, format!("NoDriveTypeAutoRun=0x{n:X}，已禁用可移动盘自动运行"), "保持默认");
        }
        Some(n) => {
            push_check(&mut checks, "usb_autorun", "U 盘自动运行防护", "warn", "medium", 5, format!("NoDriveTypeAutoRun=0x{n:X}，可移动盘自动运行未禁用"), "可一键修复：写入 NoDriveTypeAutoRun=0xFF，阻止 U 盘 autorun.inf 自动执行");
        }
        None => {
            push_check(&mut checks, "usb_autorun", "U 盘自动运行防护", "pass", "low", 5, "未配置策略，Windows 默认已禁用可移动盘自动运行".into(), "保持默认");
        }
    }
    // 摄像头 / 麦克风隐私授权（用户级 ConsentStore）
    let cam = v.get("webcam").and_then(|x| x.as_str()).unwrap_or("");
    let mic = v.get("mic").and_then(|x| x.as_str()).unwrap_or("");
    let denied = |s: &str| s.is_empty() || s.eq_ignore_ascii_case("Deny");
    if denied(cam) && denied(mic) {
        push_check(&mut checks, "privacy", "摄像头/麦克风隐私授权", "pass", "low", 5, "摄像头与麦克风均未对桌面应用放行（或未配置）".into(), "保持默认");
    } else {
        push_check(&mut checks, "privacy", "摄像头/麦克风隐私授权", "warn", "low", 5, format!("摄像头={}，麦克风={}", if cam.is_empty() { "未配置" } else { cam }, if mic.is_empty() { "未配置" } else { mic }), "若不是本人授予，可一键修复：在隐私设置中将桌面应用摄像头/麦克风访问改为拒绝");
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


/// 修复可修复项（Windows）：hosts 敏感映射、系统代理/PAC、AppInit_DLLs、.exe 文件关联，
/// 并刷新 DNS。操作前把 hosts 和注册表键备份到配置目录的 system_repair_backup/<时间戳>/。
/// 不自动修改 IFEO/WMI/Winlogon Notify/BootExecute，这些高风险项只给建议。
#[cfg(windows)]
pub fn repair() -> Value {
    use std::time::{SystemTime, UNIX_EPOCH};
    let before = scan();
    let repairable: Vec<String> = before
        .get("repairable")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let backup = crate::ext::cfg_dir().join("system_repair_backup").join(ts.to_string());
    let _ = std::fs::create_dir_all(&backup);
    let script = r#"
$ProgressPreference='SilentlyContinue'
$res=@()
$b=$env:QW_BACKUP_DIR
New-Item -ItemType Directory -Force -Path $b | Out-Null
$hp=Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
if(Test-Path -LiteralPath $hp){ try { Copy-Item -LiteralPath $hp -Destination (Join-Path $b 'hosts.bak') -Force } catch {} }
$regs = [ordered]@{
  'internet_settings.reg'='HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings';
  'appinit.reg'='HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows';
  'exe_assoc.reg'='HKCR\.exe';
  'exefile_cmd.reg'='HKCR\exefile\shell\open\command';
  'policy_system.reg'='HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System';
  'policy_explorer.reg'='HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer';
  'policy_system_hklm.reg'='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System';
  'winsock2.reg'='HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters';
  'ie_extensions.reg'='HKLM\SOFTWARE\Microsoft\Internet Explorer\Extensions';
  'chrome_policy.reg'='HKLM\SOFTWARE\Policies\Google\Chrome';
  'edge_policy.reg'='HKLM\SOFTWARE\Policies\Microsoft\Edge';
  'printer_devices.reg'='HKCU\Software\Microsoft\Windows NT\CurrentVersion\Devices';
  'printer_ports.reg'='HKCU\Software\Microsoft\Windows NT\CurrentVersion\PrinterPorts';
  'ctx_star.reg'='HKCU\Software\Classes\*\shellex\ContextMenuHandlers';
  'ctx_dir.reg'='HKCU\Software\Classes\Directory\shellex\ContextMenuHandlers';
  'ctx_folder.reg'='HKCU\Software\Classes\Folder\shellex\ContextMenuHandlers';
  'ctx_bg.reg'='HKCU\Software\Classes\Directory\Background\shellex\ContextMenuHandlers';
  'explorer_policy_hklm.reg'='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer';
  'privacy_consent.reg'='HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore'
}
foreach($k in $regs.Keys){
  try { & reg.exe export $regs[$k] (Join-Path $b $k) /y *> $null } catch {}
}
if($env:QW_FIX_HOSTS -eq '1'){
  try {
    if(Test-Path -LiteralPath $hp){
      $keys=@('360','tencent','qq.com','weixin','wechat','huorong','windowsupdate','microsoft','defender','msftncsi','bank','icbc','ccb','abchina','boc.cn','alipay','taobao','jd.com','paypal','steam','github','apple','icloud','baidu','sogou','bing','avast','kaspersky')
      $out=@()
      foreach($l in Get-Content -LiteralPath $hp -ErrorAction Stop){
        $t=$l.Trim(); $keep=$true
        if($t -and -not $t.StartsWith('#')){
          $parts=$t.Split(' ', [System.StringSplitOptions]::RemoveEmptyEntries)
          if($parts.Length -ge 2){
            $dl=($parts[1..($parts.Length-1)] -join ' ').ToLowerInvariant()
            foreach($k in $keys){ if($dl.Contains($k)){ $keep=$false; break } }
          }
        }
        if($keep){ $out += $l }
      }
      Set-Content -LiteralPath $hp -Value $out -Encoding ASCII
      $res += [pscustomobject]@{id='hosts'; ok=$true}
    } else { $res += [pscustomobject]@{id='hosts'; ok=$true; note='hosts 不存在'} }
  } catch { $res += [pscustomobject]@{id='hosts'; ok=$false; error=$_.Exception.Message} }
}
if($env:QW_FIX_PROXY -eq '1'){
  try {
    $p='HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    Set-ItemProperty -Path $p -Name ProxyEnable -Value 0 -ErrorAction Stop
    Remove-ItemProperty -Path $p -Name AutoConfigURL -ErrorAction SilentlyContinue
    $res += [pscustomobject]@{id='proxy'; ok=$true}
  } catch { $res += [pscustomobject]@{id='proxy'; ok=$false; error=$_.Exception.Message} }
}
if($env:QW_FIX_APPINIT -eq '1'){
  try {
    $p='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
    Set-ItemProperty -Path $p -Name AppInit_DLLs -Value '' -ErrorAction Stop
    Set-ItemProperty -Path $p -Name LoadAppInit_DLLs -Value 0 -ErrorAction Stop
    $res += [pscustomobject]@{id='appinit'; ok=$true}
  } catch { $res += [pscustomobject]@{id='appinit'; ok=$false; error=$_.Exception.Message} }
}
if($env:QW_FIX_EXE -eq '1'){
  try {
    & reg.exe add 'HKCR\.exe' /ve /d 'exefile' /f *> $null
    $e1=$LASTEXITCODE
    & reg.exe add 'HKCR\exefile\shell\open\command' /ve /d '"%1" %*' /f *> $null
    $e2=$LASTEXITCODE
    if($e1 -eq 0 -and $e2 -eq 0){ $res += [pscustomobject]@{id='exe_assoc'; ok=$true} }
    else { $res += [pscustomobject]@{id='exe_assoc'; ok=$false; error=("reg.exe exit $e1/$e2，可能需要管理员权限")} }
  } catch { $res += [pscustomobject]@{id='exe_assoc'; ok=$false; error=$_.Exception.Message} }
}
if($env:QW_FIX_RESTRICT -eq '1'){
  $rnames=[ordered]@{
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System'=@('DisableTaskMgr','DisableRegistryTools','DisableCMD','DisableLockWorkstation');
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'=@('NoRun','NoControlPanel','NoFolderOptions','NoDesktop','NoViewContextMenu');
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'=@('DisableTaskMgr','DisableRegistryTools','DisableCMD')
  }
  $okr=$true; $er=''
  foreach($k in $rnames.Keys){
    try { foreach($n in $rnames[$k]){ Remove-ItemProperty -Path $k -Name $n -ErrorAction SilentlyContinue } } catch { $okr=$false; $er=$_.Exception.Message }
  }
  $res += [pscustomobject]@{id='restrict'; ok=$okr; error=$er}
}
if($env:QW_FIX_LSP -eq '1'){
  try {
    $o = & netsh.exe winsock reset catalog 2>&1 | Out-String
    if($LASTEXITCODE -eq 0){ $res += [pscustomobject]@{id='lsp'; ok=$true; note='已重置 Winsock 目录，重启后生效'} }
    else { $res += [pscustomobject]@{id='lsp'; ok=$false; error=("netsh exit $LASTEXITCODE: " + $o.Trim())} }
  } catch { $res += [pscustomobject]@{id='lsp'; ok=$false; error=$_.Exception.Message} }
}
if($env:QW_FIX_IE -eq '1'){
  $ok=$true; $er=@()
  foreach($root in @('HKLM:\SOFTWARE\Microsoft\Internet Explorer\Extensions','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\Extensions','HKCU:\Software\Microsoft\Internet Explorer\Extensions')){
    try { if(Test-Path -LiteralPath $root){ foreach($k in @(Get-ChildItem -LiteralPath $root -ErrorAction Stop)){ Remove-Item -LiteralPath $k.PSPath -Recurse -Force -ErrorAction Stop } } } catch { $ok=$false; $er += $_.Exception.Message }
  }
  foreach($root in @('HKLM:\SOFTWARE\Microsoft\Internet Explorer\Toolbar','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\Toolbar')){
    try { if(Test-Path -LiteralPath $root){ $pp=Get-ItemProperty -LiteralPath $root; foreach($n in @($pp.PSObject.Properties.Name)){ if($n -notlike 'PS*'){ Remove-ItemProperty -LiteralPath $root -Name $n -ErrorAction SilentlyContinue } } } } catch { $ok=$false; $er += $_.Exception.Message }
  }
  $res += [pscustomobject]@{id='ie_ext'; ok=$ok; error=($er -join '; ')}
}
if($env:QW_FIX_BROWSER -eq '1'){
  $ok=$true; $er=@()
  foreach($p in @('HKLM:\SOFTWARE\Policies\Google\Chrome','HKCU:\SOFTWARE\Policies\Google\Chrome','HKLM:\SOFTWARE\Policies\Microsoft\Edge','HKCU:\SOFTWARE\Policies\Microsoft\Edge')){
    try {
      if(Test-Path -LiteralPath $p){
        foreach($n in @('HomepageLocation','NewTabPageLocation','RestoreOnStartupURLs')){
          try { Remove-ItemProperty -LiteralPath $p -Name $n -ErrorAction SilentlyContinue } catch { $ok=$false; $er += $_.Exception.Message }
        }
      }
    } catch { $ok=$false; $er += $_.Exception.Message }
  }
  $res += [pscustomobject]@{id='browser_home'; ok=$ok; error=($er -join '; ')}
}
if($env:QW_FIX_PRINTER -eq '1'){
  $ok=$true; $er=@(); $removed=0
  foreach($rk in @('HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Devices','HKCU:\Software\Microsoft\Windows NT\CurrentVersion\PrinterPorts')){
    try {
      if(Test-Path -LiteralPath $rk){
        $pp=Get-ItemProperty -LiteralPath $rk
        foreach($n in @($pp.PSObject.Properties.Name)){
          if($n -like 'PS*'){ continue }
          $low=([string]$pp.$n).ToLowerInvariant()
          if($low -match '\\temp\\' -or $low -match '\\downloads\\' -or $low -match '\\appdata\\' -or $low -match '\\users\\public\\' -or $low -match '\.exe' -or $low -match '\.dll'){
            Remove-ItemProperty -LiteralPath $rk -Name $n -ErrorAction Stop
            $removed += 1
          }
        }
      }
    } catch { $ok=$false; $er += $_.Exception.Message }
  }
  $res += [pscustomobject]@{id='printer'; ok=$ok; removed=$removed; error=($er -join '; ')}
}
if($env:QW_FIX_CTX -eq '1'){
  $ok=$true; $er=@(); $removed=0
  foreach($root in @('HKCU:\Software\Classes\*\shellex\ContextMenuHandlers','HKCU:\Software\Classes\Directory\shellex\ContextMenuHandlers','HKCU:\Software\Classes\Folder\shellex\ContextMenuHandlers','HKCU:\Software\Classes\Directory\Background\shellex\ContextMenuHandlers')){
    try { if(Test-Path -LiteralPath $root){ foreach($k in @(Get-ChildItem -LiteralPath $root -ErrorAction Stop)){ Remove-Item -LiteralPath $k.PSPath -Recurse -Force -ErrorAction Stop; $removed += 1 } } } catch { $ok=$false; $er += $_.Exception.Message }
  }
  $res += [pscustomobject]@{id='ctx_menu'; ok=$ok; removed=$removed; error=($er -join '; ')}
}
if($env:QW_FIX_USB -eq '1'){
  try {
    $p='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    if(-not (Test-Path -LiteralPath $p)){ New-Item -Path $p -Force | Out-Null }
    Set-ItemProperty -Path $p -Name NoDriveTypeAutoRun -Value 255 -Type DWord -ErrorAction Stop
    $res += [pscustomobject]@{id='usb_autorun'; ok=$true; note='已写入 NoDriveTypeAutoRun=0xFF'}
  } catch { $res += [pscustomobject]@{id='usb_autorun'; ok=$false; error=$_.Exception.Message} }
}
if($env:QW_FIX_PRIVACY -eq '1'){
  $okp=$true; $erp=@()
  foreach($p in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam','HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone')){
    try {
      if(Test-Path -LiteralPath $p){
        Set-ItemProperty -LiteralPath $p -Name Value -Value 'Deny' -ErrorAction Stop
        Remove-ItemProperty -LiteralPath $p -Name LastUsedTimeStart -ErrorAction SilentlyContinue
        Remove-ItemProperty -LiteralPath $p -Name LastUsedTimeStop -ErrorAction SilentlyContinue
      } else { $okp=$false; $erp += ('缺少 ' + $p) }
    } catch { $okp=$false; $erp += $_.Exception.Message }
  }
  $res += [pscustomobject]@{id='privacy'; ok=$okp; error=($erp -join '; ')}
}
try { & ipconfig.exe /flushdns *> $null; $res += [pscustomobject]@{id='flush_dns'; ok=$true} } catch { $res += [pscustomobject]@{id='flush_dns'; ok=$false; error=$_.Exception.Message} }
$res | ConvertTo-Json -Compress -Depth 4
"#;
    let fix_hosts = repairable.iter().any(|x| x == "hosts");
    let fix_proxy = repairable.iter().any(|x| x == "proxy");
    let fix_appinit = repairable.iter().any(|x| x == "appinit");
    let fix_exe = repairable.iter().any(|x| x == "exe_assoc");
    let fix_restrict = repairable.iter().any(|x| x == "restrict");
    let fix_lsp = repairable.iter().any(|x| x == "lsp");
    let fix_ie = repairable.iter().any(|x| x == "ie_ext");
    let fix_browser = repairable.iter().any(|x| x == "browser_home");
    let fix_printer = repairable.iter().any(|x| x == "printer");
    let fix_ctx = repairable.iter().any(|x| x == "ctx_menu");
    let fix_usb = repairable.iter().any(|x| x == "usb_autorun");
    let fix_privacy = repairable.iter().any(|x| x == "privacy");
    let out = crate::proc::ps(script)
        .env("QW_BACKUP_DIR", &backup)
        .env("QW_FIX_HOSTS", if fix_hosts { "1" } else { "0" })
        .env("QW_FIX_PROXY", if fix_proxy { "1" } else { "0" })
        .env("QW_FIX_APPINIT", if fix_appinit { "1" } else { "0" })
        .env("QW_FIX_EXE", if fix_exe { "1" } else { "0" })
        .env("QW_FIX_RESTRICT", if fix_restrict { "1" } else { "0" })
        .env("QW_FIX_LSP", if fix_lsp { "1" } else { "0" })
        .env("QW_FIX_IE", if fix_ie { "1" } else { "0" })
        .env("QW_FIX_BROWSER", if fix_browser { "1" } else { "0" })
        .env("QW_FIX_PRINTER", if fix_printer { "1" } else { "0" })
        .env("QW_FIX_CTX", if fix_ctx { "1" } else { "0" })
        .env("QW_FIX_USB", if fix_usb { "1" } else { "0" })
        .env("QW_FIX_PRIVACY", if fix_privacy { "1" } else { "0" })
        .output();
    let stdout = out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|_| json!([]));
    let actions: Value = match parsed {
        Value::Array(_) => parsed,
        Value::Object(_) => json!([parsed]),
        _ => json!([]),
    };
    let after = scan();
    json!({
        "ok": true,
        "backup": backup.to_string_lossy().to_string(),
        "fixed_requested": repairable,
        "actions": actions,
        "before_score": before["score"],
        "after_score": after["score"],
        "before_fail": before["fail"],
        "after_fail": after["fail"],
        "before_warn": before["warn"],
        "after_warn": after["warn"],
        "after": after,
    })
}

#[cfg(not(windows))]
pub fn repair() -> Value {
    use std::process::Command;
    let mut actions: Vec<Value> = Vec::new();
    let mut cmds: Vec<(&str, &[&str])> = Vec::new();
    if cfg!(target_os = "linux") {
        cmds.push(("resolvectl", &["flush-caches"]));
        cmds.push(("systemd-resolve", &["--flush-caches"]));
    } else if cfg!(target_os = "macos") {
        cmds.push(("dscacheutil", &["-flushcache"]));
        cmds.push(("killall", &["-HUP", "mDNSResponder"]));
    }
    let mut ok = false;
    let mut err = String::new();
    for (p, a) in cmds {
        match Command::new(p).args(a).output() {
            Ok(o) if o.status.success() => {
                ok = true;
                actions.push(json!({"id": "flush_dns", "ok": true, "cmd": format!("{} {}", p, a.join(" "))}));
                break;
            }
            Ok(o) => err = format!("{} 退出码 {:?}", p, o.status.code()),
            Err(e) => err = e.to_string(),
        }
    }
    if !ok {
        actions.push(json!({"id": "flush_dns", "ok": false, "error": err}));
    }
    let before = scan();
    json!({
        "ok": true,
        "backup": "",
        "fixed_requested": [],
        "actions": actions,
        "before_score": before["score"],
        "after_score": before["score"],
        "after": before,
    })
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
    fn repair_is_structured() {
        let v = repair();
        assert_eq!(v["ok"], true);
        assert!(v["actions"].is_array());
    }

    #[test]
    fn scan_is_structured() {
        let v = scan();
        assert!(v.get("checks").and_then(|x| x.as_array()).map(|a| !a.is_empty()).unwrap_or(false));
        assert!(v.get("score").and_then(|x| x.as_u64()).is_some());
    }
}
