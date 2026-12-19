//! 防御模型体检：参考 360 / 火绒 / PYAS 的「实时保护 + 系统加固 + 自保护」思路，
//! 但 QWGuard 坚持用户态只读检测，不装内核驱动、不模拟 HVM 主动防御。
//!
//! Windows：检查 Defender 实时保护/行为监控/篡改保护/特征库年龄、防火墙、
//! UAC、Secure Boot、VBS/HVCI、测试签名模式、SmartScreen、安全中心注册的杀软。
//! Linux/macOS：检查 ASLR、ptrace_scope、AppArmor/SELinux、Gatekeeper/XProtect、
//! FileVault、防火墙与硬件虚拟化支持。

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
        90..=100 => "防护较完整",
        70..=89 => "基本开启，有可加强项",
        40..=69 => "存在明显缺口",
        _ => "防护不足",
    };
    json!({
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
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

#[cfg(windows)]
pub fn audit() -> Value {
    let script = r#"
$ProgressPreference='SilentlyContinue'
$o=[ordered]@{}
try {
  $s=Get-MpComputerStatus -ErrorAction Stop
  $o.defender=[ordered]@{
    antivirus_enabled=[bool]$s.AntivirusEnabled
    realtime=[bool]$s.RealTimeProtectionEnabled
    behavior=[bool]$s.BehaviorMonitorEnabled
    tamper=[bool]$s.IsTamperProtected
    sig_age=[int]$s.AntivirusSignatureAge
  }
} catch { $o.defender=$null; $o.defender_error=$_.Exception.Message }
try {
  $o.firewall=@(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { [ordered]@{name=[string]$_.Name; enabled=[bool]$_.Enabled} })
} catch { $o.firewall=$null }
try {
  $o.enable_lua=[int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction Stop).EnableLUA
} catch { $o.enable_lua=$null }
try { $o.secure_boot=[bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $o.secure_boot=$null }
try {
  $dg=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
  $o.vbs=[int]$dg.VirtualizationBasedSecurityStatus
  $o.hvci=[bool](($dg.SecurityServicesRunning -contains 2) -or ($dg.SecurityServicesRunning -contains 3))
} catch { $o.vbs=$null; $o.hvci=$null }
try {
  $o.av_products=@(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { [string]$_.displayName })
} catch { $o.av_products=@() }
try {
  $o.smart_screen=[string](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -Name SmartScreenEnabled -ErrorAction Stop).SmartScreenEnabled
} catch { $o.smart_screen=$null }
try {
  $so=[string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name SystemStartOptions -ErrorAction Stop).SystemStartOptions
  $o.testsigning=[bool]($so -match 'TESTSIGNING')
} catch { $o.testsigning=$null }
$o | ConvertTo-Json -Depth 6 -Compress
"#;
    let mut checks = Vec::new();
    let v = match crate::proc::ps_json(script) {
        Ok(v) => v,
        Err(e) => {
            push_check(
                &mut checks,
                "probe",
                "系统防护信息读取",
                "unknown",
                "medium",
                0,
                format!("PowerShell 探测失败：{e}"),
                "以管理员身份运行一次防御体检",
            );
            return finish(checks, "未能读取 Windows 防护状态；QWGuard 不安装内核驱动，仅做只读体检");
        }
    };

    let defender = v.get("defender").unwrap_or(&Value::Null);
    if defender.is_object() {
        let rt = defender.get("realtime").and_then(|x| x.as_bool()).unwrap_or(false);
        let beh = defender.get("behavior").and_then(|x| x.as_bool()).unwrap_or(false);
        let tamper = defender.get("tamper").and_then(|x| x.as_bool()).unwrap_or(false);
        push_check(
            &mut checks,
            "defender_realtime",
            "实时保护 / 行为监控",
            if rt && beh { "pass" } else if rt || beh { "warn" } else { "fail" },
            "high",
            25,
            format!("实时保护={rt}，行为监控={beh}，篡改保护={tamper}"),
            "在 Windows 安全中心开启实时保护、行为监控与篡改保护",
        );
        if let Some(age) = defender.get("sig_age").and_then(|x| x.as_i64()) {
            let (st, sev) = if age <= 3 { ("pass", "low") } else if age <= 7 { ("warn", "medium") } else { ("fail", "high") };
            push_check(
                &mut checks,
                "defender_signature",
                "病毒库更新时间",
                st,
                sev,
                15,
                format!("Defender 病毒库 {age} 天前更新"),
                "打开 Windows 更新，让 Defender 特征库保持最新",
            );
        } else {
            push_check(&mut checks, "defender_signature", "病毒库更新时间", "unknown", "medium", 15, "取不到特征库年龄".into(), "手动运行一次 Windows Defender 更新");
        }
    } else {
        push_check(
            &mut checks,
            "defender_realtime",
            "Defender 实时保护",
            "unknown",
            "medium",
            25,
            "Get-MpComputerStatus 不可用（可能被第三方杀软接管或精简系统）".into(),
            "确认已安装并开启任一实时防护软件",
        );
        push_check(&mut checks, "defender_signature", "病毒库更新时间", "unknown", "low", 15, "无法读取".into(), "保持杀毒软件特征库更新");
    }

    if let Some(arr) = v.get("firewall").and_then(|x| x.as_array()) {
        if arr.is_empty() {
            push_check(&mut checks, "firewall", "Windows 防火墙", "unknown", "medium", 15, "未读取到防火墙配置".into(), "在 Windows 安全中心确认防火墙已开启");
        } else {
            let off: Vec<String> = arr
                .iter()
                .filter(|p| !p.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false))
                .map(|p| p.get("name").and_then(|x| x.as_str()).unwrap_or("?").to_string())
                .collect();
            let st = if off.is_empty() { "pass" } else { "fail" };
            push_check(
                &mut checks,
                "firewall",
                "Windows 防火墙",
                st,
                if off.is_empty() { "low" } else { "high" },
                15,
                if off.is_empty() {
                    format!("{} 个网络配置均已启用", arr.len())
                } else {
                    format!("以下配置未启用：{}", off.join(" / "))
                },
                if off.is_empty() { "保持开启" } else { "在 Windows 安全中心开启对应网络防火墙" },
            );
        }
    } else {
        push_check(&mut checks, "firewall", "Windows 防火墙", "unknown", "medium", 15, "Get-NetFirewallProfile 不可用".into(), "手动检查防火墙状态");
    }

    match v.get("enable_lua").and_then(|x| x.as_i64()) {
        Some(x) if x != 0 => push_check(&mut checks, "uac", "用户账户控制 UAC", "pass", "low", 15, "EnableLUA=1，提权会弹确认".into(), "保持开启"),
        Some(_) => push_check(&mut checks, "uac", "用户账户控制 UAC", "fail", "high", 15, "EnableLUA=0，UAC 已关闭".into(), "恢复 UAC 为默认级别"),
        None => push_check(&mut checks, "uac", "用户账户控制 UAC", "unknown", "medium", 15, "读取注册表失败".into(), "手动检查 UAC 设置"),
    }

    match v.get("secure_boot").and_then(|x| x.as_bool()) {
        Some(true) => push_check(&mut checks, "secure_boot", "安全启动 Secure Boot", "pass", "low", 10, "Secure Boot 已启用".into(), "保持启用"),
        Some(false) => push_check(&mut checks, "secure_boot", "安全启动 Secure Boot", "warn", "medium", 10, "Secure Boot 已关闭".into(), "在 UEFI 固件设置中启用 Secure Boot"),
        None => push_check(&mut checks, "secure_boot", "安全启动 Secure Boot", "unknown", "low", 10, "非 UEFI 或固件不提供查询".into(), "若主板支持 UEFI 可在固件中开启"),
    }

    let vbs = v.get("vbs").and_then(|x| x.as_i64());
    let hvci = v.get("hvci").and_then(|x| x.as_bool()).unwrap_or(false);
    match vbs {
        Some(2) if hvci => push_check(&mut checks, "vbs_hvci", "内核隔离 / VBS / HVCI", "pass", "low", 10, "VBS 运行中，HVCI 已启用".into(), "保持开启"),
        Some(2) => push_check(&mut checks, "vbs_hvci", "内核隔离 / VBS / HVCI", "warn", "medium", 10, "VBS 运行中，但 HVCI 未开启".into(), "在 Windows 安全中心 > 设备安全性 > 内核隔离中开启内存完整性"),
        Some(x) => push_check(&mut checks, "vbs_hvci", "内核隔离 / VBS / HVCI", "warn", "medium", 10, format!("VirtualizationBasedSecurityStatus={x}，VBS 未运行"), "若硬件支持，可开启内核隔离以获得类似「核晶防护」的底层隔离；QWGuard 自身不安装 HVM 驱动"),
        None => push_check(&mut checks, "vbs_hvci", "内核隔离 / VBS / HVCI", "unknown", "low", 10, "DeviceGuard 信息不可用".into(), "在系统信息中检查基于虚拟化的安全性"),
    }

    match v.get("testsigning").and_then(|x| x.as_bool()) {
        Some(true) => push_check(&mut checks, "testsigning", "测试签名模式", "fail", "high", 5, "系统以 TESTSIGNING 模式启动，可加载未签名驱动".into(), "管理员执行 bcdedit /set testsigning off 并重启"),
        Some(false) => push_check(&mut checks, "testsigning", "测试签名模式", "pass", "low", 5, "未开启测试签名".into(), "保持关闭"),
        None => push_check(&mut checks, "testsigning", "测试签名模式", "unknown", "low", 5, "读取启动选项失败".into(), "手动检查 bcdedit 输出"),
    }

    match v.get("smart_screen").and_then(|x| x.as_str()) {
        Some(s) if matches!(s.to_ascii_lowercase().as_str(), "off" | "0") => push_check(&mut checks, "smartscreen", "SmartScreen", "warn", "low", 5, "SmartScreen 已关闭".into(), "在 Windows 安全中心 > 应用和浏览器控制中开启"),
        Some(s) if !s.is_empty() => push_check(&mut checks, "smartscreen", "SmartScreen", "pass", "low", 5, format!("SmartScreen={s}"), "保持开启"),
        _ => push_check(&mut checks, "smartscreen", "SmartScreen", "unknown", "low", 5, "未读取到 SmartScreen 状态".into(), "可在应用和浏览器控制中确认"),
    }

    let avs: Vec<String> = v
        .get("av_products")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    let virt = crate::ext::virt_info();
    let virt_sup = virt.get("supported").and_then(|x| x.as_bool()).unwrap_or(false);
    let virt_name = virt.get("virt").and_then(|x| x.as_str()).unwrap_or("无");
    push_check(
        &mut checks,
        "cpu_virtualization",
        "CPU 硬件虚拟化",
        if virt_sup { "pass" } else { "warn" },
        "low",
        0,
        format!("{virt_name}；安全中心杀软：{}", if avs.is_empty() { "未注册".into() } else { avs.join(" / ") }),
        "若支持 VT-x/AMD-V 但未开启，可进 BIOS 开启；QWGuard 只用它做探测，不虚拟化运行",
    );

    finish(checks, "只读体检，不会修改系统设置；内核驱动/主动防御可参考 360 核晶与火绒 HIPS 模型，但 QWGuard 不冒充内核级")
}

#[cfg(target_os = "linux")]
pub fn audit() -> Value {
    use std::fs;
    let mut checks = Vec::new();
    let aslr = fs::read_to_string("/proc/sys/kernel/randomize_va_space").unwrap_or_default();
    let aslr = aslr.trim();
    push_check(
        &mut checks,
        "aslr",
        "地址空间布局随机化 ASLR",
        if aslr == "2" { "pass" } else if aslr.is_empty() { "unknown" } else { "warn" },
        "medium",
        30,
        format!("randomize_va_space={}", if aslr.is_empty() { "未知" } else { aslr }),
        "保持内核参数 randomize_va_space=2",
    );
    let ptrace = fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").unwrap_or_default();
    let ptrace = ptrace.trim();
    push_check(
        &mut checks,
        "ptrace_scope",
        "ptrace 限制",
        if ptrace == "1" || ptrace == "2" { "pass" } else if ptrace.is_empty() { "unknown" } else { "warn" },
        "medium",
        25,
        format!("yama/ptrace_scope={}", if ptrace.is_empty() { "未知" } else { ptrace }),
        "设置 kernel.yama.ptrace_scope=1 减少进程注入",
    );
    let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let apparmor = fs::read_to_string("/sys/module/apparmor/parameters/enabled").unwrap_or_default();
    let selinux = fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default();
    let has_mac = lsm.contains("apparmor")
        || lsm.contains("selinux")
        || apparmor.trim() == "Y"
        || !selinux.trim().is_empty();
    push_check(
        &mut checks,
        "mac",
        "AppArmor / SELinux 强制访问控制",
        if has_mac { "pass" } else { "warn" },
        "medium",
        25,
        if lsm.trim().is_empty() { "未检测到 LSM 信息".into() } else { format!("LSM={}", lsm.trim()) },
        "启用 AppArmor 或 SELinux",
    );
    let virt = crate::ext::virt_info();
    let virt_sup = virt.get("supported").and_then(|x| x.as_bool()).unwrap_or(false);
    push_check(
        &mut checks,
        "cpu_virtualization",
        "CPU 硬件虚拟化",
        if virt_sup { "pass" } else { "warn" },
        "low",
        20,
        format!("{}", virt.get("note").and_then(|x| x.as_str()).unwrap_or("")),
        "Linux 下可用 KVM 虚拟机隔离可疑样本；QWGuard 不安装内核模块",
    );
    finish(checks, "Linux 只读体检；QWGuard 不安装内核驱动")
}

#[cfg(target_os = "macos")]
pub fn audit() -> Value {
    use std::process::Command;
    fn run(program: &str, args: &[&str]) -> String {
        Command::new(program)
            .args(args)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    }
    let mut checks = Vec::new();
    let spctl = run("spctl", &["--status"]);
    push_check(
        &mut checks,
        "gatekeeper",
        "Gatekeeper",
        if spctl.contains("enabled") { "pass" } else if spctl.is_empty() { "unknown" } else { "warn" },
        "medium",
        25,
        if spctl.is_empty() { "spctl 不可用".into() } else { spctl.clone() },
        "保持 Gatekeeper 开启",
    );
    let csr = run("csrutil", &["status"]);
    push_check(
        &mut checks,
        "sip",
        "系统完整性保护 SIP",
        if csr.contains("enabled") { "pass" } else if csr.is_empty() { "unknown" } else { "warn" },
        "high",
        25,
        if csr.is_empty() { "csrutil 不可用".into() } else { csr.clone() },
        "保持 SIP 开启",
    );
    let fv = run("fdesetup", &["status"]);
    push_check(
        &mut checks,
        "filevault",
        "FileVault 磁盘加密",
        if fv.contains("On") || fv.contains("开启") { "pass" } else if fv.is_empty() { "unknown" } else { "warn" },
        "medium",
        20,
        if fv.is_empty() { "fdesetup 不可用".into() } else { fv.clone() },
        "在系统设置中开启 FileVault",
    );
    let fw = run("socketfilterfw", &["--getglobalstate"]);
    push_check(
        &mut checks,
        "firewall",
        "应用防火墙",
        if fw.to_ascii_lowercase().contains("enabled") || fw.contains("开启") { "pass" } else if fw.is_empty() { "unknown" } else { "warn" },
        "medium",
        15,
        if fw.is_empty() { "socketfilterfw 不可用".into() } else { fw.clone() },
        "在系统设置 > 网络 > 防火墙中开启",
    );
    let hv = run("sysctl", &["-n", "kern.hv_support"]);
    push_check(
        &mut checks,
        "cpu_virtualization",
        "Hypervisor 支持",
        if hv.trim() == "1" { "pass" } else { "warn" },
        "low",
        15,
        format!("kern.hv_support={}", if hv.trim().is_empty() { "未知" } else { hv.trim() }),
        "Apple Silicon / 支持虚拟化的 Mac 可使用系统虚拟化隔离可疑程序",
    );
    finish(checks, "macOS 只读体检；QWGuard 不安装系统扩展")
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn audit() -> Value {
    let mut checks = Vec::new();
    push_check(
        &mut checks,
        "unsupported",
        "防御体检",
        "unknown",
        "low",
        0,
        format!("当前平台 {} 暂不支持防御状态探测", std::env::consts::OS),
        "在 Windows / Linux / macOS 上运行",
    );
    finish(checks, "当前平台仅做基础提示")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finish_score_and_counts() {
        let mut checks = Vec::new();
        push_check(&mut checks, "a", "A", "pass", "high", 60, "ok".into(), "");
        push_check(&mut checks, "b", "B", "fail", "high", 40, "bad".into(), "");
        let v = finish(checks, "test");
        assert_eq!(v["score"], 60);
        assert_eq!(v["pass"], 1);
        assert_eq!(v["fail"], 1);
    }

    #[test]
    fn audit_is_structured() {
        let v = audit();
        assert!(v.get("checks").and_then(|x| x.as_array()).map(|a| !a.is_empty()).unwrap_or(false));
        assert!(v.get("score").and_then(|x| x.as_u64()).is_some());
        assert_eq!(v["platform"], std::env::consts::OS);
    }
}
