//! Windows 硬件虚拟化加固：调用系统内核隔离（VBS / HVCI）状态与配置。
//!
//! 说明：这里不是 360 核晶那种自研 VT-x/AMD-V hypervisor 驱动，而是
//! 查询并配置 Windows 自带的 Virtualization-Based Security /
//! Hypervisor-Enforced Code Integrity。它确实由硬件虚拟化提供内核级隔离，
//! 配置写入后需要重启生效，且需要管理员权限。

use serde_json::{json, Value};

#[cfg(windows)]
const STATUS_SCRIPT: &str = r#"
$ProgressPreference='SilentlyContinue'
$o=[ordered]@{}
try {
  $dg=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
  $o.vbs_status=[int]$dg.VirtualizationBasedSecurityStatus
  $o.services_running=@($dg.SecurityServicesRunning | ForEach-Object { [int]$_ })
  $o.services_configured=@($dg.SecurityServicesConfigured | ForEach-Object { [int]$_ })
} catch {
  $o.vbs_status=$null
  $o.services_running=@()
  $o.services_configured=@()
  $o.error=[string]$_.Exception.Message
}
try {
  $r=Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -ErrorAction Stop
  $o.hvci_enabled=[int]$r.Enabled
  $o.hvci_locked=([int]$r.Locked -eq 1)
} catch {
  $o.hvci_enabled=$null
  $o.hvci_locked=$false
}
try {
  $so=[string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name SystemStartOptions -ErrorAction Stop).SystemStartOptions
  $o.testsigning=[bool]($so -match 'TESTSIGNING')
} catch {
  $o.testsigning=$null
}
try {
  $boot=[string](& bcdedit /enum '{current}' 2>$null | Out-String)
  $o.hypervisor_launch_auto=[bool]($boot -match '(?m)^\s*hypervisorlaunchtype\s+Auto\s*$')
} catch {
  $o.hypervisor_launch_auto=$null
}
$o | ConvertTo-Json -Depth 5 -Compress
"#;

fn bool_field(v: &Value, key: &str) -> Option<bool> {
    v.get(key).and_then(Value::as_bool)
}

fn summarize(virt: &Value, dg: &Value) -> Value {
    let supported = bool_field(virt, "supported").unwrap_or(false);
    let virt_name = virt.get("virt").and_then(Value::as_str).unwrap_or("未知");
    let hypervisor_present = bool_field(virt, "hypervisor_present").unwrap_or(false);
    let vbs_status = dg.get("vbs_status").and_then(Value::as_i64).unwrap_or(-1);
    let vbs_running = vbs_status == 2;
    let services_running: Vec<i64> = dg
        .get("services_running")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_i64).collect())
        .unwrap_or_default();
    let hvci_running = services_running.iter().any(|x| *x == 2 || *x == 3);
    let hvci_enabled_reg = dg.get("hvci_enabled").and_then(Value::as_i64);
    let hvci_locked = bool_field(dg, "hvci_locked").unwrap_or(false);
    let hypervisor_launch_auto = bool_field(dg, "hypervisor_launch_auto");
    let test_signing = bool_field(dg, "testsigning");
    let hvci_configured = hvci_enabled_reg == Some(1);
    let running = vbs_running && hvci_running;
    let reboot_required = hvci_configured && !running;
    let can_configure = supported && !hvci_locked;
    let note = if !supported {
        "未检测到 VT-x/AMD-V，当前不可配置硬件虚拟化加固".to_string()
    } else if running {
        format!("已检测到 {virt_name}；系统内核隔离（VBS/HVCI）已开启")
    } else if hvci_configured {
        format!("已检测到 {virt_name}；已配置 VBS/HVCI，重启后生效")
    } else if hvci_locked {
        format!("已检测到 {virt_name}；HVCI 被系统篡改保护锁定，请到 Windows 安全中心操作")
    } else {
        format!("已检测到 {virt_name}；开启后调用 Windows 内核隔离 VBS/HVCI（非自研 HVM 驱动），需管理员权限并重启")
    };
    json!({
        "platform": "windows",
        "mode": "windows-vbs-hvci",
        "supported": supported,
        "virt": virt_name,
        "vmx": virt.get("vmx").cloned().unwrap_or(Value::Bool(false)),
        "svm": virt.get("svm").cloned().unwrap_or(Value::Bool(false)),
        "npt": virt.get("npt").cloned().unwrap_or(Value::Bool(false)),
        "hypervisor_present": hypervisor_present,
        "vbs_status": vbs_status,
        "vbs_running": vbs_running,
        "hvci_running": hvci_running,
        "hvci_enabled_reg": hvci_enabled_reg,
        "hvci_configured": hvci_configured,
        "hvci_locked": hvci_locked,
        "hypervisor_launch_auto": hypervisor_launch_auto,
        "test_signing": test_signing,
        "running": running,
        "reboot_required": reboot_required,
        "can_configure": can_configure,
        "query_error": dg.get("error").and_then(Value::as_str),
        "note": note,
    })
}

pub fn status() -> Value {
    let virt = crate::ext::virt_info();
    #[cfg(windows)]
    {
        let dg = crate::proc::ps_json(STATUS_SCRIPT).unwrap_or_else(|e| json!({ "error": e }));
        summarize(&virt, &dg)
    }
    #[cfg(not(windows))]
    {
        let mut v = summarize(&virt, &json!({}));
        if let Some(o) = v.as_object_mut() {
            o.insert("platform".into(), json!(std::env::consts::OS));
            o.insert("mode".into(), json!("unsupported"));
            o.insert("can_configure".into(), json!(false));
            o.insert("running".into(), json!(false));
            o.insert("note".into(), json!("仅支持 Windows"));
        }
        v
    }
}

#[cfg(windows)]
pub fn configure(req: &str) -> Result<Value, String> {
    let v: Value = serde_json::from_str(req).map_err(|e| format!("参数 JSON 无效：{e}"))?;
    let enabled = v
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| "缺少 enabled 布尔值".to_string())?;
    crate::security::require_admin("修改硬件虚拟化加固")?;

    // 先保存当前状态，便于用户回退与后续排查。
    let before = status();
    let backup_dir = crate::ext::cfg_dir().join("hvm_backup");
    std::fs::create_dir_all(&backup_dir).map_err(|e| format!("创建备份目录失败：{e}"))?;
    let backup_path = backup_dir.join(format!("hvm_{}.json", crate::util::now_secs()));
    let backup_text = serde_json::to_string_pretty(&before).map_err(|e| e.to_string())?;
    crate::write_atomic(&backup_path, &backup_text).map_err(|e| format!("写入备份失败：{e}"))?;

    let enable_value = if enabled { 1 } else { 0 };
    let bcd_line = if enabled {
        "& bcdedit /set hypervisorlaunchtype auto | Out-Null; if ($LASTEXITCODE -ne 0) { throw 'bcdedit 设置 hypervisorlaunchtype 失败' };"
    } else {
        ""
    };
    let script = format!(
        r#"
$ErrorActionPreference='Stop'
$key='HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
try {{
  $lock=[int](Get-ItemProperty -Path $key -Name Locked -ErrorAction Stop).Locked
  if ($lock -eq 1) {{ throw 'HVCI 被系统篡改保护锁定（Locked=1），无法通过注册表修改' }}
}} catch {{
  if ($_.Exception.Message -like '*Locked=1*') {{ throw }}
}}
New-Item -Path $key -Force | Out-Null
New-ItemProperty -Path $key -Name Enabled -Value {enable_value} -PropertyType DWord -Force | Out-Null
{bcd_line}
$got=[int](Get-ItemProperty -Path $key -Name Enabled -ErrorAction Stop).Enabled
if ($got -ne {enable_value}) {{ throw "HVCI 配置回读不一致: $got" }}
$boot=[string](& bcdedit /enum '{{current}}' 2>$null | Out-String)
@{{ enabled=$got; reboot_required=$true; hypervisor_launch_auto=[bool]($boot -match '(?m)^\s*hypervisorlaunchtype\s+Auto\s*$') }} | ConvertTo-Json -Compress
"#
    );
    let out = crate::proc::ps(&script)
        .output()
        .map_err(|e| format!("调用 PowerShell 失败: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!("配置 VBS/HVCI 失败（请确认以管理员身份运行）：{detail}"));
    }
    let parsed: Value = serde_json::from_str(&stdout).map_err(|e| format!("解析配置结果失败：{e}"))?;
    Ok(json!({
        "configured": true,
        "enabled": enabled,
        "reboot_required": true,
        "backup": backup_path.to_string_lossy(),
        "result": parsed,
        "note": if enabled {
            "已写入 VBS/HVCI 配置，重启后由 Windows 内核隔离接管硬件虚拟化防护"
        } else {
            "已关闭 HVCI 配置，重启后生效（不关闭系统虚拟化启动）"
        },
    }))
}

#[cfg(not(windows))]
pub fn configure(_req: &str) -> Result<Value, String> {
    let v: Value = serde_json::from_str(_req).map_err(|e| format!("参数 JSON 无效：{e}"))?;
    if !v.get("enabled").map(Value::is_boolean).unwrap_or(false) {
        return Err("缺少 enabled 布尔值".to_string());
    }
    Err("硬件虚拟化加固（VBS/HVCI）仅支持 Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn virt_supported() -> Value {
        json!({"supported": true, "virt": "Intel VT-x", "vmx": true, "svm": false, "npt": false, "hypervisor_present": true})
    }

    #[test]
    fn summarize_running_hvci() {
        let dg = json!({
            "vbs_status": 2,
            "services_running": [2],
            "hvci_enabled": 1,
            "hvci_locked": false,
            "hypervisor_launch_auto": true
        });
        let s = summarize(&virt_supported(), &dg);
        assert_eq!(s["running"], true);
        assert_eq!(s["hvci_configured"], true);
        assert_eq!(s["reboot_required"], false);
        assert_eq!(s["can_configure"], true);
    }

    #[test]
    fn summarize_pending_reboot() {
        let dg = json!({"vbs_status": 0, "services_running": [], "hvci_enabled": 1, "hvci_locked": false});
        let s = summarize(&virt_supported(), &dg);
        assert_eq!(s["running"], false);
        assert_eq!(s["hvci_configured"], true);
        assert_eq!(s["reboot_required"], true);
    }

    #[test]
    fn summarize_unsupported_or_locked() {
        let virt = json!({"supported": false, "virt": "无"});
        let s = summarize(&virt, &json!({"vbs_status": 0, "services_running": []}));
        assert_eq!(s["can_configure"], false);
        let locked = summarize(&virt_supported(), &json!({"hvci_locked": true, "vbs_status": 2, "services_running": [2]}));
        assert_eq!(locked["can_configure"], false);
        assert_eq!(locked["running"], true);
    }

    #[test]
    fn configure_rejects_bad_json() {
        assert!(configure("not-json").is_err());
        assert!(configure("{}").is_err());
    }
}