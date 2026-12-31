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

// ================= 自研 HVM 驱动（\.\QWGuardHvm，阶段十四） =================
// 与 kernel/qwguard_hvm.c 配套：能力探测 + VMX 启动规划 + 阶段六 VMCS 全量预置自检
// + 阶段七管理员显式触发的受控 VMLAUNCH + 阶段八受控 VM-exit 分发 + 阶段九专用线程
// 持久 VMX 根模式循环分发 + 阶段十完整客户机 GPR 保存/恢复、CPUID 仿真（隐藏
// hypervisor 位、自有 0x40000000/0x40000001 签名、阻断未知 hypervisor leaf）与保护
// 策略分发 + 阶段十一 EPT 4KB 拆分写保护守卫（INVEPT 刷新、EPT violation 写拦截、
// 跳过写指令、GPR 与哨兵数据校验、恢复 EPT 大页）+ 阶段十二 MSR 位图拦截与
// RDMSR/WRMSR 仿真（拦截 IA32_FEATURE_CONTROL，屏蔽 VMX 能力并阻断写入）+
// 阶段十三 I/O 端口位图拦截与 IN/OUT 指令仿真（拦截端口 0x80，仿真 IN 返回值、
// 跳过 OUT 写指令并校验全部 GPR）+ 阶段十四 CR0/CR4 guest/host mask 写保护拦截
// （屏蔽 CR0.WP/CR4.PGE，阻止客户机清除尝试并校验 CR 与 GPR 未变）。默认加载不执行
// VMXON/VMLAUNCH，不全局驻留根模式；结构体必须与内核一致：CAPS=64B，DETAILS=192B，
// PLAN=200B，SELFTEST=240B，LAUNCH=208B，DISPATCH=256B，PERSIST=320B，PROTECT=384B，
// GUARD=432B，MSR=432B，IO=432B，CR=432B。
#[cfg(windows)]
const QW_HVM_IOCTL_GET_CAPS: u32 = 0x0022_6140;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_DETAILS: u32 = 0x0022_6144;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_PLAN: u32 = 0x0022_6148;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_SELFTEST: u32 = 0x0022_614C;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_SELFTEST: u32 = 0x0022_A150;
#[cfg(windows)]
const QW_HVM_SELFTEST_MAGIC: u64 = 0x5157_4D58_5445_5354;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_LAUNCH: u32 = 0x0022_6154;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_LAUNCH: u32 = 0x0022_A158;
#[cfg(windows)]
const QW_HVM_LAUNCH_MAGIC: u64 = 0x5157_4C41_554E_4348;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_DISPATCH: u32 = 0x0022_615C;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_DISPATCH: u32 = 0x0022_A160;
#[cfg(windows)]
const QW_HVM_DISPATCH_MAGIC: u64 = 0x5157_4449_5350_4154;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_PERSIST: u32 = 0x0022_6164;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_PERSIST: u32 = 0x0022_A168;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_PERSIST: u32 = 0x0022_A16C;
#[cfg(windows)]
const QW_HVM_PERSIST_MAGIC: u64 = 0x5157_5052_5354_4553;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_PROTECT: u32 = 0x0022_6170;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_PROTECT: u32 = 0x0022_A174;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_PROTECT: u32 = 0x0022_A178;
#[cfg(windows)]
const QW_HVM_PROTECT_MAGIC: u64 = 0x5157_5052_4F54_4543;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_GUARD: u32 = 0x0022_617C;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_GUARD: u32 = 0x0022_A180;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_GUARD: u32 = 0x0022_A184;
#[cfg(windows)]
const QW_HVM_GUARD_MAGIC: u64 = 0x3144_5241_5547_5751;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_MSR: u32 = 0x0022_6188;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_MSR: u32 = 0x0022_A18C;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_MSR: u32 = 0x0022_A190;
#[cfg(windows)]
const QW_HVM_MSR_MAGIC: u64 = 0x5157_4D53_5248_5954;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_IO: u32 = 0x0022_6194;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_IO: u32 = 0x0022_A198;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_IO: u32 = 0x0022_A19C;
#[cfg(windows)]
const QW_HVM_IO_MAGIC: u64 = 0x5157_494F_424D_5031;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_CR: u32 = 0x0022_61A0;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_CR: u32 = 0x0022_A1A4;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_CR: u32 = 0x0022_A1A8;
#[cfg(windows)]
const QW_HVM_CR_MAGIC: u64 = 0x5157_4352_484D_3031;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_EX: u32 = 0x0022_61AC;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_EX: u32 = 0x0022_A1B0;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_EX: u32 = 0x0022_A1B4;
#[cfg(windows)]
const QW_HVM_EX_MAGIC: u64 = 0x5157_4558_4350_5431;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_INJ: u32 = 0x0022_61B8;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_INJ: u32 = 0x0022_A1BC;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_INJ: u32 = 0x0022_A1C0;
#[cfg(windows)]
const QW_HVM_INJ_MAGIC: u64 = 0x5157_494E_4A43_5431;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_MTF: u32 = 0x0022_61C4;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_MTF: u32 = 0x0022_A1C8;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_MTF: u32 = 0x0022_A1CC;
const QW_HVM_IOCTL_GET_PAUSE: u32 = 0x0022_61D0;
const QW_HVM_IOCTL_RUN_PAUSE: u32 = 0x0022_A1D4;
const QW_HVM_IOCTL_STOP_PAUSE: u32 = 0x0022_A1D8;
const QW_HVM_PAUSE_MAGIC: u64 = 0x5157_5041_5553_4531;
const QW_HVM_IOCTL_GET_MWAIT: u32 = 0x0022_61DC;
const QW_HVM_IOCTL_RUN_MWAIT: u32 = 0x0022_A1E0;
const QW_HVM_IOCTL_STOP_MWAIT: u32 = 0x0022_A1E4;
const QW_HVM_MWAIT_MAGIC: u64 = 0x5157_4D57_4149_5431;
const QW_HVM_IOCTL_GET_HLT: u32 = 0x0022_61E8;
const QW_HVM_IOCTL_RUN_HLT: u32 = 0x0022_A1EC;
const QW_HVM_IOCTL_STOP_HLT: u32 = 0x0022_A1F0;
const QW_HVM_HLT_MAGIC: u64 = 0x5157_484C_5453_5431;
const QW_HVM_IOCTL_GET_RDTSC: u32 = 0x0022_61F4;
const QW_HVM_IOCTL_RUN_RDTSC: u32 = 0x0022_A1F8;
const QW_HVM_IOCTL_STOP_RDTSC: u32 = 0x0022_A1FC;
const QW_HVM_RDTSC_MAGIC: u64 = 0x5157_5244_5453_4331;
const QW_HVM_IOCTL_GET_TIMER: u32 = 0x0022_6200;
const QW_HVM_IOCTL_RUN_TIMER: u32 = 0x0022_A204;
const QW_HVM_IOCTL_STOP_TIMER: u32 = 0x0022_A208;
const QW_HVM_TIMER_MAGIC: u64 = 0x5157_544D_5253_5431;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_WBINVD: u32 = 0x0022_620C;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_WBINVD: u32 = 0x0022_A210;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_WBINVD: u32 = 0x0022_A214;
#[cfg(windows)]
const QW_HVM_WBINVD_MAGIC: u64 = 0x5157_5742_494E_5644;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_XSETBV: u32 = 0x0022_6218;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_XSETBV: u32 = 0x0022_A21C;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_XSETBV: u32 = 0x0022_A220;
#[cfg(windows)]
const QW_HVM_XSETBV_MAGIC: u64 = 0x5157_5853_4554_4256;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_RDSEED: u32 = 0x0022_6224;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_RDSEED: u32 = 0x0022_A228;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_RDSEED: u32 = 0x0022_A22C;
#[cfg(windows)]
const QW_HVM_RDSEED_MAGIC: u64 = 0x5157_5244_5345_4544;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_RDRAND: u32 = 0x0022_6230;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_RDRAND: u32 = 0x0022_A234;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_RDRAND: u32 = 0x0022_A238;
#[cfg(windows)]
const QW_HVM_RDRAND_MAGIC: u64 = 0x5157_5244_524E_4431;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_RDTSCP: u32 = 0x0022_623C;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_RDTSCP: u32 = 0x0022_A240;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_RDTSCP: u32 = 0x0022_A244;
#[cfg(windows)]
const QW_HVM_RDTSCP_MAGIC: u64 = 0x5157_5453_4350_3237;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_INVPCID: u32 = 0x0022_6248;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_INVPCID: u32 = 0x0022_A24C;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_INVPCID: u32 = 0x0022_A250;
#[cfg(windows)]
const QW_HVM_INVPCID_MAGIC: u64 = 0x5157_494E_5650_4344;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_RDPMC: u32 = 0x0022_6254;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_RDPMC: u32 = 0x0022_A258;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_RDPMC: u32 = 0x0022_A25C;
#[cfg(windows)]
const QW_HVM_RDPMC_MAGIC: u64 = 0x5157_5244_504D_4331;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_MONITOR: u32 = 0x0022_6260;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_MONITOR: u32 = 0x0022_A264;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_MONITOR: u32 = 0x0022_A268;
#[cfg(windows)]
const QW_HVM_MONITOR_MAGIC: u64 = 0x5157_4D4F_4E49_5431;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_INVLPG: u32 = 0x0022_626C;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_INVLPG: u32 = 0x0022_A270;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_INVLPG: u32 = 0x0022_A274;
#[cfg(windows)]
const QW_HVM_IOCTL_GET_SGDT: u32 = 0x0022_6278;
#[cfg(windows)]
const QW_HVM_IOCTL_RUN_SGDT: u32 = 0x0022_A27C;
#[cfg(windows)]
const QW_HVM_IOCTL_STOP_SGDT: u32 = 0x0022_A280;
#[cfg(windows)]
const QW_HVM_SGDT_MAGIC: u64 = 0x5157_5347_4454_3231;
#[cfg(windows)]
const QW_HVM_INVLPG_MAGIC: u64 = 0x5157_494E_564C_4731;
#[cfg(windows)]
const QW_HVM_MTF_MAGIC: u64 = 0x5157_4D54_4653_5431;

#[cfg(windows)]
const QW_HVM_F_VMX_MSR_VALID: u64 = 1 << 0;
#[cfg(windows)]
const QW_HVM_F_VMCS_SIZE_VALID: u64 = 1 << 1;
#[cfg(windows)]
const QW_HVM_F_UNRESTRICTED_GUEST: u64 = 1 << 2;
#[cfg(windows)]
const QW_HVM_F_VPID_ALLOWED: u64 = 1 << 3;
#[cfg(windows)]
const QW_HVM_F_EPT_ALLOWED: u64 = 1 << 4;
#[cfg(windows)]
const QW_HVM_F_EPT_PAGE_WALK_4: u64 = 1 << 5;
#[cfg(windows)]
const QW_HVM_F_EPT_2MB: u64 = 1 << 6;
#[cfg(windows)]
const QW_HVM_F_EPT_1GB: u64 = 1 << 7;
#[cfg(windows)]
const QW_HVM_F_EPT_INVEPT: u64 = 1 << 8;
#[cfg(windows)]
const QW_HVM_F_EPT_INVVPID: u64 = 1 << 9;
#[cfg(windows)]
const QW_HVM_F_SVM_NPT: u64 = 1 << 10;
#[cfg(windows)]
const QW_HVM_F_SVM_NRIPS: u64 = 1 << 11;
#[cfg(windows)]
const QW_HVM_F_SVM_VGIF: u64 = 1 << 12;
#[cfg(windows)]
const QW_HVM_F_SVM_AVIC: u64 = 1 << 13;
#[cfg(windows)]
const QW_HVM_F_SVM_FLUSH_BY_ASID: u64 = 1 << 14;
#[cfg(windows)]
const QW_HVM_F_SVM_DECODE_ASSISTS: u64 = 1 << 15;
#[cfg(windows)]
const QW_HVM_F_EPT_WB_ALLOWED: u64 = 1 << 16;

#[cfg(windows)]
const QW_HVM_PLAN_F_VMX_READY: u64 = 1 << 0;
#[cfg(windows)]
const QW_HVM_PLAN_F_VMXON_ALLOCATED: u64 = 1 << 1;
#[cfg(windows)]
const QW_HVM_PLAN_F_VMCS_ALLOCATED: u64 = 1 << 2;
#[cfg(windows)]
const QW_HVM_PLAN_F_EPT_ALLOCATED: u64 = 1 << 3;
#[cfg(windows)]
const QW_HVM_PLAN_F_EPT_IDENTITY_4G: u64 = 1 << 4;
#[cfg(windows)]
const QW_HVM_PLAN_F_UNRESTRICTED_PLAN: u64 = 1 << 5;
#[cfg(windows)]
const QW_HVM_PLAN_F_VPID_PLAN: u64 = 1 << 6;
#[cfg(windows)]
const QW_HVM_PLAN_F_ROOT_NOT_ENTERED: u64 = 1 << 7;
#[cfg(windows)]
const QW_HVM_PLAN_F_SVM_READY: u64 = 1 << 8;
#[cfg(windows)]
const QW_HVM_PLAN_F_EPT_WB_PLAN: u64 = 1 << 9;

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmPlan {
    version: u64,
    stage: u64,
    vmx_ready: u64,
    vmx_feature_control: u64,
    vmxon_region_bytes: u64,
    vmxon_region_pa: u64,
    vmcs_region_bytes: u64,
    vmcs_region_pa: u64,
    vmcs_revision: u64,
    pin_based_ctls: u64,
    proc_based_ctls: u64,
    exit_ctls: u64,
    entry_ctls: u64,
    secondary_proc_ctls: u64,
    host_cr0: u64,
    host_cr4: u64,
    guest_cr0: u64,
    guest_cr4: u64,
    ept_pml4_pa: u64,
    eptp: u64,
    ept_identity_map_bytes: u64,
    ept_page_count: u64,
    svm_ready: u64,
    svm_vmcb_bytes: u64,
    flags: u64,
}

#[cfg(windows)]
const QW_HVM_ST_F_VMXON_OK: u64 = 1 << 0;
#[cfg(windows)]
const QW_HVM_ST_F_VMCLEAR_OK: u64 = 1 << 1;
#[cfg(windows)]
const QW_HVM_ST_F_VMPTRLD_OK: u64 = 1 << 2;
#[cfg(windows)]
const QW_HVM_ST_F_VMWRITE_OK: u64 = 1 << 3;
#[cfg(windows)]
const QW_HVM_ST_F_VMREAD_OK: u64 = 1 << 4;
#[cfg(windows)]
const QW_HVM_ST_F_READBACK_MATCH: u64 = 1 << 5;
#[cfg(windows)]
const QW_HVM_ST_F_VMXOFF_DONE: u64 = 1 << 6;
#[cfg(windows)]
const QW_HVM_ST_F_CR4_RESTORED: u64 = 1 << 7;
#[cfg(windows)]
const QW_HVM_ST_F_NOT_READY: u64 = 1 << 8;
#[cfg(windows)]
const QW_HVM_ST_F_VMXE_ALREADY_SET: u64 = 1 << 9;
#[cfg(windows)]
const QW_HVM_ST_F_VMCS_WRITE_OK: u64 = 1 << 10;
#[cfg(windows)]
const QW_HVM_ST_F_VMCS_VERIFY_OK: u64 = 1 << 11;
#[cfg(windows)]
const QW_HVM_ST_F_FIELD_MISMATCH: u64 = 1 << 12;
#[cfg(windows)]
const QW_HVM_ST_F_FULLSTATE_WRITE_OK: u64 = 1 << 13;
#[cfg(windows)]
const QW_HVM_ST_F_FULLSTATE_VERIFY_OK: u64 = 1 << 14;

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmSelftest {
    version: u64,
    stage: u64,
    attempted: u64,
    success: u64,
    last_step: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vmwrite_rc: u64,
    vmread_rc: u64,
    vm_instruction_error: u64,
    cr4_before: u64,
    cr4_after: u64,
    readback_value: u64,
    vmcs_region_pa: u64,
    flags: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    eptp: u64,
    vmentry_fields: u64,
    guest_rip: u64,
    host_rip: u64,
    guest_rsp: u64,
    host_rsp: u64,
    guest_cr3: u64,
    host_cr3: u64,
    guest_efer: u64,
    host_efer: u64,
    vmentry_prepared: u64,
}

#[cfg(windows)]
const QW_HVM_DP_F_LAUNCHED: u64 = 1 << 0;
#[cfg(windows)]
const QW_HVM_DP_F_EXIT_CPUID: u64 = 1 << 1;
#[cfg(windows)]
const QW_HVM_DP_F_VMXOFF_DONE: u64 = 1 << 2;
#[cfg(windows)]
const QW_HVM_DP_F_CR4_RESTORED: u64 = 1 << 3;
#[cfg(windows)]
const QW_HVM_DP_F_NOT_READY: u64 = 1 << 4;
#[cfg(windows)]
const QW_HVM_DP_F_VMXE_ALREADY_SET: u64 = 1 << 5;
#[cfg(windows)]
const QW_HVM_DP_F_THREAD_FAILED: u64 = 1 << 6;
#[cfg(windows)]
const QW_HVM_DP_F_CLEANUP_OK: u64 = 1 << 7;
#[cfg(windows)]
const QW_HVM_DP_F_EXIT_VMCALL: u64 = 1 << 8;
#[cfg(windows)]
const QW_HVM_DP_F_EXCEPTION_EXIT: u64 = 1 << 9;
#[cfg(windows)]
const QW_HVM_DP_F_FAIL_VMLAUNCH: u64 = 1 << 10;
#[cfg(windows)]
const QW_HVM_DP_F_FAIL_VMRESUME: u64 = 1 << 11;
#[cfg(windows)]
const QW_HVM_DP_F_TIMEOUT: u64 = 1 << 12;
#[cfg(windows)]
const QW_HVM_DP_F_ENTRY_FAILURE: u64 = 1 << 13;
#[cfg(windows)]
const QW_HVM_DP_F_EPT_VIOLATION: u64 = 1 << 14;
#[cfg(windows)]
const QW_HVM_DP_F_VMCS_FAULT: u64 = 1 << 15;
#[cfg(windows)]
const QW_HVM_DP_F_UNEXPECTED_EXIT: u64 = 1 << 16;

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmDispatch {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    success: u64,
    last_step: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    exit_count: u64,
    exits_handled: u64,
    first_exit_reason: u64,
    last_exit_reason: u64,
    reason_bitmap: u64,
    last_qualification: u64,
    last_intr_info: u64,
    last_guest_rip: u64,
    last_guest_rsp: u64,
    guest_cr0: u64,
    guest_cr4: u64,
    cr4_before: u64,
    cr4_after: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    flags: u64,
    reserved: [u64; 3],
}

#[cfg(windows)]
const QW_HVM_PS_F_LAUNCHED: u64 = 1 << 0;
#[cfg(windows)]
const QW_HVM_PS_F_EXIT_CPUID: u64 = 1 << 1;
#[cfg(windows)]
const QW_HVM_PS_F_VMXOFF_DONE: u64 = 1 << 2;
#[cfg(windows)]
const QW_HVM_PS_F_CR4_RESTORED: u64 = 1 << 3;
#[cfg(windows)]
const QW_HVM_PS_F_NOT_READY: u64 = 1 << 4;
#[cfg(windows)]
const QW_HVM_PS_F_VMXE_ALREADY_SET: u64 = 1 << 5;
#[cfg(windows)]
const QW_HVM_PS_F_THREAD_FAILED: u64 = 1 << 6;
#[cfg(windows)]
const QW_HVM_PS_F_CLEANUP_OK: u64 = 1 << 7;
#[cfg(windows)]
const QW_HVM_PS_F_EXIT_VMCALL: u64 = 1 << 8;
#[cfg(windows)]
const QW_HVM_PS_F_EXCEPTION_EXIT: u64 = 1 << 9;
#[cfg(windows)]
const QW_HVM_PS_F_FAIL_VMLAUNCH: u64 = 1 << 10;
#[cfg(windows)]
const QW_HVM_PS_F_FAIL_VMRESUME: u64 = 1 << 11;
#[cfg(windows)]
const QW_HVM_PS_F_TIMEOUT: u64 = 1 << 12;
#[cfg(windows)]
const QW_HVM_PS_F_ENTRY_FAILURE: u64 = 1 << 13;
#[cfg(windows)]
const QW_HVM_PS_F_EPT_VIOLATION: u64 = 1 << 14;
#[cfg(windows)]
const QW_HVM_PS_F_VMCS_FAULT: u64 = 1 << 15;
#[cfg(windows)]
const QW_HVM_PS_F_UNEXPECTED_EXIT: u64 = 1 << 16;
#[cfg(windows)]
const QW_HVM_PS_F_EXIT_HLT: u64 = 1 << 17;
#[cfg(windows)]
const QW_HVM_PS_F_HLT_UNAVAILABLE: u64 = 1 << 18;
#[cfg(windows)]
const QW_HVM_PS_F_PERSISTENT_LOOP: u64 = 1 << 19;
#[cfg(windows)]
const QW_HVM_PS_F_AUTO_STOPPED: u64 = 1 << 20;
#[cfg(windows)]
const QW_HVM_PS_F_USER_STOPPED: u64 = 1 << 21;

#[cfg(windows)]
const QW_HVM_PR_F_LAUNCHED: u64 = 1 << 0;
#[cfg(windows)]
const QW_HVM_PR_F_EXIT_CPUID: u64 = 1 << 1;
#[cfg(windows)]
const QW_HVM_PR_F_VMXOFF_DONE: u64 = 1 << 2;
#[cfg(windows)]
const QW_HVM_PR_F_CR4_RESTORED: u64 = 1 << 3;
#[cfg(windows)]
const QW_HVM_PR_F_NOT_READY: u64 = 1 << 4;
#[cfg(windows)]
const QW_HVM_PR_F_VMXE_ALREADY_SET: u64 = 1 << 5;
#[cfg(windows)]
const QW_HVM_PR_F_THREAD_FAILED: u64 = 1 << 6;
#[cfg(windows)]
const QW_HVM_PR_F_CLEANUP_OK: u64 = 1 << 7;
#[cfg(windows)]
const QW_HVM_PR_F_EXIT_VMCALL: u64 = 1 << 8;
#[cfg(windows)]
const QW_HVM_PR_F_EXCEPTION_EXIT: u64 = 1 << 9;
#[cfg(windows)]
const QW_HVM_PR_F_FAIL_VMLAUNCH: u64 = 1 << 10;
#[cfg(windows)]
const QW_HVM_PR_F_FAIL_VMRESUME: u64 = 1 << 11;
#[cfg(windows)]
const QW_HVM_PR_F_TIMEOUT: u64 = 1 << 12;
#[cfg(windows)]
const QW_HVM_PR_F_ENTRY_FAILURE: u64 = 1 << 13;
#[cfg(windows)]
const QW_HVM_PR_F_EPT_VIOLATION: u64 = 1 << 14;
#[cfg(windows)]
const QW_HVM_PR_F_VMCS_FAULT: u64 = 1 << 15;
#[cfg(windows)]
const QW_HVM_PR_F_UNEXPECTED_EXIT: u64 = 1 << 16;
#[cfg(windows)]
const QW_HVM_PR_F_EXIT_HLT: u64 = 1 << 17;
#[cfg(windows)]
const QW_HVM_PR_F_HLT_UNAVAILABLE: u64 = 1 << 18;
#[cfg(windows)]
const QW_HVM_PR_F_PERSISTENT_LOOP: u64 = 1 << 19;
#[cfg(windows)]
const QW_HVM_PR_F_AUTO_STOPPED: u64 = 1 << 20;
#[cfg(windows)]
const QW_HVM_PR_F_USER_STOPPED: u64 = 1 << 21;
#[cfg(windows)]
const QW_HVM_PR_F_CPUID_EMULATED: u64 = 1 << 22;
#[cfg(windows)]
const QW_HVM_PR_F_HYPERVISOR_HIDDEN: u64 = 1 << 23;
#[cfg(windows)]
const QW_HVM_PR_F_HYPERVISOR_LEAF_BLOCKED: u64 = 1 << 24;
#[cfg(windows)]
const QW_HVM_PR_F_GPR_PRESERVED: u64 = 1 << 25;
#[cfg(windows)]
const QW_HVM_PR_F_GPR_MISMATCH: u64 = 1 << 26;
#[cfg(windows)]
const QW_HVM_PR_F_POLICY_ACTIVE: u64 = 1 << 27;

#[cfg(windows)]
const QW_HVM_GD_F_LAUNCHED: u64 = 1 << 0;
#[cfg(windows)]
const QW_HVM_GD_F_EXIT_EPT: u64 = 1 << 1;
#[cfg(windows)]
const QW_HVM_GD_F_CR4_RESTORED: u64 = 1 << 3;
#[cfg(windows)]
const QW_HVM_GD_F_NOT_READY: u64 = 1 << 4;
#[cfg(windows)]
const QW_HVM_GD_F_VMXE_ALREADY_SET: u64 = 1 << 5;
#[cfg(windows)]
const QW_HVM_GD_F_THREAD_FAILED: u64 = 1 << 6;
#[cfg(windows)]
const QW_HVM_GD_F_CLEANUP_OK: u64 = 1 << 7;
#[cfg(windows)]
const QW_HVM_GD_F_EXIT_VMCALL: u64 = 1 << 8;
#[cfg(windows)]
const QW_HVM_GD_F_EXCEPTION_EXIT: u64 = 1 << 9;
#[cfg(windows)]
const QW_HVM_GD_F_FAIL_VMLAUNCH: u64 = 1 << 10;
#[cfg(windows)]
const QW_HVM_GD_F_FAIL_VMRESUME: u64 = 1 << 11;
#[cfg(windows)]
const QW_HVM_GD_F_TIMEOUT: u64 = 1 << 12;
#[cfg(windows)]
const QW_HVM_GD_F_ENTRY_FAILURE: u64 = 1 << 13;
#[cfg(windows)]
const QW_HVM_GD_F_UNEXPECTED_EXIT: u64 = 1 << 14;
#[cfg(windows)]
const QW_HVM_GD_F_VMCS_FAULT: u64 = 1 << 15;
#[cfg(windows)]
const QW_HVM_GD_F_EPT_SPLIT_OK: u64 = 1 << 16;
#[cfg(windows)]
const QW_HVM_GD_F_INVEPT_DONE: u64 = 1 << 17;
#[cfg(windows)]
const QW_HVM_GD_F_INVEPT_UNAVAILABLE: u64 = 1 << 18;
#[cfg(windows)]
const QW_HVM_GD_F_WRITE_BLOCKED: u64 = 1 << 19;
#[cfg(windows)]
const QW_HVM_GD_F_GUARD_INTACT: u64 = 1 << 20;
#[cfg(windows)]
const QW_HVM_GD_F_GPR_PRESERVED: u64 = 1 << 21;
#[cfg(windows)]
const QW_HVM_GD_F_GPR_MISMATCH: u64 = 1 << 22;
#[cfg(windows)]
const QW_HVM_GD_F_GUARD_CORRUPT: u64 = 1 << 23;
#[cfg(windows)]
const QW_HVM_GD_F_POLICY_ACTIVE: u64 = 1 << 24;
#[cfg(windows)]
const QW_HVM_GD_F_PERSISTENT_LOOP: u64 = 1 << 25;
#[cfg(windows)]
const QW_HVM_GD_F_AUTO_STOPPED: u64 = 1 << 26;
#[cfg(windows)]
const QW_HVM_GD_F_USER_STOPPED: u64 = 1 << 27;
#[cfg(windows)]
const QW_HVM_GD_F_EPT_RESTORED: u64 = 1 << 28;
#[cfg(windows)]
const QW_HVM_GD_F_EPT_RESTORE_FAILED: u64 = 1 << 29;
#[cfg(windows)]
const QW_HVM_GD_F_EPT_SPLIT_FAILED: u64 = 1 << 30;
#[cfg(windows)]
const QW_HVM_MS_F_LAUNCHED: u64 = 1 << 0;
#[cfg(windows)]
const QW_HVM_MS_F_EXIT_MSR_READ: u64 = 1 << 1;
#[cfg(windows)]
const QW_HVM_MS_F_VMXOFF_DONE: u64 = 1 << 2;
#[cfg(windows)]
const QW_HVM_MS_F_CR4_RESTORED: u64 = 1 << 3;
#[cfg(windows)]
const QW_HVM_MS_F_NOT_READY: u64 = 1 << 4;
#[cfg(windows)]
const QW_HVM_MS_F_VMXE_ALREADY_SET: u64 = 1 << 5;
#[cfg(windows)]
const QW_HVM_MS_F_THREAD_FAILED: u64 = 1 << 6;
#[cfg(windows)]
const QW_HVM_MS_F_CLEANUP_OK: u64 = 1 << 7;
#[cfg(windows)]
const QW_HVM_MS_F_EXIT_MSR_WRITE: u64 = 1 << 8;
#[cfg(windows)]
const QW_HVM_MS_F_EXIT_VMCALL: u64 = 1 << 9;
#[cfg(windows)]
const QW_HVM_MS_F_EXCEPTION_EXIT: u64 = 1 << 10;
#[cfg(windows)]
const QW_HVM_MS_F_FAIL_VMLAUNCH: u64 = 1 << 11;
#[cfg(windows)]
const QW_HVM_MS_F_FAIL_VMRESUME: u64 = 1 << 12;
#[cfg(windows)]
const QW_HVM_MS_F_TIMEOUT: u64 = 1 << 13;
#[cfg(windows)]
const QW_HVM_MS_F_ENTRY_FAILURE: u64 = 1 << 14;
#[cfg(windows)]
const QW_HVM_MS_F_UNEXPECTED_EXIT: u64 = 1 << 15;
#[cfg(windows)]
const QW_HVM_MS_F_VMCS_FAULT: u64 = 1 << 16;
#[cfg(windows)]
const QW_HVM_MS_F_BITMAP_READY: u64 = 1 << 17;
#[cfg(windows)]
const QW_HVM_MS_F_BITMAP_UNAVAILABLE: u64 = 1 << 18;
#[cfg(windows)]
const QW_HVM_MS_F_READ_INTERCEPTED: u64 = 1 << 19;
#[cfg(windows)]
const QW_HVM_MS_F_WRITE_INTERCEPTED: u64 = 1 << 20;
#[cfg(windows)]
const QW_HVM_MS_F_READ_EMULATED: u64 = 1 << 21;
#[cfg(windows)]
const QW_HVM_MS_F_WRITE_BLOCKED: u64 = 1 << 22;
#[cfg(windows)]
const QW_HVM_MS_F_MSR_UNCHANGED: u64 = 1 << 23;
#[cfg(windows)]
const QW_HVM_MS_F_GPR_PRESERVED: u64 = 1 << 24;
#[cfg(windows)]
const QW_HVM_MS_F_GPR_MISMATCH: u64 = 1 << 25;
#[cfg(windows)]
const QW_HVM_MS_F_POLICY_ACTIVE: u64 = 1 << 26;
#[cfg(windows)]
const QW_HVM_MS_F_PERSISTENT_LOOP: u64 = 1 << 27;
#[cfg(windows)]
const QW_HVM_MS_F_AUTO_STOPPED: u64 = 1 << 28;
#[cfg(windows)]
const QW_HVM_MS_F_USER_STOPPED: u64 = 1 << 29;
#[cfg(windows)]
const QW_HVM_MS_F_MSR_MISMATCH: u64 = 1 << 30;
#[cfg(windows)]
const QW_HVM_IO_F_LAUNCHED: u64 = 1 << 0;
#[cfg(windows)]
const QW_HVM_IO_F_EXIT_IO_READ: u64 = 1 << 1;
#[cfg(windows)]
const QW_HVM_IO_F_VMXOFF_DONE: u64 = 1 << 2;
#[cfg(windows)]
const QW_HVM_IO_F_CR4_RESTORED: u64 = 1 << 3;
#[cfg(windows)]
const QW_HVM_IO_F_NOT_READY: u64 = 1 << 4;
#[cfg(windows)]
const QW_HVM_IO_F_VMXE_ALREADY_SET: u64 = 1 << 5;
#[cfg(windows)]
const QW_HVM_IO_F_THREAD_FAILED: u64 = 1 << 6;
#[cfg(windows)]
const QW_HVM_IO_F_CLEANUP_OK: u64 = 1 << 7;
#[cfg(windows)]
const QW_HVM_IO_F_EXIT_IO_WRITE: u64 = 1 << 8;
#[cfg(windows)]
const QW_HVM_IO_F_EXIT_VMCALL: u64 = 1 << 9;
#[cfg(windows)]
const QW_HVM_IO_F_EXCEPTION_EXIT: u64 = 1 << 10;
#[cfg(windows)]
const QW_HVM_IO_F_FAIL_VMLAUNCH: u64 = 1 << 11;
#[cfg(windows)]
const QW_HVM_IO_F_FAIL_VMRESUME: u64 = 1 << 12;
#[cfg(windows)]
const QW_HVM_IO_F_TIMEOUT: u64 = 1 << 13;
#[cfg(windows)]
const QW_HVM_IO_F_ENTRY_FAILURE: u64 = 1 << 14;
#[cfg(windows)]
const QW_HVM_IO_F_UNEXPECTED_EXIT: u64 = 1 << 15;
#[cfg(windows)]
const QW_HVM_IO_F_VMCS_FAULT: u64 = 1 << 16;
#[cfg(windows)]
const QW_HVM_IO_F_BITMAP_READY: u64 = 1 << 17;
#[cfg(windows)]
const QW_HVM_IO_F_BITMAP_UNAVAILABLE: u64 = 1 << 18;
#[cfg(windows)]
const QW_HVM_IO_F_READ_INTERCEPTED: u64 = 1 << 19;
#[cfg(windows)]
const QW_HVM_IO_F_WRITE_INTERCEPTED: u64 = 1 << 20;
#[cfg(windows)]
const QW_HVM_IO_F_READ_EMULATED: u64 = 1 << 21;
#[cfg(windows)]
const QW_HVM_IO_F_WRITE_BLOCKED: u64 = 1 << 22;
#[cfg(windows)]
const QW_HVM_IO_F_PORT_MATCH: u64 = 1 << 23;
#[cfg(windows)]
const QW_HVM_IO_F_GPR_PRESERVED: u64 = 1 << 24;
#[cfg(windows)]
const QW_HVM_IO_F_GPR_MISMATCH: u64 = 1 << 25;
#[cfg(windows)]
const QW_HVM_IO_F_POLICY_ACTIVE: u64 = 1 << 26;
#[cfg(windows)]
const QW_HVM_IO_F_PERSISTENT_LOOP: u64 = 1 << 27;
#[cfg(windows)]
const QW_HVM_IO_F_AUTO_STOPPED: u64 = 1 << 28;
#[cfg(windows)]
const QW_HVM_IO_F_USER_STOPPED: u64 = 1 << 29;
#[cfg(windows)]
const QW_HVM_IO_F_IO_MISMATCH: u64 = 1 << 30;
#[cfg(windows)]
const QW_HVM_IO_F_WRITE_SKIPPED: u64 = 1 << 31;

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmGuard {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    ept_violations: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    guard_page_gpa: u64,
    guard_base_2m: u64,
    guard_pd_index: u64,
    guard_pte_index: u64,
    ept_pde_before: u64,
    ept_pde_after: u64,
    ept_pte_before: u64,
    ept_pte_after: u64,
    ept_pte_read_back: u64,
    guard_initial: u64,
    guard_before_violation: u64,
    guard_final: u64,
    gpr_checks: u64,
    gpr_mismatches: u64,
    first_exit_reason: u64,
    last_exit_reason: u64,
    reason_bitmap: u64,
    last_guest_rip: u64,
    last_qualification: u64,
    last_guest_linear: u64,
    last_guest_phys: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
    reserved3: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmMsr {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    msr_read_exits: u64,
    msr_write_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    msr_bitmap_pa: u64,
    msr_index: u64,
    read_bitmap_byte: u64,
    read_bitmap_mask: u64,
    write_bitmap_byte: u64,
    write_bitmap_mask: u64,
    feature_control_before: u64,
    feature_control_after: u64,
    emulated_value: u64,
    observed_rax: u64,
    observed_rdx: u64,
    write_attempt_eax: u64,
    write_attempt_edx: u64,
    gpr_checks: u64,
    gpr_mismatches: u64,
    first_exit_reason: u64,
    last_exit_reason: u64,
    reason_bitmap: u64,
    last_guest_rip: u64,
    last_qualification: u64,
    last_guest_linear: u64,
    last_guest_phys: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmIo {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    io_read_exits: u64,
    io_write_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    io_bitmap_a_pa: u64,
    io_bitmap_b_pa: u64,
    io_port: u64,
    bitmap_byte: u64,
    bitmap_mask: u64,
    bitmap_byte_value: u64,
    read_qualification: u64,
    write_qualification: u64,
    read_rax_before: u64,
    read_rax_after: u64,
    emulated_read: u64,
    write_attempt_rax: u64,
    observed_rax: u64,
    observed_rbx: u64,
    observed_rdx: u64,
    write_blocked_count: u64,
    gpr_checks: u64,
    gpr_mismatches: u64,
    first_exit_reason: u64,
    last_exit_reason: u64,
    reason_bitmap: u64,
    last_guest_rip: u64,
    last_qualification: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmCr {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    cr0_exits: u64,
    cr4_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    cr0_mask: u64,
    cr0_shadow: u64,
    cr4_mask: u64,
    cr4_shadow: u64,
    guest_cr0_before: u64,
    guest_cr0_after: u64,
    guest_cr4_before: u64,
    guest_cr4_after: u64,
    cr0_attempt_value: u64,
    cr4_attempt_value: u64,
    cr0_readback: u64,
    cr4_readback: u64,
    cr0_qualification: u64,
    cr4_qualification: u64,
    cr0_blocked_count: u64,
    cr4_blocked_count: u64,
    gpr_checks: u64,
    gpr_mismatches: u64,
    first_exit_reason: u64,
    last_exit_reason: u64,
    reason_bitmap: u64,
    last_guest_rip: u64,
    last_qualification: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmEx {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    exception_exits: u64,
    ud2_first_exits: u64,
    ud2_second_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    gpr_checks: u64,
    gpr_mismatches: u64,
    exception_bitmap: u64,
    bitmap_readback: u64,
    default_bitmap: u64,
    ud2_first_qualification: u64,
    ud2_second_qualification: u64,
    ud2_first_intr_info: u64,
    ud2_second_intr_info: u64,
    ud2_first_vector: u64,
    ud2_second_vector: u64,
    last_qualification: u64,
    last_guest_rip: u64,
    ud2_first_rip: u64,
    ud2_second_rip: u64,
    vmcall_rip: u64,
    first_exit_reason: u64,
    last_exit_reason: u64,
    reason_bitmap: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmInj {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    vmcall_exits: u64,
    handler_deliveries: u64,
    exit_count: u64,
    exits_handled: u64,
    event_injections: u64,
    handler_counter: u64,
    handler_expected: u64,
    handler_last_rsp: u64,
    handler_return_rip: u64,
    handler_return_cs: u64,
    handler_vmcall_rip: u64,
    exception_bitmap: u64,
    event_vector: u64,
    event_type: u64,
    event_intr_info: u64,
    event_intr_info_readback: u64,
    idt_base: u64,
    idt_base_readback: u64,
    idt_limit: u64,
    idt_limit_readback: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    handler_entry_rip: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmRdtsc {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    rdtsc_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_rdtsc: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    rdtsc_rip: u64,
    expected_rdtsc_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    initial_rax: u64,
    initial_rdx: u64,
    emulated_rax: u64,
    emulated_rdx: u64,
    observed_rax: u64,
    observed_rdx: u64,
    gpr_checks: u64,
    gpr_mismatches: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}


#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmTimer {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    timer_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    control_base: u64,
    control_timer: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    timer_value_initial: u64,
    timer_value_readback: u64,
    timer_value_after_exit: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    loop_rip: u64,
    observed_guest_rip: u64,
    rip_mismatches: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmMtf {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    mtf_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    control_sets: u64,
    control_clears: u64,
    control_base: u64,
    control_mtf: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    step_in_round: u64,
    first_mtf_rip: u64,
    last_mtf_rip: u64,
    expected_mtf_rip: u64,
    rip_after_nop1: u64,
    rip_after_inc: u64,
    rip_after_nop2: u64,
    rip_after_nop3: u64,
    vmcall_rip: u64,
    counter_last: u64,
    counter_expected: u64,
    counter_checks: u64,
    counter_mismatches: u64,
    rip_mismatches: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmPause {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    pause_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_pause: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    first_pause_rip: u64,
    last_pause_rip: u64,
    expected_pause_rip: u64,
    pause1_rip: u64,
    pause2_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmWbinvd {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    wbinvd_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_wbinvd: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    first_wbinvd_rip: u64,
    last_wbinvd_rip: u64,
    expected_wbinvd_rip: u64,
    wbinvd1_rip: u64,
    wbinvd2_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmXsetbv {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    xsetbv_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_xsetbv: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    first_xsetbv_rip: u64,
    last_xsetbv_rip: u64,
    expected_xsetbv_rip: u64,
    xsetbv1_rip: u64,
    xsetbv2_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmRdseed {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    rdseed_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_rdseed: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    first_rdseed_rip: u64,
    last_rdseed_rip: u64,
    expected_rdseed_rip: u64,
    rdseed1_rip: u64,
    rdseed2_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmRdrand {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    rdrand_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_rdrand: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    first_rdrand_rip: u64,
    last_rdrand_rip: u64,
    expected_rdrand_rip: u64,
    rdrand1_rip: u64,
    rdrand2_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmRdtscp {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    rdtscp_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_rdtscp: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    first_rdtscp_rip: u64,
    last_rdtscp_rip: u64,
    expected_rdtscp_rip: u64,
    rdtscp1_rip: u64,
    rdtscp2_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmInvpcid {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    invpcid_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_invpcid: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    first_invpcid_rip: u64,
    last_invpcid_rip: u64,
    expected_invpcid_rip: u64,
    invpcid1_rip: u64,
    invpcid2_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmSgdt {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    sgdt_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_sgdt: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    first_sgdt_rip: u64,
    last_sgdt_rip: u64,
    expected_sgdt_rip: u64,
    sgdt1_rip: u64,
    sgdt2_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmRdpmc {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    rdpmc_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_rdpmc: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    first_rdpmc_rip: u64,
    last_rdpmc_rip: u64,
    expected_rdpmc_rip: u64,
    rdpmc1_rip: u64,
    rdpmc2_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmMonitor {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    monitor_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_monitor: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    first_monitor_rip: u64,
    last_monitor_rip: u64,
    expected_monitor_rip: u64,
    monitor1_rip: u64,
    monitor2_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmInvlpg {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    invlpg_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_invlpg: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    first_invlpg_rip: u64,
    last_invlpg_rip: u64,
    expected_invlpg_rip: u64,
    invlpg1_rip: u64,
    invlpg2_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmMwait {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    mwait_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_mwait: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    first_mwait_rip: u64,
    last_mwait_rip: u64,
    expected_mwait_rip: u64,
    mwait1_rip: u64,
    mwait2_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmHlt {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    hlt_exits: u64,
    vmcall_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    entries: u64,
    step_in_round: u64,
    control_base: u64,
    control_hlt: u64,
    control_readback: u64,
    post_exit_control: u64,
    post_exit_readback: u64,
    last_exit_reason: u64,
    first_exit_reason: u64,
    reason_bitmap: u64,
    first_hlt_rip: u64,
    last_hlt_rip: u64,
    expected_hlt_rip: u64,
    hlt1_rip: u64,
    hlt2_rip: u64,
    vmcall_rip: u64,
    guest_rip_set: u64,
    guest_rsp_set: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    cr4_before: u64,
    cr4_after: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved0: u64,
    reserved1: u64,
    reserved2: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmPersist {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    cpuid_exits: u64,
    vmcall_exits: u64,
    hlt_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    first_exit_reason: u64,
    last_exit_reason: u64,
    reason_bitmap: u64,
    last_qualification: u64,
    last_intr_info: u64,
    last_guest_rip: u64,
    last_guest_rsp: u64,
    guest_cr0: u64,
    guest_cr4: u64,
    cr4_before: u64,
    cr4_after: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmProtect {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    running: u64,
    success: u64,
    stop_requested: u64,
    stop_reason: u64,
    iterations: u64,
    target_iterations: u64,
    cpuid_exits: u64,
    vmcall_exits: u64,
    hlt_exits: u64,
    exit_count: u64,
    exits_handled: u64,
    leaf1_hits: u64,
    vendor_leaves: u64,
    interface_leaves: u64,
    blocked_leaves: u64,
    passthrough_leaves: u64,
    hypervisor_bit_seen: u64,
    gpr_checks: u64,
    gpr_mismatches: u64,
    first_exit_reason: u64,
    last_exit_reason: u64,
    reason_bitmap: u64,
    last_guest_rip: u64,
    last_guest_rsp: u64,
    last_qualification: u64,
    last_intr_info: u64,
    guest_cr0: u64,
    guest_cr4: u64,
    cr4_before: u64,
    cr4_after: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_resume_rc: u64,
    vm_instruction_error: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    start_tick: u64,
    end_tick: u64,
    last_step: u64,
    flags: u64,
    reserved: u64,
}

#[cfg(windows)]
const QW_HVM_LN_F_LAUNCHED: u64 = 1 << 0;
#[cfg(windows)]
const QW_HVM_LN_F_EXIT_VMCALL: u64 = 1 << 1;
#[cfg(windows)]
const QW_HVM_LN_F_VMXOFF_DONE: u64 = 1 << 2;
#[cfg(windows)]
const QW_HVM_LN_F_CR4_RESTORED: u64 = 1 << 3;
#[cfg(windows)]
const QW_HVM_LN_F_NOT_READY: u64 = 1 << 4;
#[cfg(windows)]
const QW_HVM_LN_F_VMXE_ALREADY_SET: u64 = 1 << 5;
#[cfg(windows)]
const QW_HVM_LN_F_THREAD_FAILED: u64 = 1 << 6;
#[cfg(windows)]
const QW_HVM_LN_F_CLEANUP_OK: u64 = 1 << 7;
#[cfg(windows)]
const QW_HVM_LN_F_EXCEPTION_EXIT: u64 = 1 << 8;
#[cfg(windows)]
const QW_HVM_LN_F_FAIL_VMLAUNCH: u64 = 1 << 9;
#[cfg(windows)]
const QW_HVM_LN_F_TIMEOUT: u64 = 1 << 10;
#[cfg(windows)]
const QW_HVM_LN_F_ENTRY_FAILURE: u64 = 1 << 11;
#[cfg(windows)]
const QW_HVM_LN_F_EPT_VIOLATION: u64 = 1 << 12;
#[cfg(windows)]
const QW_HVM_LN_F_VMCS_FAULT: u64 = 1 << 13;

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmLaunch {
    version: u64,
    stage: u64,
    attempted: u64,
    launched: u64,
    success: u64,
    last_step: u64,
    vmxon_rc: u64,
    vmclear_rc: u64,
    vmptrld_rc: u64,
    vm_launch_rc: u64,
    vm_instruction_error: u64,
    vm_exit_reason: u64,
    vm_exit_qualification: u64,
    vm_exit_intr_info: u64,
    guest_rip_at_exit: u64,
    guest_rsp_at_exit: u64,
    guest_cr0: u64,
    guest_cr4: u64,
    cr4_before: u64,
    cr4_after: u64,
    fields_written: u64,
    fields_verified: u64,
    failed_field: u64,
    exit_count: u64,
    flags: u64,
    reserved: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmDetails {
    version: u64,
    stage: u64,
    vmx_basic: u64,
    vmx_pin_based: u64,
    vmx_proc_based: u64,
    vmx_exit_ctls: u64,
    vmx_entry_ctls: u64,
    vmx_misc: u64,
    vmx_cr0_fixed0: u64,
    vmx_cr0_fixed1: u64,
    vmx_cr4_fixed0: u64,
    vmx_cr4_fixed1: u64,
    vmx_proc_based_ctls2: u64,
    vmx_ept_vpid_cap: u64,
    vmx_vm_func: u64,
    vmx_vmcs_revision: u64,
    vmx_vmcs_size: u64,
    svm_feature_edx: u64,
    svm_asid_count: u64,
    flags: u64,
    reserved: [u64; 4],
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct QwHvmCaps {
    version: u32,
    vendor: u32,
    hypervisor_present: u32,
    vmx_supported: u32,
    svm_supported: u32,
    vmx_locked: u32,
    vmx_on_allowed: u32,
    ept_supported: u32,
    npt_supported: u32,
    max_leaf: u32,
    max_ext_leaf: u32,
    max_phys_addr_bits: u32,
    vm_func_supported: u32,
    stage: u32,
    reserved1: u32,
    reserved2: u32,
}

pub fn kernel_driver_path() -> String {
    let sys = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    format!("{}\\System32\\drivers\\qwguard_hvm.sys", sys)
}

#[cfg(windows)]
fn vendor_name(vendor: u32) -> &'static str {
    match vendor {
        1 => "Intel",
        2 => "AMD",
        _ => "其他",
    }
}

#[cfg(windows)]
fn read_selftest_raw() -> Option<QwHvmSelftest> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut st = QwHvmSelftest::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_SELFTEST,
                std::ptr::null_mut(),
                0,
                &mut st as *mut QwHvmSelftest as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmSelftest>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(st);
        }
    }
    None
}

#[cfg(windows)]
fn read_launch_raw() -> Option<QwHvmLaunch> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut ln = QwHvmLaunch::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_LAUNCH,
                std::ptr::null_mut(),
                0,
                &mut ln as *mut QwHvmLaunch as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmLaunch>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(ln);
        }
    }
    None
}

#[cfg(windows)]
fn read_dispatch_raw() -> Option<QwHvmDispatch> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut dp = QwHvmDispatch::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_DISPATCH,
                std::ptr::null_mut(),
                0,
                &mut dp as *mut QwHvmDispatch as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmDispatch>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(dp);
        }
    }
    None
}

#[cfg(windows)]
fn read_persist_raw() -> Option<QwHvmPersist> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut ps = QwHvmPersist::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_PERSIST,
                std::ptr::null_mut(),
                0,
                &mut ps as *mut QwHvmPersist as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmPersist>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(ps);
        }
    }
    None
}

#[cfg(windows)]
fn read_protect_raw() -> Option<QwHvmProtect> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut pr = QwHvmProtect::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_PROTECT,
                std::ptr::null_mut(),
                0,
                &mut pr as *mut QwHvmProtect as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmProtect>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(pr);
        }
    }
    None
}

#[cfg(windows)]
fn read_guard_raw() -> Option<QwHvmGuard> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut gd = QwHvmGuard::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_GUARD,
                std::ptr::null_mut(),
                0,
                &mut gd as *mut QwHvmGuard as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmGuard>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(gd);
        }
    }
    None
}

#[cfg(windows)]
fn read_msr_raw() -> Option<QwHvmMsr> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut md = QwHvmMsr::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_MSR,
                std::ptr::null_mut(),
                0,
                &mut md as *mut QwHvmMsr as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmMsr>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(md);
        }
    }
    None
}

#[cfg(windows)]
fn read_io_raw() -> Option<QwHvmIo> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut io = QwHvmIo::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_IO,
                std::ptr::null_mut(),
                0,
                &mut io as *mut QwHvmIo as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmIo>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(io);
        }
    }
    None
}

#[cfg(windows)]
fn read_cr_raw() -> Option<QwHvmCr> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut cr = QwHvmCr::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_CR,
                std::ptr::null_mut(),
                0,
                &mut cr as *mut QwHvmCr as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmCr>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(cr);
        }
    }
    None
}

#[cfg(windows)]
fn read_ex_raw() -> Option<QwHvmEx> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut ex = QwHvmEx::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_EX,
                std::ptr::null_mut(),
                0,
                &mut ex as *mut QwHvmEx as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmEx>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(ex);
        }
    }
    None
}

#[cfg(windows)]
fn read_inj_raw() -> Option<QwHvmInj> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut inj = QwHvmInj::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_INJ,
                std::ptr::null_mut(),
                0,
                &mut inj as *mut QwHvmInj as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmInj>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(inj);
        }
    }
    None
}

#[cfg(windows)]
fn read_mtf_raw() -> Option<QwHvmMtf> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut mtf = QwHvmMtf::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_MTF,
                std::ptr::null_mut(),
                0,
                &mut mtf as *mut QwHvmMtf as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmMtf>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(mtf);
        }
    }
    None
}

#[cfg(windows)]
fn read_pause_raw() -> Option<QwHvmPause> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut pause = QwHvmPause::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_PAUSE,
                std::ptr::null_mut(),
                0,
                &mut pause as *mut QwHvmPause as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmPause>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(pause);
        }
    }
    None
}
#[cfg(windows)]
fn read_wbinvd_raw() -> Option<QwHvmWbinvd> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut wbinvd = QwHvmWbinvd::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_WBINVD,
                std::ptr::null_mut(),
                0,
                &mut wbinvd as *mut QwHvmWbinvd as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmWbinvd>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(wbinvd);
        }
    }
    None
}
#[cfg(windows)]
fn read_xsetbv_raw() -> Option<QwHvmXsetbv> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut xsetbv = QwHvmXsetbv::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_XSETBV,
                std::ptr::null_mut(),
                0,
                &mut xsetbv as *mut QwHvmXsetbv as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmXsetbv>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(xsetbv);
        }
    }
    None
}
#[cfg(windows)]
fn read_rdseed_raw() -> Option<QwHvmRdseed> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut rdseed = QwHvmRdseed::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_RDSEED,
                std::ptr::null_mut(),
                0,
                &mut rdseed as *mut QwHvmRdseed as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmRdseed>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(rdseed);
        }
    }
    None
}
#[cfg(windows)]
fn read_rdrand_raw() -> Option<QwHvmRdrand> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut rdrand = QwHvmRdrand::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_RDRAND,
                std::ptr::null_mut(),
                0,
                &mut rdrand as *mut QwHvmRdrand as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmRdrand>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(rdrand);
        }
    }
    None
}
#[cfg(windows)]
fn read_rdtscp_raw() -> Option<QwHvmRdtscp> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut rdtscp = QwHvmRdtscp::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_RDTSCP,
                std::ptr::null_mut(),
                0,
                &mut rdtscp as *mut QwHvmRdtscp as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmRdtscp>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(rdtscp);
        }
    }
    None
}
#[cfg(windows)]
fn read_invpcid_raw() -> Option<QwHvmInvpcid> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut invpcid = QwHvmInvpcid::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_INVPCID,
                std::ptr::null_mut(),
                0,
                &mut invpcid as *mut QwHvmInvpcid as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmInvpcid>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(invpcid);
        }
    }
    None
}
#[cfg(windows)]
fn read_sgdt_raw() -> Option<QwHvmSgdt> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut sgdt = QwHvmSgdt::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_SGDT,
                std::ptr::null_mut(),
                0,
                &mut sgdt as *mut QwHvmSgdt as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmSgdt>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(sgdt);
        }
    }
    None
}
#[cfg(windows)]
fn read_rdpmc_raw() -> Option<QwHvmRdpmc> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut rdpmc = QwHvmRdpmc::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_RDPMC,
                std::ptr::null_mut(),
                0,
                &mut rdpmc as *mut QwHvmRdpmc as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmRdpmc>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(rdpmc);
        }
    }
    None
}
#[cfg(windows)]
fn read_monitor_raw() -> Option<QwHvmMonitor> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut monitor = QwHvmMonitor::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_MONITOR,
                std::ptr::null_mut(),
                0,
                &mut monitor as *mut QwHvmMonitor as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmMonitor>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(monitor);
        }
    }
    None
}
#[cfg(windows)]
fn read_invlpg_raw() -> Option<QwHvmInvlpg> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut invlpg = QwHvmInvlpg::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_INVLPG,
                std::ptr::null_mut(),
                0,
                &mut invlpg as *mut QwHvmInvlpg as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmInvlpg>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(invlpg);
        }
    }
    None
}
#[cfg(windows)]
fn read_mwait_raw() -> Option<QwHvmMwait> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut mwait = QwHvmMwait::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_MWAIT,
                std::ptr::null_mut(),
                0,
                &mut mwait as *mut QwHvmMwait as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmMwait>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(mwait);
        }
    }
    None
}

#[cfg(windows)]
fn read_hlt_raw() -> Option<QwHvmHlt> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut hlt = QwHvmHlt::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_HLT,
                std::ptr::null_mut(),
                0,
                &mut hlt as *mut QwHvmHlt as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmHlt>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(hlt);
        }
    }
    None
}

#[cfg(windows)]
fn read_rdtsc_raw() -> Option<QwHvmRdtsc> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut rdtsc = QwHvmRdtsc::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_RDTSC,
                std::ptr::null_mut(),
                0,
                &mut rdtsc as *mut QwHvmRdtsc as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmRdtsc>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(rdtsc);
        }
    }
    None
}


#[cfg(windows)]
fn read_timer_raw() -> Option<QwHvmTimer> {
    if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
        let mut timer = QwHvmTimer::default();
        let r = unsafe {
            crate::kdrv::ioctl(
                h,
                QW_HVM_IOCTL_GET_TIMER,
                std::ptr::null_mut(),
                0,
                &mut timer as *mut QwHvmTimer as *mut core::ffi::c_void,
                std::mem::size_of::<QwHvmTimer>() as u32,
            )
        };
        crate::kdrv::close(h);
        if r.is_ok() {
            return Some(timer);
        }
    }
    None
}

pub fn kernel_status() -> Value {
    let file = kernel_driver_path();
    let installed = std::path::Path::new(&file).exists();
    let mut out = json!({
        "available": false,
        "file_installed": installed,
        "driver_file": file,
        "stage": 32,
        "mode": "hvm-sgdt-exit",
        "vendor": 0,
        "vendor_name": "",
        "hypervisor_present": false,
        "vmx_supported": false,
        "svm_supported": false,
        "vmx_locked": false,
        "vmx_on_allowed": false,
        "ept_supported": false,
        "npt_supported": false,
        "ready_for_vmx_setup": false,
        "vmcs_revision": 0,
        "vmcs_size": 0,
        "vmx_proc_based_ctls2": 0,
        "vmx_ept_vpid_cap": 0,
        "vmx_cr0_fixed0": 0,
        "vmx_cr0_fixed1": 0,
        "vmx_cr4_fixed0": 0,
        "vmx_cr4_fixed1": 0,
        "vmx_misc": 0,
        "svm_feature_edx": 0,
        "svm_asid_count": 0,
        "unrestricted_guest": false,
        "vpid_allowed": false,
        "ept_4level": false,
        "ept_2mb": false,
        "ept_1gb": false,
        "ept_invept": false,
        "ept_invvpid": false,
        "ept_wb": false,
        "note": if installed {
            "HVM 驱动文件已安装；阶段十四支持管理员显式触发的 CR0/CR4 写保护拦截自检，默认加载不执行 VMXON/VMLAUNCH"
        } else {
            "HVM 驱动未安装（阶段十四：CR0/CR4 guest/host mask 写保护拦截自检入口，仍非全系统核晶 HVM 替代）"
        },
    });
    let plan_defaults = json!({
        "plan_available": false,
        "vmx_ready": false,
        "vmxon_allocated": false,
        "vmcs_allocated": false,
        "ept_allocated": false,
        "ept_identity_4g": false,
        "unrestricted_guest_planned": false,
        "vpid_planned": false,
        "root_not_entered": true,
        "plan_flags": 0,
        "vmx_feature_control": 0,
        "vmxon_region_bytes": 0,
        "vmxon_region_pa": 0,
        "vmcs_region_bytes": 0,
        "vmcs_region_pa": 0,
        "pin_based_ctls": 0,
        "proc_based_ctls": 0,
        "exit_ctls": 0,
        "entry_ctls": 0,
        "secondary_proc_ctls": 0,
        "host_cr0": 0,
        "host_cr4": 0,
        "guest_cr0": 0,
        "guest_cr4": 0,
        "ept_pml4_pa": 0,
        "eptp": 0,
        "ept_identity_map_bytes": 0,
        "ept_page_count": 0,
        "svm_ready": false,
        "svm_ready_planned": false,
        "ept_wb_planned": false,
        "svm_vmcb_bytes": 0,
        "svm_npt": false,
        "svm_nrips": false,
        "svm_vgif": false,
        "svm_avic": false,
        "svm_flush_by_asid": false,
        "svm_decode_assists": false,
    });
    if let (Some(o), Some(d)) = (out.as_object_mut(), plan_defaults.as_object()) {
        for (k, v) in d {
            o.insert(k.clone(), v.clone());
        }
    }
    let selftest_defaults = json!({
        "selftest_available": false,
        "selftest_attempted": false,
        "selftest_success": false,
        "selftest_last_step": 0,
        "selftest_flags": 0,
        "selftest_vmxon_rc": 0,
        "selftest_vmclear_rc": 0,
        "selftest_vmptrld_rc": 0,
        "selftest_vmwrite_rc": 0,
        "selftest_vmread_rc": 0,
        "selftest_vm_instruction_error": 0,
        "selftest_cr4_before": 0,
        "selftest_cr4_after": 0,
        "selftest_readback_value": 0,
        "selftest_vmcs_region_pa": 0,
        "selftest_vmxoff_done": false,
        "selftest_cr4_restored": false,
        "selftest_readback_match": false,
        "selftest_not_ready": false,
        "selftest_vmxe_already_set": false,
        "selftest_vmcs_write_ok": false,
        "selftest_vmcs_verify_ok": false,
        "selftest_field_mismatch": false,
        "selftest_fields_written": 0,
        "selftest_fields_verified": 0,
        "selftest_failed_field": 0,
        "selftest_eptp": 0,
        "selftest_vmentry_fields": 0,
        "selftest_guest_rip": 0,
        "selftest_host_rip": 0,
        "selftest_guest_rsp": 0,
        "selftest_host_rsp": 0,
        "selftest_guest_cr3": 0,
        "selftest_host_cr3": 0,
        "selftest_guest_efer": 0,
        "selftest_host_efer": 0,
        "selftest_vmentry_prepared": false,
        "selftest_fullstate_write_ok": false,
        "selftest_fullstate_verify_ok": false
    });
    if let (Some(o), Some(d)) = (out.as_object_mut(), selftest_defaults.as_object()) {
        for (k, v) in d {
            o.insert(k.clone(), v.clone());
        }
    }
    let launch_defaults = json!({
        "launch_available": false,
        "launch_attempted": false,
        "launch_launched": false,
        "launch_success": false,
        "launch_last_step": 0,
        "launch_flags": 0,
        "launch_vmxon_rc": 0,
        "launch_vmclear_rc": 0,
        "launch_vmptrld_rc": 0,
        "launch_vm_launch_rc": 0,
        "launch_vm_instruction_error": 0,
        "launch_vm_exit_reason": 0,
        "launch_vm_exit_qualification": 0,
        "launch_vm_exit_intr_info": 0,
        "launch_guest_rip_at_exit": 0,
        "launch_guest_rsp_at_exit": 0,
        "launch_guest_cr0": 0,
        "launch_guest_cr4": 0,
        "launch_cr4_before": 0,
        "launch_cr4_after": 0,
        "launch_fields_written": 0,
        "launch_fields_verified": 0,
        "launch_failed_field": 0,
        "launch_exit_count": 0,
        "launch_vmcall_exit": false,
        "launch_cleanup_ok": false
    });
    if let (Some(o), Some(d)) = (out.as_object_mut(), launch_defaults.as_object()) {
        for (k, v) in d {
            o.insert(k.clone(), v.clone());
        }
    }
    let dispatch_defaults = json!({
        "dispatch_available": false,
        "dispatch_attempted": false,
        "dispatch_launched": false,
        "dispatch_success": false,
        "dispatch_last_step": 0,
        "dispatch_flags": 0,
        "dispatch_vmxon_rc": 0,
        "dispatch_vmclear_rc": 0,
        "dispatch_vmptrld_rc": 0,
        "dispatch_vm_launch_rc": 0,
        "dispatch_vm_resume_rc": 0,
        "dispatch_vm_instruction_error": 0,
        "dispatch_exit_count": 0,
        "dispatch_exits_handled": 0,
        "dispatch_first_exit_reason": 0,
        "dispatch_last_exit_reason": 0,
        "dispatch_reason_bitmap": 0,
        "dispatch_last_qualification": 0,
        "dispatch_last_intr_info": 0,
        "dispatch_last_guest_rip": 0,
        "dispatch_last_guest_rsp": 0,
        "dispatch_guest_cr0": 0,
        "dispatch_guest_cr4": 0,
        "dispatch_cr4_before": 0,
        "dispatch_cr4_after": 0,
        "dispatch_fields_written": 0,
        "dispatch_fields_verified": 0,
        "dispatch_failed_field": 0,
        "dispatch_cpuid_exit": false,
        "dispatch_vmcall_exit": false,
        "dispatch_cleanup_ok": false
    });
    if let (Some(o), Some(d)) = (out.as_object_mut(), dispatch_defaults.as_object()) {
        for (k, v) in d {
            o.insert(k.clone(), v.clone());
        }
    }
    let persist_defaults_a = json!({
        "persist_available": false,
        "persist_attempted": false,
        "persist_launched": false,
        "persist_running": false,
        "persist_success": false,
        "persist_stop_requested": false,
        "persist_stop_reason": 0,
        "persist_iterations": 0,
        "persist_target_iterations": 0,
        "persist_cpuid_exits": 0,
        "persist_vmcall_exits": 0,
        "persist_hlt_exits": 0,
        "persist_exit_count": 0,
        "persist_exits_handled": 0,
        "persist_first_exit_reason": 0,
        "persist_last_exit_reason": 0,
        "persist_reason_bitmap": 0,
        "persist_last_qualification": 0,
        "persist_last_intr_info": 0,
        "persist_last_guest_rip": 0,
        "persist_last_guest_rsp": 0,
        "persist_guest_cr0": 0,
        "persist_guest_cr4": 0
    });
    let persist_defaults_b = json!({
        "persist_cr4_before": 0,
        "persist_cr4_after": 0,
        "persist_vmxon_rc": 0,
        "persist_vmclear_rc": 0,
        "persist_vmptrld_rc": 0,
        "persist_vm_launch_rc": 0,
        "persist_vm_resume_rc": 0,
        "persist_vm_instruction_error": 0,
        "persist_fields_written": 0,
        "persist_fields_verified": 0,
        "persist_failed_field": 0,
        "persist_start_tick": 0,
        "persist_end_tick": 0,
        "persist_last_step": 0,
        "persist_flags": 0,
        "persist_cpuid_exit": false,
        "persist_vmcall_exit": false,
        "persist_hlt_exit": false,
        "persist_cleanup_ok": false,
        "persist_persistent_loop": false,
        "persist_auto_stopped": false,
        "persist_user_stopped": false,
        "persist_hlt_unavailable": false
    });
    let protect_defaults_a = json!({
        "protect_available": false,
        "protect_attempted": false,
        "protect_launched": false,
        "protect_running": false,
        "protect_success": false,
        "protect_stop_requested": false,
        "protect_stop_reason": 0,
        "protect_iterations": 0,
        "protect_target_iterations": 0,
        "protect_cpuid_exits": 0,
        "protect_vmcall_exits": 0,
        "protect_hlt_exits": 0,
        "protect_exit_count": 0,
        "protect_exits_handled": 0,
        "protect_leaf1_hits": 0,
        "protect_vendor_leaves": 0,
        "protect_interface_leaves": 0,
        "protect_blocked_leaves": 0,
        "protect_passthrough_leaves": 0,
        "protect_hypervisor_bit_seen": 0,
        "protect_gpr_checks": 0,
        "protect_gpr_mismatches": 0,
        "protect_first_exit_reason": 0,
        "protect_last_exit_reason": 0,
        "protect_reason_bitmap": 0
    });
    let protect_defaults_b = json!({
        "protect_last_guest_rip": 0,
        "protect_last_guest_rsp": 0,
        "protect_last_qualification": 0,
        "protect_last_intr_info": 0,
        "protect_guest_cr0": 0,
        "protect_guest_cr4": 0,
        "protect_cr4_before": 0,
        "protect_cr4_after": 0,
        "protect_vmxon_rc": 0,
        "protect_vmclear_rc": 0,
        "protect_vmptrld_rc": 0,
        "protect_vm_launch_rc": 0,
        "protect_vm_resume_rc": 0,
        "protect_vm_instruction_error": 0,
        "protect_fields_written": 0,
        "protect_fields_verified": 0,
        "protect_failed_field": 0,
        "protect_start_tick": 0,
        "protect_end_tick": 0,
        "protect_last_step": 0,
        "protect_flags": 0,
        "protect_cpuid_emulated": false,
        "protect_hypervisor_hidden": false,
        "protect_hypervisor_leaf_blocked": false,
        "protect_gpr_preserved": false,
        "protect_gpr_mismatch": false,
        "protect_policy_active": false,
        "protect_cleanup_ok": false,
        "protect_persistent_loop": false,
        "protect_hlt_unavailable": false
    });
    let guard_defaults_a = json!({"guard_available": false, "guard_attempted": false, "guard_launched": false, "guard_running": false, "guard_success": false, "guard_stop_requested": false, "guard_stop_reason": 0, "guard_iterations": 0, "guard_target_iterations": 0, "guard_ept_violations": 0, "guard_vmcall_exits": 0, "guard_exit_count": 0, "guard_exits_handled": 0, "guard_write_blocked": false, "guard_guard_intact": false, "guard_gpr_preserved": false, "guard_gpr_mismatch": false, "guard_guard_corrupt": false, "guard_policy_active": false, "guard_cleanup_ok": false, "guard_persistent_loop": false, "guard_auto_stopped": false, "guard_user_stopped": false, "guard_ept_restored": false, "guard_ept_split_ok": false, "guard_invept_done": false, "guard_invept_unavailable": false, "guard_ept_split_failed": false, "guard_ept_restore_failed": false, "guard_guard_page_gpa": 0, "guard_guard_base_2m": 0, "guard_guard_pd_index": 0});
    let guard_defaults_b = json!({"guard_guard_pte_index": 0, "guard_ept_pde_before": 0, "guard_ept_pde_after": 0, "guard_ept_pte_before": 0, "guard_ept_pte_after": 0, "guard_ept_pte_read_back": 0, "guard_guard_initial": 0, "guard_guard_before_violation": 0, "guard_guard_final": 0, "guard_gpr_checks": 0, "guard_gpr_mismatches": 0, "guard_first_exit_reason": 0, "guard_last_exit_reason": 0, "guard_reason_bitmap": 0, "guard_last_guest_rip": 0, "guard_last_qualification": 0, "guard_last_guest_linear": 0, "guard_last_guest_phys": 0, "guard_vmxon_rc": 0, "guard_vmclear_rc": 0, "guard_vmptrld_rc": 0, "guard_vm_launch_rc": 0, "guard_vm_resume_rc": 0, "guard_vm_instruction_error": 0, "guard_fields_written": 0, "guard_fields_verified": 0, "guard_failed_field": 0, "guard_cr4_before": 0, "guard_cr4_after": 0, "guard_start_tick": 0, "guard_end_tick": 0, "guard_last_step": 0, "guard_flags": 0});
    let msr_defaults_a = json!({"msr_available": false, "msr_attempted": false, "msr_launched": false, "msr_running": false, "msr_success": false, "msr_stop_requested": false, "msr_stop_reason": 0, "msr_iterations": 0, "msr_target_iterations": 0, "msr_read_exits": 0, "msr_write_exits": 0, "msr_vmcall_exits": 0, "msr_exit_count": 0, "msr_exits_handled": 0, "msr_read_intercepted": false, "msr_write_intercepted": false, "msr_read_emulated": false, "msr_write_blocked": false, "msr_msr_unchanged": false, "msr_gpr_preserved": false, "msr_gpr_mismatch": false, "msr_policy_active": false, "msr_cleanup_ok": false, "msr_persistent_loop": false, "msr_auto_stopped": false, "msr_user_stopped": false, "msr_bitmap_ready": false, "msr_bitmap_unavailable": false, "msr_msr_mismatch": false, "msr_bitmap_pa": 0, "msr_index": 0, "msr_read_bitmap_byte": 0});
    let msr_defaults_b = json!({"msr_read_bitmap_mask": 0, "msr_write_bitmap_byte": 0, "msr_write_bitmap_mask": 0, "msr_feature_control_before": 0, "msr_feature_control_after": 0, "msr_emulated_value": 0, "msr_observed_rax": 0, "msr_observed_rdx": 0, "msr_write_attempt_eax": 0, "msr_write_attempt_edx": 0, "msr_gpr_checks": 0, "msr_gpr_mismatches": 0, "msr_first_exit_reason": 0, "msr_last_exit_reason": 0, "msr_reason_bitmap": 0, "msr_last_guest_rip": 0, "msr_last_qualification": 0, "msr_last_guest_linear": 0, "msr_last_guest_phys": 0, "msr_vmxon_rc": 0, "msr_vmclear_rc": 0, "msr_vmptrld_rc": 0, "msr_vm_launch_rc": 0, "msr_vm_resume_rc": 0, "msr_vm_instruction_error": 0, "msr_fields_written": 0, "msr_fields_verified": 0, "msr_failed_field": 0, "msr_cr4_before": 0, "msr_cr4_after": 0, "msr_start_tick": 0, "msr_end_tick": 0, "msr_last_step": 0, "msr_flags": 0});
    let io_defaults_a = json!({"io_available": false, "io_attempted": false, "io_launched": false, "io_running": false, "io_success": false, "io_stop_requested": false, "io_stop_reason": 0, "io_iterations": 0, "io_target_iterations": 0, "io_read_exits": 0, "io_write_exits": 0, "io_vmcall_exits": 0, "io_exit_count": 0, "io_exits_handled": 0, "io_read_intercepted": false, "io_write_intercepted": false, "io_read_emulated": false, "io_write_blocked": false, "io_write_skipped": false, "io_port_match": false, "io_gpr_preserved": false, "io_gpr_mismatch": false, "io_policy_active": false, "io_cleanup_ok": false, "io_persistent_loop": false, "io_auto_stopped": false, "io_user_stopped": false, "io_bitmap_ready": false, "io_bitmap_unavailable": false, "io_io_mismatch": false, "io_bitmap_a_pa": 0, "io_bitmap_b_pa": 0, "io_port": 0, "io_bitmap_byte": 0, "io_bitmap_mask": 0});
    let cr_defaults_a = json!({"cr_available": false, "cr_attempted": false, "cr_launched": false, "cr_running": false, "cr_success": false, "cr_stop_requested": false, "cr_stop_reason": 0, "cr_iterations": 0, "cr_target_iterations": 0, "cr_cr0_exits": 0, "cr_cr4_exits": 0, "cr_vmcall_exits": 0, "cr_exit_count": 0, "cr_exits_handled": 0, "cr_cr0_mask": 0, "cr_cr0_shadow": 0, "cr_cr4_mask": 0, "cr_cr4_shadow": 0, "cr_guest_cr0_before": 0, "cr_guest_cr0_after": 0, "cr_guest_cr4_before": 0, "cr_guest_cr4_after": 0, "cr_cr0_attempt_value": 0, "cr_cr4_attempt_value": 0, "cr_cr0_readback": 0, "cr_cr4_readback": 0});
    let cr_defaults_b = json!({"cr_cr0_qualification": 0, "cr_cr4_qualification": 0, "cr_cr0_blocked_count": 0, "cr_cr4_blocked_count": 0, "cr_gpr_checks": 0, "cr_gpr_mismatches": 0, "cr_first_exit_reason": 0, "cr_last_exit_reason": 0, "cr_reason_bitmap": 0, "cr_last_guest_rip": 0, "cr_last_qualification": 0, "cr_vmxon_rc": 0, "cr_vmclear_rc": 0, "cr_vmptrld_rc": 0, "cr_vm_launch_rc": 0, "cr_vm_resume_rc": 0, "cr_vm_instruction_error": 0, "cr_fields_written": 0, "cr_fields_verified": 0, "cr_failed_field": 0, "cr_cr4_before": 0, "cr_cr4_after": 0, "cr_start_tick": 0, "cr_end_tick": 0, "cr_last_step": 0, "cr_flags": 0});
    let cr_flags_defaults = json!({"cr_exit_cr0_write": false, "cr_exit_cr4_write": false, "cr_exit_vmcall": false, "cr_mask_ready": false, "cr_mask_unavailable": false, "cr_cr0_intercepted": false, "cr_cr4_intercepted": false, "cr_cr0_blocked": false, "cr_cr4_blocked": false, "cr_cr_unchanged": false, "cr_gpr_preserved": false, "cr_gpr_mismatch": false, "cr_policy_active": false, "cr_persistent_loop": false, "cr_auto_stopped": false, "cr_user_stopped": false, "cr_cleanup_ok": false, "cr_cr_mismatch": false, "cr_qual_match": false});
    let ex_defaults_a = json!({"ex_available": false, "ex_attempted": false, "ex_launched": false, "ex_running": false, "ex_success": false, "ex_stop_requested": false, "ex_stop_reason": 0, "ex_iterations": 0, "ex_target_iterations": 0, "ex_exception_exits": 0, "ex_ud2_first_exits": 0, "ex_ud2_second_exits": 0, "ex_vmcall_exits": 0, "ex_exit_count": 0, "ex_exits_handled": 0, "ex_gpr_checks": 0, "ex_gpr_mismatches": 0, "ex_exception_bitmap": 0, "ex_bitmap_readback": 0, "ex_default_bitmap": 0});
    let ex_defaults_b = json!({"ex_ud2_first_qualification": 0, "ex_ud2_second_qualification": 0, "ex_ud2_first_intr_info": 0, "ex_ud2_second_intr_info": 0, "ex_ud2_first_vector": 0, "ex_ud2_second_vector": 0, "ex_last_qualification": 0, "ex_last_guest_rip": 0, "ex_ud2_first_rip": 0, "ex_ud2_second_rip": 0, "ex_vmcall_rip": 0, "ex_first_exit_reason": 0, "ex_last_exit_reason": 0, "ex_reason_bitmap": 0, "ex_vmxon_rc": 0, "ex_vmclear_rc": 0, "ex_vmptrld_rc": 0, "ex_vm_launch_rc": 0, "ex_vm_resume_rc": 0, "ex_vm_instruction_error": 0, "ex_fields_written": 0, "ex_fields_verified": 0, "ex_failed_field": 0, "ex_cr4_before": 0, "ex_cr4_after": 0, "ex_start_tick": 0, "ex_end_tick": 0, "ex_last_step": 0, "ex_flags": 0});
    let ex_flags_defaults = json!({"ex_exit_ud2_first": false, "ex_exit_ud2_second": false, "ex_exit_vmcall": false, "ex_bitmap_ready": false, "ex_bitmap_mismatch": false, "ex_ud2_first_intercepted": false, "ex_ud2_second_intercepted": false, "ex_vector_match": false, "ex_intr_info_match": false, "ex_gpr_preserved": false, "ex_gpr_mismatch": false, "ex_policy_active": false, "ex_persistent_loop": false, "ex_auto_stopped": false, "ex_user_stopped": false, "ex_cleanup_ok": false, "ex_exception_mismatch": false, "ex_rip_match": false, "ex_bitmap_active": false});
    let inj_defaults_a = json!({"inj_available": false, "inj_version": 0, "inj_stage": 0, "inj_attempted": false, "inj_launched": false, "inj_running": false, "inj_success": false, "inj_stop_requested": false, "inj_stop_reason": 0, "inj_iterations": 0, "inj_target_iterations": 0, "inj_vmcall_exits": 0, "inj_handler_deliveries": 0, "inj_exit_count": 0, "inj_exits_handled": 0, "inj_event_injections": 0, "inj_handler_counter": 0, "inj_handler_expected": 0, "inj_handler_last_rsp": 0});
    let inj_defaults_b = json!({"inj_handler_return_rip": 0, "inj_handler_return_cs": 0, "inj_handler_vmcall_rip": 0, "inj_exception_bitmap": 0, "inj_event_vector": 0, "inj_event_type": 0, "inj_event_intr_info": 0, "inj_event_intr_info_readback": 0, "inj_idt_base": 0, "inj_idt_base_readback": 0, "inj_idt_limit": 0, "inj_idt_limit_readback": 0, "inj_guest_rip_set": 0, "inj_guest_rsp_set": 0, "inj_handler_entry_rip": 0, "inj_last_exit_reason": 0, "inj_first_exit_reason": 0, "inj_reason_bitmap": 0});
    let inj_defaults_c = json!({"inj_vmxon_rc": 0, "inj_vmclear_rc": 0, "inj_vmptrld_rc": 0, "inj_vm_launch_rc": 0, "inj_vm_resume_rc": 0, "inj_vm_instruction_error": 0, "inj_fields_written": 0, "inj_fields_verified": 0, "inj_failed_field": 0, "inj_cr4_before": 0, "inj_cr4_after": 0, "inj_start_tick": 0, "inj_end_tick": 0, "inj_last_step": 0, "inj_flags": 0});
    let inj_flags_defaults = json!({"inj_launched": false, "inj_exit_vmcall_handler": false, "inj_vmxoff_done": false, "inj_cr4_restored": false, "inj_not_ready": false, "inj_vmxe_already_set": false, "inj_thread_failed": false, "inj_cleanup_ok": false, "inj_event_configured": false, "inj_event_injected": false, "inj_idt_configured": false, "inj_handler_match": false, "inj_handler_counter_match": false, "inj_handler_return_rip_match": false, "inj_handler_return_cs_match": false, "inj_counter_mismatch": false, "inj_frame_mismatch": false, "inj_fail_vmlaunch": false, "inj_fail_vmresume": false, "inj_timeout": false, "inj_entry_failure": false, "inj_unexpected_exit": false, "inj_vmcs_fault": false, "inj_idt_mismatch": false, "inj_event_info_mismatch": false, "inj_rsp_mismatch": false, "inj_policy_active": false, "inj_persistent_loop": false, "inj_auto_stopped": false, "inj_user_stopped": false, "inj_return_frame_ready": false, "inj_event_vector_match": false});
    let mtf_defaults_a = json!({"mtf_available": false, "mtf_version": 0, "mtf_stage": 0, "mtf_attempted": false, "mtf_launched": false, "mtf_running": false, "mtf_success": false, "mtf_stop_requested": false, "mtf_stop_reason": 0, "mtf_iterations": 0, "mtf_target_iterations": 0, "mtf_exits": 0, "mtf_vmcall_exits": 0, "mtf_exit_count": 0, "mtf_exits_handled": 0, "mtf_entries": 0, "mtf_control_sets": 0, "mtf_control_clears": 0, "mtf_control_base": 0, "mtf_control_mtf": 0, "mtf_control_readback": 0, "mtf_post_exit_control": 0, "mtf_post_exit_readback": 0, "mtf_last_exit_reason": 0, "mtf_first_exit_reason": 0, "mtf_reason_bitmap": 0, "mtf_step_in_round": 0, "mtf_first_mtf_rip": 0, "mtf_last_mtf_rip": 0, "mtf_expected_mtf_rip": 0, "mtf_rip_after_nop1": 0, "mtf_rip_after_inc": 0, "mtf_rip_after_nop2": 0, "mtf_rip_after_nop3": 0, "mtf_vmcall_rip": 0});
    let mtf_defaults_b = json!({"mtf_counter_last": 0, "mtf_counter_expected": 0, "mtf_counter_checks": 0, "mtf_counter_mismatches": 0, "mtf_rip_mismatches": 0, "mtf_guest_rip_set": 0, "mtf_guest_rsp_set": 0, "mtf_vmxon_rc": 0, "mtf_vmclear_rc": 0, "mtf_vmptrld_rc": 0, "mtf_vm_launch_rc": 0, "mtf_vm_resume_rc": 0, "mtf_vm_instruction_error": 0, "mtf_fields_written": 0, "mtf_fields_verified": 0, "mtf_failed_field": 0, "mtf_cr4_before": 0, "mtf_cr4_after": 0, "mtf_start_tick": 0, "mtf_end_tick": 0, "mtf_last_step": 0, "mtf_flags": 0});
    let mtf_flags_defaults = json!({"mtf_launched": false, "mtf_exit_mtf": false, "mtf_vmxoff_done": false, "mtf_cr4_restored": false, "mtf_not_ready": false, "mtf_vmxe_already_set": false, "mtf_thread_failed": false, "mtf_cleanup_ok": false, "mtf_control_configured": false, "mtf_exit_vmcall": false, "mtf_control_cleared": false, "mtf_control_reenabled": false, "mtf_unsupported": false, "mtf_fail_vmlaunch": false, "mtf_fail_vmresume": false, "mtf_timeout": false, "mtf_entry_failure": false, "mtf_unexpected_exit": false, "mtf_vmcs_fault": false, "mtf_control_mismatch": false, "mtf_rip_mismatch": false, "mtf_counter_mismatch": false, "mtf_policy_active": false, "mtf_persistent_loop": false, "mtf_auto_stopped": false, "mtf_user_stopped": false, "mtf_vmcall_rip_match": false, "mtf_round_complete": false, "mtf_mtf_count_match": false, "mtf_step_match": false, "mtf_final_counter_match": false, "mtf_control_path_ok": false});
    let mwait_defaults_a = json!({"mwait_version": 0, "mwait_stage": 0, "mwait_stop_reason": 0, "mwait_iterations": 0, "mwait_target_iterations": 0, "mwait_mwait_exits": 0, "mwait_vmcall_exits": 0, "mwait_exit_count": 0, "mwait_exits_handled": 0, "mwait_entries": 0, "mwait_step_in_round": 0, "mwait_control_base": 0, "mwait_control_mwait": 0, "mwait_control_readback": 0, "mwait_post_exit_control": 0, "mwait_post_exit_readback": 0, "mwait_last_exit_reason": 0, "mwait_first_exit_reason": 0, "mwait_reason_bitmap": 0, "mwait_first_mwait_rip": 0, "mwait_last_mwait_rip": 0, "mwait_expected_mwait_rip": 0});
    let mwait_defaults_b = json!({"mwait_mwait1_rip": 0, "mwait_mwait2_rip": 0, "mwait_vmcall_rip": 0, "mwait_guest_rip_set": 0, "mwait_guest_rsp_set": 0, "mwait_vmxon_rc": 0, "mwait_vmclear_rc": 0, "mwait_vmptrld_rc": 0, "mwait_vm_launch_rc": 0, "mwait_vm_resume_rc": 0, "mwait_vm_instruction_error": 0, "mwait_fields_written": 0, "mwait_fields_verified": 0, "mwait_failed_field": 0, "mwait_cr4_before": 0, "mwait_cr4_after": 0, "mwait_start_tick": 0, "mwait_end_tick": 0, "mwait_last_step": 0, "mwait_flags": 0, "mwait_reserved0": 0, "mwait_reserved1": 0, "mwait_reserved2": 0});
    let mwait_flags_a = json!({"mwait_attempted": false, "mwait_launched": false, "mwait_running": false, "mwait_success": false, "mwait_stop_requested": false, "mwait_exit_mwait": false, "mwait_vmxoff_done": false, "mwait_cr4_restored": false, "mwait_not_ready": false, "mwait_vmxe_already_set": false, "mwait_thread_failed": false, "mwait_cleanup_ok": false, "mwait_control_configured": false, "mwait_exit_vmcall": false, "mwait_unsupported": false, "mwait_fail_vmlaunch": false, "mwait_fail_vmresume": false, "mwait_timeout": false});
    let mwait_flags_b = json!({"mwait_entry_failure": false, "mwait_unexpected_exit": false, "mwait_vmcs_fault": false, "mwait_control_mismatch": false, "mwait_rip_mismatch": false, "mwait_policy_active": false, "mwait_persistent_loop": false, "mwait_auto_stopped": false, "mwait_user_stopped": false, "mwait_vmcall_rip_match": false, "mwait_round_complete": false, "mwait_mwait_count_match": false, "mwait_step_match": false, "mwait_control_path_ok": false, "mwait_mwait1_rip_match": false, "mwait_mwait2_rip_match": false, "mwait_final_round_match": false});
    let hlt_defaults_a = json!({"hlt_version": 0, "hlt_stage": 0, "hlt_stop_reason": 0, "hlt_iterations": 0, "hlt_target_iterations": 0, "hlt_hlt_exits": 0, "hlt_vmcall_exits": 0, "hlt_exit_count": 0, "hlt_exits_handled": 0, "hlt_entries": 0, "hlt_step_in_round": 0, "hlt_control_base": 0, "hlt_control_hlt": 0, "hlt_control_readback": 0, "hlt_post_exit_control": 0, "hlt_post_exit_readback": 0, "hlt_last_exit_reason": 0, "hlt_first_exit_reason": 0, "hlt_reason_bitmap": 0, "hlt_first_hlt_rip": 0, "hlt_last_hlt_rip": 0, "hlt_expected_hlt_rip": 0});
    let hlt_defaults_b = json!({"hlt_hlt1_rip": 0, "hlt_hlt2_rip": 0, "hlt_vmcall_rip": 0, "hlt_guest_rip_set": 0, "hlt_guest_rsp_set": 0, "hlt_vmxon_rc": 0, "hlt_vmclear_rc": 0, "hlt_vmptrld_rc": 0, "hlt_vm_launch_rc": 0, "hlt_vm_resume_rc": 0, "hlt_vm_instruction_error": 0, "hlt_fields_written": 0, "hlt_fields_verified": 0, "hlt_failed_field": 0, "hlt_cr4_before": 0, "hlt_cr4_after": 0, "hlt_start_tick": 0, "hlt_end_tick": 0, "hlt_last_step": 0, "hlt_flags": 0, "hlt_reserved0": 0, "hlt_reserved1": 0, "hlt_reserved2": 0});
    let hlt_flags_a = json!({"hlt_attempted": false, "hlt_launched": false, "hlt_running": false, "hlt_success": false, "hlt_stop_requested": false, "hlt_exit_hlt": false, "hlt_vmxoff_done": false, "hlt_cr4_restored": false, "hlt_not_ready": false, "hlt_vmxe_already_set": false, "hlt_thread_failed": false, "hlt_cleanup_ok": false, "hlt_control_configured": false, "hlt_exit_vmcall": false, "hlt_unsupported": false, "hlt_fail_vmlaunch": false, "hlt_fail_vmresume": false, "hlt_timeout": false});
    let hlt_flags_b = json!({"hlt_entry_failure": false, "hlt_unexpected_exit": false, "hlt_vmcs_fault": false, "hlt_control_mismatch": false, "hlt_rip_mismatch": false, "hlt_policy_active": false, "hlt_persistent_loop": false, "hlt_auto_stopped": false, "hlt_user_stopped": false, "hlt_vmcall_rip_match": false, "hlt_round_complete": false, "hlt_hlt_count_match": false, "hlt_step_match": false, "hlt_control_path_ok": false, "hlt_hlt1_rip_match": false, "hlt_hlt2_rip_match": false, "hlt_final_round_match": false});
    let rdtsc_defaults_a = json!({"rdtsc_version": 0, "rdtsc_stage": 0, "rdtsc_stop_reason": 0, "rdtsc_iterations": 0, "rdtsc_target_iterations": 0, "rdtsc_rdtsc_exits": 0, "rdtsc_vmcall_exits": 0, "rdtsc_exit_count": 0, "rdtsc_exits_handled": 0, "rdtsc_entries": 0, "rdtsc_step_in_round": 0, "rdtsc_control_base": 0, "rdtsc_control_rdtsc": 0, "rdtsc_control_readback": 0, "rdtsc_post_exit_control": 0, "rdtsc_post_exit_readback": 0, "rdtsc_last_exit_reason": 0, "rdtsc_first_exit_reason": 0, "rdtsc_reason_bitmap": 0, "rdtsc_rdtsc_rip": 0, "rdtsc_expected_rdtsc_rip": 0});
    let rdtsc_defaults_b = json!({"rdtsc_vmcall_rip": 0, "rdtsc_guest_rip_set": 0, "rdtsc_guest_rsp_set": 0, "rdtsc_initial_rax": 0, "rdtsc_initial_rdx": 0, "rdtsc_emulated_rax": 0, "rdtsc_emulated_rdx": 0, "rdtsc_observed_rax": 0, "rdtsc_observed_rdx": 0, "rdtsc_gpr_checks": 0, "rdtsc_gpr_mismatches": 0, "rdtsc_vmxon_rc": 0, "rdtsc_vmclear_rc": 0, "rdtsc_vmptrld_rc": 0, "rdtsc_vm_launch_rc": 0, "rdtsc_vm_resume_rc": 0, "rdtsc_vm_instruction_error": 0, "rdtsc_fields_written": 0, "rdtsc_fields_verified": 0, "rdtsc_failed_field": 0, "rdtsc_cr4_before": 0, "rdtsc_cr4_after": 0, "rdtsc_start_tick": 0, "rdtsc_end_tick": 0, "rdtsc_last_step": 0, "rdtsc_flags": 0, "rdtsc_reserved0": 0, "rdtsc_reserved1": 0, "rdtsc_reserved2": 0});
    let rdtsc_flags_defaults = json!({"rdtsc_attempted": false, "rdtsc_launched": false, "rdtsc_running": false, "rdtsc_success": false, "rdtsc_stop_requested": false, "rdtsc_exit_rdtsc": false, "rdtsc_vmxoff_done": false, "rdtsc_cr4_restored": false, "rdtsc_not_ready": false, "rdtsc_vmxe_already_set": false, "rdtsc_thread_failed": false, "rdtsc_cleanup_ok": false, "rdtsc_control_configured": false, "rdtsc_exit_vmcall": false, "rdtsc_unsupported": false, "rdtsc_fail_vmlaunch": false, "rdtsc_fail_vmresume": false, "rdtsc_timeout": false});
    let rdtsc_flags_b = json!({"rdtsc_entry_failure": false, "rdtsc_unexpected_exit": false, "rdtsc_vmcs_fault": false, "rdtsc_control_mismatch": false, "rdtsc_rip_mismatch": false, "rdtsc_policy_active": false, "rdtsc_persistent_loop": false, "rdtsc_auto_stopped": false, "rdtsc_user_stopped": false, "rdtsc_vmcall_rip_match": false, "rdtsc_round_complete": false, "rdtsc_rdtsc_count_match": false, "rdtsc_step_match": false, "rdtsc_control_path_ok": false, "rdtsc_rdtsc_rip_match": false, "rdtsc_emulated_rax_match": false, "rdtsc_emulated_rdx_match": false, "rdtsc_gpr_preserved": false, "rdtsc_gpr_mismatch": false, "rdtsc_final_round_match": false});
    let timer_defaults_a = json!({"timer_version": 0, "timer_stage": 0, "timer_stop_reason": 0, "timer_iterations": 0, "timer_target_iterations": 0, "timer_timer_exits": 0, "timer_exit_count": 0, "timer_exits_handled": 0, "timer_entries": 0, "timer_control_base": 0, "timer_control_timer": 0, "timer_control_readback": 0, "timer_post_exit_control": 0, "timer_post_exit_readback": 0, "timer_timer_value_initial": 0, "timer_timer_value_readback": 0, "timer_timer_value_after_exit": 0, "timer_last_exit_reason": 0, "timer_first_exit_reason": 0, "timer_reason_bitmap": 0, "timer_guest_rip_set": 0});
    let timer_defaults_b = json!({"timer_guest_rsp_set": 0, "timer_loop_rip": 0, "timer_observed_guest_rip": 0, "timer_rip_mismatches": 0, "timer_vmxon_rc": 0, "timer_vmclear_rc": 0, "timer_vmptrld_rc": 0, "timer_vm_launch_rc": 0, "timer_vm_resume_rc": 0, "timer_vm_instruction_error": 0, "timer_fields_written": 0, "timer_fields_verified": 0, "timer_failed_field": 0, "timer_cr4_before": 0, "timer_cr4_after": 0, "timer_start_tick": 0, "timer_end_tick": 0, "timer_last_step": 0, "timer_reserved0": 0, "timer_reserved1": 0, "timer_reserved2": 0, "timer_flags": 0});
    let timer_flags_a = json!({"timer_attempted": false, "timer_launched": false, "timer_running": false, "timer_success": false, "timer_stop_requested": false, "timer_exit_timer": false, "timer_vmxoff_done": false, "timer_cr4_restored": false, "timer_not_ready": false, "timer_vmxe_already_set": false, "timer_thread_failed": false, "timer_cleanup_ok": false, "timer_control_configured": false, "timer_unsupported": false, "timer_fail_vmlaunch": false, "timer_fail_vmresume": false, "timer_timeout": false});
    let timer_flags_b = json!({"timer_entry_failure": false, "timer_unexpected_exit": false, "timer_vmcs_fault": false, "timer_control_mismatch": false, "timer_rip_mismatch": false, "timer_policy_active": false, "timer_persistent_loop": false, "timer_auto_stopped": false, "timer_user_stopped": false, "timer_timer_rearmed": false, "timer_exit_count_match": false, "timer_control_path_ok": false, "timer_timer_field_match": false, "timer_timer_count_match": false, "timer_rearm_match": false, "timer_final_round_match": false});
    let wbinvd_defaults_a = json!({"wbinvd_version": 0, "wbinvd_stage": 0, "wbinvd_stop_reason": 0, "wbinvd_iterations": 0, "wbinvd_target_iterations": 0, "wbinvd_wbinvd_exits": 0, "wbinvd_vmcall_exits": 0, "wbinvd_exit_count": 0, "wbinvd_exits_handled": 0, "wbinvd_entries": 0, "wbinvd_step_in_round": 0, "wbinvd_control_base": 0, "wbinvd_control_wbinvd": 0, "wbinvd_control_readback": 0, "wbinvd_post_exit_control": 0, "wbinvd_post_exit_readback": 0, "wbinvd_last_exit_reason": 0, "wbinvd_first_exit_reason": 0, "wbinvd_reason_bitmap": 0, "wbinvd_first_wbinvd_rip": 0, "wbinvd_last_wbinvd_rip": 0, "wbinvd_expected_wbinvd_rip": 0});
    let wbinvd_defaults_b = json!({"wbinvd_wbinvd1_rip": 0, "wbinvd_wbinvd2_rip": 0, "wbinvd_vmcall_rip": 0, "wbinvd_guest_rip_set": 0, "wbinvd_guest_rsp_set": 0, "wbinvd_vmxon_rc": 0, "wbinvd_vmclear_rc": 0, "wbinvd_vmptrld_rc": 0, "wbinvd_vm_launch_rc": 0, "wbinvd_vm_resume_rc": 0, "wbinvd_vm_instruction_error": 0, "wbinvd_fields_written": 0, "wbinvd_fields_verified": 0, "wbinvd_failed_field": 0, "wbinvd_cr4_before": 0, "wbinvd_cr4_after": 0, "wbinvd_start_tick": 0, "wbinvd_end_tick": 0, "wbinvd_last_step": 0, "wbinvd_flags": 0, "wbinvd_reserved0": 0, "wbinvd_reserved1": 0, "wbinvd_reserved2": 0});
    let wbinvd_flags_a = json!({"wbinvd_attempted": false, "wbinvd_launched": false, "wbinvd_running": false, "wbinvd_success": false, "wbinvd_stop_requested": false, "wbinvd_exit_wbinvd": false, "wbinvd_vmxoff_done": false, "wbinvd_cr4_restored": false, "wbinvd_not_ready": false, "wbinvd_vmxe_already_set": false, "wbinvd_thread_failed": false, "wbinvd_cleanup_ok": false, "wbinvd_control_configured": false, "wbinvd_exit_vmcall": false, "wbinvd_unsupported": false, "wbinvd_fail_vmlaunch": false, "wbinvd_fail_vmresume": false, "wbinvd_timeout": false});
    let wbinvd_flags_b = json!({"wbinvd_entry_failure": false, "wbinvd_unexpected_exit": false, "wbinvd_vmcs_fault": false, "wbinvd_control_mismatch": false, "wbinvd_rip_mismatch": false, "wbinvd_policy_active": false, "wbinvd_persistent_loop": false, "wbinvd_auto_stopped": false, "wbinvd_user_stopped": false, "wbinvd_vmcall_rip_match": false, "wbinvd_round_complete": false, "wbinvd_wbinvd_count_match": false, "wbinvd_step_match": false, "wbinvd_control_path_ok": false, "wbinvd_wbinvd1_rip_match": false, "wbinvd_wbinvd2_rip_match": false, "wbinvd_final_round_match": false});
    let xsetbv_defaults_a = json!({"xsetbv_version": 0, "xsetbv_stage": 0, "xsetbv_stop_reason": 0, "xsetbv_iterations": 0, "xsetbv_target_iterations": 0, "xsetbv_xsetbv_exits": 0, "xsetbv_vmcall_exits": 0, "xsetbv_exit_count": 0, "xsetbv_exits_handled": 0, "xsetbv_entries": 0, "xsetbv_step_in_round": 0, "xsetbv_control_base": 0, "xsetbv_control_xsetbv": 0, "xsetbv_control_readback": 0, "xsetbv_post_exit_control": 0, "xsetbv_post_exit_readback": 0, "xsetbv_last_exit_reason": 0, "xsetbv_first_exit_reason": 0, "xsetbv_reason_bitmap": 0, "xsetbv_first_xsetbv_rip": 0, "xsetbv_last_xsetbv_rip": 0, "xsetbv_expected_xsetbv_rip": 0});
    let xsetbv_defaults_b = json!({"xsetbv_xsetbv1_rip": 0, "xsetbv_xsetbv2_rip": 0, "xsetbv_vmcall_rip": 0, "xsetbv_guest_rip_set": 0, "xsetbv_guest_rsp_set": 0, "xsetbv_vmxon_rc": 0, "xsetbv_vmclear_rc": 0, "xsetbv_vmptrld_rc": 0, "xsetbv_vm_launch_rc": 0, "xsetbv_vm_resume_rc": 0, "xsetbv_vm_instruction_error": 0, "xsetbv_fields_written": 0, "xsetbv_fields_verified": 0, "xsetbv_failed_field": 0, "xsetbv_cr4_before": 0, "xsetbv_cr4_after": 0, "xsetbv_start_tick": 0, "xsetbv_end_tick": 0, "xsetbv_last_step": 0, "xsetbv_flags": 0, "xsetbv_reserved0": 0, "xsetbv_reserved1": 0, "xsetbv_reserved2": 0});
    let xsetbv_flags_a = json!({"xsetbv_attempted": false, "xsetbv_launched": false, "xsetbv_running": false, "xsetbv_success": false, "xsetbv_stop_requested": false, "xsetbv_exit_xsetbv": false, "xsetbv_vmxoff_done": false, "xsetbv_cr4_restored": false, "xsetbv_not_ready": false, "xsetbv_vmxe_already_set": false, "xsetbv_thread_failed": false, "xsetbv_cleanup_ok": false, "xsetbv_control_configured": false, "xsetbv_exit_vmcall": false, "xsetbv_unsupported": false, "xsetbv_fail_vmlaunch": false, "xsetbv_fail_vmresume": false, "xsetbv_timeout": false});
    let xsetbv_flags_b = json!({"xsetbv_entry_failure": false, "xsetbv_unexpected_exit": false, "xsetbv_vmcs_fault": false, "xsetbv_control_mismatch": false, "xsetbv_rip_mismatch": false, "xsetbv_policy_active": false, "xsetbv_persistent_loop": false, "xsetbv_auto_stopped": false, "xsetbv_user_stopped": false, "xsetbv_vmcall_rip_match": false, "xsetbv_round_complete": false, "xsetbv_xsetbv_count_match": false, "xsetbv_step_match": false, "xsetbv_control_path_ok": false, "xsetbv_xsetbv1_rip_match": false, "xsetbv_xsetbv2_rip_match": false, "xsetbv_final_round_match": false});
    let rdseed_defaults_a = json!({"rdseed_version": 0, "rdseed_stage": 0, "rdseed_stop_reason": 0, "rdseed_iterations": 0, "rdseed_target_iterations": 0, "rdseed_rdseed_exits": 0, "rdseed_vmcall_exits": 0, "rdseed_exit_count": 0, "rdseed_exits_handled": 0, "rdseed_entries": 0, "rdseed_step_in_round": 0, "rdseed_control_base": 0, "rdseed_control_rdseed": 0, "rdseed_control_readback": 0, "rdseed_post_exit_control": 0, "rdseed_post_exit_readback": 0, "rdseed_last_exit_reason": 0, "rdseed_first_exit_reason": 0, "rdseed_reason_bitmap": 0, "rdseed_first_rdseed_rip": 0, "rdseed_last_rdseed_rip": 0, "rdseed_expected_rdseed_rip": 0});
    let rdrand_defaults_a = json!({"rdrand_version": 0, "rdrand_stage": 0, "rdrand_stop_reason": 0, "rdrand_iterations": 0, "rdrand_target_iterations": 0, "rdrand_rdrand_exits": 0, "rdrand_vmcall_exits": 0, "rdrand_exit_count": 0, "rdrand_exits_handled": 0, "rdrand_entries": 0, "rdrand_step_in_round": 0, "rdrand_control_base": 0, "rdrand_control_rdrand": 0, "rdrand_control_readback": 0, "rdrand_post_exit_control": 0, "rdrand_post_exit_readback": 0, "rdrand_last_exit_reason": 0, "rdrand_first_exit_reason": 0, "rdrand_reason_bitmap": 0, "rdrand_first_rdrand_rip": 0, "rdrand_last_rdrand_rip": 0, "rdrand_expected_rdrand_rip": 0});
    let rdtscp_defaults_a = json!({"rdtscp_version": 0, "rdtscp_stage": 0, "rdtscp_stop_reason": 0, "rdtscp_iterations": 0, "rdtscp_target_iterations": 0, "rdtscp_rdtscp_exits": 0, "rdtscp_vmcall_exits": 0, "rdtscp_exit_count": 0, "rdtscp_exits_handled": 0, "rdtscp_entries": 0, "rdtscp_step_in_round": 0, "rdtscp_control_base": 0, "rdtscp_control_rdtscp": 0, "rdtscp_control_readback": 0, "rdtscp_post_exit_control": 0, "rdtscp_post_exit_readback": 0, "rdtscp_last_exit_reason": 0, "rdtscp_first_exit_reason": 0, "rdtscp_reason_bitmap": 0, "rdtscp_first_rdtscp_rip": 0, "rdtscp_last_rdtscp_rip": 0, "rdtscp_expected_rdtscp_rip": 0});
    let invpcid_defaults_a = json!({"invpcid_version": 0, "invpcid_stage": 0, "invpcid_stop_reason": 0, "invpcid_iterations": 0, "invpcid_target_iterations": 0, "invpcid_invpcid_exits": 0, "invpcid_vmcall_exits": 0, "invpcid_exit_count": 0, "invpcid_exits_handled": 0, "invpcid_entries": 0, "invpcid_step_in_round": 0, "invpcid_control_base": 0, "invpcid_control_invpcid": 0, "invpcid_control_readback": 0, "invpcid_post_exit_control": 0, "invpcid_post_exit_readback": 0, "invpcid_last_exit_reason": 0, "invpcid_first_exit_reason": 0, "invpcid_reason_bitmap": 0, "invpcid_first_invpcid_rip": 0, "invpcid_last_invpcid_rip": 0, "invpcid_expected_invpcid_rip": 0});
    let sgdt_defaults_a = json!({"sgdt_version": 0, "sgdt_stage": 0, "sgdt_stop_reason": 0, "sgdt_iterations": 0, "sgdt_target_iterations": 0, "sgdt_sgdt_exits": 0, "sgdt_vmcall_exits": 0, "sgdt_exit_count": 0, "sgdt_exits_handled": 0, "sgdt_entries": 0, "sgdt_step_in_round": 0, "sgdt_control_base": 0, "sgdt_control_sgdt": 0, "sgdt_control_readback": 0, "sgdt_post_exit_control": 0, "sgdt_post_exit_readback": 0, "sgdt_last_exit_reason": 0, "sgdt_first_exit_reason": 0, "sgdt_reason_bitmap": 0, "sgdt_first_sgdt_rip": 0, "sgdt_last_sgdt_rip": 0, "sgdt_expected_sgdt_rip": 0});
    let rdpmc_defaults_a = json!({"rdpmc_version": 0, "rdpmc_stage": 0, "rdpmc_stop_reason": 0, "rdpmc_iterations": 0, "rdpmc_target_iterations": 0, "rdpmc_rdpmc_exits": 0, "rdpmc_vmcall_exits": 0, "rdpmc_exit_count": 0, "rdpmc_exits_handled": 0, "rdpmc_entries": 0, "rdpmc_step_in_round": 0, "rdpmc_control_base": 0, "rdpmc_control_rdpmc": 0, "rdpmc_control_readback": 0, "rdpmc_post_exit_control": 0, "rdpmc_post_exit_readback": 0, "rdpmc_last_exit_reason": 0, "rdpmc_first_exit_reason": 0, "rdpmc_reason_bitmap": 0, "rdpmc_first_rdpmc_rip": 0, "rdpmc_last_rdpmc_rip": 0, "rdpmc_expected_rdpmc_rip": 0});
    let monitor_defaults_a = json!({"monitor_version": 0, "monitor_stage": 0, "monitor_stop_reason": 0, "monitor_iterations": 0, "monitor_target_iterations": 0, "monitor_monitor_exits": 0, "monitor_vmcall_exits": 0, "monitor_exit_count": 0, "monitor_exits_handled": 0, "monitor_entries": 0, "monitor_step_in_round": 0, "monitor_control_base": 0, "monitor_control_monitor": 0, "monitor_control_readback": 0, "monitor_post_exit_control": 0, "monitor_post_exit_readback": 0, "monitor_last_exit_reason": 0, "monitor_first_exit_reason": 0, "monitor_reason_bitmap": 0, "monitor_first_monitor_rip": 0, "monitor_last_monitor_rip": 0, "monitor_expected_monitor_rip": 0});
    let invlpg_defaults_a = json!({"invlpg_version": 0, "invlpg_stage": 0, "invlpg_stop_reason": 0, "invlpg_iterations": 0, "invlpg_target_iterations": 0, "invlpg_invlpg_exits": 0, "invlpg_vmcall_exits": 0, "invlpg_exit_count": 0, "invlpg_exits_handled": 0, "invlpg_entries": 0, "invlpg_step_in_round": 0, "invlpg_control_base": 0, "invlpg_control_invlpg": 0, "invlpg_control_readback": 0, "invlpg_post_exit_control": 0, "invlpg_post_exit_readback": 0, "invlpg_last_exit_reason": 0, "invlpg_first_exit_reason": 0, "invlpg_reason_bitmap": 0, "invlpg_first_invlpg_rip": 0, "invlpg_last_invlpg_rip": 0, "invlpg_expected_invlpg_rip": 0});
    let rdseed_defaults_b = json!({"rdseed_rdseed1_rip": 0, "rdseed_rdseed2_rip": 0, "rdseed_vmcall_rip": 0, "rdseed_guest_rip_set": 0, "rdseed_guest_rsp_set": 0, "rdseed_vmxon_rc": 0, "rdseed_vmclear_rc": 0, "rdseed_vmptrld_rc": 0, "rdseed_vm_launch_rc": 0, "rdseed_vm_resume_rc": 0, "rdseed_vm_instruction_error": 0, "rdseed_fields_written": 0, "rdseed_fields_verified": 0, "rdseed_failed_field": 0, "rdseed_cr4_before": 0, "rdseed_cr4_after": 0, "rdseed_start_tick": 0, "rdseed_end_tick": 0, "rdseed_last_step": 0, "rdseed_flags": 0, "rdseed_reserved0": 0, "rdseed_reserved1": 0, "rdseed_reserved2": 0});
    let rdrand_defaults_b = json!({"rdrand_rdrand1_rip": 0, "rdrand_rdrand2_rip": 0, "rdrand_vmcall_rip": 0, "rdrand_guest_rip_set": 0, "rdrand_guest_rsp_set": 0, "rdrand_vmxon_rc": 0, "rdrand_vmclear_rc": 0, "rdrand_vmptrld_rc": 0, "rdrand_vm_launch_rc": 0, "rdrand_vm_resume_rc": 0, "rdrand_vm_instruction_error": 0, "rdrand_fields_written": 0, "rdrand_fields_verified": 0, "rdrand_failed_field": 0, "rdrand_cr4_before": 0, "rdrand_cr4_after": 0, "rdrand_start_tick": 0, "rdrand_end_tick": 0, "rdrand_last_step": 0, "rdrand_flags": 0, "rdrand_reserved0": 0, "rdrand_reserved1": 0, "rdrand_reserved2": 0});
    let rdtscp_defaults_b = json!({"rdtscp_rdtscp1_rip": 0, "rdtscp_rdtscp2_rip": 0, "rdtscp_vmcall_rip": 0, "rdtscp_guest_rip_set": 0, "rdtscp_guest_rsp_set": 0, "rdtscp_vmxon_rc": 0, "rdtscp_vmclear_rc": 0, "rdtscp_vmptrld_rc": 0, "rdtscp_vm_launch_rc": 0, "rdtscp_vm_resume_rc": 0, "rdtscp_vm_instruction_error": 0, "rdtscp_fields_written": 0, "rdtscp_fields_verified": 0, "rdtscp_failed_field": 0, "rdtscp_cr4_before": 0, "rdtscp_cr4_after": 0, "rdtscp_start_tick": 0, "rdtscp_end_tick": 0, "rdtscp_last_step": 0, "rdtscp_flags": 0, "rdtscp_reserved0": 0, "rdtscp_reserved1": 0, "rdtscp_reserved2": 0});
    let invpcid_defaults_b = json!({"invpcid_invpcid1_rip": 0, "invpcid_invpcid2_rip": 0, "invpcid_vmcall_rip": 0, "invpcid_guest_rip_set": 0, "invpcid_guest_rsp_set": 0, "invpcid_vmxon_rc": 0, "invpcid_vmclear_rc": 0, "invpcid_vmptrld_rc": 0, "invpcid_vm_launch_rc": 0, "invpcid_vm_resume_rc": 0, "invpcid_vm_instruction_error": 0, "invpcid_fields_written": 0, "invpcid_fields_verified": 0, "invpcid_failed_field": 0, "invpcid_cr4_before": 0, "invpcid_cr4_after": 0, "invpcid_start_tick": 0, "invpcid_end_tick": 0, "invpcid_last_step": 0, "invpcid_flags": 0, "invpcid_reserved0": 0, "invpcid_reserved1": 0, "invpcid_reserved2": 0});
    let sgdt_defaults_b = json!({"sgdt_sgdt1_rip": 0, "sgdt_sgdt2_rip": 0, "sgdt_vmcall_rip": 0, "sgdt_guest_rip_set": 0, "sgdt_guest_rsp_set": 0, "sgdt_vmxon_rc": 0, "sgdt_vmclear_rc": 0, "sgdt_vmptrld_rc": 0, "sgdt_vm_launch_rc": 0, "sgdt_vm_resume_rc": 0, "sgdt_vm_instruction_error": 0, "sgdt_fields_written": 0, "sgdt_fields_verified": 0, "sgdt_failed_field": 0, "sgdt_cr4_before": 0, "sgdt_cr4_after": 0, "sgdt_start_tick": 0, "sgdt_end_tick": 0, "sgdt_last_step": 0, "sgdt_flags": 0, "sgdt_reserved0": 0, "sgdt_reserved1": 0, "sgdt_reserved2": 0});
    let rdpmc_defaults_b = json!({"rdpmc_rdpmc1_rip": 0, "rdpmc_rdpmc2_rip": 0, "rdpmc_vmcall_rip": 0, "rdpmc_guest_rip_set": 0, "rdpmc_guest_rsp_set": 0, "rdpmc_vmxon_rc": 0, "rdpmc_vmclear_rc": 0, "rdpmc_vmptrld_rc": 0, "rdpmc_vm_launch_rc": 0, "rdpmc_vm_resume_rc": 0, "rdpmc_vm_instruction_error": 0, "rdpmc_fields_written": 0, "rdpmc_fields_verified": 0, "rdpmc_failed_field": 0, "rdpmc_cr4_before": 0, "rdpmc_cr4_after": 0, "rdpmc_start_tick": 0, "rdpmc_end_tick": 0, "rdpmc_last_step": 0, "rdpmc_flags": 0, "rdpmc_reserved0": 0, "rdpmc_reserved1": 0, "rdpmc_reserved2": 0});
    let monitor_defaults_b = json!({"monitor_monitor1_rip": 0, "monitor_monitor2_rip": 0, "monitor_vmcall_rip": 0, "monitor_guest_rip_set": 0, "monitor_guest_rsp_set": 0, "monitor_vmxon_rc": 0, "monitor_vmclear_rc": 0, "monitor_vmptrld_rc": 0, "monitor_vm_launch_rc": 0, "monitor_vm_resume_rc": 0, "monitor_vm_instruction_error": 0, "monitor_fields_written": 0, "monitor_fields_verified": 0, "monitor_failed_field": 0, "monitor_cr4_before": 0, "monitor_cr4_after": 0, "monitor_start_tick": 0, "monitor_end_tick": 0, "monitor_last_step": 0, "monitor_flags": 0, "monitor_reserved0": 0, "monitor_reserved1": 0, "monitor_reserved2": 0});
    let invlpg_defaults_b = json!({"invlpg_invlpg1_rip": 0, "invlpg_invlpg2_rip": 0, "invlpg_vmcall_rip": 0, "invlpg_guest_rip_set": 0, "invlpg_guest_rsp_set": 0, "invlpg_vmxon_rc": 0, "invlpg_vmclear_rc": 0, "invlpg_vmptrld_rc": 0, "invlpg_vm_launch_rc": 0, "invlpg_vm_resume_rc": 0, "invlpg_vm_instruction_error": 0, "invlpg_fields_written": 0, "invlpg_fields_verified": 0, "invlpg_failed_field": 0, "invlpg_cr4_before": 0, "invlpg_cr4_after": 0, "invlpg_start_tick": 0, "invlpg_end_tick": 0, "invlpg_last_step": 0, "invlpg_flags": 0, "invlpg_reserved0": 0, "invlpg_reserved1": 0, "invlpg_reserved2": 0});
    let rdseed_flags_a = json!({"rdseed_attempted": false, "rdseed_launched": false, "rdseed_running": false, "rdseed_success": false, "rdseed_stop_requested": false, "rdseed_exit_rdseed": false, "rdseed_vmxoff_done": false, "rdseed_cr4_restored": false, "rdseed_not_ready": false, "rdseed_vmxe_already_set": false, "rdseed_thread_failed": false, "rdseed_cleanup_ok": false, "rdseed_control_configured": false, "rdseed_exit_vmcall": false, "rdseed_unsupported": false, "rdseed_fail_vmlaunch": false, "rdseed_fail_vmresume": false, "rdseed_timeout": false});
    let rdrand_flags_a = json!({"rdrand_attempted": false, "rdrand_launched": false, "rdrand_running": false, "rdrand_success": false, "rdrand_stop_requested": false, "rdrand_exit_rdrand": false, "rdrand_vmxoff_done": false, "rdrand_cr4_restored": false, "rdrand_not_ready": false, "rdrand_vmxe_already_set": false, "rdrand_thread_failed": false, "rdrand_cleanup_ok": false, "rdrand_control_configured": false, "rdrand_exit_vmcall": false, "rdrand_unsupported": false, "rdrand_fail_vmlaunch": false, "rdrand_fail_vmresume": false, "rdrand_timeout": false});
    let rdtscp_flags_a = json!({"rdtscp_attempted": false, "rdtscp_launched": false, "rdtscp_running": false, "rdtscp_success": false, "rdtscp_stop_requested": false, "rdtscp_exit_rdtscp": false, "rdtscp_vmxoff_done": false, "rdtscp_cr4_restored": false, "rdtscp_not_ready": false, "rdtscp_vmxe_already_set": false, "rdtscp_thread_failed": false, "rdtscp_cleanup_ok": false, "rdtscp_control_configured": false, "rdtscp_exit_vmcall": false, "rdtscp_unsupported": false, "rdtscp_fail_vmlaunch": false, "rdtscp_fail_vmresume": false, "rdtscp_timeout": false});
    let invpcid_flags_a = json!({"invpcid_attempted": false, "invpcid_launched": false, "invpcid_running": false, "invpcid_success": false, "invpcid_stop_requested": false, "invpcid_exit_invpcid": false, "invpcid_vmxoff_done": false, "invpcid_cr4_restored": false, "invpcid_not_ready": false, "invpcid_vmxe_already_set": false, "invpcid_thread_failed": false, "invpcid_cleanup_ok": false, "invpcid_control_configured": false, "invpcid_exit_vmcall": false, "invpcid_unsupported": false, "invpcid_fail_vmlaunch": false, "invpcid_fail_vmresume": false, "invpcid_timeout": false});
    let sgdt_flags_a = json!({"sgdt_attempted": false, "sgdt_launched": false, "sgdt_running": false, "sgdt_success": false, "sgdt_stop_requested": false, "sgdt_exit_sgdt": false, "sgdt_vmxoff_done": false, "sgdt_cr4_restored": false, "sgdt_not_ready": false, "sgdt_vmxe_already_set": false, "sgdt_thread_failed": false, "sgdt_cleanup_ok": false, "sgdt_control_configured": false, "sgdt_exit_vmcall": false, "sgdt_unsupported": false, "sgdt_fail_vmlaunch": false, "sgdt_fail_vmresume": false, "sgdt_timeout": false});
    let rdpmc_flags_a = json!({"rdpmc_attempted": false, "rdpmc_launched": false, "rdpmc_running": false, "rdpmc_success": false, "rdpmc_stop_requested": false, "rdpmc_exit_rdpmc": false, "rdpmc_vmxoff_done": false, "rdpmc_cr4_restored": false, "rdpmc_not_ready": false, "rdpmc_vmxe_already_set": false, "rdpmc_thread_failed": false, "rdpmc_cleanup_ok": false, "rdpmc_control_configured": false, "rdpmc_exit_vmcall": false, "rdpmc_unsupported": false, "rdpmc_fail_vmlaunch": false, "rdpmc_fail_vmresume": false, "rdpmc_timeout": false});
    let monitor_flags_a = json!({"monitor_attempted": false, "monitor_launched": false, "monitor_running": false, "monitor_success": false, "monitor_stop_requested": false, "monitor_exit_monitor": false, "monitor_vmxoff_done": false, "monitor_cr4_restored": false, "monitor_not_ready": false, "monitor_vmxe_already_set": false, "monitor_thread_failed": false, "monitor_cleanup_ok": false, "monitor_control_configured": false, "monitor_exit_vmcall": false, "monitor_unsupported": false, "monitor_fail_vmlaunch": false, "monitor_fail_vmresume": false, "monitor_timeout": false});
    let invlpg_flags_a = json!({"invlpg_attempted": false, "invlpg_launched": false, "invlpg_running": false, "invlpg_success": false, "invlpg_stop_requested": false, "invlpg_exit_invlpg": false, "invlpg_vmxoff_done": false, "invlpg_cr4_restored": false, "invlpg_not_ready": false, "invlpg_vmxe_already_set": false, "invlpg_thread_failed": false, "invlpg_cleanup_ok": false, "invlpg_control_configured": false, "invlpg_exit_vmcall": false, "invlpg_unsupported": false, "invlpg_fail_vmlaunch": false, "invlpg_fail_vmresume": false, "invlpg_timeout": false});
    let rdseed_flags_b = json!({"rdseed_entry_failure": false, "rdseed_unexpected_exit": false, "rdseed_vmcs_fault": false, "rdseed_control_mismatch": false, "rdseed_rip_mismatch": false, "rdseed_policy_active": false, "rdseed_persistent_loop": false, "rdseed_auto_stopped": false, "rdseed_user_stopped": false, "rdseed_vmcall_rip_match": false, "rdseed_round_complete": false, "rdseed_rdseed_count_match": false, "rdseed_step_match": false, "rdseed_control_path_ok": false, "rdseed_rdseed1_rip_match": false, "rdseed_rdseed2_rip_match": false, "rdseed_final_round_match": false});
    let rdrand_flags_b = json!({"rdrand_entry_failure": false, "rdrand_unexpected_exit": false, "rdrand_vmcs_fault": false, "rdrand_control_mismatch": false, "rdrand_rip_mismatch": false, "rdrand_policy_active": false, "rdrand_persistent_loop": false, "rdrand_auto_stopped": false, "rdrand_user_stopped": false, "rdrand_vmcall_rip_match": false, "rdrand_round_complete": false, "rdrand_rdrand_count_match": false, "rdrand_step_match": false, "rdrand_control_path_ok": false, "rdrand_rdrand1_rip_match": false, "rdrand_rdrand2_rip_match": false, "rdrand_final_round_match": false});
    let rdtscp_flags_b = json!({"rdtscp_entry_failure": false, "rdtscp_unexpected_exit": false, "rdtscp_vmcs_fault": false, "rdtscp_control_mismatch": false, "rdtscp_rip_mismatch": false, "rdtscp_policy_active": false, "rdtscp_persistent_loop": false, "rdtscp_auto_stopped": false, "rdtscp_user_stopped": false, "rdtscp_vmcall_rip_match": false, "rdtscp_round_complete": false, "rdtscp_rdtscp_count_match": false, "rdtscp_step_match": false, "rdtscp_control_path_ok": false, "rdtscp_rdtscp1_rip_match": false, "rdtscp_rdtscp2_rip_match": false, "rdtscp_final_round_match": false});
    let invpcid_flags_b = json!({"invpcid_entry_failure": false, "invpcid_unexpected_exit": false, "invpcid_vmcs_fault": false, "invpcid_control_mismatch": false, "invpcid_rip_mismatch": false, "invpcid_policy_active": false, "invpcid_persistent_loop": false, "invpcid_auto_stopped": false, "invpcid_user_stopped": false, "invpcid_vmcall_rip_match": false, "invpcid_round_complete": false, "invpcid_invpcid_count_match": false, "invpcid_step_match": false, "invpcid_control_path_ok": false, "invpcid_invpcid1_rip_match": false, "invpcid_invpcid2_rip_match": false, "invpcid_final_round_match": false});
    let sgdt_flags_b = json!({"sgdt_entry_failure": false, "sgdt_unexpected_exit": false, "sgdt_vmcs_fault": false, "sgdt_control_mismatch": false, "sgdt_rip_mismatch": false, "sgdt_policy_active": false, "sgdt_persistent_loop": false, "sgdt_auto_stopped": false, "sgdt_user_stopped": false, "sgdt_vmcall_rip_match": false, "sgdt_round_complete": false, "sgdt_sgdt_count_match": false, "sgdt_step_match": false, "sgdt_control_path_ok": false, "sgdt_sgdt1_rip_match": false, "sgdt_sgdt2_rip_match": false, "sgdt_final_round_match": false});
    let rdpmc_flags_b = json!({"rdpmc_entry_failure": false, "rdpmc_unexpected_exit": false, "rdpmc_vmcs_fault": false, "rdpmc_control_mismatch": false, "rdpmc_rip_mismatch": false, "rdpmc_policy_active": false, "rdpmc_persistent_loop": false, "rdpmc_auto_stopped": false, "rdpmc_user_stopped": false, "rdpmc_vmcall_rip_match": false, "rdpmc_round_complete": false, "rdpmc_rdpmc_count_match": false, "rdpmc_step_match": false, "rdpmc_control_path_ok": false, "rdpmc_rdpmc1_rip_match": false, "rdpmc_rdpmc2_rip_match": false, "rdpmc_final_round_match": false});
    let monitor_flags_b = json!({"monitor_entry_failure": false, "monitor_unexpected_exit": false, "monitor_vmcs_fault": false, "monitor_control_mismatch": false, "monitor_rip_mismatch": false, "monitor_policy_active": false, "monitor_persistent_loop": false, "monitor_auto_stopped": false, "monitor_user_stopped": false, "monitor_vmcall_rip_match": false, "monitor_round_complete": false, "monitor_monitor_count_match": false, "monitor_step_match": false, "monitor_control_path_ok": false, "monitor_monitor1_rip_match": false, "monitor_monitor2_rip_match": false, "monitor_final_round_match": false});
    let invlpg_flags_b = json!({"invlpg_entry_failure": false, "invlpg_unexpected_exit": false, "invlpg_vmcs_fault": false, "invlpg_control_mismatch": false, "invlpg_rip_mismatch": false, "invlpg_policy_active": false, "invlpg_persistent_loop": false, "invlpg_auto_stopped": false, "invlpg_user_stopped": false, "invlpg_vmcall_rip_match": false, "invlpg_round_complete": false, "invlpg_invlpg_count_match": false, "invlpg_step_match": false, "invlpg_control_path_ok": false, "invlpg_invlpg1_rip_match": false, "invlpg_invlpg2_rip_match": false, "invlpg_final_round_match": false});
    let pause_defaults_a = json!({"pause_version": 0, "pause_stage": 0, "pause_stop_reason": 0, "pause_iterations": 0, "pause_target_iterations": 0, "pause_pause_exits": 0, "pause_vmcall_exits": 0, "pause_exit_count": 0, "pause_exits_handled": 0, "pause_entries": 0, "pause_step_in_round": 0, "pause_control_base": 0, "pause_control_pause": 0, "pause_control_readback": 0, "pause_post_exit_control": 0, "pause_post_exit_readback": 0, "pause_last_exit_reason": 0, "pause_first_exit_reason": 0, "pause_reason_bitmap": 0, "pause_first_pause_rip": 0, "pause_last_pause_rip": 0, "pause_expected_pause_rip": 0});
    let pause_defaults_b = json!({"pause_pause1_rip": 0, "pause_pause2_rip": 0, "pause_vmcall_rip": 0, "pause_guest_rip_set": 0, "pause_guest_rsp_set": 0, "pause_vmxon_rc": 0, "pause_vmclear_rc": 0, "pause_vmptrld_rc": 0, "pause_vm_launch_rc": 0, "pause_vm_resume_rc": 0, "pause_vm_instruction_error": 0, "pause_fields_written": 0, "pause_fields_verified": 0, "pause_failed_field": 0, "pause_cr4_before": 0, "pause_cr4_after": 0, "pause_start_tick": 0, "pause_end_tick": 0, "pause_last_step": 0, "pause_flags": 0, "pause_reserved0": 0, "pause_reserved1": 0, "pause_reserved2": 0});
    let pause_flags_a = json!({"pause_attempted": false, "pause_launched": false, "pause_running": false, "pause_success": false, "pause_stop_requested": false, "pause_exit_pause": false, "pause_vmxoff_done": false, "pause_cr4_restored": false, "pause_not_ready": false, "pause_vmxe_already_set": false, "pause_thread_failed": false, "pause_cleanup_ok": false, "pause_control_configured": false, "pause_exit_vmcall": false, "pause_unsupported": false, "pause_fail_vmlaunch": false, "pause_fail_vmresume": false, "pause_timeout": false});
    let pause_flags_b = json!({"pause_entry_failure": false, "pause_unexpected_exit": false, "pause_vmcs_fault": false, "pause_control_mismatch": false, "pause_rip_mismatch": false, "pause_policy_active": false, "pause_persistent_loop": false, "pause_auto_stopped": false, "pause_user_stopped": false, "pause_vmcall_rip_match": false, "pause_round_complete": false, "pause_pause_count_match": false, "pause_step_match": false, "pause_control_path_ok": false, "pause_pause1_rip_match": false, "pause_pause2_rip_match": false, "pause_final_round_match": false});
    let io_defaults_b = json!({"io_bitmap_byte_value": 0, "io_read_qualification": 0, "io_write_qualification": 0, "io_read_rax_before": 0, "io_read_rax_after": 0, "io_emulated_read": 0, "io_write_attempt_rax": 0, "io_observed_rax": 0, "io_observed_rbx": 0, "io_observed_rdx": 0, "io_write_blocked_count": 0, "io_gpr_checks": 0, "io_gpr_mismatches": 0, "io_first_exit_reason": 0, "io_last_exit_reason": 0, "io_reason_bitmap": 0, "io_last_guest_rip": 0, "io_last_qualification": 0, "io_vmxon_rc": 0, "io_vmclear_rc": 0, "io_vmptrld_rc": 0, "io_vm_launch_rc": 0, "io_vm_resume_rc": 0, "io_vm_instruction_error": 0, "io_fields_written": 0, "io_fields_verified": 0, "io_failed_field": 0, "io_cr4_before": 0, "io_cr4_after": 0, "io_start_tick": 0, "io_end_tick": 0, "io_last_step": 0, "io_flags": 0});
    if let Some(o) = out.as_object_mut() {
        for defaults in [&persist_defaults_a, &persist_defaults_b, &protect_defaults_a, &protect_defaults_b, &guard_defaults_a, &guard_defaults_b, &msr_defaults_a, &msr_defaults_b, &io_defaults_a, &io_defaults_b, &cr_defaults_a, &cr_defaults_b, &cr_flags_defaults, &ex_defaults_a, &ex_defaults_b, &ex_flags_defaults, &inj_defaults_a, &inj_defaults_b, &inj_defaults_c, &inj_flags_defaults, &mtf_defaults_a, &mtf_defaults_b, &mtf_flags_defaults, &pause_defaults_a, &pause_defaults_b, &pause_flags_a, &pause_flags_b, &mwait_defaults_a, &mwait_defaults_b, &mwait_flags_a, &mwait_flags_b, &hlt_defaults_a, &hlt_defaults_b, &hlt_flags_a, &hlt_flags_b, &rdtsc_defaults_a, &rdtsc_defaults_b, &rdtsc_flags_defaults, &rdtsc_flags_b, &timer_defaults_a, &timer_defaults_b, &timer_flags_a, &timer_flags_b, &wbinvd_defaults_a, &wbinvd_defaults_b, &wbinvd_flags_a, &wbinvd_flags_b, &xsetbv_defaults_a, &xsetbv_defaults_b, &xsetbv_flags_a, &xsetbv_flags_b, &rdseed_defaults_a, &rdseed_defaults_b, &rdseed_flags_a, &rdseed_flags_b, &rdrand_defaults_a, &rdrand_defaults_b, &rdrand_flags_a, &rdrand_flags_b, &rdtscp_defaults_a, &rdtscp_defaults_b, &rdtscp_flags_a, &rdtscp_flags_b, &invpcid_defaults_a, &invpcid_defaults_b, &invpcid_flags_a, &invpcid_flags_b, &sgdt_defaults_a, &sgdt_defaults_b, &sgdt_flags_a, &sgdt_flags_b, &rdpmc_defaults_a, &rdpmc_defaults_b, &rdpmc_flags_a, &rdpmc_flags_b, &monitor_defaults_a, &monitor_defaults_b, &monitor_flags_a, &monitor_flags_b, &invlpg_defaults_a, &invlpg_defaults_b, &invlpg_flags_a, &invlpg_flags_b] {
            if let Some(d) = defaults.as_object() {
                for (k, v) in d {
                    o.insert(k.clone(), v.clone());
                }
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(h) = crate::kdrv::open_named("QWGuardHvm") {
            let mut caps = QwHvmCaps::default();
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_GET_CAPS,
                    std::ptr::null_mut(),
                    0,
                    &mut caps as *mut QwHvmCaps as *mut core::ffi::c_void,
                    std::mem::size_of::<QwHvmCaps>() as u32,
                )
            };
            crate::kdrv::close(h);
            if let Ok(_) = r {
                let vendor = vendor_name(caps.vendor).to_string();
                let ready = caps.vendor == 1
                    && caps.vmx_supported != 0
                    && caps.vmx_locked != 0
                    && caps.vmx_on_allowed != 0
                    && caps.ept_supported != 0;
                if let Some(o) = out.as_object_mut() {
                    o.insert("available".into(), json!(true));
                    o.insert("stage".into(), json!(caps.stage));
                    o.insert("version".into(), json!(format!("{}.{}.0", caps.version >> 16, (caps.version >> 8) & 0xFF)));
                    o.insert("vendor".into(), json!(caps.vendor));
                    o.insert("vendor_name".into(), json!(vendor));
                    o.insert("hypervisor_present".into(), json!(caps.hypervisor_present != 0));
                    o.insert("vmx_supported".into(), json!(caps.vmx_supported != 0));
                    o.insert("svm_supported".into(), json!(caps.svm_supported != 0));
                    o.insert("vmx_locked".into(), json!(caps.vmx_locked != 0));
                    o.insert("vmx_on_allowed".into(), json!(caps.vmx_on_allowed != 0));
                    o.insert("ept_supported".into(), json!(caps.ept_supported != 0));
                    o.insert("npt_supported".into(), json!(caps.npt_supported != 0));
                    o.insert("max_leaf".into(), json!(caps.max_leaf));
                    o.insert("max_ext_leaf".into(), json!(caps.max_ext_leaf));
                    o.insert("max_phys_addr_bits".into(), json!(caps.max_phys_addr_bits));
                    o.insert("ready_for_vmx_setup".into(), json!(ready));
                    o.insert("note".into(), json!("HVM 能力探测驱动在线（阶段三：VMX 启动规划与 EPT 预构建，未执行 VMXON、未进入根模式）"));
                }
                // 阶段二：读取 192 字节详细能力矩阵；老版本驱动不支持时保持默认值。
                if let Ok(h2) = crate::kdrv::open_named("QWGuardHvm") {
                    let mut d = QwHvmDetails::default();
                    let rd = unsafe {
                        crate::kdrv::ioctl(
                            h2,
                            QW_HVM_IOCTL_GET_DETAILS,
                            std::ptr::null_mut(),
                            0,
                            &mut d as *mut QwHvmDetails as *mut core::ffi::c_void,
                            std::mem::size_of::<QwHvmDetails>() as u32,
                        )
                    };
                    crate::kdrv::close(h2);
                    if rd.is_ok() {
                        let f = d.flags;
                        if let Some(o) = out.as_object_mut() {
                            o.insert("stage".into(), json!(d.stage));
                            o.insert("vmcs_revision".into(), json!(d.vmx_vmcs_revision));
                            o.insert("vmcs_size".into(), json!(d.vmx_vmcs_size));
                            o.insert("vmx_basic".into(), json!(d.vmx_basic));
                            o.insert("vmx_pin_based".into(), json!(d.vmx_pin_based));
                            o.insert("vmx_proc_based".into(), json!(d.vmx_proc_based));
                            o.insert("vmx_exit_ctls".into(), json!(d.vmx_exit_ctls));
                            o.insert("vmx_entry_ctls".into(), json!(d.vmx_entry_ctls));
                            o.insert("vmx_misc".into(), json!(d.vmx_misc));
                            o.insert("vmx_cr0_fixed0".into(), json!(d.vmx_cr0_fixed0));
                            o.insert("vmx_cr0_fixed1".into(), json!(d.vmx_cr0_fixed1));
                            o.insert("vmx_cr4_fixed0".into(), json!(d.vmx_cr4_fixed0));
                            o.insert("vmx_cr4_fixed1".into(), json!(d.vmx_cr4_fixed1));
                            o.insert("vmx_proc_based_ctls2".into(), json!(d.vmx_proc_based_ctls2));
                            o.insert("vmx_ept_vpid_cap".into(), json!(d.vmx_ept_vpid_cap));
                            o.insert("svm_feature_edx".into(), json!(d.svm_feature_edx));
                            o.insert("svm_asid_count".into(), json!(d.svm_asid_count));
                            o.insert("unrestricted_guest".into(), json!((f & QW_HVM_F_UNRESTRICTED_GUEST) != 0));
                            o.insert("vpid_allowed".into(), json!((f & QW_HVM_F_VPID_ALLOWED) != 0));
                            o.insert("ept_4level".into(), json!((f & QW_HVM_F_EPT_PAGE_WALK_4) != 0));
                            o.insert("ept_2mb".into(), json!((f & QW_HVM_F_EPT_2MB) != 0));
                            o.insert("ept_1gb".into(), json!((f & QW_HVM_F_EPT_1GB) != 0));
                            o.insert("ept_invept".into(), json!((f & QW_HVM_F_EPT_INVEPT) != 0));
                            o.insert("ept_invvpid".into(), json!((f & QW_HVM_F_EPT_INVVPID) != 0));
                            o.insert("ept_wb".into(), json!((f & QW_HVM_F_EPT_WB_ALLOWED) != 0));
                            o.insert("svm_npt".into(), json!((f & QW_HVM_F_SVM_NPT) != 0));
                            o.insert("svm_nrips".into(), json!((f & QW_HVM_F_SVM_NRIPS) != 0));
                            o.insert("svm_vgif".into(), json!((f & QW_HVM_F_SVM_VGIF) != 0));
                            o.insert("svm_avic".into(), json!((f & QW_HVM_F_SVM_AVIC) != 0));
                            o.insert("svm_flush_by_asid".into(), json!((f & QW_HVM_F_SVM_FLUSH_BY_ASID) != 0));
                            o.insert("svm_decode_assists".into(), json!((f & QW_HVM_F_SVM_DECODE_ASSISTS) != 0));
                        }
                    }
                }
                // 阶段三：读取 200 字节启动规划（VMX 控制位、VMXON/VMCS 区域、4GB EPT 恒等映射）。
                if let Ok(h3) = crate::kdrv::open_named("QWGuardHvm") {
                    let mut p = QwHvmPlan::default();
                    let rp = unsafe {
                        crate::kdrv::ioctl(
                            h3,
                            QW_HVM_IOCTL_GET_PLAN,
                            std::ptr::null_mut(),
                            0,
                            &mut p as *mut QwHvmPlan as *mut core::ffi::c_void,
                            std::mem::size_of::<QwHvmPlan>() as u32,
                        )
                    };
                    crate::kdrv::close(h3);
                    if rp.is_ok() {
                        let pf = p.flags;
                        let vmx_ready = p.vmx_ready != 0;
                        let regions_ready = (pf & (QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED))
                            == (QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED);
                        if let Some(o) = out.as_object_mut() {
                            o.insert("plan_available".into(), json!(true));
                            o.insert("stage".into(), json!(p.stage));
                            o.insert("mode".into(), json!("hvm-launch-plan"));
                            o.insert("vmx_ready".into(), json!(vmx_ready));
                            o.insert("ready_for_vmx_setup".into(), json!(vmx_ready && regions_ready));
                            o.insert("vmx_feature_control".into(), json!(p.vmx_feature_control));
                            o.insert("vmxon_region_bytes".into(), json!(p.vmxon_region_bytes));
                            o.insert("vmxon_region_pa".into(), json!(p.vmxon_region_pa));
                            o.insert("vmcs_region_bytes".into(), json!(p.vmcs_region_bytes));
                            o.insert("vmcs_region_pa".into(), json!(p.vmcs_region_pa));
                            o.insert("vmcs_revision".into(), json!(p.vmcs_revision));
                            o.insert("pin_based_ctls".into(), json!(p.pin_based_ctls));
                            o.insert("proc_based_ctls".into(), json!(p.proc_based_ctls));
                            o.insert("exit_ctls".into(), json!(p.exit_ctls));
                            o.insert("entry_ctls".into(), json!(p.entry_ctls));
                            o.insert("secondary_proc_ctls".into(), json!(p.secondary_proc_ctls));
                            o.insert("host_cr0".into(), json!(p.host_cr0));
                            o.insert("host_cr4".into(), json!(p.host_cr4));
                            o.insert("guest_cr0".into(), json!(p.guest_cr0));
                            o.insert("guest_cr4".into(), json!(p.guest_cr4));
                            o.insert("ept_pml4_pa".into(), json!(p.ept_pml4_pa));
                            o.insert("eptp".into(), json!(p.eptp));
                            o.insert("ept_identity_map_bytes".into(), json!(p.ept_identity_map_bytes));
                            o.insert("ept_page_count".into(), json!(p.ept_page_count));
                            o.insert("svm_ready".into(), json!(p.svm_ready != 0));
                            o.insert("svm_vmcb_bytes".into(), json!(p.svm_vmcb_bytes));
                            o.insert("plan_flags".into(), json!(pf));
                            o.insert("vmxon_allocated".into(), json!((pf & QW_HVM_PLAN_F_VMXON_ALLOCATED) != 0));
                            o.insert("vmcs_allocated".into(), json!((pf & QW_HVM_PLAN_F_VMCS_ALLOCATED) != 0));
                            o.insert("ept_allocated".into(), json!((pf & QW_HVM_PLAN_F_EPT_ALLOCATED) != 0));
                            o.insert("ept_identity_4g".into(), json!((pf & QW_HVM_PLAN_F_EPT_IDENTITY_4G) != 0));
                            o.insert("unrestricted_guest_planned".into(), json!((pf & QW_HVM_PLAN_F_UNRESTRICTED_PLAN) != 0));
                            o.insert("vpid_planned".into(), json!((pf & QW_HVM_PLAN_F_VPID_PLAN) != 0));
                            o.insert("root_not_entered".into(), json!((pf & QW_HVM_PLAN_F_ROOT_NOT_ENTERED) != 0));
                            o.insert("svm_ready_planned".into(), json!((pf & QW_HVM_PLAN_F_SVM_READY) != 0));
                            o.insert("ept_wb_planned".into(), json!((pf & QW_HVM_PLAN_F_EPT_WB_PLAN) != 0));
                            o.insert("note".into(), json!("HVM 驱动在线（阶段三：已预构建 VMXON/VMCS 区域与 4GB EPT 恒等映射并计算启动控制位，尚未执行 VMXON、未进入根模式）"));
                        }
                    }
                }
                // 阶段六：读取最近一次 VMX/VMCS 全量状态预置自检结果。
                if let Some(st) = read_selftest_raw() {
                    let f = st.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(st.stage));
                        o.insert("selftest_available".into(), json!(true));
                        o.insert("selftest_attempted".into(), json!(st.attempted != 0));
                        o.insert("selftest_success".into(), json!(st.success != 0));
                        o.insert("selftest_last_step".into(), json!(st.last_step));
                        o.insert("selftest_flags".into(), json!(f));
                        o.insert("selftest_vmxon_rc".into(), json!(st.vmxon_rc));
                        o.insert("selftest_vmclear_rc".into(), json!(st.vmclear_rc));
                        o.insert("selftest_vmptrld_rc".into(), json!(st.vmptrld_rc));
                        o.insert("selftest_vmwrite_rc".into(), json!(st.vmwrite_rc));
                        o.insert("selftest_vmread_rc".into(), json!(st.vmread_rc));
                        o.insert("selftest_vm_instruction_error".into(), json!(st.vm_instruction_error));
                        o.insert("selftest_cr4_before".into(), json!(st.cr4_before));
                        o.insert("selftest_cr4_after".into(), json!(st.cr4_after));
                        o.insert("selftest_readback_value".into(), json!(st.readback_value));
                        o.insert("selftest_vmcs_region_pa".into(), json!(st.vmcs_region_pa));
                        o.insert("selftest_vmxoff_done".into(), json!((f & QW_HVM_ST_F_VMXOFF_DONE) != 0));
                        o.insert("selftest_cr4_restored".into(), json!((f & QW_HVM_ST_F_CR4_RESTORED) != 0));
                        o.insert("selftest_readback_match".into(), json!((f & QW_HVM_ST_F_READBACK_MATCH) != 0));
                        o.insert("selftest_not_ready".into(), json!((f & QW_HVM_ST_F_NOT_READY) != 0));
                        o.insert("selftest_vmxe_already_set".into(), json!((f & QW_HVM_ST_F_VMXE_ALREADY_SET) != 0));
                        o.insert("selftest_vmcs_write_ok".into(), json!((f & QW_HVM_ST_F_VMCS_WRITE_OK) != 0));
                        o.insert("selftest_vmcs_verify_ok".into(), json!((f & QW_HVM_ST_F_VMCS_VERIFY_OK) != 0));
                        o.insert("selftest_field_mismatch".into(), json!((f & QW_HVM_ST_F_FIELD_MISMATCH) != 0));
                        o.insert("selftest_fields_written".into(), json!(st.fields_written));
                        o.insert("selftest_fields_verified".into(), json!(st.fields_verified));
                        o.insert("selftest_failed_field".into(), json!(st.failed_field));
                        o.insert("selftest_eptp".into(), json!(st.eptp));
                        o.insert("selftest_vmentry_fields".into(), json!(st.vmentry_fields));
                        o.insert("selftest_guest_rip".into(), json!(st.guest_rip));
                        o.insert("selftest_host_rip".into(), json!(st.host_rip));
                        o.insert("selftest_guest_rsp".into(), json!(st.guest_rsp));
                        o.insert("selftest_host_rsp".into(), json!(st.host_rsp));
                        o.insert("selftest_guest_cr3".into(), json!(st.guest_cr3));
                        o.insert("selftest_host_cr3".into(), json!(st.host_cr3));
                        o.insert("selftest_guest_efer".into(), json!(st.guest_efer));
                        o.insert("selftest_host_efer".into(), json!(st.host_efer));
                        o.insert("selftest_vmentry_prepared".into(), json!(st.vmentry_prepared != 0));
                        o.insert("selftest_fullstate_write_ok".into(), json!((f & QW_HVM_ST_F_FULLSTATE_WRITE_OK) != 0));
                        o.insert("selftest_fullstate_verify_ok".into(), json!((f & QW_HVM_ST_F_FULLSTATE_VERIFY_OK) != 0));
                        o.insert("note".into(), json!(if st.success != 0 {
                            "HVM 驱动在线（阶段六：最近一次 VMCS 完整客户机/宿主机状态预置与回读自检成功，已 VMXOFF 并恢复 CR4，仍不 VMLAUNCH）"
                        } else if st.attempted != 0 {
                            "HVM 驱动在线（阶段六：最近一次完整 VMCS 状态预置自检未成功，请查看步骤、字段与返回码，CR4 已尝试恢复）"
                        } else {
                            "HVM 驱动在线（阶段六：已具备完整 VMCS 状态预置自检入口，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段八：读取最近一次受控 VM-exit 分发结果。
                if let Some(dp) = read_dispatch_raw() {
                    let f = dp.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(dp.stage));
                        o.insert("dispatch_available".into(), json!(true));
                        o.insert("dispatch_attempted".into(), json!(dp.attempted != 0));
                        o.insert("dispatch_launched".into(), json!(dp.launched != 0));
                        o.insert("dispatch_success".into(), json!(dp.success != 0));
                        o.insert("dispatch_last_step".into(), json!(dp.last_step));
                        o.insert("dispatch_flags".into(), json!(f));
                        o.insert("dispatch_vmxon_rc".into(), json!(dp.vmxon_rc));
                        o.insert("dispatch_vmclear_rc".into(), json!(dp.vmclear_rc));
                        o.insert("dispatch_vmptrld_rc".into(), json!(dp.vmptrld_rc));
                        o.insert("dispatch_vm_launch_rc".into(), json!(dp.vm_launch_rc));
                        o.insert("dispatch_vm_resume_rc".into(), json!(dp.vm_resume_rc));
                        o.insert("dispatch_vm_instruction_error".into(), json!(dp.vm_instruction_error));
                        o.insert("dispatch_exit_count".into(), json!(dp.exit_count));
                        o.insert("dispatch_exits_handled".into(), json!(dp.exits_handled));
                        o.insert("dispatch_first_exit_reason".into(), json!(dp.first_exit_reason));
                        o.insert("dispatch_last_exit_reason".into(), json!(dp.last_exit_reason));
                        o.insert("dispatch_reason_bitmap".into(), json!(dp.reason_bitmap));
                        o.insert("dispatch_last_qualification".into(), json!(dp.last_qualification));
                        o.insert("dispatch_last_intr_info".into(), json!(dp.last_intr_info));
                        o.insert("dispatch_last_guest_rip".into(), json!(dp.last_guest_rip));
                        o.insert("dispatch_last_guest_rsp".into(), json!(dp.last_guest_rsp));
                        o.insert("dispatch_guest_cr0".into(), json!(dp.guest_cr0));
                        o.insert("dispatch_guest_cr4".into(), json!(dp.guest_cr4));
                        o.insert("dispatch_cr4_before".into(), json!(dp.cr4_before));
                        o.insert("dispatch_cr4_after".into(), json!(dp.cr4_after));
                        o.insert("dispatch_fields_written".into(), json!(dp.fields_written));
                        o.insert("dispatch_fields_verified".into(), json!(dp.fields_verified));
                        o.insert("dispatch_failed_field".into(), json!(dp.failed_field));
                        o.insert("dispatch_cpuid_exit".into(), json!((f & QW_HVM_DP_F_EXIT_CPUID) != 0));
                        o.insert("dispatch_vmcall_exit".into(), json!((f & QW_HVM_DP_F_EXIT_VMCALL) != 0));
                        o.insert("dispatch_cleanup_ok".into(), json!((f & QW_HVM_DP_F_CLEANUP_OK) != 0));
                        o.insert("note".into(), json!(if dp.success != 0 {
                            "HVM 驱动在线（阶段八：受控 VMLAUNCH 后 CPUID VM-exit 分发并 VMRESUME，随后 VMCALL 退出并清理，未持久驻留根模式）"
                        } else if dp.attempted != 0 {
                            "HVM 驱动在线（阶段八：受控 VM-exit 分发未成功，请查看退出原因、分发计数与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段八：受控 VM-exit 分发入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段七：读取最近一次受控 VMLAUNCH 自检结果。
                if let Some(ln) = read_launch_raw() {
                    let f = ln.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(ln.stage));
                        o.insert("launch_available".into(), json!(true));
                        o.insert("launch_attempted".into(), json!(ln.attempted != 0));
                        o.insert("launch_launched".into(), json!(ln.launched != 0));
                        o.insert("launch_success".into(), json!(ln.success != 0));
                        o.insert("launch_last_step".into(), json!(ln.last_step));
                        o.insert("launch_flags".into(), json!(f));
                        o.insert("launch_vmxon_rc".into(), json!(ln.vmxon_rc));
                        o.insert("launch_vmclear_rc".into(), json!(ln.vmclear_rc));
                        o.insert("launch_vmptrld_rc".into(), json!(ln.vmptrld_rc));
                        o.insert("launch_vm_launch_rc".into(), json!(ln.vm_launch_rc));
                        o.insert("launch_vm_instruction_error".into(), json!(ln.vm_instruction_error));
                        o.insert("launch_vm_exit_reason".into(), json!(ln.vm_exit_reason));
                        o.insert("launch_vm_exit_qualification".into(), json!(ln.vm_exit_qualification));
                        o.insert("launch_vm_exit_intr_info".into(), json!(ln.vm_exit_intr_info));
                        o.insert("launch_guest_rip_at_exit".into(), json!(ln.guest_rip_at_exit));
                        o.insert("launch_guest_rsp_at_exit".into(), json!(ln.guest_rsp_at_exit));
                        o.insert("launch_guest_cr0".into(), json!(ln.guest_cr0));
                        o.insert("launch_guest_cr4".into(), json!(ln.guest_cr4));
                        o.insert("launch_cr4_before".into(), json!(ln.cr4_before));
                        o.insert("launch_cr4_after".into(), json!(ln.cr4_after));
                        o.insert("launch_fields_written".into(), json!(ln.fields_written));
                        o.insert("launch_fields_verified".into(), json!(ln.fields_verified));
                        o.insert("launch_failed_field".into(), json!(ln.failed_field));
                        o.insert("launch_exit_count".into(), json!(ln.exit_count));
                        o.insert("launch_vmcall_exit".into(), json!((f & QW_HVM_LN_F_EXIT_VMCALL) != 0));
                        o.insert("launch_cleanup_ok".into(), json!((f & QW_HVM_LN_F_CLEANUP_OK) != 0));
                        o.insert("note".into(), json!(if ln.success != 0 {
                            "HVM 驱动在线（阶段七：受控 VMLAUNCH 成功进入客户机、VMCALL 触发真实 VM-exit 并已 VMXOFF/恢复 CR4，未持久驻留根模式）"
                        } else if ln.attempted != 0 {
                            "HVM 驱动在线（阶段七：受控 VMLAUNCH 未成功，请查看退出原因、步骤与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段七：受控 VMLAUNCH 自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段九：读取最近一次持久 VMX 根模式循环分发结果。
                if let Some(ps) = read_persist_raw() {
                    let f = ps.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(ps.stage));
                        o.insert("persist_available".into(), json!(true));
                        o.insert("persist_attempted".into(), json!(ps.attempted != 0));
                        o.insert("persist_launched".into(), json!(ps.launched != 0));
                        o.insert("persist_running".into(), json!(ps.running != 0));
                        o.insert("persist_success".into(), json!(ps.success != 0));
                        o.insert("persist_stop_requested".into(), json!(ps.stop_requested != 0));
                        o.insert("persist_stop_reason".into(), json!(ps.stop_reason));
                        o.insert("persist_iterations".into(), json!(ps.iterations));
                        o.insert("persist_target_iterations".into(), json!(ps.target_iterations));
                        o.insert("persist_cpuid_exits".into(), json!(ps.cpuid_exits));
                        o.insert("persist_vmcall_exits".into(), json!(ps.vmcall_exits));
                        o.insert("persist_hlt_exits".into(), json!(ps.hlt_exits));
                        o.insert("persist_exit_count".into(), json!(ps.exit_count));
                        o.insert("persist_exits_handled".into(), json!(ps.exits_handled));
                        o.insert("persist_first_exit_reason".into(), json!(ps.first_exit_reason));
                        o.insert("persist_last_exit_reason".into(), json!(ps.last_exit_reason));
                        o.insert("persist_reason_bitmap".into(), json!(ps.reason_bitmap));
                        o.insert("persist_last_qualification".into(), json!(ps.last_qualification));
                        o.insert("persist_last_intr_info".into(), json!(ps.last_intr_info));
                        o.insert("persist_last_guest_rip".into(), json!(ps.last_guest_rip));
                        o.insert("persist_last_guest_rsp".into(), json!(ps.last_guest_rsp));
                        o.insert("persist_guest_cr0".into(), json!(ps.guest_cr0));
                        o.insert("persist_guest_cr4".into(), json!(ps.guest_cr4));
                        o.insert("persist_cr4_before".into(), json!(ps.cr4_before));
                        o.insert("persist_cr4_after".into(), json!(ps.cr4_after));
                        o.insert("persist_vmxon_rc".into(), json!(ps.vmxon_rc));
                        o.insert("persist_vmclear_rc".into(), json!(ps.vmclear_rc));
                        o.insert("persist_vmptrld_rc".into(), json!(ps.vmptrld_rc));
                        o.insert("persist_vm_launch_rc".into(), json!(ps.vm_launch_rc));
                        o.insert("persist_vm_resume_rc".into(), json!(ps.vm_resume_rc));
                        o.insert("persist_vm_instruction_error".into(), json!(ps.vm_instruction_error));
                        o.insert("persist_fields_written".into(), json!(ps.fields_written));
                        o.insert("persist_fields_verified".into(), json!(ps.fields_verified));
                        o.insert("persist_failed_field".into(), json!(ps.failed_field));
                        o.insert("persist_start_tick".into(), json!(ps.start_tick));
                        o.insert("persist_end_tick".into(), json!(ps.end_tick));
                        o.insert("persist_last_step".into(), json!(ps.last_step));
                        o.insert("persist_flags".into(), json!(f));
                        o.insert("persist_cpuid_exit".into(), json!((f & QW_HVM_PS_F_EXIT_CPUID) != 0));
                        o.insert("persist_vmcall_exit".into(), json!((f & QW_HVM_PS_F_EXIT_VMCALL) != 0));
                        o.insert("persist_hlt_exit".into(), json!((f & QW_HVM_PS_F_EXIT_HLT) != 0));
                        o.insert("persist_cleanup_ok".into(), json!((f & QW_HVM_PS_F_CLEANUP_OK) != 0));
                        o.insert("persist_persistent_loop".into(), json!((f & QW_HVM_PS_F_PERSISTENT_LOOP) != 0));
                        o.insert("persist_auto_stopped".into(), json!((f & QW_HVM_PS_F_AUTO_STOPPED) != 0));
                        o.insert("persist_user_stopped".into(), json!((f & QW_HVM_PS_F_USER_STOPPED) != 0));
                        o.insert("persist_hlt_unavailable".into(), json!((f & QW_HVM_PS_F_HLT_UNAVAILABLE) != 0));
                        o.insert("note".into(), json!(if ps.success != 0 {
                            "HVM 驱动在线（阶段九：专用线程持久 VMX 根模式循环分发成功，多轮 CPUID/VMCALL/HLT 退出均分发并 VMRESUME，达到轮次上限后已 VMXOFF/恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if ps.attempted != 0 {
                            "HVM 驱动在线（阶段九：持久根模式循环分发未成功，请查看轮次、退出计数、步骤与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段九：持久根模式循环分发入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段十：读取最近一次保护策略与 CPUID 仿真持久分发结果。
                if let Some(pr) = read_protect_raw() {
                    let f = pr.flags;
                    if let Some(o) = out.as_object_mut() {
                        let stage = pr.stage;
                        o.insert("stage".into(), json!(stage));
                        o.insert("mode".into(), json!("hvm-protect-policy"));
                        o.insert("protect_available".into(), json!(true));
                        o.insert("protect_attempted".into(), json!(pr.attempted != 0));
                        o.insert("protect_launched".into(), json!(pr.launched != 0));
                        o.insert("protect_running".into(), json!(pr.running != 0));
                        o.insert("protect_success".into(), json!(pr.success != 0));
                        o.insert("protect_stop_requested".into(), json!(pr.stop_requested != 0));
                        o.insert("protect_stop_reason".into(), json!(pr.stop_reason));
                        o.insert("protect_iterations".into(), json!(pr.iterations));
                        o.insert("protect_target_iterations".into(), json!(pr.target_iterations));
                        o.insert("protect_cpuid_exits".into(), json!(pr.cpuid_exits));
                        o.insert("protect_vmcall_exits".into(), json!(pr.vmcall_exits));
                        o.insert("protect_hlt_exits".into(), json!(pr.hlt_exits));
                        o.insert("protect_exit_count".into(), json!(pr.exit_count));
                        o.insert("protect_exits_handled".into(), json!(pr.exits_handled));
                        o.insert("protect_leaf1_hits".into(), json!(pr.leaf1_hits));
                        o.insert("protect_vendor_leaves".into(), json!(pr.vendor_leaves));
                        o.insert("protect_interface_leaves".into(), json!(pr.interface_leaves));
                        o.insert("protect_blocked_leaves".into(), json!(pr.blocked_leaves));
                        o.insert("protect_passthrough_leaves".into(), json!(pr.passthrough_leaves));
                        o.insert("protect_hypervisor_bit_seen".into(), json!(pr.hypervisor_bit_seen));
                        o.insert("protect_gpr_checks".into(), json!(pr.gpr_checks));
                        o.insert("protect_gpr_mismatches".into(), json!(pr.gpr_mismatches));
                        o.insert("protect_first_exit_reason".into(), json!(pr.first_exit_reason));
                        o.insert("protect_last_exit_reason".into(), json!(pr.last_exit_reason));
                        o.insert("protect_reason_bitmap".into(), json!(pr.reason_bitmap));
                        o.insert("protect_last_guest_rip".into(), json!(pr.last_guest_rip));
                        o.insert("protect_last_guest_rsp".into(), json!(pr.last_guest_rsp));
                        o.insert("protect_last_qualification".into(), json!(pr.last_qualification));
                        o.insert("protect_last_intr_info".into(), json!(pr.last_intr_info));
                        o.insert("protect_guest_cr0".into(), json!(pr.guest_cr0));
                        o.insert("protect_guest_cr4".into(), json!(pr.guest_cr4));
                        o.insert("protect_cr4_before".into(), json!(pr.cr4_before));
                        o.insert("protect_cr4_after".into(), json!(pr.cr4_after));
                        o.insert("protect_vmxon_rc".into(), json!(pr.vmxon_rc));
                        o.insert("protect_vmclear_rc".into(), json!(pr.vmclear_rc));
                        o.insert("protect_vmptrld_rc".into(), json!(pr.vmptrld_rc));
                        o.insert("protect_vm_launch_rc".into(), json!(pr.vm_launch_rc));
                        o.insert("protect_vm_resume_rc".into(), json!(pr.vm_resume_rc));
                        o.insert("protect_vm_instruction_error".into(), json!(pr.vm_instruction_error));
                        o.insert("protect_fields_written".into(), json!(pr.fields_written));
                        o.insert("protect_fields_verified".into(), json!(pr.fields_verified));
                        o.insert("protect_failed_field".into(), json!(pr.failed_field));
                        o.insert("protect_start_tick".into(), json!(pr.start_tick));
                        o.insert("protect_end_tick".into(), json!(pr.end_tick));
                        o.insert("protect_last_step".into(), json!(pr.last_step));
                        o.insert("protect_flags".into(), json!(f));
                        o.insert("protect_cpuid_emulated".into(), json!((f & QW_HVM_PR_F_CPUID_EMULATED) != 0));
                        o.insert("protect_hypervisor_hidden".into(), json!((f & QW_HVM_PR_F_HYPERVISOR_HIDDEN) != 0));
                        o.insert("protect_hypervisor_leaf_blocked".into(), json!((f & QW_HVM_PR_F_HYPERVISOR_LEAF_BLOCKED) != 0));
                        o.insert("protect_gpr_preserved".into(), json!((f & QW_HVM_PR_F_GPR_PRESERVED) != 0));
                        o.insert("protect_gpr_mismatch".into(), json!((f & QW_HVM_PR_F_GPR_MISMATCH) != 0));
                        o.insert("protect_policy_active".into(), json!((f & QW_HVM_PR_F_POLICY_ACTIVE) != 0));
                        o.insert("protect_cleanup_ok".into(), json!((f & QW_HVM_PR_F_CLEANUP_OK) != 0));
                        o.insert("protect_persistent_loop".into(), json!((f & QW_HVM_PR_F_PERSISTENT_LOOP) != 0));
                        o.insert("protect_hlt_unavailable".into(), json!((f & QW_HVM_PR_F_HLT_UNAVAILABLE) != 0));
                        o.insert("note".into(), json!(if pr.success != 0 {
                            "HVM 驱动在线（阶段十：完整 GPR 保存/恢复、CPUID 仿真隐藏 hypervisor 位并阻断未知 hypervisor leaf，保护策略多轮退出分发成功，达到轮次上限后已 VMXOFF/恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if pr.attempted != 0 {
                            "HVM 驱动在线（阶段十：保护策略与 CPUID 仿真分发未成功，请查看轮次、退出计数、GPR 校验与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段十：保护策略与 CPUID 仿真分发入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段十一：读取最近一次 EPT 写保护守卫自检结果。
                if let Some(gd) = read_guard_raw() {
                    let f = gd.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(gd.stage));
                        o.insert("mode".into(), json!("hvm-ept-guard"));
                        o.insert("guard_available".into(), json!(true));
                        o.insert("guard_attempted".into(), json!(gd.attempted != 0));
                        o.insert("guard_launched".into(), json!(gd.launched != 0));
                        o.insert("guard_running".into(), json!(gd.running != 0));
                        o.insert("guard_success".into(), json!(gd.success != 0));
                        o.insert("guard_stop_requested".into(), json!(gd.stop_requested != 0));
                        o.insert("guard_stop_reason".into(), json!(gd.stop_reason));
                        o.insert("guard_iterations".into(), json!(gd.iterations));
                        o.insert("guard_target_iterations".into(), json!(gd.target_iterations));
                        o.insert("guard_ept_violations".into(), json!(gd.ept_violations));
                        o.insert("guard_vmcall_exits".into(), json!(gd.vmcall_exits));
                        o.insert("guard_exit_count".into(), json!(gd.exit_count));
                        o.insert("guard_exits_handled".into(), json!(gd.exits_handled));
                        o.insert("guard_guard_page_gpa".into(), json!(gd.guard_page_gpa));
                        o.insert("guard_guard_base_2m".into(), json!(gd.guard_base_2m));
                        o.insert("guard_guard_pd_index".into(), json!(gd.guard_pd_index));
                        o.insert("guard_guard_pte_index".into(), json!(gd.guard_pte_index));
                        o.insert("guard_ept_pde_before".into(), json!(gd.ept_pde_before));
                        o.insert("guard_ept_pde_after".into(), json!(gd.ept_pde_after));
                        o.insert("guard_ept_pte_before".into(), json!(gd.ept_pte_before));
                        o.insert("guard_ept_pte_after".into(), json!(gd.ept_pte_after));
                        o.insert("guard_ept_pte_read_back".into(), json!(gd.ept_pte_read_back));
                        o.insert("guard_guard_initial".into(), json!(gd.guard_initial));
                        o.insert("guard_guard_before_violation".into(), json!(gd.guard_before_violation));
                        o.insert("guard_guard_final".into(), json!(gd.guard_final));
                        o.insert("guard_gpr_checks".into(), json!(gd.gpr_checks));
                        o.insert("guard_gpr_mismatches".into(), json!(gd.gpr_mismatches));
                        o.insert("guard_first_exit_reason".into(), json!(gd.first_exit_reason));
                        o.insert("guard_last_exit_reason".into(), json!(gd.last_exit_reason));
                        o.insert("guard_reason_bitmap".into(), json!(gd.reason_bitmap));
                        o.insert("guard_last_guest_rip".into(), json!(gd.last_guest_rip));
                        o.insert("guard_last_qualification".into(), json!(gd.last_qualification));
                        o.insert("guard_last_guest_linear".into(), json!(gd.last_guest_linear));
                        o.insert("guard_last_guest_phys".into(), json!(gd.last_guest_phys));
                        o.insert("guard_vmxon_rc".into(), json!(gd.vmxon_rc));
                        o.insert("guard_vmclear_rc".into(), json!(gd.vmclear_rc));
                        o.insert("guard_vmptrld_rc".into(), json!(gd.vmptrld_rc));
                        o.insert("guard_vm_launch_rc".into(), json!(gd.vm_launch_rc));
                        o.insert("guard_vm_resume_rc".into(), json!(gd.vm_resume_rc));
                        o.insert("guard_vm_instruction_error".into(), json!(gd.vm_instruction_error));
                        o.insert("guard_fields_written".into(), json!(gd.fields_written));
                        o.insert("guard_fields_verified".into(), json!(gd.fields_verified));
                        o.insert("guard_failed_field".into(), json!(gd.failed_field));
                        o.insert("guard_cr4_before".into(), json!(gd.cr4_before));
                        o.insert("guard_cr4_after".into(), json!(gd.cr4_after));
                        o.insert("guard_start_tick".into(), json!(gd.start_tick));
                        o.insert("guard_end_tick".into(), json!(gd.end_tick));
                        o.insert("guard_last_step".into(), json!(gd.last_step));
                        o.insert("guard_flags".into(), json!(gd.flags));
                        o.insert("guard_cleanup_ok".into(), json!((f & QW_HVM_GD_F_CLEANUP_OK) != 0));
                        o.insert("guard_exit_ept".into(), json!((f & QW_HVM_GD_F_EXIT_EPT) != 0));
                        o.insert("guard_exit_vmcall".into(), json!((f & QW_HVM_GD_F_EXIT_VMCALL) != 0));
                        o.insert("guard_write_blocked".into(), json!((f & QW_HVM_GD_F_WRITE_BLOCKED) != 0));
                        o.insert("guard_guard_intact".into(), json!((f & QW_HVM_GD_F_GUARD_INTACT) != 0));
                        o.insert("guard_gpr_preserved".into(), json!((f & QW_HVM_GD_F_GPR_PRESERVED) != 0));
                        o.insert("guard_gpr_mismatch".into(), json!((f & QW_HVM_GD_F_GPR_MISMATCH) != 0));
                        o.insert("guard_guard_corrupt".into(), json!((f & QW_HVM_GD_F_GUARD_CORRUPT) != 0));
                        o.insert("guard_policy_active".into(), json!((f & QW_HVM_GD_F_POLICY_ACTIVE) != 0));
                        o.insert("guard_persistent_loop".into(), json!((f & QW_HVM_GD_F_PERSISTENT_LOOP) != 0));
                        o.insert("guard_auto_stopped".into(), json!((f & QW_HVM_GD_F_AUTO_STOPPED) != 0));
                        o.insert("guard_user_stopped".into(), json!((f & QW_HVM_GD_F_USER_STOPPED) != 0));
                        o.insert("guard_ept_restored".into(), json!((f & QW_HVM_GD_F_EPT_RESTORED) != 0));
                        o.insert("guard_ept_split_ok".into(), json!((f & QW_HVM_GD_F_EPT_SPLIT_OK) != 0));
                        o.insert("guard_invept_done".into(), json!((f & QW_HVM_GD_F_INVEPT_DONE) != 0));
                        o.insert("guard_invept_unavailable".into(), json!((f & QW_HVM_GD_F_INVEPT_UNAVAILABLE) != 0));
                        o.insert("guard_ept_split_failed".into(), json!((f & QW_HVM_GD_F_EPT_SPLIT_FAILED) != 0));
                        o.insert("guard_ept_restore_failed".into(), json!((f & QW_HVM_GD_F_EPT_RESTORE_FAILED) != 0));
                        o.insert("note".into(), json!(if gd.success != 0 {
                            "HVM 驱动在线（阶段十一：EPT 4KB 写保护守卫自检成功，客户机写入被 EPT violation 拦截并跳过，数据哨兵与全部 GPR 保持，已恢复 EPT 大页项并 VMXOFF/恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if gd.attempted != 0 {
                            "HVM 驱动在线（阶段十一：EPT 写保护守卫自检未成功，请查看 EPT 违规次数、写拦截、数据完整、GPR 与 EPT 恢复状态）"
                        } else {
                            "HVM 驱动在线（阶段十一：EPT 写保护守卫自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段十二：读取最近一次 MSR 位图拦截自检结果。
                if let Some(md) = read_msr_raw() {
                    let f = md.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(md.stage));
                        o.insert("mode".into(), json!("hvm-msr-intercept"));
                        o.insert("msr_available".into(), json!(true));
                        o.insert("msr_version".into(), json!(md.version));
                        o.insert("msr_stage".into(), json!(md.stage));
                        o.insert("msr_attempted".into(), json!(md.attempted != 0));
                        o.insert("msr_launched".into(), json!(md.launched != 0));
                        o.insert("msr_running".into(), json!(md.running != 0));
                        o.insert("msr_success".into(), json!(md.success != 0));
                        o.insert("msr_stop_requested".into(), json!(md.stop_requested != 0));
                        o.insert("msr_stop_reason".into(), json!(md.stop_reason));
                        o.insert("msr_iterations".into(), json!(md.iterations));
                        o.insert("msr_target_iterations".into(), json!(md.target_iterations));
                        o.insert("msr_read_exits".into(), json!(md.msr_read_exits));
                        o.insert("msr_write_exits".into(), json!(md.msr_write_exits));
                        o.insert("msr_vmcall_exits".into(), json!(md.vmcall_exits));
                        o.insert("msr_exit_count".into(), json!(md.exit_count));
                        o.insert("msr_exits_handled".into(), json!(md.exits_handled));
                        o.insert("msr_bitmap_pa".into(), json!(md.msr_bitmap_pa));
                        o.insert("msr_index".into(), json!(md.msr_index));
                        o.insert("msr_read_bitmap_byte".into(), json!(md.read_bitmap_byte));
                        o.insert("msr_read_bitmap_mask".into(), json!(md.read_bitmap_mask));
                        o.insert("msr_write_bitmap_byte".into(), json!(md.write_bitmap_byte));
                        o.insert("msr_write_bitmap_mask".into(), json!(md.write_bitmap_mask));
                        o.insert("msr_feature_control_before".into(), json!(md.feature_control_before));
                        o.insert("msr_feature_control_after".into(), json!(md.feature_control_after));
                        o.insert("msr_emulated_value".into(), json!(md.emulated_value));
                        o.insert("msr_observed_rax".into(), json!(md.observed_rax));
                        o.insert("msr_observed_rdx".into(), json!(md.observed_rdx));
                        o.insert("msr_write_attempt_eax".into(), json!(md.write_attempt_eax));
                        o.insert("msr_write_attempt_edx".into(), json!(md.write_attempt_edx));
                        o.insert("msr_gpr_checks".into(), json!(md.gpr_checks));
                        o.insert("msr_gpr_mismatches".into(), json!(md.gpr_mismatches));
                        o.insert("msr_first_exit_reason".into(), json!(md.first_exit_reason));
                        o.insert("msr_last_exit_reason".into(), json!(md.last_exit_reason));
                        o.insert("msr_reason_bitmap".into(), json!(md.reason_bitmap));
                        o.insert("msr_last_guest_rip".into(), json!(md.last_guest_rip));
                        o.insert("msr_last_qualification".into(), json!(md.last_qualification));
                        o.insert("msr_last_guest_linear".into(), json!(md.last_guest_linear));
                        o.insert("msr_last_guest_phys".into(), json!(md.last_guest_phys));
                        o.insert("msr_vmxon_rc".into(), json!(md.vmxon_rc));
                        o.insert("msr_vmclear_rc".into(), json!(md.vmclear_rc));
                        o.insert("msr_vmptrld_rc".into(), json!(md.vmptrld_rc));
                        o.insert("msr_vm_launch_rc".into(), json!(md.vm_launch_rc));
                        o.insert("msr_vm_resume_rc".into(), json!(md.vm_resume_rc));
                        o.insert("msr_vm_instruction_error".into(), json!(md.vm_instruction_error));
                        o.insert("msr_fields_written".into(), json!(md.fields_written));
                        o.insert("msr_fields_verified".into(), json!(md.fields_verified));
                        o.insert("msr_failed_field".into(), json!(md.failed_field));
                        o.insert("msr_cr4_before".into(), json!(md.cr4_before));
                        o.insert("msr_cr4_after".into(), json!(md.cr4_after));
                        o.insert("msr_start_tick".into(), json!(md.start_tick));
                        o.insert("msr_end_tick".into(), json!(md.end_tick));
                        o.insert("msr_last_step".into(), json!(md.last_step));
                        o.insert("msr_flags".into(), json!(md.flags));
                        o.insert("msr_exit_msr_read".into(), json!((f & QW_HVM_MS_F_EXIT_MSR_READ) != 0));
                        o.insert("msr_exit_msr_write".into(), json!((f & QW_HVM_MS_F_EXIT_MSR_WRITE) != 0));
                        o.insert("msr_exit_vmcall".into(), json!((f & QW_HVM_MS_F_EXIT_VMCALL) != 0));
                        o.insert("msr_bitmap_ready".into(), json!((f & QW_HVM_MS_F_BITMAP_READY) != 0));
                        o.insert("msr_bitmap_unavailable".into(), json!((f & QW_HVM_MS_F_BITMAP_UNAVAILABLE) != 0));
                        o.insert("msr_read_intercepted".into(), json!((f & QW_HVM_MS_F_READ_INTERCEPTED) != 0));
                        o.insert("msr_write_intercepted".into(), json!((f & QW_HVM_MS_F_WRITE_INTERCEPTED) != 0));
                        o.insert("msr_read_emulated".into(), json!((f & QW_HVM_MS_F_READ_EMULATED) != 0));
                        o.insert("msr_write_blocked".into(), json!((f & QW_HVM_MS_F_WRITE_BLOCKED) != 0));
                        o.insert("msr_msr_unchanged".into(), json!((f & QW_HVM_MS_F_MSR_UNCHANGED) != 0));
                        o.insert("msr_gpr_preserved".into(), json!((f & QW_HVM_MS_F_GPR_PRESERVED) != 0));
                        o.insert("msr_gpr_mismatch".into(), json!((f & QW_HVM_MS_F_GPR_MISMATCH) != 0));
                        o.insert("msr_policy_active".into(), json!((f & QW_HVM_MS_F_POLICY_ACTIVE) != 0));
                        o.insert("msr_persistent_loop".into(), json!((f & QW_HVM_MS_F_PERSISTENT_LOOP) != 0));
                        o.insert("msr_auto_stopped".into(), json!((f & QW_HVM_MS_F_AUTO_STOPPED) != 0));
                        o.insert("msr_user_stopped".into(), json!((f & QW_HVM_MS_F_USER_STOPPED) != 0));
                        o.insert("msr_cleanup_ok".into(), json!((f & QW_HVM_MS_F_CLEANUP_OK) != 0));
                        o.insert("msr_msr_mismatch".into(), json!((f & QW_HVM_MS_F_MSR_MISMATCH) != 0));
                        o.insert("note".into(), json!(if md.success != 0 {
                            "HVM 驱动在线（阶段十二：MSR 位图拦截与 RDMSR/WRMSR 仿真自检成功，客户机读取 IA32_FEATURE_CONTROL 被仿真隐藏 VMX 能力、写入被拦截未改宿主机 MSR，全部 GPR 与哨兵保持，已清理位图并 VMXOFF/恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if md.attempted != 0 {
                            "HVM 驱动在线（阶段十二：MSR 位图拦截自检未成功，请查看 RDMSR/WRMSR 退出、仿真值、写拦截、MSR 是否变化与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段十二：MSR 位图拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段十三：读取最近一次 I/O 端口位图拦截自检结果。
                if let Some(io) = read_io_raw() {
                    let f = io.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(io.stage));
                        o.insert("mode".into(), json!("hvm-io-bitmap"));
                        o.insert("io_available".into(), json!(true));
                        o.insert("io_version".into(), json!(io.version));
                        o.insert("io_stage".into(), json!(io.stage));
                        o.insert("io_attempted".into(), json!(io.attempted != 0));
                        o.insert("io_launched".into(), json!(io.launched != 0));
                        o.insert("io_running".into(), json!(io.running != 0));
                        o.insert("io_success".into(), json!(io.success != 0));
                        o.insert("io_stop_requested".into(), json!(io.stop_requested != 0));
                        o.insert("io_stop_reason".into(), json!(io.stop_reason));
                        o.insert("io_iterations".into(), json!(io.iterations));
                        o.insert("io_target_iterations".into(), json!(io.target_iterations));
                        o.insert("io_read_exits".into(), json!(io.io_read_exits));
                        o.insert("io_write_exits".into(), json!(io.io_write_exits));
                        o.insert("io_vmcall_exits".into(), json!(io.vmcall_exits));
                        o.insert("io_exit_count".into(), json!(io.exit_count));
                        o.insert("io_exits_handled".into(), json!(io.exits_handled));
                        o.insert("io_bitmap_a_pa".into(), json!(io.io_bitmap_a_pa));
                        o.insert("io_bitmap_b_pa".into(), json!(io.io_bitmap_b_pa));
                        o.insert("io_port".into(), json!(io.io_port));
                        o.insert("io_bitmap_byte".into(), json!(io.bitmap_byte));
                        o.insert("io_bitmap_mask".into(), json!(io.bitmap_mask));
                        o.insert("io_bitmap_byte_value".into(), json!(io.bitmap_byte_value));
                        o.insert("io_read_qualification".into(), json!(io.read_qualification));
                        o.insert("io_write_qualification".into(), json!(io.write_qualification));
                        o.insert("io_read_rax_before".into(), json!(io.read_rax_before));
                        o.insert("io_read_rax_after".into(), json!(io.read_rax_after));
                        o.insert("io_emulated_read".into(), json!(io.emulated_read));
                        o.insert("io_write_attempt_rax".into(), json!(io.write_attempt_rax));
                        o.insert("io_observed_rax".into(), json!(io.observed_rax));
                        o.insert("io_observed_rbx".into(), json!(io.observed_rbx));
                        o.insert("io_observed_rdx".into(), json!(io.observed_rdx));
                        o.insert("io_write_blocked_count".into(), json!(io.write_blocked_count));
                        o.insert("io_gpr_checks".into(), json!(io.gpr_checks));
                        o.insert("io_gpr_mismatches".into(), json!(io.gpr_mismatches));
                        o.insert("io_first_exit_reason".into(), json!(io.first_exit_reason));
                        o.insert("io_last_exit_reason".into(), json!(io.last_exit_reason));
                        o.insert("io_reason_bitmap".into(), json!(io.reason_bitmap));
                        o.insert("io_last_guest_rip".into(), json!(io.last_guest_rip));
                        o.insert("io_last_qualification".into(), json!(io.last_qualification));
                        o.insert("io_vmxon_rc".into(), json!(io.vmxon_rc));
                        o.insert("io_vmclear_rc".into(), json!(io.vmclear_rc));
                        o.insert("io_vmptrld_rc".into(), json!(io.vmptrld_rc));
                        o.insert("io_vm_launch_rc".into(), json!(io.vm_launch_rc));
                        o.insert("io_vm_resume_rc".into(), json!(io.vm_resume_rc));
                        o.insert("io_vm_instruction_error".into(), json!(io.vm_instruction_error));
                        o.insert("io_fields_written".into(), json!(io.fields_written));
                        o.insert("io_fields_verified".into(), json!(io.fields_verified));
                        o.insert("io_failed_field".into(), json!(io.failed_field));
                        o.insert("io_cr4_before".into(), json!(io.cr4_before));
                        o.insert("io_cr4_after".into(), json!(io.cr4_after));
                        o.insert("io_start_tick".into(), json!(io.start_tick));
                        o.insert("io_end_tick".into(), json!(io.end_tick));
                        o.insert("io_last_step".into(), json!(io.last_step));
                        o.insert("io_flags".into(), json!(io.flags));
                        o.insert("io_exit_io_read".into(), json!((f & QW_HVM_IO_F_EXIT_IO_READ) != 0));
                        o.insert("io_exit_io_write".into(), json!((f & QW_HVM_IO_F_EXIT_IO_WRITE) != 0));
                        o.insert("io_exit_vmcall".into(), json!((f & QW_HVM_IO_F_EXIT_VMCALL) != 0));
                        o.insert("io_bitmap_ready".into(), json!((f & QW_HVM_IO_F_BITMAP_READY) != 0));
                        o.insert("io_bitmap_unavailable".into(), json!((f & QW_HVM_IO_F_BITMAP_UNAVAILABLE) != 0));
                        o.insert("io_read_intercepted".into(), json!((f & QW_HVM_IO_F_READ_INTERCEPTED) != 0));
                        o.insert("io_write_intercepted".into(), json!((f & QW_HVM_IO_F_WRITE_INTERCEPTED) != 0));
                        o.insert("io_read_emulated".into(), json!((f & QW_HVM_IO_F_READ_EMULATED) != 0));
                        o.insert("io_write_blocked".into(), json!((f & QW_HVM_IO_F_WRITE_BLOCKED) != 0));
                        o.insert("io_write_skipped".into(), json!((f & QW_HVM_IO_F_WRITE_SKIPPED) != 0));
                        o.insert("io_port_match".into(), json!((f & QW_HVM_IO_F_PORT_MATCH) != 0));
                        o.insert("io_gpr_preserved".into(), json!((f & QW_HVM_IO_F_GPR_PRESERVED) != 0));
                        o.insert("io_gpr_mismatch".into(), json!((f & QW_HVM_IO_F_GPR_MISMATCH) != 0));
                        o.insert("io_policy_active".into(), json!((f & QW_HVM_IO_F_POLICY_ACTIVE) != 0));
                        o.insert("io_persistent_loop".into(), json!((f & QW_HVM_IO_F_PERSISTENT_LOOP) != 0));
                        o.insert("io_auto_stopped".into(), json!((f & QW_HVM_IO_F_AUTO_STOPPED) != 0));
                        o.insert("io_user_stopped".into(), json!((f & QW_HVM_IO_F_USER_STOPPED) != 0));
                        o.insert("io_cleanup_ok".into(), json!((f & QW_HVM_IO_F_CLEANUP_OK) != 0));
                        o.insert("io_io_mismatch".into(), json!((f & QW_HVM_IO_F_IO_MISMATCH) != 0));
                        o.insert("note".into(), json!(if io.success != 0 {
                            "HVM 驱动在线（阶段十三：I/O 端口位图拦截与 IN/OUT 仿真自检成功，端口 0x80 的 IN/OUT 均被拦截，IN 仿真返回 0x5A、OUT 跳过未执行，全部 GPR 保持，已清空位图位并 VMXOFF/恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if io.attempted != 0 {
                            "HVM 驱动在线（阶段十三：I/O 位图拦截自检未成功，请查看 IN/OUT 退出、端口号、位图位、仿真值、写跳过与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段十三：I/O 位图拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段十四：读取最近一次 CR0/CR4 guest/host mask 写保护拦截自检结果。
                if let Some(cr) = read_cr_raw() {
                    let f = cr.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(cr.stage));
                        o.insert("mode".into(), json!("hvm-cr-mask"));
                        o.insert("cr_available".into(), json!(true));
                        o.insert("cr_version".into(), json!(cr.version));
                        o.insert("cr_stage".into(), json!(cr.stage));
                        o.insert("cr_attempted".into(), json!(cr.attempted != 0));
                        o.insert("cr_launched".into(), json!(cr.launched != 0));
                        o.insert("cr_running".into(), json!(cr.running != 0));
                        o.insert("cr_success".into(), json!(cr.success != 0));
                        o.insert("cr_stop_requested".into(), json!(cr.stop_requested != 0));
                        o.insert("cr_stop_reason".into(), json!(cr.stop_reason));
                        o.insert("cr_iterations".into(), json!(cr.iterations));
                        o.insert("cr_target_iterations".into(), json!(cr.target_iterations));
                        o.insert("cr_cr0_exits".into(), json!(cr.cr0_exits));
                        o.insert("cr_cr4_exits".into(), json!(cr.cr4_exits));
                        o.insert("cr_vmcall_exits".into(), json!(cr.vmcall_exits));
                        o.insert("cr_exit_count".into(), json!(cr.exit_count));
                        o.insert("cr_exits_handled".into(), json!(cr.exits_handled));
                        o.insert("cr_cr0_mask".into(), json!(cr.cr0_mask));
                        o.insert("cr_cr0_shadow".into(), json!(cr.cr0_shadow));
                        o.insert("cr_cr4_mask".into(), json!(cr.cr4_mask));
                        o.insert("cr_cr4_shadow".into(), json!(cr.cr4_shadow));
                        o.insert("cr_guest_cr0_before".into(), json!(cr.guest_cr0_before));
                        o.insert("cr_guest_cr0_after".into(), json!(cr.guest_cr0_after));
                        o.insert("cr_guest_cr4_before".into(), json!(cr.guest_cr4_before));
                        o.insert("cr_guest_cr4_after".into(), json!(cr.guest_cr4_after));
                        o.insert("cr_cr0_attempt_value".into(), json!(cr.cr0_attempt_value));
                        o.insert("cr_cr4_attempt_value".into(), json!(cr.cr4_attempt_value));
                        o.insert("cr_cr0_readback".into(), json!(cr.cr0_readback));
                        o.insert("cr_cr4_readback".into(), json!(cr.cr4_readback));
                        o.insert("cr_cr0_qualification".into(), json!(cr.cr0_qualification));
                        o.insert("cr_cr4_qualification".into(), json!(cr.cr4_qualification));
                        o.insert("cr_cr0_blocked_count".into(), json!(cr.cr0_blocked_count));
                        o.insert("cr_cr4_blocked_count".into(), json!(cr.cr4_blocked_count));
                        o.insert("cr_gpr_checks".into(), json!(cr.gpr_checks));
                        o.insert("cr_gpr_mismatches".into(), json!(cr.gpr_mismatches));
                        o.insert("cr_first_exit_reason".into(), json!(cr.first_exit_reason));
                        o.insert("cr_last_exit_reason".into(), json!(cr.last_exit_reason));
                        o.insert("cr_reason_bitmap".into(), json!(cr.reason_bitmap));
                        o.insert("cr_last_guest_rip".into(), json!(cr.last_guest_rip));
                        o.insert("cr_last_qualification".into(), json!(cr.last_qualification));
                        o.insert("cr_vmxon_rc".into(), json!(cr.vmxon_rc));
                        o.insert("cr_vmclear_rc".into(), json!(cr.vmclear_rc));
                        o.insert("cr_vmptrld_rc".into(), json!(cr.vmptrld_rc));
                        o.insert("cr_vm_launch_rc".into(), json!(cr.vm_launch_rc));
                        o.insert("cr_vm_resume_rc".into(), json!(cr.vm_resume_rc));
                        o.insert("cr_vm_instruction_error".into(), json!(cr.vm_instruction_error));
                        o.insert("cr_fields_written".into(), json!(cr.fields_written));
                        o.insert("cr_fields_verified".into(), json!(cr.fields_verified));
                        o.insert("cr_failed_field".into(), json!(cr.failed_field));
                        o.insert("cr_cr4_before".into(), json!(cr.cr4_before));
                        o.insert("cr_cr4_after".into(), json!(cr.cr4_after));
                        o.insert("cr_start_tick".into(), json!(cr.start_tick));
                        o.insert("cr_end_tick".into(), json!(cr.end_tick));
                        o.insert("cr_last_step".into(), json!(cr.last_step));
                        o.insert("cr_flags".into(), json!(cr.flags));
                        o.insert("cr_exit_cr0_write".into(), json!((f & (1 << 1)) != 0));
                        o.insert("cr_exit_cr4_write".into(), json!((f & (1 << 8)) != 0));
                        o.insert("cr_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("cr_mask_ready".into(), json!((f & (1 << 17)) != 0));
                        o.insert("cr_mask_unavailable".into(), json!((f & (1 << 18)) != 0));
                        o.insert("cr_cr0_intercepted".into(), json!((f & (1 << 19)) != 0));
                        o.insert("cr_cr4_intercepted".into(), json!((f & (1 << 20)) != 0));
                        o.insert("cr_cr0_blocked".into(), json!((f & (1 << 21)) != 0));
                        o.insert("cr_cr4_blocked".into(), json!((f & (1 << 22)) != 0));
                        o.insert("cr_cr_unchanged".into(), json!((f & (1 << 23)) != 0));
                        o.insert("cr_gpr_preserved".into(), json!((f & (1 << 24)) != 0));
                        o.insert("cr_gpr_mismatch".into(), json!((f & (1 << 25)) != 0));
                        o.insert("cr_policy_active".into(), json!((f & (1 << 26)) != 0));
                        o.insert("cr_persistent_loop".into(), json!((f & (1 << 27)) != 0));
                        o.insert("cr_auto_stopped".into(), json!((f & (1 << 28)) != 0));
                        o.insert("cr_user_stopped".into(), json!((f & (1 << 29)) != 0));
                        o.insert("cr_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("cr_cr_mismatch".into(), json!((f & (1 << 30)) != 0));
                        o.insert("cr_qual_match".into(), json!((f & (1 << 31)) != 0));
                        o.insert("note".into(), json!(if cr.success != 0 {
                            "HVM 驱动在线（阶段十四：CR0/CR4 guest/host mask 写保护拦截自检成功，客户机清除 CR0.WP/CR4.PGE 的写尝试均被拦截并阻止，回读与 15 个 GPR 保持，已 VMXOFF/恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if cr.attempted != 0 {
                            "HVM 驱动在线（阶段十四：CR0/CR4 写保护拦截自检未成功，请查看 CR 退出资格、尝试值、CR 是否保持与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段十四：CR0/CR4 写保护拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段十五：读取最近一次异常位图 #UD 拦截自检结果。
                if let Some(ex) = read_ex_raw() {
                    let f = ex.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(ex.stage));
                        o.insert("mode".into(), json!("hvm-exception-bitmap"));
                        o.insert("ex_available".into(), json!(true));
                        o.insert("ex_version".into(), json!(ex.version));
                        o.insert("ex_stage".into(), json!(ex.stage));
                        o.insert("ex_attempted".into(), json!(ex.attempted != 0));
                        o.insert("ex_launched".into(), json!(ex.launched != 0));
                        o.insert("ex_running".into(), json!(ex.running != 0));
                        o.insert("ex_success".into(), json!(ex.success != 0));
                        o.insert("ex_stop_requested".into(), json!(ex.stop_requested != 0));
                        o.insert("ex_stop_reason".into(), json!(ex.stop_reason));
                        o.insert("ex_iterations".into(), json!(ex.iterations));
                        o.insert("ex_target_iterations".into(), json!(ex.target_iterations));
                        o.insert("ex_exception_exits".into(), json!(ex.exception_exits));
                        o.insert("ex_ud2_first_exits".into(), json!(ex.ud2_first_exits));
                        o.insert("ex_ud2_second_exits".into(), json!(ex.ud2_second_exits));
                        o.insert("ex_vmcall_exits".into(), json!(ex.vmcall_exits));
                        o.insert("ex_exit_count".into(), json!(ex.exit_count));
                        o.insert("ex_exits_handled".into(), json!(ex.exits_handled));
                        o.insert("ex_gpr_checks".into(), json!(ex.gpr_checks));
                        o.insert("ex_gpr_mismatches".into(), json!(ex.gpr_mismatches));
                        o.insert("ex_exception_bitmap".into(), json!(ex.exception_bitmap));
                        o.insert("ex_bitmap_readback".into(), json!(ex.bitmap_readback));
                        o.insert("ex_default_bitmap".into(), json!(ex.default_bitmap));
                        o.insert("ex_ud2_first_qualification".into(), json!(ex.ud2_first_qualification));
                        o.insert("ex_ud2_second_qualification".into(), json!(ex.ud2_second_qualification));
                        o.insert("ex_ud2_first_intr_info".into(), json!(ex.ud2_first_intr_info));
                        o.insert("ex_ud2_second_intr_info".into(), json!(ex.ud2_second_intr_info));
                        o.insert("ex_ud2_first_vector".into(), json!(ex.ud2_first_vector));
                        o.insert("ex_ud2_second_vector".into(), json!(ex.ud2_second_vector));
                        o.insert("ex_last_qualification".into(), json!(ex.last_qualification));
                        o.insert("ex_last_guest_rip".into(), json!(ex.last_guest_rip));
                        o.insert("ex_ud2_first_rip".into(), json!(ex.ud2_first_rip));
                        o.insert("ex_ud2_second_rip".into(), json!(ex.ud2_second_rip));
                        o.insert("ex_vmcall_rip".into(), json!(ex.vmcall_rip));
                        o.insert("ex_first_exit_reason".into(), json!(ex.first_exit_reason));
                        o.insert("ex_last_exit_reason".into(), json!(ex.last_exit_reason));
                        o.insert("ex_reason_bitmap".into(), json!(ex.reason_bitmap));
                        o.insert("ex_vmxon_rc".into(), json!(ex.vmxon_rc));
                        o.insert("ex_vmclear_rc".into(), json!(ex.vmclear_rc));
                        o.insert("ex_vmptrld_rc".into(), json!(ex.vmptrld_rc));
                        o.insert("ex_vm_launch_rc".into(), json!(ex.vm_launch_rc));
                        o.insert("ex_vm_resume_rc".into(), json!(ex.vm_resume_rc));
                        o.insert("ex_vm_instruction_error".into(), json!(ex.vm_instruction_error));
                        o.insert("ex_fields_written".into(), json!(ex.fields_written));
                        o.insert("ex_fields_verified".into(), json!(ex.fields_verified));
                        o.insert("ex_failed_field".into(), json!(ex.failed_field));
                        o.insert("ex_cr4_before".into(), json!(ex.cr4_before));
                        o.insert("ex_cr4_after".into(), json!(ex.cr4_after));
                        o.insert("ex_start_tick".into(), json!(ex.start_tick));
                        o.insert("ex_end_tick".into(), json!(ex.end_tick));
                        o.insert("ex_last_step".into(), json!(ex.last_step));
                        o.insert("ex_flags".into(), json!(ex.flags));
                        o.insert("ex_exit_ud2_first".into(), json!((f & (1 << 1)) != 0));
                        o.insert("ex_exit_ud2_second".into(), json!((f & (1 << 8)) != 0));
                        o.insert("ex_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("ex_bitmap_ready".into(), json!((f & (1 << 17)) != 0));
                        o.insert("ex_bitmap_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("ex_ud2_first_intercepted".into(), json!((f & (1 << 19)) != 0));
                        o.insert("ex_ud2_second_intercepted".into(), json!((f & (1 << 20)) != 0));
                        o.insert("ex_vector_match".into(), json!((f & (1 << 21)) != 0));
                        o.insert("ex_intr_info_match".into(), json!((f & (1 << 22)) != 0));
                        o.insert("ex_gpr_preserved".into(), json!((f & (1 << 23)) != 0));
                        o.insert("ex_gpr_mismatch".into(), json!((f & (1 << 24)) != 0));
                        o.insert("ex_policy_active".into(), json!((f & (1 << 25)) != 0));
                        o.insert("ex_persistent_loop".into(), json!((f & (1 << 26)) != 0));
                        o.insert("ex_auto_stopped".into(), json!((f & (1 << 27)) != 0));
                        o.insert("ex_user_stopped".into(), json!((f & (1 << 28)) != 0));
                        o.insert("ex_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("ex_exception_mismatch".into(), json!((f & (1 << 29)) != 0));
                        o.insert("ex_rip_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("ex_bitmap_active".into(), json!((f & (1 << 31)) != 0));
                        o.insert("note".into(), json!(if ex.success != 0 {
                            "HVM 驱动在线（阶段十五：异常位图 #UD 拦截自检成功，客户机两条 UD2 均触发异常退出（原因 0、向量 6）并被跳过，VMCALL 校验 15 个 GPR 保持，已 VMXOFF/恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if ex.attempted != 0 {
                            "HVM 驱动在线（阶段十五：异常位图 #UD 拦截自检未成功，请查看异常位图、向量/中断信息、U/D2 退出与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段十五：异常位图 #UD 拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段十六：读取最近一次 VM-entry 事件注入自检结果。
                if let Some(inj) = read_inj_raw() {
                    let f = inj.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(inj.stage));
                        o.insert("mode".into(), json!("hvm-event-injection"));
                        o.insert("inj_available".into(), json!(true));
                        o.insert("inj_attempted".into(), json!(inj.attempted != 0));
                        o.insert("inj_launched".into(), json!(inj.launched != 0));
                        o.insert("inj_running".into(), json!(inj.running != 0));
                        o.insert("inj_success".into(), json!(inj.success != 0));
                        o.insert("inj_stop_requested".into(), json!(inj.stop_requested != 0));
                        o.insert("inj_stop_reason".into(), json!(inj.stop_reason));
                        o.insert("inj_iterations".into(), json!(inj.iterations));
                        o.insert("inj_target_iterations".into(), json!(inj.target_iterations));
                        o.insert("inj_vmcall_exits".into(), json!(inj.vmcall_exits));
                        o.insert("inj_handler_deliveries".into(), json!(inj.handler_deliveries));
                        o.insert("inj_exit_count".into(), json!(inj.exit_count));
                        o.insert("inj_exits_handled".into(), json!(inj.exits_handled));
                        o.insert("inj_event_injections".into(), json!(inj.event_injections));
                        o.insert("inj_handler_counter".into(), json!(inj.handler_counter));
                        o.insert("inj_handler_expected".into(), json!(inj.handler_expected));
                        o.insert("inj_handler_last_rsp".into(), json!(inj.handler_last_rsp));
                        o.insert("inj_handler_return_rip".into(), json!(inj.handler_return_rip));
                        o.insert("inj_handler_return_cs".into(), json!(inj.handler_return_cs));
                        o.insert("inj_handler_vmcall_rip".into(), json!(inj.handler_vmcall_rip));
                        o.insert("inj_exception_bitmap".into(), json!(inj.exception_bitmap));
                        o.insert("inj_event_vector".into(), json!(inj.event_vector));
                        o.insert("inj_event_type".into(), json!(inj.event_type));
                        o.insert("inj_event_intr_info".into(), json!(inj.event_intr_info));
                        o.insert("inj_event_intr_info_readback".into(), json!(inj.event_intr_info_readback));
                        o.insert("inj_idt_base".into(), json!(inj.idt_base));
                        o.insert("inj_idt_base_readback".into(), json!(inj.idt_base_readback));
                        o.insert("inj_idt_limit".into(), json!(inj.idt_limit));
                        o.insert("inj_idt_limit_readback".into(), json!(inj.idt_limit_readback));
                        o.insert("inj_guest_rip_set".into(), json!(inj.guest_rip_set));
                        o.insert("inj_guest_rsp_set".into(), json!(inj.guest_rsp_set));
                        o.insert("inj_handler_entry_rip".into(), json!(inj.handler_entry_rip));
                        o.insert("inj_last_exit_reason".into(), json!(inj.last_exit_reason));
                        o.insert("inj_first_exit_reason".into(), json!(inj.first_exit_reason));
                        o.insert("inj_reason_bitmap".into(), json!(inj.reason_bitmap));
                        o.insert("inj_vmxon_rc".into(), json!(inj.vmxon_rc));
                        o.insert("inj_vmclear_rc".into(), json!(inj.vmclear_rc));
                        o.insert("inj_vmptrld_rc".into(), json!(inj.vmptrld_rc));
                        o.insert("inj_vm_launch_rc".into(), json!(inj.vm_launch_rc));
                        o.insert("inj_vm_resume_rc".into(), json!(inj.vm_resume_rc));
                        o.insert("inj_vm_instruction_error".into(), json!(inj.vm_instruction_error));
                        o.insert("inj_fields_written".into(), json!(inj.fields_written));
                        o.insert("inj_fields_verified".into(), json!(inj.fields_verified));
                        o.insert("inj_failed_field".into(), json!(inj.failed_field));
                        o.insert("inj_cr4_before".into(), json!(inj.cr4_before));
                        o.insert("inj_cr4_after".into(), json!(inj.cr4_after));
                        o.insert("inj_start_tick".into(), json!(inj.start_tick));
                        o.insert("inj_end_tick".into(), json!(inj.end_tick));
                        o.insert("inj_last_step".into(), json!(inj.last_step));
                        o.insert("inj_flags".into(), json!(inj.flags));
                        o.insert("inj_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("inj_exit_vmcall_handler".into(), json!((f & (1 << 1)) != 0));
                        o.insert("inj_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("inj_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("inj_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("inj_event_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("inj_event_injected".into(), json!((f & (1 << 9)) != 0));
                        o.insert("inj_idt_configured".into(), json!((f & (1 << 10)) != 0));
                        o.insert("inj_handler_match".into(), json!((f & (1 << 11)) != 0));
                        o.insert("inj_handler_counter_match".into(), json!((f & (1 << 12)) != 0));
                        o.insert("inj_handler_return_rip_match".into(), json!((f & (1 << 13)) != 0));
                        o.insert("inj_handler_return_cs_match".into(), json!((f & (1 << 14)) != 0));
                        o.insert("inj_counter_mismatch".into(), json!((f & (1 << 15)) != 0));
                        o.insert("inj_frame_mismatch".into(), json!((f & (1 << 16)) != 0));
                        o.insert("inj_fail_vmlaunch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("inj_fail_vmresume".into(), json!((f & (1 << 18)) != 0));
                        o.insert("inj_timeout".into(), json!((f & (1 << 19)) != 0));
                        o.insert("inj_entry_failure".into(), json!((f & (1 << 20)) != 0));
                        o.insert("inj_unexpected_exit".into(), json!((f & (1 << 21)) != 0));
                        o.insert("inj_vmcs_fault".into(), json!((f & (1 << 22)) != 0));
                        o.insert("inj_idt_mismatch".into(), json!((f & (1 << 23)) != 0));
                        o.insert("inj_event_info_mismatch".into(), json!((f & (1 << 24)) != 0));
                        o.insert("inj_rsp_mismatch".into(), json!((f & (1 << 25)) != 0));
                        o.insert("inj_policy_active".into(), json!((f & (1 << 26)) != 0));
                        o.insert("inj_persistent_loop".into(), json!((f & (1 << 27)) != 0));
                        o.insert("inj_auto_stopped".into(), json!((f & (1 << 28)) != 0));
                        o.insert("inj_user_stopped".into(), json!((f & (1 << 29)) != 0));
                        o.insert("inj_return_frame_ready".into(), json!((f & (1 << 30)) != 0));
                        o.insert("inj_event_vector_match".into(), json!((f & (1 << 31)) != 0));
                        o.insert("inj_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("inj_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("inj_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("note".into(), json!(if inj.success != 0 {
                            "HVM 驱动在线（阶段十六：VM-entry 事件注入自检成功，经 VM-entry 中断信息向客户机注入 #BP（向量 3、硬件异常类型、有效位 1），客户机 IDT 处理桩命中并累加计数，返回栈帧 RIP=0x400000/CS=0x10 匹配，16 轮后清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if inj.attempted != 0 {
                            "HVM 驱动在线（阶段十六：VM-entry 事件注入自检未成功，请查看 IDT/事件字段回读、处理桩计数、返回栈帧与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段十六：VM-entry 事件注入自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段十七：读取最近一次 MTF 单步执行自检结果。
                if let Some(mtf) = read_mtf_raw() {
                    let f = mtf.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(mtf.stage));
                        o.insert("mode".into(), json!("hvm-mtf-single-step"));
                        o.insert("mtf_available".into(), json!(true));
                        o.insert("mtf_version".into(), json!(mtf.version));
                        o.insert("mtf_stage".into(), json!(mtf.stage));
                        o.insert("mtf_attempted".into(), json!(mtf.attempted != 0));
                        o.insert("mtf_launched".into(), json!(mtf.launched != 0));
                        o.insert("mtf_running".into(), json!(mtf.running != 0));
                        o.insert("mtf_success".into(), json!(mtf.success != 0));
                        o.insert("mtf_stop_requested".into(), json!(mtf.stop_requested != 0));
                        o.insert("mtf_stop_reason".into(), json!(mtf.stop_reason));
                        o.insert("mtf_iterations".into(), json!(mtf.iterations));
                        o.insert("mtf_target_iterations".into(), json!(mtf.target_iterations));
                        o.insert("mtf_exits".into(), json!(mtf.mtf_exits));
                        o.insert("mtf_vmcall_exits".into(), json!(mtf.vmcall_exits));
                        o.insert("mtf_exit_count".into(), json!(mtf.exit_count));
                        o.insert("mtf_exits_handled".into(), json!(mtf.exits_handled));
                        o.insert("mtf_entries".into(), json!(mtf.entries));
                        o.insert("mtf_control_sets".into(), json!(mtf.control_sets));
                        o.insert("mtf_control_clears".into(), json!(mtf.control_clears));
                        o.insert("mtf_control_base".into(), json!(mtf.control_base));
                        o.insert("mtf_control_mtf".into(), json!(mtf.control_mtf));
                        o.insert("mtf_control_readback".into(), json!(mtf.control_readback));
                        o.insert("mtf_post_exit_control".into(), json!(mtf.post_exit_control));
                        o.insert("mtf_post_exit_readback".into(), json!(mtf.post_exit_readback));
                        o.insert("mtf_last_exit_reason".into(), json!(mtf.last_exit_reason));
                        o.insert("mtf_first_exit_reason".into(), json!(mtf.first_exit_reason));
                        o.insert("mtf_reason_bitmap".into(), json!(mtf.reason_bitmap));
                        o.insert("mtf_step_in_round".into(), json!(mtf.step_in_round));
                        o.insert("mtf_first_mtf_rip".into(), json!(mtf.first_mtf_rip));
                        o.insert("mtf_last_mtf_rip".into(), json!(mtf.last_mtf_rip));
                        o.insert("mtf_expected_mtf_rip".into(), json!(mtf.expected_mtf_rip));
                        o.insert("mtf_rip_after_nop1".into(), json!(mtf.rip_after_nop1));
                        o.insert("mtf_rip_after_inc".into(), json!(mtf.rip_after_inc));
                        o.insert("mtf_rip_after_nop2".into(), json!(mtf.rip_after_nop2));
                        o.insert("mtf_rip_after_nop3".into(), json!(mtf.rip_after_nop3));
                        o.insert("mtf_vmcall_rip".into(), json!(mtf.vmcall_rip));
                        o.insert("mtf_counter_last".into(), json!(mtf.counter_last));
                        o.insert("mtf_counter_expected".into(), json!(mtf.counter_expected));
                        o.insert("mtf_counter_checks".into(), json!(mtf.counter_checks));
                        o.insert("mtf_counter_mismatches".into(), json!(mtf.counter_mismatches));
                        o.insert("mtf_rip_mismatches".into(), json!(mtf.rip_mismatches));
                        o.insert("mtf_guest_rip_set".into(), json!(mtf.guest_rip_set));
                        o.insert("mtf_guest_rsp_set".into(), json!(mtf.guest_rsp_set));
                        o.insert("mtf_vmxon_rc".into(), json!(mtf.vmxon_rc));
                        o.insert("mtf_vmclear_rc".into(), json!(mtf.vmclear_rc));
                        o.insert("mtf_vmptrld_rc".into(), json!(mtf.vmptrld_rc));
                        o.insert("mtf_vm_launch_rc".into(), json!(mtf.vm_launch_rc));
                        o.insert("mtf_vm_resume_rc".into(), json!(mtf.vm_resume_rc));
                        o.insert("mtf_vm_instruction_error".into(), json!(mtf.vm_instruction_error));
                        o.insert("mtf_fields_written".into(), json!(mtf.fields_written));
                        o.insert("mtf_fields_verified".into(), json!(mtf.fields_verified));
                        o.insert("mtf_failed_field".into(), json!(mtf.failed_field));
                        o.insert("mtf_cr4_before".into(), json!(mtf.cr4_before));
                        o.insert("mtf_cr4_after".into(), json!(mtf.cr4_after));
                        o.insert("mtf_start_tick".into(), json!(mtf.start_tick));
                        o.insert("mtf_end_tick".into(), json!(mtf.end_tick));
                        o.insert("mtf_last_step".into(), json!(mtf.last_step));
                        o.insert("mtf_flags".into(), json!(f));
                        o.insert("mtf_exit_mtf".into(), json!((f & (1 << 1)) != 0));
                        o.insert("mtf_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("mtf_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("mtf_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("mtf_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("mtf_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("mtf_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("mtf_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("mtf_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("mtf_control_cleared".into(), json!((f & (1 << 10)) != 0));
                        o.insert("mtf_control_reenabled".into(), json!((f & (1 << 11)) != 0));
                        o.insert("mtf_unsupported".into(), json!((f & (1 << 12)) != 0));
                        o.insert("mtf_fail_vmlaunch".into(), json!((f & (1 << 13)) != 0));
                        o.insert("mtf_fail_vmresume".into(), json!((f & (1 << 14)) != 0));
                        o.insert("mtf_timeout".into(), json!((f & (1 << 15)) != 0));
                        o.insert("mtf_entry_failure".into(), json!((f & (1 << 16)) != 0));
                        o.insert("mtf_unexpected_exit".into(), json!((f & (1 << 17)) != 0));
                        o.insert("mtf_vmcs_fault".into(), json!((f & (1 << 18)) != 0));
                        o.insert("mtf_control_mismatch".into(), json!((f & (1 << 19)) != 0));
                        o.insert("mtf_rip_mismatch".into(), json!((f & (1 << 20)) != 0));
                        o.insert("mtf_counter_mismatch".into(), json!((f & (1 << 21)) != 0));
                        o.insert("mtf_policy_active".into(), json!((f & (1 << 22)) != 0));
                        o.insert("mtf_persistent_loop".into(), json!((f & (1 << 23)) != 0));
                        o.insert("mtf_auto_stopped".into(), json!((f & (1 << 24)) != 0));
                        o.insert("mtf_user_stopped".into(), json!((f & (1 << 25)) != 0));
                        o.insert("mtf_vmcall_rip_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("mtf_round_complete".into(), json!((f & (1 << 27)) != 0));
                        o.insert("mtf_mtf_count_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("mtf_step_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("mtf_final_counter_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("mtf_control_path_ok".into(), json!((f & (1 << 31)) != 0));
                        o.insert("note".into(), json!(if mtf.success != 0 {
                            "HVM 驱动在线（阶段十七：MTF 单步执行自检成功，主控 bit27 生效，客户机每轮 NOP/INC/NOP/NOP/VMCALL 逐条触发 MTF 退出（原因 37）并校验 RIP 与内存计数，VMCALL（原因 18）后重置，16 轮共 64 次 MTF 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if mtf.attempted != 0 {
                            "HVM 驱动在线（阶段十七：MTF 单步执行自检未成功，请查看主控回读、单步 RIP、内存计数与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段十七：MTF 单步执行自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段十八：读取最近一次 PAUSE 退出拦截自检结果。
                if let Some(pause) = read_pause_raw() {
                    let f = pause.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(pause.stage));
                        o.insert("mode".into(), json!("hvm-pause-exit"));
                        o.insert("pause_available".into(), json!(true));
                        o.insert("pause_version".into(), json!(pause.version));
                        o.insert("pause_stage".into(), json!(pause.stage));
                        o.insert("pause_attempted".into(), json!(pause.attempted));
                        o.insert("pause_launched".into(), json!(pause.launched));
                        o.insert("pause_running".into(), json!(pause.running));
                        o.insert("pause_success".into(), json!(pause.success));
                        o.insert("pause_stop_requested".into(), json!(pause.stop_requested));
                        o.insert("pause_stop_reason".into(), json!(pause.stop_reason));
                        o.insert("pause_iterations".into(), json!(pause.iterations));
                        o.insert("pause_target_iterations".into(), json!(pause.target_iterations));
                        o.insert("pause_pause_exits".into(), json!(pause.pause_exits));
                        o.insert("pause_vmcall_exits".into(), json!(pause.vmcall_exits));
                        o.insert("pause_exit_count".into(), json!(pause.exit_count));
                        o.insert("pause_exits_handled".into(), json!(pause.exits_handled));
                        o.insert("pause_entries".into(), json!(pause.entries));
                        o.insert("pause_step_in_round".into(), json!(pause.step_in_round));
                        o.insert("pause_control_base".into(), json!(pause.control_base));
                        o.insert("pause_control_pause".into(), json!(pause.control_pause));
                        o.insert("pause_control_readback".into(), json!(pause.control_readback));
                        o.insert("pause_post_exit_control".into(), json!(pause.post_exit_control));
                        o.insert("pause_post_exit_readback".into(), json!(pause.post_exit_readback));
                        o.insert("pause_last_exit_reason".into(), json!(pause.last_exit_reason));
                        o.insert("pause_first_exit_reason".into(), json!(pause.first_exit_reason));
                        o.insert("pause_reason_bitmap".into(), json!(pause.reason_bitmap));
                        o.insert("pause_first_pause_rip".into(), json!(pause.first_pause_rip));
                        o.insert("pause_last_pause_rip".into(), json!(pause.last_pause_rip));
                        o.insert("pause_expected_pause_rip".into(), json!(pause.expected_pause_rip));
                        o.insert("pause_pause1_rip".into(), json!(pause.pause1_rip));
                        o.insert("pause_pause2_rip".into(), json!(pause.pause2_rip));
                        o.insert("pause_vmcall_rip".into(), json!(pause.vmcall_rip));
                        o.insert("pause_guest_rip_set".into(), json!(pause.guest_rip_set));
                        o.insert("pause_guest_rsp_set".into(), json!(pause.guest_rsp_set));
                        o.insert("pause_vmxon_rc".into(), json!(pause.vmxon_rc));
                        o.insert("pause_vmclear_rc".into(), json!(pause.vmclear_rc));
                        o.insert("pause_vmptrld_rc".into(), json!(pause.vmptrld_rc));
                        o.insert("pause_vm_launch_rc".into(), json!(pause.vm_launch_rc));
                        o.insert("pause_vm_resume_rc".into(), json!(pause.vm_resume_rc));
                        o.insert("pause_vm_instruction_error".into(), json!(pause.vm_instruction_error));
                        o.insert("pause_fields_written".into(), json!(pause.fields_written));
                        o.insert("pause_fields_verified".into(), json!(pause.fields_verified));
                        o.insert("pause_failed_field".into(), json!(pause.failed_field));
                        o.insert("pause_cr4_before".into(), json!(pause.cr4_before));
                        o.insert("pause_cr4_after".into(), json!(pause.cr4_after));
                        o.insert("pause_start_tick".into(), json!(pause.start_tick));
                        o.insert("pause_end_tick".into(), json!(pause.end_tick));
                        o.insert("pause_last_step".into(), json!(pause.last_step));
                        o.insert("pause_reserved0".into(), json!(pause.reserved0));
                        o.insert("pause_reserved1".into(), json!(pause.reserved1));
                        o.insert("pause_reserved2".into(), json!(pause.reserved2));
                        o.insert("pause_flags".into(), json!(f));
                        o.insert("pause_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("pause_exit_pause".into(), json!((f & (1 << 1)) != 0));
                        o.insert("pause_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("pause_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("pause_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("pause_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("pause_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("pause_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("pause_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("pause_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("pause_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("pause_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("pause_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("pause_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("pause_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("pause_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("pause_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("pause_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("pause_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("pause_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("pause_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("pause_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("pause_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("pause_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("pause_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("pause_pause_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("pause_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("pause_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("pause_pause1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("pause_pause2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("pause_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if pause.success != 0 {
                            "HVM 驱动在线（阶段十八：PAUSE 退出拦截自检成功，二级控制 bit10 生效，客户机每轮 PAUSE/PAUSE/VMCALL 触发 PAUSE 退出（原因 40）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 PAUSE 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if pause.attempted != 0 {
                            "HVM 驱动在线（阶段十八：PAUSE 退出拦截自检未成功，请查看二级控制回读、PAUSE RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段十八：PAUSE 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段十九：读取最近一次 MWAIT 退出拦截自检结果。
                if let Some(mwait) = read_mwait_raw() {
                    let f = mwait.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(mwait.stage));
                        o.insert("mode".into(), json!("hvm-mwait-exit"));
                        o.insert("mwait_available".into(), json!(true));
                        o.insert("mwait_version".into(), json!(mwait.version));
                        o.insert("mwait_stage".into(), json!(mwait.stage));
                        o.insert("mwait_attempted".into(), json!(mwait.attempted));
                        o.insert("mwait_launched".into(), json!(mwait.launched));
                        o.insert("mwait_running".into(), json!(mwait.running));
                        o.insert("mwait_success".into(), json!(mwait.success));
                        o.insert("mwait_stop_requested".into(), json!(mwait.stop_requested));
                        o.insert("mwait_stop_reason".into(), json!(mwait.stop_reason));
                        o.insert("mwait_iterations".into(), json!(mwait.iterations));
                        o.insert("mwait_target_iterations".into(), json!(mwait.target_iterations));
                        o.insert("mwait_mwait_exits".into(), json!(mwait.mwait_exits));
                        o.insert("mwait_vmcall_exits".into(), json!(mwait.vmcall_exits));
                        o.insert("mwait_exit_count".into(), json!(mwait.exit_count));
                        o.insert("mwait_exits_handled".into(), json!(mwait.exits_handled));
                        o.insert("mwait_entries".into(), json!(mwait.entries));
                        o.insert("mwait_step_in_round".into(), json!(mwait.step_in_round));
                        o.insert("mwait_control_base".into(), json!(mwait.control_base));
                        o.insert("mwait_control_mwait".into(), json!(mwait.control_mwait));
                        o.insert("mwait_control_readback".into(), json!(mwait.control_readback));
                        o.insert("mwait_post_exit_control".into(), json!(mwait.post_exit_control));
                        o.insert("mwait_post_exit_readback".into(), json!(mwait.post_exit_readback));
                        o.insert("mwait_last_exit_reason".into(), json!(mwait.last_exit_reason));
                        o.insert("mwait_first_exit_reason".into(), json!(mwait.first_exit_reason));
                        o.insert("mwait_reason_bitmap".into(), json!(mwait.reason_bitmap));
                        o.insert("mwait_first_mwait_rip".into(), json!(mwait.first_mwait_rip));
                        o.insert("mwait_last_mwait_rip".into(), json!(mwait.last_mwait_rip));
                        o.insert("mwait_expected_mwait_rip".into(), json!(mwait.expected_mwait_rip));
                        o.insert("mwait_mwait1_rip".into(), json!(mwait.mwait1_rip));
                        o.insert("mwait_mwait2_rip".into(), json!(mwait.mwait2_rip));
                        o.insert("mwait_vmcall_rip".into(), json!(mwait.vmcall_rip));
                        o.insert("mwait_guest_rip_set".into(), json!(mwait.guest_rip_set));
                        o.insert("mwait_guest_rsp_set".into(), json!(mwait.guest_rsp_set));
                        o.insert("mwait_vmxon_rc".into(), json!(mwait.vmxon_rc));
                        o.insert("mwait_vmclear_rc".into(), json!(mwait.vmclear_rc));
                        o.insert("mwait_vmptrld_rc".into(), json!(mwait.vmptrld_rc));
                        o.insert("mwait_vm_launch_rc".into(), json!(mwait.vm_launch_rc));
                        o.insert("mwait_vm_resume_rc".into(), json!(mwait.vm_resume_rc));
                        o.insert("mwait_vm_instruction_error".into(), json!(mwait.vm_instruction_error));
                        o.insert("mwait_fields_written".into(), json!(mwait.fields_written));
                        o.insert("mwait_fields_verified".into(), json!(mwait.fields_verified));
                        o.insert("mwait_failed_field".into(), json!(mwait.failed_field));
                        o.insert("mwait_cr4_before".into(), json!(mwait.cr4_before));
                        o.insert("mwait_cr4_after".into(), json!(mwait.cr4_after));
                        o.insert("mwait_start_tick".into(), json!(mwait.start_tick));
                        o.insert("mwait_end_tick".into(), json!(mwait.end_tick));
                        o.insert("mwait_last_step".into(), json!(mwait.last_step));
                        o.insert("mwait_reserved0".into(), json!(mwait.reserved0));
                        o.insert("mwait_reserved1".into(), json!(mwait.reserved1));
                        o.insert("mwait_reserved2".into(), json!(mwait.reserved2));
                        o.insert("mwait_flags".into(), json!(f));
                        o.insert("mwait_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("mwait_exit_mwait".into(), json!((f & (1 << 1)) != 0));
                        o.insert("mwait_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("mwait_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("mwait_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("mwait_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("mwait_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("mwait_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("mwait_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("mwait_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("mwait_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("mwait_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("mwait_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("mwait_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("mwait_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("mwait_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("mwait_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("mwait_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("mwait_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("mwait_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("mwait_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("mwait_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("mwait_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("mwait_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("mwait_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("mwait_mwait_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("mwait_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("mwait_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("mwait_mwait1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("mwait_mwait2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("mwait_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if mwait.success != 0 {
                            "HVM 驱动在线（阶段十九：MWAIT 退出拦截自检成功，主控 bit10 生效，客户机每轮 MWAIT/MWAIT/VMCALL 触发 MWAIT 退出（原因 36）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 MWAIT 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if mwait.attempted != 0 {
                            "HVM 驱动在线（阶段十九：MWAIT 退出拦截自检未成功，请查看主控回读、MWAIT RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段十九：MWAIT 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }

                // 阶段二十：读取最近一次 HLT 退出拦截自检结果。
                if let Some(hlt) = read_hlt_raw() {
                    let f = hlt.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(hlt.stage));
                        o.insert("mode".into(), json!("hvm-hlt-exit"));
                        o.insert("hlt_available".into(), json!(true));
                        o.insert("hlt_version".into(), json!(hlt.version));
                        o.insert("hlt_stage".into(), json!(hlt.stage));
                        o.insert("hlt_attempted".into(), json!(hlt.attempted));
                        o.insert("hlt_launched".into(), json!(hlt.launched));
                        o.insert("hlt_running".into(), json!(hlt.running));
                        o.insert("hlt_success".into(), json!(hlt.success));
                        o.insert("hlt_stop_requested".into(), json!(hlt.stop_requested));
                        o.insert("hlt_stop_reason".into(), json!(hlt.stop_reason));
                        o.insert("hlt_iterations".into(), json!(hlt.iterations));
                        o.insert("hlt_target_iterations".into(), json!(hlt.target_iterations));
                        o.insert("hlt_hlt_exits".into(), json!(hlt.hlt_exits));
                        o.insert("hlt_vmcall_exits".into(), json!(hlt.vmcall_exits));
                        o.insert("hlt_exit_count".into(), json!(hlt.exit_count));
                        o.insert("hlt_exits_handled".into(), json!(hlt.exits_handled));
                        o.insert("hlt_entries".into(), json!(hlt.entries));
                        o.insert("hlt_step_in_round".into(), json!(hlt.step_in_round));
                        o.insert("hlt_control_base".into(), json!(hlt.control_base));
                        o.insert("hlt_control_hlt".into(), json!(hlt.control_hlt));
                        o.insert("hlt_control_readback".into(), json!(hlt.control_readback));
                        o.insert("hlt_post_exit_control".into(), json!(hlt.post_exit_control));
                        o.insert("hlt_post_exit_readback".into(), json!(hlt.post_exit_readback));
                        o.insert("hlt_last_exit_reason".into(), json!(hlt.last_exit_reason));
                        o.insert("hlt_first_exit_reason".into(), json!(hlt.first_exit_reason));
                        o.insert("hlt_reason_bitmap".into(), json!(hlt.reason_bitmap));
                        o.insert("hlt_first_hlt_rip".into(), json!(hlt.first_hlt_rip));
                        o.insert("hlt_last_hlt_rip".into(), json!(hlt.last_hlt_rip));
                        o.insert("hlt_expected_hlt_rip".into(), json!(hlt.expected_hlt_rip));
                        o.insert("hlt_hlt1_rip".into(), json!(hlt.hlt1_rip));
                        o.insert("hlt_hlt2_rip".into(), json!(hlt.hlt2_rip));
                        o.insert("hlt_vmcall_rip".into(), json!(hlt.vmcall_rip));
                        o.insert("hlt_guest_rip_set".into(), json!(hlt.guest_rip_set));
                        o.insert("hlt_guest_rsp_set".into(), json!(hlt.guest_rsp_set));
                        o.insert("hlt_vmxon_rc".into(), json!(hlt.vmxon_rc));
                        o.insert("hlt_vmclear_rc".into(), json!(hlt.vmclear_rc));
                        o.insert("hlt_vmptrld_rc".into(), json!(hlt.vmptrld_rc));
                        o.insert("hlt_vm_launch_rc".into(), json!(hlt.vm_launch_rc));
                        o.insert("hlt_vm_resume_rc".into(), json!(hlt.vm_resume_rc));
                        o.insert("hlt_vm_instruction_error".into(), json!(hlt.vm_instruction_error));
                        o.insert("hlt_fields_written".into(), json!(hlt.fields_written));
                        o.insert("hlt_fields_verified".into(), json!(hlt.fields_verified));
                        o.insert("hlt_failed_field".into(), json!(hlt.failed_field));
                        o.insert("hlt_cr4_before".into(), json!(hlt.cr4_before));
                        o.insert("hlt_cr4_after".into(), json!(hlt.cr4_after));
                        o.insert("hlt_start_tick".into(), json!(hlt.start_tick));
                        o.insert("hlt_end_tick".into(), json!(hlt.end_tick));
                        o.insert("hlt_last_step".into(), json!(hlt.last_step));
                        o.insert("hlt_reserved0".into(), json!(hlt.reserved0));
                        o.insert("hlt_reserved1".into(), json!(hlt.reserved1));
                        o.insert("hlt_reserved2".into(), json!(hlt.reserved2));
                        o.insert("hlt_flags".into(), json!(f));
                        o.insert("hlt_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("hlt_exit_hlt".into(), json!((f & (1 << 1)) != 0));
                        o.insert("hlt_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("hlt_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("hlt_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("hlt_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("hlt_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("hlt_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("hlt_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("hlt_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("hlt_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("hlt_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("hlt_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("hlt_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("hlt_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("hlt_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("hlt_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("hlt_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("hlt_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("hlt_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("hlt_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("hlt_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("hlt_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("hlt_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("hlt_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("hlt_hlt_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("hlt_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("hlt_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("hlt_hlt1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("hlt_hlt2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("hlt_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if hlt.success != 0 {
                            "HVM 驱动在线（阶段二十：HLT 退出拦截自检成功，主控 bit7 生效，客户机每轮 HLT/HLT/VMCALL 触发 HLT 退出（原因 12）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 HLT 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if hlt.attempted != 0 {
                            "HVM 驱动在线（阶段二十：HLT 退出拦截自检未成功，请查看主控回读、HLT RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段二十：HLT 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }

                // 阶段二十一：读取最近一次 RDTSC 退出拦截与仿真自检结果。
                if let Some(rdtsc) = read_rdtsc_raw() {
                    let f = rdtsc.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(rdtsc.stage));
                        o.insert("mode".into(), json!("hvm-rdtsc-exit"));
                        o.insert("rdtsc_available".into(), json!(true));
                        o.insert("rdtsc_version".into(), json!(rdtsc.version));
                        o.insert("rdtsc_stage".into(), json!(rdtsc.stage));
                        o.insert("rdtsc_attempted".into(), json!(rdtsc.attempted));
                        o.insert("rdtsc_launched".into(), json!(rdtsc.launched));
                        o.insert("rdtsc_running".into(), json!(rdtsc.running));
                        o.insert("rdtsc_success".into(), json!(rdtsc.success));
                        o.insert("rdtsc_stop_requested".into(), json!(rdtsc.stop_requested));
                        o.insert("rdtsc_stop_reason".into(), json!(rdtsc.stop_reason));
                        o.insert("rdtsc_iterations".into(), json!(rdtsc.iterations));
                        o.insert("rdtsc_target_iterations".into(), json!(rdtsc.target_iterations));
                        o.insert("rdtsc_rdtsc_exits".into(), json!(rdtsc.rdtsc_exits));
                        o.insert("rdtsc_vmcall_exits".into(), json!(rdtsc.vmcall_exits));
                        o.insert("rdtsc_exit_count".into(), json!(rdtsc.exit_count));
                        o.insert("rdtsc_exits_handled".into(), json!(rdtsc.exits_handled));
                        o.insert("rdtsc_entries".into(), json!(rdtsc.entries));
                        o.insert("rdtsc_step_in_round".into(), json!(rdtsc.step_in_round));
                        o.insert("rdtsc_control_base".into(), json!(rdtsc.control_base));
                        o.insert("rdtsc_control_rdtsc".into(), json!(rdtsc.control_rdtsc));
                        o.insert("rdtsc_control_readback".into(), json!(rdtsc.control_readback));
                        o.insert("rdtsc_post_exit_control".into(), json!(rdtsc.post_exit_control));
                        o.insert("rdtsc_post_exit_readback".into(), json!(rdtsc.post_exit_readback));
                        o.insert("rdtsc_last_exit_reason".into(), json!(rdtsc.last_exit_reason));
                        o.insert("rdtsc_first_exit_reason".into(), json!(rdtsc.first_exit_reason));
                        o.insert("rdtsc_reason_bitmap".into(), json!(rdtsc.reason_bitmap));
                        o.insert("rdtsc_rdtsc_rip".into(), json!(rdtsc.rdtsc_rip));
                        o.insert("rdtsc_expected_rdtsc_rip".into(), json!(rdtsc.expected_rdtsc_rip));
                        o.insert("rdtsc_vmcall_rip".into(), json!(rdtsc.vmcall_rip));
                        o.insert("rdtsc_guest_rip_set".into(), json!(rdtsc.guest_rip_set));
                        o.insert("rdtsc_guest_rsp_set".into(), json!(rdtsc.guest_rsp_set));
                        o.insert("rdtsc_initial_rax".into(), json!(rdtsc.initial_rax));
                        o.insert("rdtsc_initial_rdx".into(), json!(rdtsc.initial_rdx));
                        o.insert("rdtsc_emulated_rax".into(), json!(rdtsc.emulated_rax));
                        o.insert("rdtsc_emulated_rdx".into(), json!(rdtsc.emulated_rdx));
                        o.insert("rdtsc_observed_rax".into(), json!(rdtsc.observed_rax));
                        o.insert("rdtsc_observed_rdx".into(), json!(rdtsc.observed_rdx));
                        o.insert("rdtsc_gpr_checks".into(), json!(rdtsc.gpr_checks));
                        o.insert("rdtsc_gpr_mismatches".into(), json!(rdtsc.gpr_mismatches));
                        o.insert("rdtsc_vmxon_rc".into(), json!(rdtsc.vmxon_rc));
                        o.insert("rdtsc_vmclear_rc".into(), json!(rdtsc.vmclear_rc));
                        o.insert("rdtsc_vmptrld_rc".into(), json!(rdtsc.vmptrld_rc));
                        o.insert("rdtsc_vm_launch_rc".into(), json!(rdtsc.vm_launch_rc));
                        o.insert("rdtsc_vm_resume_rc".into(), json!(rdtsc.vm_resume_rc));
                        o.insert("rdtsc_vm_instruction_error".into(), json!(rdtsc.vm_instruction_error));
                        o.insert("rdtsc_fields_written".into(), json!(rdtsc.fields_written));
                        o.insert("rdtsc_fields_verified".into(), json!(rdtsc.fields_verified));
                        o.insert("rdtsc_failed_field".into(), json!(rdtsc.failed_field));
                        o.insert("rdtsc_cr4_before".into(), json!(rdtsc.cr4_before));
                        o.insert("rdtsc_cr4_after".into(), json!(rdtsc.cr4_after));
                        o.insert("rdtsc_start_tick".into(), json!(rdtsc.start_tick));
                        o.insert("rdtsc_end_tick".into(), json!(rdtsc.end_tick));
                        o.insert("rdtsc_last_step".into(), json!(rdtsc.last_step));
                        o.insert("rdtsc_reserved0".into(), json!(rdtsc.reserved0));
                        o.insert("rdtsc_reserved1".into(), json!(rdtsc.reserved1));
                        o.insert("rdtsc_reserved2".into(), json!(rdtsc.reserved2));
                        o.insert("rdtsc_flags".into(), json!(f));
                        o.insert("rdtsc_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("rdtsc_exit_rdtsc".into(), json!((f & (1 << 1)) != 0));
                        o.insert("rdtsc_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("rdtsc_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("rdtsc_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("rdtsc_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("rdtsc_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("rdtsc_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("rdtsc_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("rdtsc_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("rdtsc_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("rdtsc_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("rdtsc_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("rdtsc_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("rdtsc_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("rdtsc_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("rdtsc_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("rdtsc_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("rdtsc_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("rdtsc_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("rdtsc_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("rdtsc_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("rdtsc_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("rdtsc_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("rdtsc_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("rdtsc_rdtsc_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("rdtsc_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("rdtsc_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("rdtsc_rdtsc_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("rdtsc_emulated_rax_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("rdtsc_emulated_rdx_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("rdtsc_gpr_preserved".into(), json!((f & (1 << 31)) != 0));
                        o.insert("rdtsc_gpr_mismatch".into(), json!((f & (1 << 32)) != 0));
                        o.insert("rdtsc_final_round_match".into(), json!((f & (1 << 33)) != 0));
                        o.insert("note".into(), json!(if rdtsc.success != 0 {
                            "HVM 驱动在线（阶段二十一：RDTSC 退出拦截与仿真自检成功，主控 bit12 生效，客户机每轮 RDTSC（原因 16）被拦截并仿真写入 RAX/RDX=0x9ABCDEF0/0x12345678，VMCALL（原因 18）校验 15 个 GPR，16 轮共 16 次 RDTSC 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if rdtsc.attempted != 0 {
                            "HVM 驱动在线（阶段二十一：RDTSC 退出拦截与仿真自检未成功，请查看主控回读、RDTSC RIP、仿真值与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段二十一：RDTSC 退出拦截与仿真自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }

                // 阶段二十二：读取最近一次 VMX 抢占定时器退出自检结果。
                if let Some(timer) = read_timer_raw() {
                    let f = timer.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(timer.stage));
                        o.insert("mode".into(), json!("hvm-preemption-timer"));
                        o.insert("timer_available".into(), json!(true));
                        o.insert("timer_version".into(), json!(timer.version));
                        o.insert("timer_stage".into(), json!(timer.stage));
                        o.insert("timer_attempted".into(), json!(timer.attempted));
                        o.insert("timer_launched".into(), json!(timer.launched));
                        o.insert("timer_running".into(), json!(timer.running));
                        o.insert("timer_success".into(), json!(timer.success));
                        o.insert("timer_stop_requested".into(), json!(timer.stop_requested));
                        o.insert("timer_stop_reason".into(), json!(timer.stop_reason));
                        o.insert("timer_iterations".into(), json!(timer.iterations));
                        o.insert("timer_target_iterations".into(), json!(timer.target_iterations));
                        o.insert("timer_timer_exits".into(), json!(timer.timer_exits));
                        o.insert("timer_exit_count".into(), json!(timer.exit_count));
                        o.insert("timer_exits_handled".into(), json!(timer.exits_handled));
                        o.insert("timer_entries".into(), json!(timer.entries));
                        o.insert("timer_control_base".into(), json!(timer.control_base));
                        o.insert("timer_control_timer".into(), json!(timer.control_timer));
                        o.insert("timer_control_readback".into(), json!(timer.control_readback));
                        o.insert("timer_post_exit_control".into(), json!(timer.post_exit_control));
                        o.insert("timer_post_exit_readback".into(), json!(timer.post_exit_readback));
                        o.insert("timer_timer_value_initial".into(), json!(timer.timer_value_initial));
                        o.insert("timer_timer_value_readback".into(), json!(timer.timer_value_readback));
                        o.insert("timer_timer_value_after_exit".into(), json!(timer.timer_value_after_exit));
                        o.insert("timer_last_exit_reason".into(), json!(timer.last_exit_reason));
                        o.insert("timer_first_exit_reason".into(), json!(timer.first_exit_reason));
                        o.insert("timer_reason_bitmap".into(), json!(timer.reason_bitmap));
                        o.insert("timer_guest_rip_set".into(), json!(timer.guest_rip_set));
                        o.insert("timer_guest_rsp_set".into(), json!(timer.guest_rsp_set));
                        o.insert("timer_loop_rip".into(), json!(timer.loop_rip));
                        o.insert("timer_observed_guest_rip".into(), json!(timer.observed_guest_rip));
                        o.insert("timer_rip_mismatches".into(), json!(timer.rip_mismatches));
                        o.insert("timer_vmxon_rc".into(), json!(timer.vmxon_rc));
                        o.insert("timer_vmclear_rc".into(), json!(timer.vmclear_rc));
                        o.insert("timer_vmptrld_rc".into(), json!(timer.vmptrld_rc));
                        o.insert("timer_vm_launch_rc".into(), json!(timer.vm_launch_rc));
                        o.insert("timer_vm_resume_rc".into(), json!(timer.vm_resume_rc));
                        o.insert("timer_vm_instruction_error".into(), json!(timer.vm_instruction_error));
                        o.insert("timer_fields_written".into(), json!(timer.fields_written));
                        o.insert("timer_fields_verified".into(), json!(timer.fields_verified));
                        o.insert("timer_failed_field".into(), json!(timer.failed_field));
                        o.insert("timer_cr4_before".into(), json!(timer.cr4_before));
                        o.insert("timer_cr4_after".into(), json!(timer.cr4_after));
                        o.insert("timer_start_tick".into(), json!(timer.start_tick));
                        o.insert("timer_end_tick".into(), json!(timer.end_tick));
                        o.insert("timer_last_step".into(), json!(timer.last_step));
                        o.insert("timer_flags".into(), json!(timer.flags));
                        o.insert("timer_reserved0".into(), json!(timer.reserved0));
                        o.insert("timer_reserved1".into(), json!(timer.reserved1));
                        o.insert("timer_reserved2".into(), json!(timer.reserved2));
                        o.insert("timer_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("timer_exit_timer".into(), json!((f & (1 << 1)) != 0));
                        o.insert("timer_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("timer_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("timer_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("timer_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("timer_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("timer_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("timer_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("timer_unsupported".into(), json!((f & (1 << 9)) != 0));
                        o.insert("timer_fail_vmlaunch".into(), json!((f & (1 << 10)) != 0));
                        o.insert("timer_fail_vmresume".into(), json!((f & (1 << 11)) != 0));
                        o.insert("timer_timeout".into(), json!((f & (1 << 12)) != 0));
                        o.insert("timer_entry_failure".into(), json!((f & (1 << 13)) != 0));
                        o.insert("timer_unexpected_exit".into(), json!((f & (1 << 14)) != 0));
                        o.insert("timer_vmcs_fault".into(), json!((f & (1 << 15)) != 0));
                        o.insert("timer_control_mismatch".into(), json!((f & (1 << 16)) != 0));
                        o.insert("timer_rip_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("timer_policy_active".into(), json!((f & (1 << 18)) != 0));
                        o.insert("timer_persistent_loop".into(), json!((f & (1 << 19)) != 0));
                        o.insert("timer_auto_stopped".into(), json!((f & (1 << 20)) != 0));
                        o.insert("timer_user_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("timer_timer_rearmed".into(), json!((f & (1 << 22)) != 0));
                        o.insert("timer_exit_count_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("timer_control_path_ok".into(), json!((f & (1 << 24)) != 0));
                        o.insert("timer_timer_field_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("timer_timer_count_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("timer_rearm_match".into(), json!((f & (1 << 27)) != 0));
                        o.insert("timer_final_round_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("note".into(), json!(if timer.success != 0 {
                            "HVM 驱动在线（阶段二十二：VMX 抢占定时器退出自检成功，Pin 主控 bit5 生效，客户机循环连续触发抢占定时器退出（原因 52）并重装计数值 16 轮，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if timer.attempted != 0 {
                            "HVM 驱动在线（阶段二十二：VMX 抢占定时器退出自检未成功，请查看 Pin 主控回读、定时器计数值与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段二十二：VMX 抢占定时器退出自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段二十三：读取最近一次 WBINVD 退出拦截自检结果。
                if let Some(wbinvd) = read_wbinvd_raw() {
                    let f = wbinvd.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(wbinvd.stage));
                        o.insert("mode".into(), json!("hvm-wbinvd-exit"));
                        o.insert("wbinvd_available".into(), json!(true));
                        o.insert("wbinvd_version".into(), json!(wbinvd.version));
                        o.insert("wbinvd_stage".into(), json!(wbinvd.stage));
                        o.insert("wbinvd_attempted".into(), json!(wbinvd.attempted));
                        o.insert("wbinvd_launched".into(), json!(wbinvd.launched));
                        o.insert("wbinvd_running".into(), json!(wbinvd.running));
                        o.insert("wbinvd_success".into(), json!(wbinvd.success));
                        o.insert("wbinvd_stop_requested".into(), json!(wbinvd.stop_requested));
                        o.insert("wbinvd_stop_reason".into(), json!(wbinvd.stop_reason));
                        o.insert("wbinvd_iterations".into(), json!(wbinvd.iterations));
                        o.insert("wbinvd_target_iterations".into(), json!(wbinvd.target_iterations));
                        o.insert("wbinvd_wbinvd_exits".into(), json!(wbinvd.wbinvd_exits));
                        o.insert("wbinvd_vmcall_exits".into(), json!(wbinvd.vmcall_exits));
                        o.insert("wbinvd_exit_count".into(), json!(wbinvd.exit_count));
                        o.insert("wbinvd_exits_handled".into(), json!(wbinvd.exits_handled));
                        o.insert("wbinvd_entries".into(), json!(wbinvd.entries));
                        o.insert("wbinvd_step_in_round".into(), json!(wbinvd.step_in_round));
                        o.insert("wbinvd_control_base".into(), json!(wbinvd.control_base));
                        o.insert("wbinvd_control_wbinvd".into(), json!(wbinvd.control_wbinvd));
                        o.insert("wbinvd_control_readback".into(), json!(wbinvd.control_readback));
                        o.insert("wbinvd_post_exit_control".into(), json!(wbinvd.post_exit_control));
                        o.insert("wbinvd_post_exit_readback".into(), json!(wbinvd.post_exit_readback));
                        o.insert("wbinvd_last_exit_reason".into(), json!(wbinvd.last_exit_reason));
                        o.insert("wbinvd_first_exit_reason".into(), json!(wbinvd.first_exit_reason));
                        o.insert("wbinvd_reason_bitmap".into(), json!(wbinvd.reason_bitmap));
                        o.insert("wbinvd_first_wbinvd_rip".into(), json!(wbinvd.first_wbinvd_rip));
                        o.insert("wbinvd_last_wbinvd_rip".into(), json!(wbinvd.last_wbinvd_rip));
                        o.insert("wbinvd_expected_wbinvd_rip".into(), json!(wbinvd.expected_wbinvd_rip));
                        o.insert("wbinvd_wbinvd1_rip".into(), json!(wbinvd.wbinvd1_rip));
                        o.insert("wbinvd_wbinvd2_rip".into(), json!(wbinvd.wbinvd2_rip));
                        o.insert("wbinvd_vmcall_rip".into(), json!(wbinvd.vmcall_rip));
                        o.insert("wbinvd_guest_rip_set".into(), json!(wbinvd.guest_rip_set));
                        o.insert("wbinvd_guest_rsp_set".into(), json!(wbinvd.guest_rsp_set));
                        o.insert("wbinvd_vmxon_rc".into(), json!(wbinvd.vmxon_rc));
                        o.insert("wbinvd_vmclear_rc".into(), json!(wbinvd.vmclear_rc));
                        o.insert("wbinvd_vmptrld_rc".into(), json!(wbinvd.vmptrld_rc));
                        o.insert("wbinvd_vm_launch_rc".into(), json!(wbinvd.vm_launch_rc));
                        o.insert("wbinvd_vm_resume_rc".into(), json!(wbinvd.vm_resume_rc));
                        o.insert("wbinvd_vm_instruction_error".into(), json!(wbinvd.vm_instruction_error));
                        o.insert("wbinvd_fields_written".into(), json!(wbinvd.fields_written));
                        o.insert("wbinvd_fields_verified".into(), json!(wbinvd.fields_verified));
                        o.insert("wbinvd_failed_field".into(), json!(wbinvd.failed_field));
                        o.insert("wbinvd_cr4_before".into(), json!(wbinvd.cr4_before));
                        o.insert("wbinvd_cr4_after".into(), json!(wbinvd.cr4_after));
                        o.insert("wbinvd_start_tick".into(), json!(wbinvd.start_tick));
                        o.insert("wbinvd_end_tick".into(), json!(wbinvd.end_tick));
                        o.insert("wbinvd_last_step".into(), json!(wbinvd.last_step));
                        o.insert("wbinvd_reserved0".into(), json!(wbinvd.reserved0));
                        o.insert("wbinvd_reserved1".into(), json!(wbinvd.reserved1));
                        o.insert("wbinvd_reserved2".into(), json!(wbinvd.reserved2));
                        o.insert("wbinvd_flags".into(), json!(f));
                        o.insert("wbinvd_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("wbinvd_exit_wbinvd".into(), json!((f & (1 << 1)) != 0));
                        o.insert("wbinvd_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("wbinvd_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("wbinvd_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("wbinvd_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("wbinvd_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("wbinvd_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("wbinvd_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("wbinvd_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("wbinvd_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("wbinvd_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("wbinvd_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("wbinvd_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("wbinvd_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("wbinvd_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("wbinvd_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("wbinvd_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("wbinvd_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("wbinvd_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("wbinvd_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("wbinvd_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("wbinvd_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("wbinvd_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("wbinvd_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("wbinvd_wbinvd_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("wbinvd_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("wbinvd_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("wbinvd_wbinvd1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("wbinvd_wbinvd2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("wbinvd_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if wbinvd.success != 0 {
                            "HVM 驱动在线（阶段二十三：WBINVD 退出拦截自检成功，二级控制 bit6 生效，客户机每轮 WBINVD/WBINVD/VMCALL 触发 WBINVD 退出（原因 54）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 WBINVD 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if wbinvd.attempted != 0 {
                            "HVM 驱动在线（阶段二十三：WBINVD 退出拦截自检未成功，请查看二级控制回读、WBINVD RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段二十三：WBINVD 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段二十四：读取最近一次 XSETBV 退出拦截自检结果。
                if let Some(xsetbv) = read_xsetbv_raw() {
                    let f = xsetbv.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(xsetbv.stage));
                        o.insert("mode".into(), json!("hvm-xsetbv-exit"));
                        o.insert("xsetbv_available".into(), json!(true));
                        o.insert("xsetbv_version".into(), json!(xsetbv.version));
                        o.insert("xsetbv_stage".into(), json!(xsetbv.stage));
                        o.insert("xsetbv_attempted".into(), json!(xsetbv.attempted));
                        o.insert("xsetbv_launched".into(), json!(xsetbv.launched));
                        o.insert("xsetbv_running".into(), json!(xsetbv.running));
                        o.insert("xsetbv_success".into(), json!(xsetbv.success));
                        o.insert("xsetbv_stop_requested".into(), json!(xsetbv.stop_requested));
                        o.insert("xsetbv_stop_reason".into(), json!(xsetbv.stop_reason));
                        o.insert("xsetbv_iterations".into(), json!(xsetbv.iterations));
                        o.insert("xsetbv_target_iterations".into(), json!(xsetbv.target_iterations));
                        o.insert("xsetbv_xsetbv_exits".into(), json!(xsetbv.xsetbv_exits));
                        o.insert("xsetbv_vmcall_exits".into(), json!(xsetbv.vmcall_exits));
                        o.insert("xsetbv_exit_count".into(), json!(xsetbv.exit_count));
                        o.insert("xsetbv_exits_handled".into(), json!(xsetbv.exits_handled));
                        o.insert("xsetbv_entries".into(), json!(xsetbv.entries));
                        o.insert("xsetbv_step_in_round".into(), json!(xsetbv.step_in_round));
                        o.insert("xsetbv_control_base".into(), json!(xsetbv.control_base));
                        o.insert("xsetbv_control_xsetbv".into(), json!(xsetbv.control_xsetbv));
                        o.insert("xsetbv_control_readback".into(), json!(xsetbv.control_readback));
                        o.insert("xsetbv_post_exit_control".into(), json!(xsetbv.post_exit_control));
                        o.insert("xsetbv_post_exit_readback".into(), json!(xsetbv.post_exit_readback));
                        o.insert("xsetbv_last_exit_reason".into(), json!(xsetbv.last_exit_reason));
                        o.insert("xsetbv_first_exit_reason".into(), json!(xsetbv.first_exit_reason));
                        o.insert("xsetbv_reason_bitmap".into(), json!(xsetbv.reason_bitmap));
                        o.insert("xsetbv_first_xsetbv_rip".into(), json!(xsetbv.first_xsetbv_rip));
                        o.insert("xsetbv_last_xsetbv_rip".into(), json!(xsetbv.last_xsetbv_rip));
                        o.insert("xsetbv_expected_xsetbv_rip".into(), json!(xsetbv.expected_xsetbv_rip));
                        o.insert("xsetbv_xsetbv1_rip".into(), json!(xsetbv.xsetbv1_rip));
                        o.insert("xsetbv_xsetbv2_rip".into(), json!(xsetbv.xsetbv2_rip));
                        o.insert("xsetbv_vmcall_rip".into(), json!(xsetbv.vmcall_rip));
                        o.insert("xsetbv_guest_rip_set".into(), json!(xsetbv.guest_rip_set));
                        o.insert("xsetbv_guest_rsp_set".into(), json!(xsetbv.guest_rsp_set));
                        o.insert("xsetbv_vmxon_rc".into(), json!(xsetbv.vmxon_rc));
                        o.insert("xsetbv_vmclear_rc".into(), json!(xsetbv.vmclear_rc));
                        o.insert("xsetbv_vmptrld_rc".into(), json!(xsetbv.vmptrld_rc));
                        o.insert("xsetbv_vm_launch_rc".into(), json!(xsetbv.vm_launch_rc));
                        o.insert("xsetbv_vm_resume_rc".into(), json!(xsetbv.vm_resume_rc));
                        o.insert("xsetbv_vm_instruction_error".into(), json!(xsetbv.vm_instruction_error));
                        o.insert("xsetbv_fields_written".into(), json!(xsetbv.fields_written));
                        o.insert("xsetbv_fields_verified".into(), json!(xsetbv.fields_verified));
                        o.insert("xsetbv_failed_field".into(), json!(xsetbv.failed_field));
                        o.insert("xsetbv_cr4_before".into(), json!(xsetbv.cr4_before));
                        o.insert("xsetbv_cr4_after".into(), json!(xsetbv.cr4_after));
                        o.insert("xsetbv_start_tick".into(), json!(xsetbv.start_tick));
                        o.insert("xsetbv_end_tick".into(), json!(xsetbv.end_tick));
                        o.insert("xsetbv_last_step".into(), json!(xsetbv.last_step));
                        o.insert("xsetbv_reserved0".into(), json!(xsetbv.reserved0));
                        o.insert("xsetbv_reserved1".into(), json!(xsetbv.reserved1));
                        o.insert("xsetbv_reserved2".into(), json!(xsetbv.reserved2));
                        o.insert("xsetbv_flags".into(), json!(f));
                        o.insert("xsetbv_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("xsetbv_exit_xsetbv".into(), json!((f & (1 << 1)) != 0));
                        o.insert("xsetbv_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("xsetbv_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("xsetbv_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("xsetbv_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("xsetbv_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("xsetbv_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("xsetbv_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("xsetbv_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("xsetbv_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("xsetbv_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("xsetbv_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("xsetbv_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("xsetbv_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("xsetbv_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("xsetbv_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("xsetbv_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("xsetbv_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("xsetbv_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("xsetbv_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("xsetbv_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("xsetbv_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("xsetbv_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("xsetbv_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("xsetbv_xsetbv_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("xsetbv_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("xsetbv_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("xsetbv_xsetbv1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("xsetbv_xsetbv2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("xsetbv_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if xsetbv.success != 0 {
                            "HVM 驱动在线（阶段二十四：XSETBV 退出拦截自检成功，二级控制 bit20 生效，客户机每轮 XSETBV/XSETBV/VMCALL 触发 XSETBV 退出（原因 55）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 XSETBV 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if xsetbv.attempted != 0 {
                            "HVM 驱动在线（阶段二十四：XSETBV 退出拦截自检未成功，请查看二级控制回读、XSETBV RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段二十四：XSETBV 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }
                // 阶段二十五：读取最近一次 RDSEED 退出拦截自检结果。
                if let Some(rdseed) = read_rdseed_raw() {
                    let f = rdseed.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(rdseed.stage));
                        o.insert("mode".into(), json!("hvm-rdseed-exit"));
                        o.insert("rdseed_available".into(), json!(true));
                        o.insert("rdseed_version".into(), json!(rdseed.version));
                        o.insert("rdseed_stage".into(), json!(rdseed.stage));
                        o.insert("rdseed_attempted".into(), json!(rdseed.attempted));
                        o.insert("rdseed_launched".into(), json!(rdseed.launched));
                        o.insert("rdseed_running".into(), json!(rdseed.running));
                        o.insert("rdseed_success".into(), json!(rdseed.success));
                        o.insert("rdseed_stop_requested".into(), json!(rdseed.stop_requested));
                        o.insert("rdseed_stop_reason".into(), json!(rdseed.stop_reason));
                        o.insert("rdseed_iterations".into(), json!(rdseed.iterations));
                        o.insert("rdseed_target_iterations".into(), json!(rdseed.target_iterations));
                        o.insert("rdseed_rdseed_exits".into(), json!(rdseed.rdseed_exits));
                        o.insert("rdseed_vmcall_exits".into(), json!(rdseed.vmcall_exits));
                        o.insert("rdseed_exit_count".into(), json!(rdseed.exit_count));
                        o.insert("rdseed_exits_handled".into(), json!(rdseed.exits_handled));
                        o.insert("rdseed_entries".into(), json!(rdseed.entries));
                        o.insert("rdseed_step_in_round".into(), json!(rdseed.step_in_round));
                        o.insert("rdseed_control_base".into(), json!(rdseed.control_base));
                        o.insert("rdseed_control_rdseed".into(), json!(rdseed.control_rdseed));
                        o.insert("rdseed_control_readback".into(), json!(rdseed.control_readback));
                        o.insert("rdseed_post_exit_control".into(), json!(rdseed.post_exit_control));
                        o.insert("rdseed_post_exit_readback".into(), json!(rdseed.post_exit_readback));
                        o.insert("rdseed_last_exit_reason".into(), json!(rdseed.last_exit_reason));
                        o.insert("rdseed_first_exit_reason".into(), json!(rdseed.first_exit_reason));
                        o.insert("rdseed_reason_bitmap".into(), json!(rdseed.reason_bitmap));
                        o.insert("rdseed_first_rdseed_rip".into(), json!(rdseed.first_rdseed_rip));
                        o.insert("rdseed_last_rdseed_rip".into(), json!(rdseed.last_rdseed_rip));
                        o.insert("rdseed_expected_rdseed_rip".into(), json!(rdseed.expected_rdseed_rip));
                        o.insert("rdseed_rdseed1_rip".into(), json!(rdseed.rdseed1_rip));
                        o.insert("rdseed_rdseed2_rip".into(), json!(rdseed.rdseed2_rip));
                        o.insert("rdseed_vmcall_rip".into(), json!(rdseed.vmcall_rip));
                        o.insert("rdseed_guest_rip_set".into(), json!(rdseed.guest_rip_set));
                        o.insert("rdseed_guest_rsp_set".into(), json!(rdseed.guest_rsp_set));
                        o.insert("rdseed_vmxon_rc".into(), json!(rdseed.vmxon_rc));
                        o.insert("rdseed_vmclear_rc".into(), json!(rdseed.vmclear_rc));
                        o.insert("rdseed_vmptrld_rc".into(), json!(rdseed.vmptrld_rc));
                        o.insert("rdseed_vm_launch_rc".into(), json!(rdseed.vm_launch_rc));
                        o.insert("rdseed_vm_resume_rc".into(), json!(rdseed.vm_resume_rc));
                        o.insert("rdseed_vm_instruction_error".into(), json!(rdseed.vm_instruction_error));
                        o.insert("rdseed_fields_written".into(), json!(rdseed.fields_written));
                        o.insert("rdseed_fields_verified".into(), json!(rdseed.fields_verified));
                        o.insert("rdseed_failed_field".into(), json!(rdseed.failed_field));
                        o.insert("rdseed_cr4_before".into(), json!(rdseed.cr4_before));
                        o.insert("rdseed_cr4_after".into(), json!(rdseed.cr4_after));
                        o.insert("rdseed_start_tick".into(), json!(rdseed.start_tick));
                        o.insert("rdseed_end_tick".into(), json!(rdseed.end_tick));
                        o.insert("rdseed_last_step".into(), json!(rdseed.last_step));
                        o.insert("rdseed_reserved0".into(), json!(rdseed.reserved0));
                        o.insert("rdseed_reserved1".into(), json!(rdseed.reserved1));
                        o.insert("rdseed_reserved2".into(), json!(rdseed.reserved2));
                        o.insert("rdseed_flags".into(), json!(f));
                        o.insert("rdseed_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("rdseed_exit_rdseed".into(), json!((f & (1 << 1)) != 0));
                        o.insert("rdseed_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("rdseed_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("rdseed_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("rdseed_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("rdseed_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("rdseed_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("rdseed_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("rdseed_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("rdseed_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("rdseed_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("rdseed_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("rdseed_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("rdseed_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("rdseed_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("rdseed_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("rdseed_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("rdseed_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("rdseed_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("rdseed_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("rdseed_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("rdseed_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("rdseed_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("rdseed_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("rdseed_rdseed_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("rdseed_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("rdseed_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("rdseed_rdseed1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("rdseed_rdseed2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("rdseed_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if rdseed.success != 0 {
                            "HVM 驱动在线（阶段二十五：RDSEED 退出拦截自检成功，二级控制 bit16 生效，客户机每轮 RDSEED/RDSEED/VMCALL 触发 RDSEED 退出（原因 61）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 RDSEED 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if rdseed.attempted != 0 {
                            "HVM 驱动在线（阶段二十五：RDSEED 退出拦截自检未成功，请查看二级控制回读、RDSEED RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段二十五：RDSEED 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }

                // 阶段二十六：读取最近一次 RDRAND 退出拦截自检结果。
                if let Some(rdrand) = read_rdrand_raw() {
                    let f = rdrand.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(rdrand.stage));
                        o.insert("mode".into(), json!("hvm-rdrand-exit"));
                        o.insert("rdrand_available".into(), json!(true));
                        o.insert("rdrand_version".into(), json!(rdrand.version));
                        o.insert("rdrand_stage".into(), json!(rdrand.stage));
                        o.insert("rdrand_attempted".into(), json!(rdrand.attempted));
                        o.insert("rdrand_launched".into(), json!(rdrand.launched));
                        o.insert("rdrand_running".into(), json!(rdrand.running));
                        o.insert("rdrand_success".into(), json!(rdrand.success));
                        o.insert("rdrand_stop_requested".into(), json!(rdrand.stop_requested));
                        o.insert("rdrand_stop_reason".into(), json!(rdrand.stop_reason));
                        o.insert("rdrand_iterations".into(), json!(rdrand.iterations));
                        o.insert("rdrand_target_iterations".into(), json!(rdrand.target_iterations));
                        o.insert("rdrand_rdrand_exits".into(), json!(rdrand.rdrand_exits));
                        o.insert("rdrand_vmcall_exits".into(), json!(rdrand.vmcall_exits));
                        o.insert("rdrand_exit_count".into(), json!(rdrand.exit_count));
                        o.insert("rdrand_exits_handled".into(), json!(rdrand.exits_handled));
                        o.insert("rdrand_entries".into(), json!(rdrand.entries));
                        o.insert("rdrand_step_in_round".into(), json!(rdrand.step_in_round));
                        o.insert("rdrand_control_base".into(), json!(rdrand.control_base));
                        o.insert("rdrand_control_rdrand".into(), json!(rdrand.control_rdrand));
                        o.insert("rdrand_control_readback".into(), json!(rdrand.control_readback));
                        o.insert("rdrand_post_exit_control".into(), json!(rdrand.post_exit_control));
                        o.insert("rdrand_post_exit_readback".into(), json!(rdrand.post_exit_readback));
                        o.insert("rdrand_last_exit_reason".into(), json!(rdrand.last_exit_reason));
                        o.insert("rdrand_first_exit_reason".into(), json!(rdrand.first_exit_reason));
                        o.insert("rdrand_reason_bitmap".into(), json!(rdrand.reason_bitmap));
                        o.insert("rdrand_first_rdrand_rip".into(), json!(rdrand.first_rdrand_rip));
                        o.insert("rdrand_last_rdrand_rip".into(), json!(rdrand.last_rdrand_rip));
                        o.insert("rdrand_expected_rdrand_rip".into(), json!(rdrand.expected_rdrand_rip));
                        o.insert("rdrand_rdrand1_rip".into(), json!(rdrand.rdrand1_rip));
                        o.insert("rdrand_rdrand2_rip".into(), json!(rdrand.rdrand2_rip));
                        o.insert("rdrand_vmcall_rip".into(), json!(rdrand.vmcall_rip));
                        o.insert("rdrand_guest_rip_set".into(), json!(rdrand.guest_rip_set));
                        o.insert("rdrand_guest_rsp_set".into(), json!(rdrand.guest_rsp_set));
                        o.insert("rdrand_vmxon_rc".into(), json!(rdrand.vmxon_rc));
                        o.insert("rdrand_vmclear_rc".into(), json!(rdrand.vmclear_rc));
                        o.insert("rdrand_vmptrld_rc".into(), json!(rdrand.vmptrld_rc));
                        o.insert("rdrand_vm_launch_rc".into(), json!(rdrand.vm_launch_rc));
                        o.insert("rdrand_vm_resume_rc".into(), json!(rdrand.vm_resume_rc));
                        o.insert("rdrand_vm_instruction_error".into(), json!(rdrand.vm_instruction_error));
                        o.insert("rdrand_fields_written".into(), json!(rdrand.fields_written));
                        o.insert("rdrand_fields_verified".into(), json!(rdrand.fields_verified));
                        o.insert("rdrand_failed_field".into(), json!(rdrand.failed_field));
                        o.insert("rdrand_cr4_before".into(), json!(rdrand.cr4_before));
                        o.insert("rdrand_cr4_after".into(), json!(rdrand.cr4_after));
                        o.insert("rdrand_start_tick".into(), json!(rdrand.start_tick));
                        o.insert("rdrand_end_tick".into(), json!(rdrand.end_tick));
                        o.insert("rdrand_last_step".into(), json!(rdrand.last_step));
                        o.insert("rdrand_reserved0".into(), json!(rdrand.reserved0));
                        o.insert("rdrand_reserved1".into(), json!(rdrand.reserved1));
                        o.insert("rdrand_reserved2".into(), json!(rdrand.reserved2));
                        o.insert("rdrand_flags".into(), json!(f));
                        o.insert("rdrand_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("rdrand_exit_rdrand".into(), json!((f & (1 << 1)) != 0));
                        o.insert("rdrand_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("rdrand_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("rdrand_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("rdrand_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("rdrand_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("rdrand_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("rdrand_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("rdrand_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("rdrand_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("rdrand_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("rdrand_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("rdrand_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("rdrand_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("rdrand_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("rdrand_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("rdrand_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("rdrand_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("rdrand_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("rdrand_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("rdrand_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("rdrand_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("rdrand_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("rdrand_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("rdrand_rdrand_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("rdrand_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("rdrand_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("rdrand_rdrand1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("rdrand_rdrand2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("rdrand_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if rdrand.success != 0 {
                            "HVM 驱动在线（阶段二十六：RDRAND 退出拦截自检成功，二级控制 bit11 生效，客户机每轮 RDRAND/RDRAND/VMCALL 触发 RDRAND 退出（原因 57）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 RDRAND 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if rdrand.attempted != 0 {
                            "HVM 驱动在线（阶段二十六：RDRAND 退出拦截自检未成功，请查看二级控制回读、RDRAND RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段二十六：RDRAND 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }

                // 阶段二十七：读取最近一次 RDTSCP 退出拦截自检结果。
                if let Some(rdtscp) = read_rdtscp_raw() {
                    let f = rdtscp.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(rdtscp.stage));
                        o.insert("mode".into(), json!("hvm-rdtscp-exit"));
                        o.insert("rdtscp_available".into(), json!(true));
                        o.insert("rdtscp_version".into(), json!(rdtscp.version));
                        o.insert("rdtscp_stage".into(), json!(rdtscp.stage));
                        o.insert("rdtscp_attempted".into(), json!(rdtscp.attempted));
                        o.insert("rdtscp_launched".into(), json!(rdtscp.launched));
                        o.insert("rdtscp_running".into(), json!(rdtscp.running));
                        o.insert("rdtscp_success".into(), json!(rdtscp.success));
                        o.insert("rdtscp_stop_requested".into(), json!(rdtscp.stop_requested));
                        o.insert("rdtscp_stop_reason".into(), json!(rdtscp.stop_reason));
                        o.insert("rdtscp_iterations".into(), json!(rdtscp.iterations));
                        o.insert("rdtscp_target_iterations".into(), json!(rdtscp.target_iterations));
                        o.insert("rdtscp_rdtscp_exits".into(), json!(rdtscp.rdtscp_exits));
                        o.insert("rdtscp_vmcall_exits".into(), json!(rdtscp.vmcall_exits));
                        o.insert("rdtscp_exit_count".into(), json!(rdtscp.exit_count));
                        o.insert("rdtscp_exits_handled".into(), json!(rdtscp.exits_handled));
                        o.insert("rdtscp_entries".into(), json!(rdtscp.entries));
                        o.insert("rdtscp_step_in_round".into(), json!(rdtscp.step_in_round));
                        o.insert("rdtscp_control_base".into(), json!(rdtscp.control_base));
                        o.insert("rdtscp_control_rdtscp".into(), json!(rdtscp.control_rdtscp));
                        o.insert("rdtscp_control_readback".into(), json!(rdtscp.control_readback));
                        o.insert("rdtscp_post_exit_control".into(), json!(rdtscp.post_exit_control));
                        o.insert("rdtscp_post_exit_readback".into(), json!(rdtscp.post_exit_readback));
                        o.insert("rdtscp_last_exit_reason".into(), json!(rdtscp.last_exit_reason));
                        o.insert("rdtscp_first_exit_reason".into(), json!(rdtscp.first_exit_reason));
                        o.insert("rdtscp_reason_bitmap".into(), json!(rdtscp.reason_bitmap));
                        o.insert("rdtscp_first_rdtscp_rip".into(), json!(rdtscp.first_rdtscp_rip));
                        o.insert("rdtscp_last_rdtscp_rip".into(), json!(rdtscp.last_rdtscp_rip));
                        o.insert("rdtscp_expected_rdtscp_rip".into(), json!(rdtscp.expected_rdtscp_rip));
                        o.insert("rdtscp_rdtscp1_rip".into(), json!(rdtscp.rdtscp1_rip));
                        o.insert("rdtscp_rdtscp2_rip".into(), json!(rdtscp.rdtscp2_rip));
                        o.insert("rdtscp_vmcall_rip".into(), json!(rdtscp.vmcall_rip));
                        o.insert("rdtscp_guest_rip_set".into(), json!(rdtscp.guest_rip_set));
                        o.insert("rdtscp_guest_rsp_set".into(), json!(rdtscp.guest_rsp_set));
                        o.insert("rdtscp_vmxon_rc".into(), json!(rdtscp.vmxon_rc));
                        o.insert("rdtscp_vmclear_rc".into(), json!(rdtscp.vmclear_rc));
                        o.insert("rdtscp_vmptrld_rc".into(), json!(rdtscp.vmptrld_rc));
                        o.insert("rdtscp_vm_launch_rc".into(), json!(rdtscp.vm_launch_rc));
                        o.insert("rdtscp_vm_resume_rc".into(), json!(rdtscp.vm_resume_rc));
                        o.insert("rdtscp_vm_instruction_error".into(), json!(rdtscp.vm_instruction_error));
                        o.insert("rdtscp_fields_written".into(), json!(rdtscp.fields_written));
                        o.insert("rdtscp_fields_verified".into(), json!(rdtscp.fields_verified));
                        o.insert("rdtscp_failed_field".into(), json!(rdtscp.failed_field));
                        o.insert("rdtscp_cr4_before".into(), json!(rdtscp.cr4_before));
                        o.insert("rdtscp_cr4_after".into(), json!(rdtscp.cr4_after));
                        o.insert("rdtscp_start_tick".into(), json!(rdtscp.start_tick));
                        o.insert("rdtscp_end_tick".into(), json!(rdtscp.end_tick));
                        o.insert("rdtscp_last_step".into(), json!(rdtscp.last_step));
                        o.insert("rdtscp_reserved0".into(), json!(rdtscp.reserved0));
                        o.insert("rdtscp_reserved1".into(), json!(rdtscp.reserved1));
                        o.insert("rdtscp_reserved2".into(), json!(rdtscp.reserved2));
                        o.insert("rdtscp_flags".into(), json!(f));
                        o.insert("rdtscp_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("rdtscp_exit_rdtscp".into(), json!((f & (1 << 1)) != 0));
                        o.insert("rdtscp_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("rdtscp_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("rdtscp_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("rdtscp_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("rdtscp_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("rdtscp_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("rdtscp_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("rdtscp_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("rdtscp_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("rdtscp_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("rdtscp_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("rdtscp_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("rdtscp_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("rdtscp_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("rdtscp_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("rdtscp_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("rdtscp_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("rdtscp_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("rdtscp_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("rdtscp_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("rdtscp_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("rdtscp_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("rdtscp_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("rdtscp_rdtscp_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("rdtscp_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("rdtscp_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("rdtscp_rdtscp1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("rdtscp_rdtscp2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("rdtscp_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if rdtscp.success != 0 {
                            "HVM 驱动在线（阶段二十七：RDTSCP 退出拦截自检成功，二级控制 bit3 生效，客户机每轮 RDTSCP/RDTSCP/VMCALL 触发 RDTSCP 退出（原因 51）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 RDTSCP 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if rdtscp.attempted != 0 {
                            "HVM 驱动在线（阶段二十七：RDTSCP 退出拦截自检未成功，请查看二级控制回读、RDTSCP RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段二十七：RDTSCP 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }                // 阶段二十八：读取最近一次 INVPCID 退出拦截自检结果。
                if let Some(invpcid) = read_invpcid_raw() {
                    let f = invpcid.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(invpcid.stage));
                        o.insert("mode".into(), json!("hvm-invpcid-exit"));
                        o.insert("invpcid_available".into(), json!(true));
                        o.insert("invpcid_version".into(), json!(invpcid.version));
                        o.insert("invpcid_stage".into(), json!(invpcid.stage));
                        o.insert("invpcid_attempted".into(), json!(invpcid.attempted));
                        o.insert("invpcid_launched".into(), json!(invpcid.launched));
                        o.insert("invpcid_running".into(), json!(invpcid.running));
                        o.insert("invpcid_success".into(), json!(invpcid.success));
                        o.insert("invpcid_stop_requested".into(), json!(invpcid.stop_requested));
                        o.insert("invpcid_stop_reason".into(), json!(invpcid.stop_reason));
                        o.insert("invpcid_iterations".into(), json!(invpcid.iterations));
                        o.insert("invpcid_target_iterations".into(), json!(invpcid.target_iterations));
                        o.insert("invpcid_invpcid_exits".into(), json!(invpcid.invpcid_exits));
                        o.insert("invpcid_vmcall_exits".into(), json!(invpcid.vmcall_exits));
                        o.insert("invpcid_exit_count".into(), json!(invpcid.exit_count));
                        o.insert("invpcid_exits_handled".into(), json!(invpcid.exits_handled));
                        o.insert("invpcid_entries".into(), json!(invpcid.entries));
                        o.insert("invpcid_step_in_round".into(), json!(invpcid.step_in_round));
                        o.insert("invpcid_control_base".into(), json!(invpcid.control_base));
                        o.insert("invpcid_control_invpcid".into(), json!(invpcid.control_invpcid));
                        o.insert("invpcid_control_readback".into(), json!(invpcid.control_readback));
                        o.insert("invpcid_post_exit_control".into(), json!(invpcid.post_exit_control));
                        o.insert("invpcid_post_exit_readback".into(), json!(invpcid.post_exit_readback));
                        o.insert("invpcid_last_exit_reason".into(), json!(invpcid.last_exit_reason));
                        o.insert("invpcid_first_exit_reason".into(), json!(invpcid.first_exit_reason));
                        o.insert("invpcid_reason_bitmap".into(), json!(invpcid.reason_bitmap));
                        o.insert("invpcid_first_invpcid_rip".into(), json!(invpcid.first_invpcid_rip));
                        o.insert("invpcid_last_invpcid_rip".into(), json!(invpcid.last_invpcid_rip));
                        o.insert("invpcid_expected_invpcid_rip".into(), json!(invpcid.expected_invpcid_rip));
                        o.insert("invpcid_invpcid1_rip".into(), json!(invpcid.invpcid1_rip));
                        o.insert("invpcid_invpcid2_rip".into(), json!(invpcid.invpcid2_rip));
                        o.insert("invpcid_vmcall_rip".into(), json!(invpcid.vmcall_rip));
                        o.insert("invpcid_guest_rip_set".into(), json!(invpcid.guest_rip_set));
                        o.insert("invpcid_guest_rsp_set".into(), json!(invpcid.guest_rsp_set));
                        o.insert("invpcid_vmxon_rc".into(), json!(invpcid.vmxon_rc));
                        o.insert("invpcid_vmclear_rc".into(), json!(invpcid.vmclear_rc));
                        o.insert("invpcid_vmptrld_rc".into(), json!(invpcid.vmptrld_rc));
                        o.insert("invpcid_vm_launch_rc".into(), json!(invpcid.vm_launch_rc));
                        o.insert("invpcid_vm_resume_rc".into(), json!(invpcid.vm_resume_rc));
                        o.insert("invpcid_vm_instruction_error".into(), json!(invpcid.vm_instruction_error));
                        o.insert("invpcid_fields_written".into(), json!(invpcid.fields_written));
                        o.insert("invpcid_fields_verified".into(), json!(invpcid.fields_verified));
                        o.insert("invpcid_failed_field".into(), json!(invpcid.failed_field));
                        o.insert("invpcid_cr4_before".into(), json!(invpcid.cr4_before));
                        o.insert("invpcid_cr4_after".into(), json!(invpcid.cr4_after));
                        o.insert("invpcid_start_tick".into(), json!(invpcid.start_tick));
                        o.insert("invpcid_end_tick".into(), json!(invpcid.end_tick));
                        o.insert("invpcid_last_step".into(), json!(invpcid.last_step));
                        o.insert("invpcid_reserved0".into(), json!(invpcid.reserved0));
                        o.insert("invpcid_reserved1".into(), json!(invpcid.reserved1));
                        o.insert("invpcid_reserved2".into(), json!(invpcid.reserved2));
                        o.insert("invpcid_flags".into(), json!(f));
                        o.insert("invpcid_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("invpcid_exit_invpcid".into(), json!((f & (1 << 1)) != 0));
                        o.insert("invpcid_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("invpcid_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("invpcid_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("invpcid_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("invpcid_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("invpcid_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("invpcid_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("invpcid_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("invpcid_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("invpcid_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("invpcid_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("invpcid_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("invpcid_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("invpcid_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("invpcid_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("invpcid_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("invpcid_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("invpcid_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("invpcid_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("invpcid_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("invpcid_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("invpcid_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("invpcid_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("invpcid_invpcid_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("invpcid_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("invpcid_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("invpcid_invpcid1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("invpcid_invpcid2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("invpcid_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if invpcid.success != 0 {
                            "HVM 驱动在线（阶段二十八：INVPCID 退出拦截自检成功，二级控制 bit12 生效，客户机每轮 INVPCID/INVPCID/VMCALL 触发 INVPCID 退出（原因 58）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 INVPCID 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if invpcid.attempted != 0 {
                            "HVM 驱动在线（阶段二十八：INVPCID 退出拦截自检未成功，请查看二级控制回读、INVPCID RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段二十八：INVPCID 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }                // 阶段二十九：读取最近一次 RDPMC 退出拦截自检结果。
                if let Some(rdpmc) = read_rdpmc_raw() {
                    let f = rdpmc.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(rdpmc.stage));
                        o.insert("mode".into(), json!("hvm-rdpmc-exit"));
                        o.insert("rdpmc_available".into(), json!(true));
                        o.insert("rdpmc_version".into(), json!(rdpmc.version));
                        o.insert("rdpmc_stage".into(), json!(rdpmc.stage));
                        o.insert("rdpmc_attempted".into(), json!(rdpmc.attempted));
                        o.insert("rdpmc_launched".into(), json!(rdpmc.launched));
                        o.insert("rdpmc_running".into(), json!(rdpmc.running));
                        o.insert("rdpmc_success".into(), json!(rdpmc.success));
                        o.insert("rdpmc_stop_requested".into(), json!(rdpmc.stop_requested));
                        o.insert("rdpmc_stop_reason".into(), json!(rdpmc.stop_reason));
                        o.insert("rdpmc_iterations".into(), json!(rdpmc.iterations));
                        o.insert("rdpmc_target_iterations".into(), json!(rdpmc.target_iterations));
                        o.insert("rdpmc_rdpmc_exits".into(), json!(rdpmc.rdpmc_exits));
                        o.insert("rdpmc_vmcall_exits".into(), json!(rdpmc.vmcall_exits));
                        o.insert("rdpmc_exit_count".into(), json!(rdpmc.exit_count));
                        o.insert("rdpmc_exits_handled".into(), json!(rdpmc.exits_handled));
                        o.insert("rdpmc_entries".into(), json!(rdpmc.entries));
                        o.insert("rdpmc_step_in_round".into(), json!(rdpmc.step_in_round));
                        o.insert("rdpmc_control_base".into(), json!(rdpmc.control_base));
                        o.insert("rdpmc_control_rdpmc".into(), json!(rdpmc.control_rdpmc));
                        o.insert("rdpmc_control_readback".into(), json!(rdpmc.control_readback));
                        o.insert("rdpmc_post_exit_control".into(), json!(rdpmc.post_exit_control));
                        o.insert("rdpmc_post_exit_readback".into(), json!(rdpmc.post_exit_readback));
                        o.insert("rdpmc_last_exit_reason".into(), json!(rdpmc.last_exit_reason));
                        o.insert("rdpmc_first_exit_reason".into(), json!(rdpmc.first_exit_reason));
                        o.insert("rdpmc_reason_bitmap".into(), json!(rdpmc.reason_bitmap));
                        o.insert("rdpmc_first_rdpmc_rip".into(), json!(rdpmc.first_rdpmc_rip));
                        o.insert("rdpmc_last_rdpmc_rip".into(), json!(rdpmc.last_rdpmc_rip));
                        o.insert("rdpmc_expected_rdpmc_rip".into(), json!(rdpmc.expected_rdpmc_rip));
                        o.insert("rdpmc_rdpmc1_rip".into(), json!(rdpmc.rdpmc1_rip));
                        o.insert("rdpmc_rdpmc2_rip".into(), json!(rdpmc.rdpmc2_rip));
                        o.insert("rdpmc_vmcall_rip".into(), json!(rdpmc.vmcall_rip));
                        o.insert("rdpmc_guest_rip_set".into(), json!(rdpmc.guest_rip_set));
                        o.insert("rdpmc_guest_rsp_set".into(), json!(rdpmc.guest_rsp_set));
                        o.insert("rdpmc_vmxon_rc".into(), json!(rdpmc.vmxon_rc));
                        o.insert("rdpmc_vmclear_rc".into(), json!(rdpmc.vmclear_rc));
                        o.insert("rdpmc_vmptrld_rc".into(), json!(rdpmc.vmptrld_rc));
                        o.insert("rdpmc_vm_launch_rc".into(), json!(rdpmc.vm_launch_rc));
                        o.insert("rdpmc_vm_resume_rc".into(), json!(rdpmc.vm_resume_rc));
                        o.insert("rdpmc_vm_instruction_error".into(), json!(rdpmc.vm_instruction_error));
                        o.insert("rdpmc_fields_written".into(), json!(rdpmc.fields_written));
                        o.insert("rdpmc_fields_verified".into(), json!(rdpmc.fields_verified));
                        o.insert("rdpmc_failed_field".into(), json!(rdpmc.failed_field));
                        o.insert("rdpmc_cr4_before".into(), json!(rdpmc.cr4_before));
                        o.insert("rdpmc_cr4_after".into(), json!(rdpmc.cr4_after));
                        o.insert("rdpmc_start_tick".into(), json!(rdpmc.start_tick));
                        o.insert("rdpmc_end_tick".into(), json!(rdpmc.end_tick));
                        o.insert("rdpmc_last_step".into(), json!(rdpmc.last_step));
                        o.insert("rdpmc_reserved0".into(), json!(rdpmc.reserved0));
                        o.insert("rdpmc_reserved1".into(), json!(rdpmc.reserved1));
                        o.insert("rdpmc_reserved2".into(), json!(rdpmc.reserved2));
                        o.insert("rdpmc_flags".into(), json!(f));
                        o.insert("rdpmc_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("rdpmc_exit_rdpmc".into(), json!((f & (1 << 1)) != 0));
                        o.insert("rdpmc_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("rdpmc_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("rdpmc_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("rdpmc_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("rdpmc_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("rdpmc_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("rdpmc_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("rdpmc_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("rdpmc_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("rdpmc_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("rdpmc_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("rdpmc_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("rdpmc_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("rdpmc_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("rdpmc_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("rdpmc_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("rdpmc_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("rdpmc_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("rdpmc_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("rdpmc_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("rdpmc_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("rdpmc_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("rdpmc_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("rdpmc_rdpmc_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("rdpmc_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("rdpmc_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("rdpmc_rdpmc1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("rdpmc_rdpmc2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("rdpmc_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if rdpmc.success != 0 {
                            "HVM 驱动在线（阶段二十九：RDPMC 退出拦截自检成功，主控 bit11 生效，客户机每轮 RDPMC/RDPMC/VMCALL 触发 RDPMC 退出（原因 15）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 RDPMC 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if rdpmc.attempted != 0 {
                            "HVM 驱动在线（阶段二十九：RDPMC 退出拦截自检未成功，请查看二级控制回读、RDPMC RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段二十九：RDPMC 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }                // 阶段三十：读取最近一次 MONITOR 退出拦截自检结果。
                if let Some(monitor) = read_monitor_raw() {
                    let f = monitor.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(monitor.stage));
                        o.insert("mode".into(), json!("hvm-monitor-exit"));
                        o.insert("monitor_available".into(), json!(true));
                        o.insert("monitor_version".into(), json!(monitor.version));
                        o.insert("monitor_stage".into(), json!(monitor.stage));
                        o.insert("monitor_attempted".into(), json!(monitor.attempted));
                        o.insert("monitor_launched".into(), json!(monitor.launched));
                        o.insert("monitor_running".into(), json!(monitor.running));
                        o.insert("monitor_success".into(), json!(monitor.success));
                        o.insert("monitor_stop_requested".into(), json!(monitor.stop_requested));
                        o.insert("monitor_stop_reason".into(), json!(monitor.stop_reason));
                        o.insert("monitor_iterations".into(), json!(monitor.iterations));
                        o.insert("monitor_target_iterations".into(), json!(monitor.target_iterations));
                        o.insert("monitor_monitor_exits".into(), json!(monitor.monitor_exits));
                        o.insert("monitor_vmcall_exits".into(), json!(monitor.vmcall_exits));
                        o.insert("monitor_exit_count".into(), json!(monitor.exit_count));
                        o.insert("monitor_exits_handled".into(), json!(monitor.exits_handled));
                        o.insert("monitor_entries".into(), json!(monitor.entries));
                        o.insert("monitor_step_in_round".into(), json!(monitor.step_in_round));
                        o.insert("monitor_control_base".into(), json!(monitor.control_base));
                        o.insert("monitor_control_monitor".into(), json!(monitor.control_monitor));
                        o.insert("monitor_control_readback".into(), json!(monitor.control_readback));
                        o.insert("monitor_post_exit_control".into(), json!(monitor.post_exit_control));
                        o.insert("monitor_post_exit_readback".into(), json!(monitor.post_exit_readback));
                        o.insert("monitor_last_exit_reason".into(), json!(monitor.last_exit_reason));
                        o.insert("monitor_first_exit_reason".into(), json!(monitor.first_exit_reason));
                        o.insert("monitor_reason_bitmap".into(), json!(monitor.reason_bitmap));
                        o.insert("monitor_first_monitor_rip".into(), json!(monitor.first_monitor_rip));
                        o.insert("monitor_last_monitor_rip".into(), json!(monitor.last_monitor_rip));
                        o.insert("monitor_expected_monitor_rip".into(), json!(monitor.expected_monitor_rip));
                        o.insert("monitor_monitor1_rip".into(), json!(monitor.monitor1_rip));
                        o.insert("monitor_monitor2_rip".into(), json!(monitor.monitor2_rip));
                        o.insert("monitor_vmcall_rip".into(), json!(monitor.vmcall_rip));
                        o.insert("monitor_guest_rip_set".into(), json!(monitor.guest_rip_set));
                        o.insert("monitor_guest_rsp_set".into(), json!(monitor.guest_rsp_set));
                        o.insert("monitor_vmxon_rc".into(), json!(monitor.vmxon_rc));
                        o.insert("monitor_vmclear_rc".into(), json!(monitor.vmclear_rc));
                        o.insert("monitor_vmptrld_rc".into(), json!(monitor.vmptrld_rc));
                        o.insert("monitor_vm_launch_rc".into(), json!(monitor.vm_launch_rc));
                        o.insert("monitor_vm_resume_rc".into(), json!(monitor.vm_resume_rc));
                        o.insert("monitor_vm_instruction_error".into(), json!(monitor.vm_instruction_error));
                        o.insert("monitor_fields_written".into(), json!(monitor.fields_written));
                        o.insert("monitor_fields_verified".into(), json!(monitor.fields_verified));
                        o.insert("monitor_failed_field".into(), json!(monitor.failed_field));
                        o.insert("monitor_cr4_before".into(), json!(monitor.cr4_before));
                        o.insert("monitor_cr4_after".into(), json!(monitor.cr4_after));
                        o.insert("monitor_start_tick".into(), json!(monitor.start_tick));
                        o.insert("monitor_end_tick".into(), json!(monitor.end_tick));
                        o.insert("monitor_last_step".into(), json!(monitor.last_step));
                        o.insert("monitor_reserved0".into(), json!(monitor.reserved0));
                        o.insert("monitor_reserved1".into(), json!(monitor.reserved1));
                        o.insert("monitor_reserved2".into(), json!(monitor.reserved2));
                        o.insert("monitor_flags".into(), json!(f));
                        o.insert("monitor_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("monitor_exit_monitor".into(), json!((f & (1 << 1)) != 0));
                        o.insert("monitor_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("monitor_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("monitor_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("monitor_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("monitor_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("monitor_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("monitor_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("monitor_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("monitor_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("monitor_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("monitor_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("monitor_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("monitor_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("monitor_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("monitor_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("monitor_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("monitor_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("monitor_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("monitor_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("monitor_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("monitor_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("monitor_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("monitor_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("monitor_monitor_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("monitor_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("monitor_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("monitor_monitor1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("monitor_monitor2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("monitor_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if monitor.success != 0 {
                            "HVM 驱动在线（阶段三十：MONITOR 退出拦截自检成功，主控 bit29 生效，客户机每轮 MONITOR/MONITOR/VMCALL 触发 MONITOR 退出（原因 39）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 MONITOR 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if monitor.attempted != 0 {
                            "HVM 驱动在线（阶段三十：MONITOR 退出拦截自检未成功，请查看主控回读、MONITOR RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段三十：MONITOR 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }                // 阶段三十一：读取最近一次 INVLPG 退出拦截自检结果。
                if let Some(invlpg) = read_invlpg_raw() {
                    let f = invlpg.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(invlpg.stage));
                        o.insert("mode".into(), json!("hvm-invlpg-exit"));
                        o.insert("invlpg_available".into(), json!(true));
                        o.insert("invlpg_version".into(), json!(invlpg.version));
                        o.insert("invlpg_stage".into(), json!(invlpg.stage));
                        o.insert("invlpg_attempted".into(), json!(invlpg.attempted));
                        o.insert("invlpg_launched".into(), json!(invlpg.launched));
                        o.insert("invlpg_running".into(), json!(invlpg.running));
                        o.insert("invlpg_success".into(), json!(invlpg.success));
                        o.insert("invlpg_stop_requested".into(), json!(invlpg.stop_requested));
                        o.insert("invlpg_stop_reason".into(), json!(invlpg.stop_reason));
                        o.insert("invlpg_iterations".into(), json!(invlpg.iterations));
                        o.insert("invlpg_target_iterations".into(), json!(invlpg.target_iterations));
                        o.insert("invlpg_invlpg_exits".into(), json!(invlpg.invlpg_exits));
                        o.insert("invlpg_vmcall_exits".into(), json!(invlpg.vmcall_exits));
                        o.insert("invlpg_exit_count".into(), json!(invlpg.exit_count));
                        o.insert("invlpg_exits_handled".into(), json!(invlpg.exits_handled));
                        o.insert("invlpg_entries".into(), json!(invlpg.entries));
                        o.insert("invlpg_step_in_round".into(), json!(invlpg.step_in_round));
                        o.insert("invlpg_control_base".into(), json!(invlpg.control_base));
                        o.insert("invlpg_control_invlpg".into(), json!(invlpg.control_invlpg));
                        o.insert("invlpg_control_readback".into(), json!(invlpg.control_readback));
                        o.insert("invlpg_post_exit_control".into(), json!(invlpg.post_exit_control));
                        o.insert("invlpg_post_exit_readback".into(), json!(invlpg.post_exit_readback));
                        o.insert("invlpg_last_exit_reason".into(), json!(invlpg.last_exit_reason));
                        o.insert("invlpg_first_exit_reason".into(), json!(invlpg.first_exit_reason));
                        o.insert("invlpg_reason_bitmap".into(), json!(invlpg.reason_bitmap));
                        o.insert("invlpg_first_invlpg_rip".into(), json!(invlpg.first_invlpg_rip));
                        o.insert("invlpg_last_invlpg_rip".into(), json!(invlpg.last_invlpg_rip));
                        o.insert("invlpg_expected_invlpg_rip".into(), json!(invlpg.expected_invlpg_rip));
                        o.insert("invlpg_invlpg1_rip".into(), json!(invlpg.invlpg1_rip));
                        o.insert("invlpg_invlpg2_rip".into(), json!(invlpg.invlpg2_rip));
                        o.insert("invlpg_vmcall_rip".into(), json!(invlpg.vmcall_rip));
                        o.insert("invlpg_guest_rip_set".into(), json!(invlpg.guest_rip_set));
                        o.insert("invlpg_guest_rsp_set".into(), json!(invlpg.guest_rsp_set));
                        o.insert("invlpg_vmxon_rc".into(), json!(invlpg.vmxon_rc));
                        o.insert("invlpg_vmclear_rc".into(), json!(invlpg.vmclear_rc));
                        o.insert("invlpg_vmptrld_rc".into(), json!(invlpg.vmptrld_rc));
                        o.insert("invlpg_vm_launch_rc".into(), json!(invlpg.vm_launch_rc));
                        o.insert("invlpg_vm_resume_rc".into(), json!(invlpg.vm_resume_rc));
                        o.insert("invlpg_vm_instruction_error".into(), json!(invlpg.vm_instruction_error));
                        o.insert("invlpg_fields_written".into(), json!(invlpg.fields_written));
                        o.insert("invlpg_fields_verified".into(), json!(invlpg.fields_verified));
                        o.insert("invlpg_failed_field".into(), json!(invlpg.failed_field));
                        o.insert("invlpg_cr4_before".into(), json!(invlpg.cr4_before));
                        o.insert("invlpg_cr4_after".into(), json!(invlpg.cr4_after));
                        o.insert("invlpg_start_tick".into(), json!(invlpg.start_tick));
                        o.insert("invlpg_end_tick".into(), json!(invlpg.end_tick));
                        o.insert("invlpg_last_step".into(), json!(invlpg.last_step));
                        o.insert("invlpg_reserved0".into(), json!(invlpg.reserved0));
                        o.insert("invlpg_reserved1".into(), json!(invlpg.reserved1));
                        o.insert("invlpg_reserved2".into(), json!(invlpg.reserved2));
                        o.insert("invlpg_flags".into(), json!(f));
                        o.insert("invlpg_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("invlpg_exit_invlpg".into(), json!((f & (1 << 1)) != 0));
                        o.insert("invlpg_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("invlpg_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("invlpg_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("invlpg_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("invlpg_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("invlpg_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("invlpg_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("invlpg_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("invlpg_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("invlpg_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("invlpg_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("invlpg_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("invlpg_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("invlpg_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("invlpg_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("invlpg_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("invlpg_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("invlpg_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("invlpg_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("invlpg_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("invlpg_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("invlpg_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("invlpg_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("invlpg_invlpg_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("invlpg_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("invlpg_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("invlpg_invlpg1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("invlpg_invlpg2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("invlpg_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if invlpg.success != 0 {
                            "HVM 驱动在线（阶段三十一：INVLPG 退出拦截自检成功，主控 bit9 生效，客户机每轮 INVLPG/INVLPG/VMCALL 触发 INVLPG 退出（原因 14）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 INVLPG 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if invlpg.attempted != 0 {
                            "HVM 驱动在线（阶段三十一：INVLPG 退出拦截自检未成功，请查看主控回读、INVLPG RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段三十一：INVLPG 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }                // 阶段三十二：读取最近一次 SGDT 退出拦截自检结果。
                if let Some(sgdt) = read_sgdt_raw() {
                    let f = sgdt.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(sgdt.stage));
                        o.insert("mode".into(), json!("hvm-sgdt-exit"));
                        o.insert("sgdt_available".into(), json!(true));
                        o.insert("sgdt_version".into(), json!(sgdt.version));
                        o.insert("sgdt_stage".into(), json!(sgdt.stage));
                        o.insert("sgdt_attempted".into(), json!(sgdt.attempted));
                        o.insert("sgdt_launched".into(), json!(sgdt.launched));
                        o.insert("sgdt_running".into(), json!(sgdt.running));
                        o.insert("sgdt_success".into(), json!(sgdt.success));
                        o.insert("sgdt_stop_requested".into(), json!(sgdt.stop_requested));
                        o.insert("sgdt_stop_reason".into(), json!(sgdt.stop_reason));
                        o.insert("sgdt_iterations".into(), json!(sgdt.iterations));
                        o.insert("sgdt_target_iterations".into(), json!(sgdt.target_iterations));
                        o.insert("sgdt_sgdt_exits".into(), json!(sgdt.sgdt_exits));
                        o.insert("sgdt_vmcall_exits".into(), json!(sgdt.vmcall_exits));
                        o.insert("sgdt_exit_count".into(), json!(sgdt.exit_count));
                        o.insert("sgdt_exits_handled".into(), json!(sgdt.exits_handled));
                        o.insert("sgdt_entries".into(), json!(sgdt.entries));
                        o.insert("sgdt_step_in_round".into(), json!(sgdt.step_in_round));
                        o.insert("sgdt_control_base".into(), json!(sgdt.control_base));
                        o.insert("sgdt_control_sgdt".into(), json!(sgdt.control_sgdt));
                        o.insert("sgdt_control_readback".into(), json!(sgdt.control_readback));
                        o.insert("sgdt_post_exit_control".into(), json!(sgdt.post_exit_control));
                        o.insert("sgdt_post_exit_readback".into(), json!(sgdt.post_exit_readback));
                        o.insert("sgdt_last_exit_reason".into(), json!(sgdt.last_exit_reason));
                        o.insert("sgdt_first_exit_reason".into(), json!(sgdt.first_exit_reason));
                        o.insert("sgdt_reason_bitmap".into(), json!(sgdt.reason_bitmap));
                        o.insert("sgdt_first_sgdt_rip".into(), json!(sgdt.first_sgdt_rip));
                        o.insert("sgdt_last_sgdt_rip".into(), json!(sgdt.last_sgdt_rip));
                        o.insert("sgdt_expected_sgdt_rip".into(), json!(sgdt.expected_sgdt_rip));
                        o.insert("sgdt_sgdt1_rip".into(), json!(sgdt.sgdt1_rip));
                        o.insert("sgdt_sgdt2_rip".into(), json!(sgdt.sgdt2_rip));
                        o.insert("sgdt_vmcall_rip".into(), json!(sgdt.vmcall_rip));
                        o.insert("sgdt_guest_rip_set".into(), json!(sgdt.guest_rip_set));
                        o.insert("sgdt_guest_rsp_set".into(), json!(sgdt.guest_rsp_set));
                        o.insert("sgdt_vmxon_rc".into(), json!(sgdt.vmxon_rc));
                        o.insert("sgdt_vmclear_rc".into(), json!(sgdt.vmclear_rc));
                        o.insert("sgdt_vmptrld_rc".into(), json!(sgdt.vmptrld_rc));
                        o.insert("sgdt_vm_launch_rc".into(), json!(sgdt.vm_launch_rc));
                        o.insert("sgdt_vm_resume_rc".into(), json!(sgdt.vm_resume_rc));
                        o.insert("sgdt_vm_instruction_error".into(), json!(sgdt.vm_instruction_error));
                        o.insert("sgdt_fields_written".into(), json!(sgdt.fields_written));
                        o.insert("sgdt_fields_verified".into(), json!(sgdt.fields_verified));
                        o.insert("sgdt_failed_field".into(), json!(sgdt.failed_field));
                        o.insert("sgdt_cr4_before".into(), json!(sgdt.cr4_before));
                        o.insert("sgdt_cr4_after".into(), json!(sgdt.cr4_after));
                        o.insert("sgdt_start_tick".into(), json!(sgdt.start_tick));
                        o.insert("sgdt_end_tick".into(), json!(sgdt.end_tick));
                        o.insert("sgdt_last_step".into(), json!(sgdt.last_step));
                        o.insert("sgdt_reserved0".into(), json!(sgdt.reserved0));
                        o.insert("sgdt_reserved1".into(), json!(sgdt.reserved1));
                        o.insert("sgdt_reserved2".into(), json!(sgdt.reserved2));
                        o.insert("sgdt_flags".into(), json!(f));
                        o.insert("sgdt_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("sgdt_exit_sgdt".into(), json!((f & (1 << 1)) != 0));
                        o.insert("sgdt_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("sgdt_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("sgdt_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("sgdt_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("sgdt_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("sgdt_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("sgdt_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("sgdt_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("sgdt_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("sgdt_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("sgdt_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("sgdt_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("sgdt_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("sgdt_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("sgdt_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("sgdt_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("sgdt_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("sgdt_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("sgdt_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("sgdt_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("sgdt_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("sgdt_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("sgdt_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("sgdt_sgdt_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("sgdt_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("sgdt_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("sgdt_sgdt1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("sgdt_sgdt2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("sgdt_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if sgdt.success != 0 {
                            "HVM 驱动在线（阶段三十二：SGDT 退出拦截自检成功，二级控制 bit2 生效，客户机每轮 SGDT/SGDT/VMCALL 触发 SGDT 退出（原因 46）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 SGDT 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if sgdt.attempted != 0 {
                            "HVM 驱动在线（阶段三十二：SGDT 退出拦截自检未成功，请查看二级控制回读、SGDT RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段三十二：SGDT 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }                // 阶段二十九：读取最近一次 RDPMC 退出拦截自检结果。
                if let Some(rdpmc) = read_rdpmc_raw() {
                    let f = rdpmc.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(rdpmc.stage));
                        o.insert("mode".into(), json!("hvm-rdpmc-exit"));
                        o.insert("rdpmc_available".into(), json!(true));
                        o.insert("rdpmc_version".into(), json!(rdpmc.version));
                        o.insert("rdpmc_stage".into(), json!(rdpmc.stage));
                        o.insert("rdpmc_attempted".into(), json!(rdpmc.attempted));
                        o.insert("rdpmc_launched".into(), json!(rdpmc.launched));
                        o.insert("rdpmc_running".into(), json!(rdpmc.running));
                        o.insert("rdpmc_success".into(), json!(rdpmc.success));
                        o.insert("rdpmc_stop_requested".into(), json!(rdpmc.stop_requested));
                        o.insert("rdpmc_stop_reason".into(), json!(rdpmc.stop_reason));
                        o.insert("rdpmc_iterations".into(), json!(rdpmc.iterations));
                        o.insert("rdpmc_target_iterations".into(), json!(rdpmc.target_iterations));
                        o.insert("rdpmc_rdpmc_exits".into(), json!(rdpmc.rdpmc_exits));
                        o.insert("rdpmc_vmcall_exits".into(), json!(rdpmc.vmcall_exits));
                        o.insert("rdpmc_exit_count".into(), json!(rdpmc.exit_count));
                        o.insert("rdpmc_exits_handled".into(), json!(rdpmc.exits_handled));
                        o.insert("rdpmc_entries".into(), json!(rdpmc.entries));
                        o.insert("rdpmc_step_in_round".into(), json!(rdpmc.step_in_round));
                        o.insert("rdpmc_control_base".into(), json!(rdpmc.control_base));
                        o.insert("rdpmc_control_rdpmc".into(), json!(rdpmc.control_rdpmc));
                        o.insert("rdpmc_control_readback".into(), json!(rdpmc.control_readback));
                        o.insert("rdpmc_post_exit_control".into(), json!(rdpmc.post_exit_control));
                        o.insert("rdpmc_post_exit_readback".into(), json!(rdpmc.post_exit_readback));
                        o.insert("rdpmc_last_exit_reason".into(), json!(rdpmc.last_exit_reason));
                        o.insert("rdpmc_first_exit_reason".into(), json!(rdpmc.first_exit_reason));
                        o.insert("rdpmc_reason_bitmap".into(), json!(rdpmc.reason_bitmap));
                        o.insert("rdpmc_first_rdpmc_rip".into(), json!(rdpmc.first_rdpmc_rip));
                        o.insert("rdpmc_last_rdpmc_rip".into(), json!(rdpmc.last_rdpmc_rip));
                        o.insert("rdpmc_expected_rdpmc_rip".into(), json!(rdpmc.expected_rdpmc_rip));
                        o.insert("rdpmc_rdpmc1_rip".into(), json!(rdpmc.rdpmc1_rip));
                        o.insert("rdpmc_rdpmc2_rip".into(), json!(rdpmc.rdpmc2_rip));
                        o.insert("rdpmc_vmcall_rip".into(), json!(rdpmc.vmcall_rip));
                        o.insert("rdpmc_guest_rip_set".into(), json!(rdpmc.guest_rip_set));
                        o.insert("rdpmc_guest_rsp_set".into(), json!(rdpmc.guest_rsp_set));
                        o.insert("rdpmc_vmxon_rc".into(), json!(rdpmc.vmxon_rc));
                        o.insert("rdpmc_vmclear_rc".into(), json!(rdpmc.vmclear_rc));
                        o.insert("rdpmc_vmptrld_rc".into(), json!(rdpmc.vmptrld_rc));
                        o.insert("rdpmc_vm_launch_rc".into(), json!(rdpmc.vm_launch_rc));
                        o.insert("rdpmc_vm_resume_rc".into(), json!(rdpmc.vm_resume_rc));
                        o.insert("rdpmc_vm_instruction_error".into(), json!(rdpmc.vm_instruction_error));
                        o.insert("rdpmc_fields_written".into(), json!(rdpmc.fields_written));
                        o.insert("rdpmc_fields_verified".into(), json!(rdpmc.fields_verified));
                        o.insert("rdpmc_failed_field".into(), json!(rdpmc.failed_field));
                        o.insert("rdpmc_cr4_before".into(), json!(rdpmc.cr4_before));
                        o.insert("rdpmc_cr4_after".into(), json!(rdpmc.cr4_after));
                        o.insert("rdpmc_start_tick".into(), json!(rdpmc.start_tick));
                        o.insert("rdpmc_end_tick".into(), json!(rdpmc.end_tick));
                        o.insert("rdpmc_last_step".into(), json!(rdpmc.last_step));
                        o.insert("rdpmc_reserved0".into(), json!(rdpmc.reserved0));
                        o.insert("rdpmc_reserved1".into(), json!(rdpmc.reserved1));
                        o.insert("rdpmc_reserved2".into(), json!(rdpmc.reserved2));
                        o.insert("rdpmc_flags".into(), json!(f));
                        o.insert("rdpmc_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("rdpmc_exit_rdpmc".into(), json!((f & (1 << 1)) != 0));
                        o.insert("rdpmc_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("rdpmc_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("rdpmc_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("rdpmc_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("rdpmc_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("rdpmc_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("rdpmc_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("rdpmc_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("rdpmc_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("rdpmc_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("rdpmc_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("rdpmc_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("rdpmc_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("rdpmc_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("rdpmc_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("rdpmc_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("rdpmc_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("rdpmc_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("rdpmc_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("rdpmc_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("rdpmc_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("rdpmc_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("rdpmc_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("rdpmc_rdpmc_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("rdpmc_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("rdpmc_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("rdpmc_rdpmc1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("rdpmc_rdpmc2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("rdpmc_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if rdpmc.success != 0 {
                            "HVM 驱动在线（阶段二十九：RDPMC 退出拦截自检成功，主控 bit11 生效，客户机每轮 RDPMC/RDPMC/VMCALL 触发 RDPMC 退出（原因 15）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 RDPMC 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if rdpmc.attempted != 0 {
                            "HVM 驱动在线（阶段二十九：RDPMC 退出拦截自检未成功，请查看二级控制回读、RDPMC RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段二十九：RDPMC 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }                // 阶段三十：读取最近一次 MONITOR 退出拦截自检结果。
                if let Some(monitor) = read_monitor_raw() {
                    let f = monitor.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(monitor.stage));
                        o.insert("mode".into(), json!("hvm-monitor-exit"));
                        o.insert("monitor_available".into(), json!(true));
                        o.insert("monitor_version".into(), json!(monitor.version));
                        o.insert("monitor_stage".into(), json!(monitor.stage));
                        o.insert("monitor_attempted".into(), json!(monitor.attempted));
                        o.insert("monitor_launched".into(), json!(monitor.launched));
                        o.insert("monitor_running".into(), json!(monitor.running));
                        o.insert("monitor_success".into(), json!(monitor.success));
                        o.insert("monitor_stop_requested".into(), json!(monitor.stop_requested));
                        o.insert("monitor_stop_reason".into(), json!(monitor.stop_reason));
                        o.insert("monitor_iterations".into(), json!(monitor.iterations));
                        o.insert("monitor_target_iterations".into(), json!(monitor.target_iterations));
                        o.insert("monitor_monitor_exits".into(), json!(monitor.monitor_exits));
                        o.insert("monitor_vmcall_exits".into(), json!(monitor.vmcall_exits));
                        o.insert("monitor_exit_count".into(), json!(monitor.exit_count));
                        o.insert("monitor_exits_handled".into(), json!(monitor.exits_handled));
                        o.insert("monitor_entries".into(), json!(monitor.entries));
                        o.insert("monitor_step_in_round".into(), json!(monitor.step_in_round));
                        o.insert("monitor_control_base".into(), json!(monitor.control_base));
                        o.insert("monitor_control_monitor".into(), json!(monitor.control_monitor));
                        o.insert("monitor_control_readback".into(), json!(monitor.control_readback));
                        o.insert("monitor_post_exit_control".into(), json!(monitor.post_exit_control));
                        o.insert("monitor_post_exit_readback".into(), json!(monitor.post_exit_readback));
                        o.insert("monitor_last_exit_reason".into(), json!(monitor.last_exit_reason));
                        o.insert("monitor_first_exit_reason".into(), json!(monitor.first_exit_reason));
                        o.insert("monitor_reason_bitmap".into(), json!(monitor.reason_bitmap));
                        o.insert("monitor_first_monitor_rip".into(), json!(monitor.first_monitor_rip));
                        o.insert("monitor_last_monitor_rip".into(), json!(monitor.last_monitor_rip));
                        o.insert("monitor_expected_monitor_rip".into(), json!(monitor.expected_monitor_rip));
                        o.insert("monitor_monitor1_rip".into(), json!(monitor.monitor1_rip));
                        o.insert("monitor_monitor2_rip".into(), json!(monitor.monitor2_rip));
                        o.insert("monitor_vmcall_rip".into(), json!(monitor.vmcall_rip));
                        o.insert("monitor_guest_rip_set".into(), json!(monitor.guest_rip_set));
                        o.insert("monitor_guest_rsp_set".into(), json!(monitor.guest_rsp_set));
                        o.insert("monitor_vmxon_rc".into(), json!(monitor.vmxon_rc));
                        o.insert("monitor_vmclear_rc".into(), json!(monitor.vmclear_rc));
                        o.insert("monitor_vmptrld_rc".into(), json!(monitor.vmptrld_rc));
                        o.insert("monitor_vm_launch_rc".into(), json!(monitor.vm_launch_rc));
                        o.insert("monitor_vm_resume_rc".into(), json!(monitor.vm_resume_rc));
                        o.insert("monitor_vm_instruction_error".into(), json!(monitor.vm_instruction_error));
                        o.insert("monitor_fields_written".into(), json!(monitor.fields_written));
                        o.insert("monitor_fields_verified".into(), json!(monitor.fields_verified));
                        o.insert("monitor_failed_field".into(), json!(monitor.failed_field));
                        o.insert("monitor_cr4_before".into(), json!(monitor.cr4_before));
                        o.insert("monitor_cr4_after".into(), json!(monitor.cr4_after));
                        o.insert("monitor_start_tick".into(), json!(monitor.start_tick));
                        o.insert("monitor_end_tick".into(), json!(monitor.end_tick));
                        o.insert("monitor_last_step".into(), json!(monitor.last_step));
                        o.insert("monitor_reserved0".into(), json!(monitor.reserved0));
                        o.insert("monitor_reserved1".into(), json!(monitor.reserved1));
                        o.insert("monitor_reserved2".into(), json!(monitor.reserved2));
                        o.insert("monitor_flags".into(), json!(f));
                        o.insert("monitor_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("monitor_exit_monitor".into(), json!((f & (1 << 1)) != 0));
                        o.insert("monitor_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("monitor_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("monitor_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("monitor_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("monitor_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("monitor_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("monitor_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("monitor_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("monitor_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("monitor_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("monitor_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("monitor_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("monitor_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("monitor_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("monitor_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("monitor_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("monitor_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("monitor_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("monitor_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("monitor_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("monitor_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("monitor_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("monitor_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("monitor_monitor_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("monitor_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("monitor_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("monitor_monitor1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("monitor_monitor2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("monitor_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if monitor.success != 0 {
                            "HVM 驱动在线（阶段三十：MONITOR 退出拦截自检成功，主控 bit29 生效，客户机每轮 MONITOR/MONITOR/VMCALL 触发 MONITOR 退出（原因 39）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 MONITOR 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if monitor.attempted != 0 {
                            "HVM 驱动在线（阶段三十：MONITOR 退出拦截自检未成功，请查看主控回读、MONITOR RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段三十：MONITOR 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }                // 阶段三十一：读取最近一次 INVLPG 退出拦截自检结果。
                if let Some(invlpg) = read_invlpg_raw() {
                    let f = invlpg.flags;
                    if let Some(o) = out.as_object_mut() {
                        o.insert("stage".into(), json!(invlpg.stage));
                        o.insert("mode".into(), json!("hvm-invlpg-exit"));
                        o.insert("invlpg_available".into(), json!(true));
                        o.insert("invlpg_version".into(), json!(invlpg.version));
                        o.insert("invlpg_stage".into(), json!(invlpg.stage));
                        o.insert("invlpg_attempted".into(), json!(invlpg.attempted));
                        o.insert("invlpg_launched".into(), json!(invlpg.launched));
                        o.insert("invlpg_running".into(), json!(invlpg.running));
                        o.insert("invlpg_success".into(), json!(invlpg.success));
                        o.insert("invlpg_stop_requested".into(), json!(invlpg.stop_requested));
                        o.insert("invlpg_stop_reason".into(), json!(invlpg.stop_reason));
                        o.insert("invlpg_iterations".into(), json!(invlpg.iterations));
                        o.insert("invlpg_target_iterations".into(), json!(invlpg.target_iterations));
                        o.insert("invlpg_invlpg_exits".into(), json!(invlpg.invlpg_exits));
                        o.insert("invlpg_vmcall_exits".into(), json!(invlpg.vmcall_exits));
                        o.insert("invlpg_exit_count".into(), json!(invlpg.exit_count));
                        o.insert("invlpg_exits_handled".into(), json!(invlpg.exits_handled));
                        o.insert("invlpg_entries".into(), json!(invlpg.entries));
                        o.insert("invlpg_step_in_round".into(), json!(invlpg.step_in_round));
                        o.insert("invlpg_control_base".into(), json!(invlpg.control_base));
                        o.insert("invlpg_control_invlpg".into(), json!(invlpg.control_invlpg));
                        o.insert("invlpg_control_readback".into(), json!(invlpg.control_readback));
                        o.insert("invlpg_post_exit_control".into(), json!(invlpg.post_exit_control));
                        o.insert("invlpg_post_exit_readback".into(), json!(invlpg.post_exit_readback));
                        o.insert("invlpg_last_exit_reason".into(), json!(invlpg.last_exit_reason));
                        o.insert("invlpg_first_exit_reason".into(), json!(invlpg.first_exit_reason));
                        o.insert("invlpg_reason_bitmap".into(), json!(invlpg.reason_bitmap));
                        o.insert("invlpg_first_invlpg_rip".into(), json!(invlpg.first_invlpg_rip));
                        o.insert("invlpg_last_invlpg_rip".into(), json!(invlpg.last_invlpg_rip));
                        o.insert("invlpg_expected_invlpg_rip".into(), json!(invlpg.expected_invlpg_rip));
                        o.insert("invlpg_invlpg1_rip".into(), json!(invlpg.invlpg1_rip));
                        o.insert("invlpg_invlpg2_rip".into(), json!(invlpg.invlpg2_rip));
                        o.insert("invlpg_vmcall_rip".into(), json!(invlpg.vmcall_rip));
                        o.insert("invlpg_guest_rip_set".into(), json!(invlpg.guest_rip_set));
                        o.insert("invlpg_guest_rsp_set".into(), json!(invlpg.guest_rsp_set));
                        o.insert("invlpg_vmxon_rc".into(), json!(invlpg.vmxon_rc));
                        o.insert("invlpg_vmclear_rc".into(), json!(invlpg.vmclear_rc));
                        o.insert("invlpg_vmptrld_rc".into(), json!(invlpg.vmptrld_rc));
                        o.insert("invlpg_vm_launch_rc".into(), json!(invlpg.vm_launch_rc));
                        o.insert("invlpg_vm_resume_rc".into(), json!(invlpg.vm_resume_rc));
                        o.insert("invlpg_vm_instruction_error".into(), json!(invlpg.vm_instruction_error));
                        o.insert("invlpg_fields_written".into(), json!(invlpg.fields_written));
                        o.insert("invlpg_fields_verified".into(), json!(invlpg.fields_verified));
                        o.insert("invlpg_failed_field".into(), json!(invlpg.failed_field));
                        o.insert("invlpg_cr4_before".into(), json!(invlpg.cr4_before));
                        o.insert("invlpg_cr4_after".into(), json!(invlpg.cr4_after));
                        o.insert("invlpg_start_tick".into(), json!(invlpg.start_tick));
                        o.insert("invlpg_end_tick".into(), json!(invlpg.end_tick));
                        o.insert("invlpg_last_step".into(), json!(invlpg.last_step));
                        o.insert("invlpg_reserved0".into(), json!(invlpg.reserved0));
                        o.insert("invlpg_reserved1".into(), json!(invlpg.reserved1));
                        o.insert("invlpg_reserved2".into(), json!(invlpg.reserved2));
                        o.insert("invlpg_flags".into(), json!(f));
                        o.insert("invlpg_launched".into(), json!((f & (1 << 0)) != 0));
                        o.insert("invlpg_exit_invlpg".into(), json!((f & (1 << 1)) != 0));
                        o.insert("invlpg_vmxoff_done".into(), json!((f & (1 << 2)) != 0));
                        o.insert("invlpg_cr4_restored".into(), json!((f & (1 << 3)) != 0));
                        o.insert("invlpg_not_ready".into(), json!((f & (1 << 4)) != 0));
                        o.insert("invlpg_vmxe_already_set".into(), json!((f & (1 << 5)) != 0));
                        o.insert("invlpg_thread_failed".into(), json!((f & (1 << 6)) != 0));
                        o.insert("invlpg_cleanup_ok".into(), json!((f & (1 << 7)) != 0));
                        o.insert("invlpg_control_configured".into(), json!((f & (1 << 8)) != 0));
                        o.insert("invlpg_exit_vmcall".into(), json!((f & (1 << 9)) != 0));
                        o.insert("invlpg_unsupported".into(), json!((f & (1 << 10)) != 0));
                        o.insert("invlpg_fail_vmlaunch".into(), json!((f & (1 << 11)) != 0));
                        o.insert("invlpg_fail_vmresume".into(), json!((f & (1 << 12)) != 0));
                        o.insert("invlpg_timeout".into(), json!((f & (1 << 13)) != 0));
                        o.insert("invlpg_entry_failure".into(), json!((f & (1 << 14)) != 0));
                        o.insert("invlpg_unexpected_exit".into(), json!((f & (1 << 15)) != 0));
                        o.insert("invlpg_vmcs_fault".into(), json!((f & (1 << 16)) != 0));
                        o.insert("invlpg_control_mismatch".into(), json!((f & (1 << 17)) != 0));
                        o.insert("invlpg_rip_mismatch".into(), json!((f & (1 << 18)) != 0));
                        o.insert("invlpg_policy_active".into(), json!((f & (1 << 19)) != 0));
                        o.insert("invlpg_persistent_loop".into(), json!((f & (1 << 20)) != 0));
                        o.insert("invlpg_auto_stopped".into(), json!((f & (1 << 21)) != 0));
                        o.insert("invlpg_user_stopped".into(), json!((f & (1 << 22)) != 0));
                        o.insert("invlpg_vmcall_rip_match".into(), json!((f & (1 << 23)) != 0));
                        o.insert("invlpg_round_complete".into(), json!((f & (1 << 24)) != 0));
                        o.insert("invlpg_invlpg_count_match".into(), json!((f & (1 << 25)) != 0));
                        o.insert("invlpg_step_match".into(), json!((f & (1 << 26)) != 0));
                        o.insert("invlpg_control_path_ok".into(), json!((f & (1 << 27)) != 0));
                        o.insert("invlpg_invlpg1_rip_match".into(), json!((f & (1 << 28)) != 0));
                        o.insert("invlpg_invlpg2_rip_match".into(), json!((f & (1 << 29)) != 0));
                        o.insert("invlpg_final_round_match".into(), json!((f & (1 << 30)) != 0));
                        o.insert("note".into(), json!(if invlpg.success != 0 {
                            "HVM 驱动在线（阶段三十一：INVLPG 退出拦截自检成功，主控 bit9 生效，客户机每轮 INVLPG/INVLPG/VMCALL 触发 INVLPG 退出（原因 14）并校验逐条 RIP，VMCALL（原因 18）后重置，16 轮共 32 次 INVLPG 退出，已清理并恢复 CR4；仅专用线程驻留，未拦截系统进程）"
                        } else if invlpg.attempted != 0 {
                            "HVM 驱动在线（阶段三十一：INVLPG 退出拦截自检未成功，请查看主控回读、INVLPG RIP 与清理状态）"
                        } else {
                            "HVM 驱动在线（阶段三十一：INVLPG 退出拦截自检入口就绪，尚未在真机触发）"
                        }));
                    }
                }
            }
        }
    }
    out
}

pub fn kernel_driver(action: &str) -> Result<Value, String> {
    let action = action.to_ascii_lowercase();
    if !cfg!(windows) {
        return Err("HVM 内核驱动仅支持 Windows".to_string());
    }
    #[cfg(windows)]
    {
        let file = kernel_driver_path();
        if action == "install" {
            crate::security::require_admin("安装 HVM 能力探测驱动")?;
            let bytes: &[u8] = include_bytes!("../kernel/qwguard_hvm.sys");
            std::fs::write(&file, bytes).map_err(|e| format!("写入 qwguard_hvm.sys 失败：{e}"))?;
            let _ = crate::proc::cmd("sc").args(["stop", "QWGuardHvm"]).output();
            let out = crate::proc::cmd("sc")
                .args(["create", "QWGuardHvm", "type=", "kernel", "start=", "demand", "binPath=", &file])
                .output();
            let text = out
                .as_ref()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr))
                .unwrap_or_default();
            let exists = text.contains("1073") || text.contains("已存在") || text.contains("already exists");
            if exists {
                let _ = crate::proc::cmd("sc").args(["config", "QWGuardHvm", "type=", "kernel", "start=", "demand", "binPath=", &file]).output();
            }
            let ok_service = out.as_ref().map(|o| o.status.success()).unwrap_or(false) || exists;
            if !ok_service {
                return Err(format!("登记 HVM 驱动服务失败：{}", text.trim()));
            }
            let start = crate::proc::cmd("sc").args(["start", "QWGuardHvm"]).output();
            let started = start.as_ref().map(|o| o.status.success()).unwrap_or(false);
            let start_msg = start
                .as_ref()
                .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
                .unwrap_or_default();
            Ok(json!({
                "installed": true,
                "started": started,
                "driver_file": file,
                "stage": 32,
                "note": if started {
                    "HVM 驱动已加载（阶段三十二：支持管理员显式触发的 SGDT 退出拦截自检；默认加载不执行 VMXON/VMLAUNCH）"
                } else {
                    "HVM 能力探测驱动已登记为按需服务，但未能立即启动；请确认管理员权限与测试签名后手动 sc start QWGuardHvm"
                },
                "start_message": start_msg,
            }))
        } else if action == "uninstall" {
            crate::security::require_admin("卸载 HVM 能力探测驱动")?;
            let _ = crate::proc::cmd("sc").args(["stop", "QWGuardHvm"]).output();
            let _ = crate::proc::cmd("sc").args(["delete", "QWGuardHvm"]).output();
            let _ = std::fs::remove_file(&file);
            Ok(json!({"installed": false, "note": "HVM 能力探测驱动已卸载"}))
        } else if action == "selftest" {
            crate::security::require_admin("运行 HVM VMX 单核自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_SELFTEST_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_SELFTEST,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 VMX 单核自检失败：{e}"))?;
            let st = read_selftest_raw().unwrap_or_default();
            let f = st.flags;
            let ok = st.success != 0;
            let note = if ok {
                format!(
                    "VMX/VMCS 全量状态预置成功：VMXON/VMCLEAR/VMPTRLD 后写入并回读 {}/{} 个 VMCS 客户机/宿主机字段，已 VMXOFF 并恢复 CR4（仍不 VMLAUNCH）",
                    st.fields_verified, st.fields_written
                )
            } else if (f & QW_HVM_ST_F_NOT_READY) != 0 {
                "VMX 自检未执行：硬件/固件前提不满足（需 Intel VT-x、FEATURE_CONTROL 允许 VMXON、EPT 与已分配区域）".to_string()
            } else if (f & QW_HVM_ST_F_VMXE_ALREADY_SET) != 0 {
                "VMX 自检未执行：CR4.VMXE 已为 1，当前可能有 hypervisor 正在运行，拒绝干扰".to_string()
            } else {
                format!(
                    "VMX/VMCS 自检未成功：步骤 {}，flags=0x{:x}，已写字段 {}/{}、已校验 {}/{}，失败字段 0x{:x}，VMXON={} VMCLEAR={} VMPTRLD={} VMWRITE={} VMREAD={}，CR4 恢复={}",
                    st.last_step, f, st.fields_written, st.vmentry_fields, st.fields_verified, st.vmentry_fields,
                    st.failed_field, st.vmxon_rc, st.vmclear_rc, st.vmptrld_rc, st.vmwrite_rc, st.vmread_rc,
                    if (f & QW_HVM_ST_F_CR4_RESTORED) != 0 { "是" } else { "否" }
                )
            };
            Ok(json!({
                "stage": st.stage,
                "attempted": st.attempted != 0,
                "success": ok,
                "last_step": st.last_step,
                "flags": f,
                "vmxon_rc": st.vmxon_rc,
                "vmclear_rc": st.vmclear_rc,
                "vmptrld_rc": st.vmptrld_rc,
                "vmwrite_rc": st.vmwrite_rc,
                "vmread_rc": st.vmread_rc,
                "vm_instruction_error": st.vm_instruction_error,
                "cr4_before": st.cr4_before,
                "cr4_after": st.cr4_after,
                "readback_value": st.readback_value,
                "vmcs_region_pa": st.vmcs_region_pa,
                "vmxoff_done": (f & QW_HVM_ST_F_VMXOFF_DONE) != 0,
                "cr4_restored": (f & QW_HVM_ST_F_CR4_RESTORED) != 0,
                "readback_match": (f & QW_HVM_ST_F_READBACK_MATCH) != 0,
                "not_ready": (f & QW_HVM_ST_F_NOT_READY) != 0,
                "vmxe_already_set": (f & QW_HVM_ST_F_VMXE_ALREADY_SET) != 0,
                "vmcs_write_ok": (f & QW_HVM_ST_F_VMCS_WRITE_OK) != 0,
                "vmcs_verify_ok": (f & QW_HVM_ST_F_VMCS_VERIFY_OK) != 0,
                "field_mismatch": (f & QW_HVM_ST_F_FIELD_MISMATCH) != 0,
                "fields_written": st.fields_written,
                "fields_verified": st.fields_verified,
                "failed_field": st.failed_field,
                "eptp": st.eptp,
                "vmentry_fields": st.vmentry_fields,
                "guest_rip": st.guest_rip,
                "host_rip": st.host_rip,
                "guest_rsp": st.guest_rsp,
                "host_rsp": st.host_rsp,
                "guest_cr3": st.guest_cr3,
                "host_cr3": st.host_cr3,
                "guest_efer": st.guest_efer,
                "host_efer": st.host_efer,
                "vmentry_prepared": st.vmentry_prepared != 0,
                "fullstate_write_ok": (f & QW_HVM_ST_F_FULLSTATE_WRITE_OK) != 0,
                "fullstate_verify_ok": (f & QW_HVM_ST_F_FULLSTATE_VERIFY_OK) != 0,
                "note": note,
            }))
        } else if action == "launch" || action == "vmlaunch" {
            crate::security::require_admin("运行 HVM 受控 VMLAUNCH 自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_LAUNCH_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_LAUNCH,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行受控 VMLAUNCH 自检失败：{e}"))?;
            let ln = read_launch_raw().unwrap_or_default();
            let f = ln.flags;
            let ok = ln.success != 0;
            let exit_name = match ln.vm_exit_reason {
                18 => "VMCALL",
                48 => "EPT violation",
                0 => "exception/NMI",
                _ => "其他",
            };
            let note = if ok {
                format!(
                    "受控 VMLAUNCH 成功：退出原因 {}({})，客户机 RIP=0x{:x}，已退出并恢复 CR4（未持久驻留根模式）",
                    exit_name, ln.vm_exit_reason, ln.guest_rip_at_exit
                )
            } else if (f & QW_HVM_LN_F_NOT_READY) != 0 {
                "受控 VMLAUNCH 未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & QW_HVM_LN_F_VMXE_ALREADY_SET) != 0 {
                "受控 VMLAUNCH 未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & QW_HVM_LN_F_FAIL_VMLAUNCH) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，已清理 VMX 状态，CR4 恢复={}",
                    ln.vm_instruction_error,
                    if (f & QW_HVM_LN_F_CR4_RESTORED) != 0 { "是" } else { "否" }
                )
            } else {
                format!(
                    "受控 VMLAUNCH 未成功：步骤 {}，flags=0x{:x}，退出原因 {}，清理={}",
                    ln.last_step, f, ln.vm_exit_reason,
                    if (f & QW_HVM_LN_F_CLEANUP_OK) != 0 { "成功" } else { "未完成" }
                )
            };
            Ok(json!({
                "stage": ln.stage,
                "attempted": ln.attempted != 0,
                "launched": ln.launched != 0,
                "success": ok,
                "last_step": ln.last_step,
                "flags": f,
                "vmxon_rc": ln.vmxon_rc,
                "vmclear_rc": ln.vmclear_rc,
                "vmptrld_rc": ln.vmptrld_rc,
                "vm_launch_rc": ln.vm_launch_rc,
                "vm_instruction_error": ln.vm_instruction_error,
                "vm_exit_reason": ln.vm_exit_reason,
                "vm_exit_qualification": ln.vm_exit_qualification,
                "vm_exit_intr_info": ln.vm_exit_intr_info,
                "guest_rip_at_exit": ln.guest_rip_at_exit,
                "guest_rsp_at_exit": ln.guest_rsp_at_exit,
                "guest_cr0": ln.guest_cr0,
                "guest_cr4": ln.guest_cr4,
                "cr4_before": ln.cr4_before,
                "cr4_after": ln.cr4_after,
                "fields_written": ln.fields_written,
                "fields_verified": ln.fields_verified,
                "failed_field": ln.failed_field,
                "exit_count": ln.exit_count,
                "vmcall_exit": (f & QW_HVM_LN_F_EXIT_VMCALL) != 0,
                "cleanup_ok": (f & QW_HVM_LN_F_CLEANUP_OK) != 0,
                "note": note,
            }))
        } else if action == "dispatch" || action == "vmexit" {
            crate::security::require_admin("运行 HVM 受控 VM-exit 分发自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_DISPATCH_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_DISPATCH,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行受控 VM-exit 分发自检失败：{e}"))?;
            let dp = read_dispatch_raw().unwrap_or_default();
            let f = dp.flags;
            let ok = dp.success != 0;
            let note = if ok {
                format!(
                    "受控退出分发成功：退出 {} 次、分发 {} 次（首因 {}，末因 {}），CPUID 后 VMRESUME 返回客户机，VMCALL 退出并恢复 CR4（未持久驻留根模式）",
                    dp.exit_count, dp.exits_handled, dp.first_exit_reason, dp.last_exit_reason
                )
            } else if (f & QW_HVM_DP_F_NOT_READY) != 0 {
                "受控退出分发未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & QW_HVM_DP_F_VMXE_ALREADY_SET) != 0 {
                "受控退出分发未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & QW_HVM_DP_F_FAIL_VMLAUNCH) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    dp.vm_instruction_error,
                    if (f & QW_HVM_DP_F_CR4_RESTORED) != 0 { "是" } else { "否" }
                )
            } else if (f & QW_HVM_DP_F_FAIL_VMRESUME) != 0 {
                format!(
                    "CPUID 退出后 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    dp.vm_resume_rc, dp.vm_instruction_error,
                    if (f & QW_HVM_DP_F_CR4_RESTORED) != 0 { "是" } else { "否" }
                )
            } else {
                format!(
                    "受控退出分发未成功：步骤 {}，flags=0x{:x}，退出 {} 次/分发 {} 次，末因 {}，清理={}",
                    dp.last_step, f, dp.exit_count, dp.exits_handled, dp.last_exit_reason,
                    if (f & QW_HVM_DP_F_CLEANUP_OK) != 0 { "成功" } else { "未完成" }
                )
            };
            Ok(json!({
                "stage": dp.stage,
                "attempted": dp.attempted != 0,
                "launched": dp.launched != 0,
                "success": ok,
                "last_step": dp.last_step,
                "flags": f,
                "vmxon_rc": dp.vmxon_rc,
                "vmclear_rc": dp.vmclear_rc,
                "vmptrld_rc": dp.vmptrld_rc,
                "vm_launch_rc": dp.vm_launch_rc,
                "vm_resume_rc": dp.vm_resume_rc,
                "vm_instruction_error": dp.vm_instruction_error,
                "exit_count": dp.exit_count,
                "exits_handled": dp.exits_handled,
                "first_exit_reason": dp.first_exit_reason,
                "last_exit_reason": dp.last_exit_reason,
                "reason_bitmap": dp.reason_bitmap,
                "last_qualification": dp.last_qualification,
                "last_intr_info": dp.last_intr_info,
                "last_guest_rip": dp.last_guest_rip,
                "last_guest_rsp": dp.last_guest_rsp,
                "guest_cr0": dp.guest_cr0,
                "guest_cr4": dp.guest_cr4,
                "cr4_before": dp.cr4_before,
                "cr4_after": dp.cr4_after,
                "fields_written": dp.fields_written,
                "fields_verified": dp.fields_verified,
                "failed_field": dp.failed_field,
                "cpuid_exit": (f & QW_HVM_DP_F_EXIT_CPUID) != 0,
                "vmcall_exit": (f & QW_HVM_DP_F_EXIT_VMCALL) != 0,
                "cleanup_ok": (f & QW_HVM_DP_F_CLEANUP_OK) != 0,
                "note": note,
            }))
        } else if action == "persist" || action == "persistent" {
            crate::security::require_admin("运行 HVM 持久根模式循环分发自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_PERSIST_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_PERSIST,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行持久根模式循环分发自检失败：{e}"))?;
            let ps = read_persist_raw().unwrap_or_default();
            let f = ps.flags;
            let ok = ps.success != 0;
            let note = if ok {
                format!(
                    "持久根模式循环分发成功：{} 轮、退出 {}/{} 次（CPUID {}，VMCALL {}，HLT {}），达到轮次上限后自动 VMCLEAR/VMXOFF 并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    ps.iterations, ps.exit_count, ps.exits_handled,
                    ps.cpuid_exits, ps.vmcall_exits, ps.hlt_exits
                )
            } else if (f & QW_HVM_PS_F_NOT_READY) != 0 {
                "持久根模式自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & QW_HVM_PS_F_VMXE_ALREADY_SET) != 0 {
                "持久根模式自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & QW_HVM_PS_F_FAIL_VMLAUNCH) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    ps.vm_instruction_error,
                    if (f & QW_HVM_PS_F_CR4_RESTORED) != 0 { "是" } else { "否" }
                )
            } else if (f & QW_HVM_PS_F_FAIL_VMRESUME) != 0 {
                format!(
                    "持久循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮，CR4 恢复={}",
                    ps.vm_resume_rc, ps.vm_instruction_error, ps.iterations,
                    if (f & QW_HVM_PS_F_CR4_RESTORED) != 0 { "是" } else { "否" }
                )
            } else if (f & QW_HVM_PS_F_TIMEOUT) != 0 {
                format!("持久根模式自检等待超时：当前 {} 轮、退出 {} 次，清理={}", ps.iterations, ps.exit_count,
                    if (f & QW_HVM_PS_F_CLEANUP_OK) != 0 { "成功" } else { "未完成" })
            } else {
                format!(
                    "持久根模式自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，退出 {}/{}，CPUID {}，VMCALL {}，HLT {}，清理={}",
                    ps.last_step, f, ps.iterations, ps.target_iterations,
                    ps.exit_count, ps.exits_handled, ps.cpuid_exits, ps.vmcall_exits, ps.hlt_exits,
                    if (f & QW_HVM_PS_F_CLEANUP_OK) != 0 { "成功" } else { "未完成" }
                )
            };
            Ok(json!({
                "stage": ps.stage,
                "attempted": ps.attempted != 0,
                "running": ps.running != 0,
                "success": ok,
                "stop_requested": ps.stop_requested != 0,
                "stop_reason": ps.stop_reason,
                "iterations": ps.iterations,
                "target_iterations": ps.target_iterations,
                "cpuid_exits": ps.cpuid_exits,
                "vmcall_exits": ps.vmcall_exits,
                "hlt_exits": ps.hlt_exits,
                "exit_count": ps.exit_count,
                "exits_handled": ps.exits_handled,
                "first_exit_reason": ps.first_exit_reason,
                "last_exit_reason": ps.last_exit_reason,
                "reason_bitmap": ps.reason_bitmap,
                "cr4_before": ps.cr4_before,
                "cr4_after": ps.cr4_after,
                "vmxon_rc": ps.vmxon_rc,
                "vmclear_rc": ps.vmclear_rc,
                "vmptrld_rc": ps.vmptrld_rc,
                "vm_launch_rc": ps.vm_launch_rc,
                "vm_resume_rc": ps.vm_resume_rc,
                "vm_instruction_error": ps.vm_instruction_error,
                "last_step": ps.last_step,
                "flags": f,
                "cleanup_ok": (f & QW_HVM_PS_F_CLEANUP_OK) != 0,
                "persistent_loop": (f & QW_HVM_PS_F_PERSISTENT_LOOP) != 0,
                "auto_stopped": (f & QW_HVM_PS_F_AUTO_STOPPED) != 0,
                "note": note,
            }))
        } else if action == "protect" || action == "policy" {
            crate::security::require_admin("运行 HVM 保护策略与 CPUID 仿真自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_PROTECT_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_PROTECT,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行保护策略与 CPUID 仿真自检失败：{e}"))?;
            let pr = read_protect_raw().unwrap_or_default();
            let f = pr.flags;
            let ok = pr.success != 0;
            let note = if ok {
                format!(
                    "保护策略与 CPUID 仿真成功：{} 轮、退出 {}/{} 次（CPUID {}，VMCALL {}，HLT {}），GPR 校验 {} 次、错配 {} 次，已隐藏 hypervisor 位并阻断未知 hypervisor leaf（仅专用线程驻留，未拦截系统进程）",
                    pr.iterations, pr.exit_count, pr.exits_handled,
                    pr.cpuid_exits, pr.vmcall_exits, pr.hlt_exits,
                    pr.gpr_checks, pr.gpr_mismatches
                )
            } else if (f & QW_HVM_PR_F_NOT_READY) != 0 {
                "保护策略自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & QW_HVM_PR_F_VMXE_ALREADY_SET) != 0 {
                "保护策略自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & QW_HVM_PR_F_FAIL_VMLAUNCH) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    pr.vm_instruction_error,
                    if (f & QW_HVM_PR_F_CR4_RESTORED) != 0 { "是" } else { "否" }
                )
            } else if (f & QW_HVM_PR_F_FAIL_VMRESUME) != 0 {
                format!(
                    "保护策略循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮，CR4 恢复={}",
                    pr.vm_resume_rc, pr.vm_instruction_error, pr.iterations,
                    if (f & QW_HVM_PR_F_CR4_RESTORED) != 0 { "是" } else { "否" }
                )
            } else if (f & QW_HVM_PR_F_GPR_MISMATCH) != 0 {
                format!("保护策略自检失败：VMCALL 退出时客户机 GPR 校验不匹配 {} 次，已完成 {} 轮", pr.gpr_mismatches, pr.iterations)
            } else if (f & QW_HVM_PR_F_TIMEOUT) != 0 {
                format!("保护策略自检等待超时：当前 {} 轮、退出 {} 次，清理={}", pr.iterations, pr.exit_count,
                    if (f & QW_HVM_PR_F_CLEANUP_OK) != 0 { "成功" } else { "未完成" })
            } else {
                format!(
                    "保护策略自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，退出 {}/{}，CPUID {}，VMCALL {}，HLT {}，清理={}",
                    pr.last_step, f, pr.iterations, pr.target_iterations,
                    pr.exit_count, pr.exits_handled, pr.cpuid_exits, pr.vmcall_exits, pr.hlt_exits,
                    if (f & QW_HVM_PR_F_CLEANUP_OK) != 0 { "成功" } else { "未完成" }
                )
            };
            Ok(json!({
                "stage": pr.stage,
                "attempted": pr.attempted != 0,
                "running": pr.running != 0,
                "success": ok,
                "stop_requested": pr.stop_requested != 0,
                "stop_reason": pr.stop_reason,
                "iterations": pr.iterations,
                "target_iterations": pr.target_iterations,
                "cpuid_exits": pr.cpuid_exits,
                "vmcall_exits": pr.vmcall_exits,
                "hlt_exits": pr.hlt_exits,
                "exit_count": pr.exit_count,
                "exits_handled": pr.exits_handled,
                "leaf1_hits": pr.leaf1_hits,
                "vendor_leaves": pr.vendor_leaves,
                "interface_leaves": pr.interface_leaves,
                "blocked_leaves": pr.blocked_leaves,
                "passthrough_leaves": pr.passthrough_leaves,
                "hypervisor_bit_seen": pr.hypervisor_bit_seen,
                "gpr_checks": pr.gpr_checks,
                "gpr_mismatches": pr.gpr_mismatches,
                "cr4_before": pr.cr4_before,
                "cr4_after": pr.cr4_after,
                "vmxon_rc": pr.vmxon_rc,
                "vmclear_rc": pr.vmclear_rc,
                "vmptrld_rc": pr.vmptrld_rc,
                "vm_launch_rc": pr.vm_launch_rc,
                "vm_resume_rc": pr.vm_resume_rc,
                "vm_instruction_error": pr.vm_instruction_error,
                "last_step": pr.last_step,
                "flags": f,
                "cleanup_ok": (f & QW_HVM_PR_F_CLEANUP_OK) != 0,
                "cpuid_emulated": (f & QW_HVM_PR_F_CPUID_EMULATED) != 0,
                "hypervisor_hidden": (f & QW_HVM_PR_F_HYPERVISOR_HIDDEN) != 0,
                "gpr_preserved": (f & QW_HVM_PR_F_GPR_PRESERVED) != 0,
                "note": note,
            }))
        } else if action == "guard" || action == "ept" {
            crate::security::require_admin("运行 HVM EPT 写保护守卫自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_GUARD_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_GUARD,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 EPT 写保护守卫自检失败：{e}"))?;
            let gd = read_guard_raw().unwrap_or_default();
            let f = gd.flags;
            let ok = gd.success != 0;
            let note = if ok {
                format!(
                    "EPT 写保护守卫成功：{} 轮、EPT 违规 {} 次、VMCALL {} 次、写入均被拦截，哨兵数据与全部 GPR 保持，已恢复 EPT 大页项并清理（仅专用线程驻留，未拦截系统进程）",
                    gd.iterations, gd.ept_violations, gd.vmcall_exits
                )
            } else if (f & QW_HVM_GD_F_NOT_READY) != 0 {
                "EPT 写保护守卫未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & QW_HVM_GD_F_INVEPT_UNAVAILABLE) != 0 {
                "EPT 写保护守卫未执行：CPU 未报告 INVEPT 能力，拒绝在无法刷新 EPT TLB 时拆分大页".to_string()
            } else if (f & QW_HVM_GD_F_VMXE_ALREADY_SET) != 0 {
                "EPT 写保护守卫未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & QW_HVM_GD_F_FAIL_VMLAUNCH) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，EPT 恢复={}，CR4 恢复={}",
                    gd.vm_instruction_error,
                    if (f & QW_HVM_GD_F_EPT_RESTORED) != 0 { "是" } else { "否" },
                    if (f & QW_HVM_GD_F_CR4_RESTORED) != 0 { "是" } else { "否" }
                )
            } else if (f & QW_HVM_GD_F_EPT_SPLIT_FAILED) != 0 {
                format!(
                    "EPT 拆分/回读失败：PDE 0x{:x}->0x{:x}，PTE 0x{:x}，回读 0x{:x}，步骤 {}",
                    gd.ept_pde_before, gd.ept_pde_after, gd.ept_pte_after, gd.ept_pte_read_back, gd.last_step
                )
            } else if (f & QW_HVM_GD_F_EPT_RESTORE_FAILED) != 0 {
                "EPT 大页项恢复失败，请检查驱动状态".to_string()
            } else if (f & QW_HVM_GD_F_GUARD_CORRUPT) != 0 {
                format!(
                    "EPT 写保护失败：客户机数据页哨兵被改写（初始 0x{:x}，结束 0x{:x}），EPT 违规 {} 次",
                    gd.guard_initial, gd.guard_final, gd.ept_violations
                )
            } else if (f & QW_HVM_GD_F_GPR_MISMATCH) != 0 {
                format!("EPT 守卫自检失败：VMCALL 退出时客户机 GPR 校验不匹配 {} 次，已完成 {} 轮", gd.gpr_mismatches, gd.iterations)
            } else if (f & QW_HVM_GD_F_FAIL_VMRESUME) != 0 {
                format!(
                    "EPT 守卫循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    gd.vm_resume_rc, gd.vm_instruction_error, gd.iterations
                )
            } else if (f & QW_HVM_GD_F_TIMEOUT) != 0 {
                format!(
                    "EPT 写保护守卫等待超时：当前 {} 轮、EPT 违规 {} 次，清理={}",
                    gd.iterations, gd.ept_violations,
                    if (f & QW_HVM_GD_F_CLEANUP_OK) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "EPT 写保护守卫未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，EPT 违规 {}，VMCALL {}，写拦截={}，数据完整={}，EPT 恢复={}，清理={}",
                    gd.last_step, f, gd.iterations, gd.target_iterations,
                    gd.ept_violations, gd.vmcall_exits,
                    if (f & QW_HVM_GD_F_WRITE_BLOCKED) != 0 { "是" } else { "否" },
                    if (f & QW_HVM_GD_F_GUARD_INTACT) != 0 { "是" } else { "否" },
                    if (f & QW_HVM_GD_F_EPT_RESTORED) != 0 { "是" } else { "否" },
                    if (f & QW_HVM_GD_F_CLEANUP_OK) != 0 { "成功" } else { "未完成" }
                )
            };
            Ok(json!({
                "stage": gd.stage,
                "attempted": gd.attempted != 0,
                "running": gd.running != 0,
                "success": ok,
                "stop_requested": gd.stop_requested != 0,
                "stop_reason": gd.stop_reason,
                "iterations": gd.iterations,
                "target_iterations": gd.target_iterations,
                "ept_violations": gd.ept_violations,
                "vmcall_exits": gd.vmcall_exits,
                "exit_count": gd.exit_count,
                "exits_handled": gd.exits_handled,
                "gpr_checks": gd.gpr_checks,
                "gpr_mismatches": gd.gpr_mismatches,
                "guard_page_gpa": gd.guard_page_gpa,
                "ept_pde_before": gd.ept_pde_before,
                "ept_pde_after": gd.ept_pde_after,
                "ept_pte_after": gd.ept_pte_after,
                "ept_pte_read_back": gd.ept_pte_read_back,
                "guard_initial": gd.guard_initial,
                "guard_final": gd.guard_final,
                "cr4_before": gd.cr4_before,
                "cr4_after": gd.cr4_after,
                "vmxon_rc": gd.vmxon_rc,
                "vmclear_rc": gd.vmclear_rc,
                "vmptrld_rc": gd.vmptrld_rc,
                "vm_launch_rc": gd.vm_launch_rc,
                "vm_resume_rc": gd.vm_resume_rc,
                "vm_instruction_error": gd.vm_instruction_error,
                "last_step": gd.last_step,
                "flags": f,
                "cleanup_ok": (f & QW_HVM_GD_F_CLEANUP_OK) != 0,
                "write_blocked": (f & QW_HVM_GD_F_WRITE_BLOCKED) != 0,
                "guard_intact": (f & QW_HVM_GD_F_GUARD_INTACT) != 0,
                "gpr_preserved": (f & QW_HVM_GD_F_GPR_PRESERVED) != 0,
                "ept_restored": (f & QW_HVM_GD_F_EPT_RESTORED) != 0,
                "invept_done": (f & QW_HVM_GD_F_INVEPT_DONE) != 0,
                "note": note,
            }))
        } else if action == "msr" || action == "msrbitmap" {
            crate::security::require_admin("运行 HVM MSR 位图拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_MSR_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_MSR,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 MSR 位图拦截自检失败：{e}"))?;
            let md = read_msr_raw().unwrap_or_default();
            let f = md.flags;
            let ok = md.success != 0;
            let note = if ok {
                format!(
                    "MSR 位图拦截成功：{} 轮、RDMSR {} 次、WRMSR {} 次、VMCALL {} 次；读取 IA32_FEATURE_CONTROL 仿真返回 0x{:x} 隐藏 VMX，写入 0x{:x}/0x{:x} 被拦截且宿主机 MSR 未变，全部 GPR 保持并清理（仅专用线程驻留，未拦截系统进程）",
                    md.iterations, md.msr_read_exits, md.msr_write_exits, md.vmcall_exits,
                    md.emulated_value, md.write_attempt_eax, md.write_attempt_edx
                )
            } else if (f & QW_HVM_MS_F_NOT_READY) != 0 {
                "MSR 位图拦截未执行：硬件/固件/客户机内存或 MSR 位图分配前提不满足".to_string()
            } else if (f & QW_HVM_MS_F_BITMAP_UNAVAILABLE) != 0 {
                "MSR 位图拦截未执行：CPU 未允许 Use MSR Bitmaps（主控 bit28）或位图位未生效".to_string()
            } else if (f & QW_HVM_MS_F_VMXE_ALREADY_SET) != 0 {
                "MSR 位图拦截未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & QW_HVM_MS_F_FAIL_VMLAUNCH) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    md.vm_instruction_error,
                    if (f & QW_HVM_MS_F_CR4_RESTORED) != 0 { "是" } else { "否" }
                )
            } else if (f & QW_HVM_MS_F_MSR_MISMATCH) != 0 {
                format!(
                    "MSR 拦截校验失败：宿主机 FEATURE_CONTROL 0x{:x}->0x{:x}，或拦截时客户机 MSR 索引/数值不符合预期",
                    md.feature_control_before, md.feature_control_after
                )
            } else if (f & QW_HVM_MS_F_GPR_MISMATCH) != 0 {
                format!(
                    "MSR 拦截自检失败：VMCALL 退出时客户机 GPR 校验不匹配 {} 次，已完成 {} 轮",
                    md.gpr_mismatches, md.iterations
                )
            } else if (f & QW_HVM_MS_F_FAIL_VMRESUME) != 0 {
                format!(
                    "MSR 拦截循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    md.vm_resume_rc, md.vm_instruction_error, md.iterations
                )
            } else if (f & QW_HVM_MS_F_TIMEOUT) != 0 {
                format!(
                    "MSR 位图拦截等待超时：当前 {} 轮、RDMSR {} 次、WRMSR {} 次，清理={}",
                    md.iterations, md.msr_read_exits, md.msr_write_exits,
                    if (f & QW_HVM_MS_F_CLEANUP_OK) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "MSR 位图拦截未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，RDMSR {}，WRMSR {}，VMCALL {}，读仿真={}，写拦截={}，MSR 未变={}，清理={}",
                    md.last_step, f, md.iterations, md.target_iterations,
                    md.msr_read_exits, md.msr_write_exits, md.vmcall_exits,
                    if (f & QW_HVM_MS_F_READ_EMULATED) != 0 { "是" } else { "否" },
                    if (f & QW_HVM_MS_F_WRITE_BLOCKED) != 0 { "是" } else { "否" },
                    if (f & QW_HVM_MS_F_MSR_UNCHANGED) != 0 { "是" } else { "否" },
                    if (f & QW_HVM_MS_F_CLEANUP_OK) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": md.stage,
                "attempted": md.attempted != 0,
                "running": md.running != 0,
                "success": ok,
                "stop_requested": md.stop_requested != 0,
                "stop_reason": md.stop_reason,
                "iterations": md.iterations,
                "target_iterations": md.target_iterations,
                "msr_read_exits": md.msr_read_exits,
                "msr_write_exits": md.msr_write_exits,
                "vmcall_exits": md.vmcall_exits,
                "exit_count": md.exit_count,
                "exits_handled": md.exits_handled,
                "msr_bitmap_pa": md.msr_bitmap_pa,
            });
            out["msr_index"] = json!(md.msr_index);
            out["feature_control_before"] = json!(md.feature_control_before);
            out["feature_control_after"] = json!(md.feature_control_after);
            out["emulated_value"] = json!(md.emulated_value);
            out["observed_rax"] = json!(md.observed_rax);
            out["observed_rdx"] = json!(md.observed_rdx);
            out["write_attempt_eax"] = json!(md.write_attempt_eax);
            out["write_attempt_edx"] = json!(md.write_attempt_edx);
            out["gpr_checks"] = json!(md.gpr_checks);
            out["gpr_mismatches"] = json!(md.gpr_mismatches);
            out["cr4_before"] = json!(md.cr4_before);
            out["cr4_after"] = json!(md.cr4_after);
            out["vmxon_rc"] = json!(md.vmxon_rc);
            out["vmclear_rc"] = json!(md.vmclear_rc);
            out["vmptrld_rc"] = json!(md.vmptrld_rc);
            out["vm_launch_rc"] = json!(md.vm_launch_rc);
            out["vm_resume_rc"] = json!(md.vm_resume_rc);
            out["vm_instruction_error"] = json!(md.vm_instruction_error);
            out["last_step"] = json!(md.last_step);
            out["flags"] = json!(f);
            out["bitmap_ready"] = json!((f & QW_HVM_MS_F_BITMAP_READY) != 0);
            out["read_intercepted"] = json!((f & QW_HVM_MS_F_READ_INTERCEPTED) != 0);
            out["write_intercepted"] = json!((f & QW_HVM_MS_F_WRITE_INTERCEPTED) != 0);
            out["read_emulated"] = json!((f & QW_HVM_MS_F_READ_EMULATED) != 0);
            out["write_blocked"] = json!((f & QW_HVM_MS_F_WRITE_BLOCKED) != 0);
            out["msr_unchanged"] = json!((f & QW_HVM_MS_F_MSR_UNCHANGED) != 0);
            out["gpr_preserved"] = json!((f & QW_HVM_MS_F_GPR_PRESERVED) != 0);
            out["cleanup_ok"] = json!((f & QW_HVM_MS_F_CLEANUP_OK) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "io" || action == "iobitmap" {
            crate::security::require_admin("运行 HVM I/O 位图拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_IO_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_IO,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 I/O 位图拦截自检失败：{e}"))?;
            let io = read_io_raw().unwrap_or_default();
            let f = io.flags;
            let ok = io.success != 0;
            let note = if ok {
                format!(
                    "I/O 位图拦截成功：{} 轮、IN {} 次、OUT {} 次、VMCALL {} 次；端口 0x{:x} 的 IN 仿真返回 0x{:x}，OUT 写 0x{:x} 被跳过，位图字节 {} 掩码 0x{:x}，全部 GPR 保持并清理（仅专用线程驻留，未拦截系统进程）",
                    io.iterations, io.io_read_exits, io.io_write_exits, io.vmcall_exits,
                    io.io_port, io.emulated_read, io.write_attempt_rax & 0xFF,
                    io.bitmap_byte, io.bitmap_mask
                )
            } else if (f & QW_HVM_IO_F_NOT_READY) != 0 {
                "I/O 位图拦截未执行：硬件/固件/客户机内存或 I/O 位图分配前提不满足".to_string()
            } else if (f & QW_HVM_IO_F_BITMAP_UNAVAILABLE) != 0 {
                "I/O 位图拦截未执行：CPU 未允许 Use I/O Bitmaps（主控 bit24）或位图位未生效".to_string()
            } else if (f & QW_HVM_IO_F_VMXE_ALREADY_SET) != 0 {
                "I/O 位图拦截未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & QW_HVM_IO_F_FAIL_VMLAUNCH) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    io.vm_instruction_error,
                    if (f & QW_HVM_IO_F_CR4_RESTORED) != 0 { "是" } else { "否" }
                )
            } else if (f & QW_HVM_IO_F_IO_MISMATCH) != 0 {
                format!(
                    "I/O 拦截校验失败：端口/退出资格/客户机前置状态不符（IN {} 次、OUT {} 次、VMCALL {} 次，最后端口 0x{:x}）",
                    io.io_read_exits, io.io_write_exits, io.vmcall_exits, io.io_port
                )
            } else if (f & QW_HVM_IO_F_GPR_MISMATCH) != 0 {
                format!(
                    "I/O 拦截自检失败：VMCALL 退出时客户机 GPR 校验不匹配 {} 次，已完成 {} 轮",
                    io.gpr_mismatches, io.iterations
                )
            } else if (f & QW_HVM_IO_F_FAIL_VMRESUME) != 0 {
                format!(
                    "I/O 拦截循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    io.vm_resume_rc, io.vm_instruction_error, io.iterations
                )
            } else if (f & QW_HVM_IO_F_TIMEOUT) != 0 {
                format!(
                    "I/O 位图拦截等待超时：当前 {} 轮、IN {} 次、OUT {} 次，清理={}",
                    io.iterations, io.io_read_exits, io.io_write_exits,
                    if (f & QW_HVM_IO_F_CLEANUP_OK) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "I/O 位图拦截未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，IN {}，OUT {}，VMCALL {}，位图就绪={}，IN 仿真={}，OUT 跳过={}，清理={}",
                    io.last_step, f, io.iterations, io.target_iterations,
                    io.io_read_exits, io.io_write_exits, io.vmcall_exits,
                    if (f & QW_HVM_IO_F_BITMAP_READY) != 0 { "是" } else { "否" },
                    if (f & QW_HVM_IO_F_READ_EMULATED) != 0 { "是" } else { "否" },
                    if (f & QW_HVM_IO_F_WRITE_SKIPPED) != 0 { "是" } else { "否" },
                    if (f & QW_HVM_IO_F_CLEANUP_OK) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": io.stage,
                "attempted": io.attempted != 0,
                "running": io.running != 0,
                "success": ok,
                "stop_requested": io.stop_requested != 0,
                "stop_reason": io.stop_reason,
                "iterations": io.iterations,
                "target_iterations": io.target_iterations,
                "io_read_exits": io.io_read_exits,
                "io_write_exits": io.io_write_exits,
                "vmcall_exits": io.vmcall_exits,
                "exit_count": io.exit_count,
                "exits_handled": io.exits_handled,
                "io_bitmap_a_pa": io.io_bitmap_a_pa,
            });
            out["io_bitmap_b_pa"] = json!(io.io_bitmap_b_pa);
            out["io_port"] = json!(io.io_port);
            out["bitmap_byte"] = json!(io.bitmap_byte);
            out["bitmap_mask"] = json!(io.bitmap_mask);
            out["bitmap_byte_value"] = json!(io.bitmap_byte_value);
            out["read_qualification"] = json!(io.read_qualification);
            out["write_qualification"] = json!(io.write_qualification);
            out["read_rax_before"] = json!(io.read_rax_before);
            out["read_rax_after"] = json!(io.read_rax_after);
            out["emulated_read"] = json!(io.emulated_read);
            out["write_attempt_rax"] = json!(io.write_attempt_rax);
            out["observed_rax"] = json!(io.observed_rax);
            out["observed_rbx"] = json!(io.observed_rbx);
            out["observed_rdx"] = json!(io.observed_rdx);
            out["write_blocked_count"] = json!(io.write_blocked_count);
            out["gpr_checks"] = json!(io.gpr_checks);
            out["gpr_mismatches"] = json!(io.gpr_mismatches);
            out["cr4_before"] = json!(io.cr4_before);
            out["cr4_after"] = json!(io.cr4_after);
            out["vmxon_rc"] = json!(io.vmxon_rc);
            out["vmclear_rc"] = json!(io.vmclear_rc);
            out["vmptrld_rc"] = json!(io.vmptrld_rc);
            out["vm_launch_rc"] = json!(io.vm_launch_rc);
            out["vm_resume_rc"] = json!(io.vm_resume_rc);
            out["vm_instruction_error"] = json!(io.vm_instruction_error);
            out["fields_written"] = json!(io.fields_written);
            out["fields_verified"] = json!(io.fields_verified);
            out["failed_field"] = json!(io.failed_field);
            out["last_step"] = json!(io.last_step);
            out["flags"] = json!(f);
            out["bitmap_ready"] = json!((f & QW_HVM_IO_F_BITMAP_READY) != 0);
            out["read_intercepted"] = json!((f & QW_HVM_IO_F_READ_INTERCEPTED) != 0);
            out["write_intercepted"] = json!((f & QW_HVM_IO_F_WRITE_INTERCEPTED) != 0);
            out["read_emulated"] = json!((f & QW_HVM_IO_F_READ_EMULATED) != 0);
            out["write_blocked"] = json!((f & QW_HVM_IO_F_WRITE_BLOCKED) != 0);
            out["write_skipped"] = json!((f & QW_HVM_IO_F_WRITE_SKIPPED) != 0);
            out["port_match"] = json!((f & QW_HVM_IO_F_PORT_MATCH) != 0);
            out["gpr_preserved"] = json!((f & QW_HVM_IO_F_GPR_PRESERVED) != 0);
            out["cleanup_ok"] = json!((f & QW_HVM_IO_F_CLEANUP_OK) != 0);
            out["io_mismatch"] = json!((f & QW_HVM_IO_F_IO_MISMATCH) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "cr" || action == "crmask" {
            crate::security::require_admin("运行 HVM CR0/CR4 写保护拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_CR_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_CR,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 CR0/CR4 写保护拦截自检失败：{e}"))?;
            let cr = read_cr_raw().unwrap_or_default();
            let f = cr.flags;
            let ok = cr.success != 0;
            let note = if ok {
                format!(
                    "CR0/CR4 写保护拦截成功：{} 轮、CR0 写退出 {} 次、CR4 写退出 {} 次、VMCALL {} 次；清除 CR0.WP(0x{:x}) 与 CR4.PGE(0x{:x}) 的写尝试均被阻止，CR0/CR4 保持、15 个 GPR 保持并清理（仅专用线程驻留，未拦截系统进程）",
                    cr.iterations, cr.cr0_exits, cr.cr4_exits, cr.vmcall_exits,
                    cr.cr0_mask, cr.cr4_mask
                )
            } else if (f & (1 << 4)) != 0 {
                "CR0/CR4 写保护拦截未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 18)) != 0 {
                "CR0/CR4 写保护拦截未执行：CPU 固定位不允许 CR0.WP 或 CR4.PGE 屏蔽".to_string()
            } else if (f & (1 << 5)) != 0 {
                "CR0/CR4 写保护拦截未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    cr.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 30)) != 0 {
                format!(
                    "CR 拦截校验失败：退出资格/CR 状态/尝试值不符（CR0 {} 次、CR4 {} 次、VMCALL {} 次）",
                    cr.cr0_exits, cr.cr4_exits, cr.vmcall_exits
                )
            } else if (f & (1 << 25)) != 0 {
                format!(
                    "CR 拦截自检失败：VMCALL 退出时客户机 GPR 校验不匹配 {} 次，已完成 {} 轮",
                    cr.gpr_mismatches, cr.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "CR 拦截循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    cr.vm_resume_rc, cr.vm_instruction_error, cr.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "CR0/CR4 写保护拦截等待超时：当前 {} 轮、CR0 {} 次、CR4 {} 次，清理={}",
                    cr.iterations, cr.cr0_exits, cr.cr4_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "CR0/CR4 写保护拦截未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，CR0 {}，CR4 {}，VMCALL {}，mask 就绪={}，CR 保持={}，清理={}",
                    cr.last_step, f, cr.iterations, cr.target_iterations,
                    cr.cr0_exits, cr.cr4_exits, cr.vmcall_exits,
                    if (f & (1 << 17)) != 0 { "是" } else { "否" },
                    if (f & (1 << 23)) != 0 { "是" } else { "否" },
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": cr.stage,
                "attempted": cr.attempted != 0,
                "running": cr.running != 0,
                "success": ok,
                "stop_requested": cr.stop_requested != 0,
                "stop_reason": cr.stop_reason,
                "iterations": cr.iterations,
                "target_iterations": cr.target_iterations,
                "cr0_exits": cr.cr0_exits,
                "cr4_exits": cr.cr4_exits,
                "vmcall_exits": cr.vmcall_exits,
                "exit_count": cr.exit_count,
                "exits_handled": cr.exits_handled,
                "cr0_mask": cr.cr0_mask,
                "cr0_shadow": cr.cr0_shadow,
                "cr4_mask": cr.cr4_mask,
                "cr4_shadow": cr.cr4_shadow
            });
            out["guest_cr0_before"] = json!(cr.guest_cr0_before);
            out["guest_cr0_after"] = json!(cr.guest_cr0_after);
            out["guest_cr4_before"] = json!(cr.guest_cr4_before);
            out["guest_cr4_after"] = json!(cr.guest_cr4_after);
            out["cr0_attempt_value"] = json!(cr.cr0_attempt_value);
            out["cr4_attempt_value"] = json!(cr.cr4_attempt_value);
            out["cr0_readback"] = json!(cr.cr0_readback);
            out["cr4_readback"] = json!(cr.cr4_readback);
            out["cr0_qualification"] = json!(cr.cr0_qualification);
            out["cr4_qualification"] = json!(cr.cr4_qualification);
            out["cr0_blocked_count"] = json!(cr.cr0_blocked_count);
            out["cr4_blocked_count"] = json!(cr.cr4_blocked_count);
            out["gpr_checks"] = json!(cr.gpr_checks);
            out["gpr_mismatches"] = json!(cr.gpr_mismatches);
            out["cr4_before"] = json!(cr.cr4_before);
            out["cr4_after"] = json!(cr.cr4_after);
            out["vmxon_rc"] = json!(cr.vmxon_rc);
            out["vmclear_rc"] = json!(cr.vmclear_rc);
            out["vmptrld_rc"] = json!(cr.vmptrld_rc);
            out["vm_launch_rc"] = json!(cr.vm_launch_rc);
            out["vm_resume_rc"] = json!(cr.vm_resume_rc);
            out["vm_instruction_error"] = json!(cr.vm_instruction_error);
            out["fields_written"] = json!(cr.fields_written);
            out["fields_verified"] = json!(cr.fields_verified);
            out["failed_field"] = json!(cr.failed_field);
            out["last_step"] = json!(cr.last_step);
            out["flags"] = json!(f);
            out["mask_ready"] = json!((f & (1 << 17)) != 0);
            out["cr0_intercepted"] = json!((f & (1 << 19)) != 0);
            out["cr4_intercepted"] = json!((f & (1 << 20)) != 0);
            out["cr0_blocked"] = json!((f & (1 << 21)) != 0);
            out["cr4_blocked"] = json!((f & (1 << 22)) != 0);
            out["cr_unchanged"] = json!((f & (1 << 23)) != 0);
            out["gpr_preserved"] = json!((f & (1 << 24)) != 0);
            out["qual_match"] = json!((f & (1 << 31)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["cr_mismatch"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "ex" || action == "exception" || action == "excp" {
            crate::security::require_admin("运行 HVM 异常位图 #UD 拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_EX_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_EX,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行异常位图 #UD 拦截自检失败：{e}"))?;
            let ex = read_ex_raw().unwrap_or_default();
            let f = ex.flags;
            let ok = ex.success != 0;
            let note = if ok {
                format!(
                    "异常位图 #UD 拦截成功：{} 轮、异常退出 {} 次（首 UD2 {} 次、次 UD2 {} 次）、VMCALL {} 次；异常位图 0x{:x} 回读 0x{:x}，向量 {} 与中断信息 0x{:x} 匹配，15 个 GPR 保持并清理（仅专用线程驻留，未拦截系统进程）",
                    ex.iterations, ex.exception_exits, ex.ud2_first_exits, ex.ud2_second_exits,
                    ex.vmcall_exits, ex.exception_bitmap, ex.bitmap_readback,
                    ex.ud2_first_vector, ex.ud2_first_intr_info
                )
            } else if (f & (1 << 4)) != 0 {
                "异常位图 #UD 拦截未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "异常位图 #UD 拦截未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    ex.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "异常位图写入/回读不一致：目标 0x{:x}，回读 0x{:x}，字段 0x{:x}",
                    ex.exception_bitmap, ex.bitmap_readback, ex.failed_field
                )
            } else if (f & (1 << 29)) != 0 {
                format!(
                    "异常拦截校验失败：退出中断信息 0x{:x}、向量 {} 不符 #UD 期望，异常退出 {} 次",
                    ex.ud2_first_intr_info, ex.ud2_first_vector, ex.exception_exits
                )
            } else if (f & (1 << 24)) != 0 {
                format!(
                    "异常拦截自检失败：GPR 校验不匹配 {} 次，已完成 {} 轮",
                    ex.gpr_mismatches, ex.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "异常拦截循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    ex.vm_resume_rc, ex.vm_instruction_error, ex.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "异常位图 #UD 拦截等待超时：当前 {} 轮、异常退出 {} 次，清理={}",
                    ex.iterations, ex.exception_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "异常位图 #UD 拦截未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，异常 {}，首 UD2 {}，次 UD2 {}，VMCALL {}，位图就绪={}，清理={}",
                    ex.last_step, f, ex.iterations, ex.target_iterations,
                    ex.exception_exits, ex.ud2_first_exits, ex.ud2_second_exits, ex.vmcall_exits,
                    if (f & (1 << 17)) != 0 { "是" } else { "否" },
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": ex.stage,
                "attempted": ex.attempted != 0,
                "running": ex.running != 0,
                "success": ok,
                "stop_requested": ex.stop_requested != 0,
                "stop_reason": ex.stop_reason,
                "iterations": ex.iterations,
                "target_iterations": ex.target_iterations,
                "exception_exits": ex.exception_exits,
                "ud2_first_exits": ex.ud2_first_exits,
                "ud2_second_exits": ex.ud2_second_exits,
                "vmcall_exits": ex.vmcall_exits,
                "exit_count": ex.exit_count,
                "exits_handled": ex.exits_handled,
                "gpr_checks": ex.gpr_checks,
                "gpr_mismatches": ex.gpr_mismatches,
                "exception_bitmap": ex.exception_bitmap,
                "bitmap_readback": ex.bitmap_readback,
                "default_bitmap": ex.default_bitmap
            });
            out["ud2_first_qualification"] = json!(ex.ud2_first_qualification);
            out["ud2_second_qualification"] = json!(ex.ud2_second_qualification);
            out["ud2_first_intr_info"] = json!(ex.ud2_first_intr_info);
            out["ud2_second_intr_info"] = json!(ex.ud2_second_intr_info);
            out["ud2_first_vector"] = json!(ex.ud2_first_vector);
            out["ud2_second_vector"] = json!(ex.ud2_second_vector);
            out["last_qualification"] = json!(ex.last_qualification);
            out["last_guest_rip"] = json!(ex.last_guest_rip);
            out["ud2_first_rip"] = json!(ex.ud2_first_rip);
            out["ud2_second_rip"] = json!(ex.ud2_second_rip);
            out["vmcall_rip"] = json!(ex.vmcall_rip);
            out["first_exit_reason"] = json!(ex.first_exit_reason);
            out["last_exit_reason"] = json!(ex.last_exit_reason);
            out["reason_bitmap"] = json!(ex.reason_bitmap);
            out["vmxon_rc"] = json!(ex.vmxon_rc);
            out["vmclear_rc"] = json!(ex.vmclear_rc);
            out["vmptrld_rc"] = json!(ex.vmptrld_rc);
            out["vm_launch_rc"] = json!(ex.vm_launch_rc);
            out["vm_resume_rc"] = json!(ex.vm_resume_rc);
            out["vm_instruction_error"] = json!(ex.vm_instruction_error);
            out["fields_written"] = json!(ex.fields_written);
            out["fields_verified"] = json!(ex.fields_verified);
            out["failed_field"] = json!(ex.failed_field);
            out["cr4_before"] = json!(ex.cr4_before);
            out["cr4_after"] = json!(ex.cr4_after);
            out["last_step"] = json!(ex.last_step);
            out["flags"] = json!(f);
            out["bitmap_ready"] = json!((f & (1 << 17)) != 0);
            out["bitmap_mismatch"] = json!((f & (1 << 18)) != 0);
            out["ud2_first_intercepted"] = json!((f & (1 << 19)) != 0);
            out["ud2_second_intercepted"] = json!((f & (1 << 20)) != 0);
            out["vector_match"] = json!((f & (1 << 21)) != 0);
            out["intr_info_match"] = json!((f & (1 << 22)) != 0);
            out["gpr_preserved"] = json!((f & (1 << 23)) != 0);
            out["gpr_mismatch"] = json!((f & (1 << 24)) != 0);
            out["policy_active"] = json!((f & (1 << 25)) != 0);
            out["persistent_loop"] = json!((f & (1 << 26)) != 0);
            out["auto_stopped"] = json!((f & (1 << 27)) != 0);
            out["user_stopped"] = json!((f & (1 << 28)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["exception_mismatch"] = json!((f & (1 << 29)) != 0);
            out["rip_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "inj" || action == "event" || action == "inject" {
            crate::security::require_admin("运行 HVM VM-entry 事件注入自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_INJ_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_INJ,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 VM-entry 事件注入自检失败：{e}"))?;
            let inj = read_inj_raw().unwrap_or_default();
            let f = inj.flags;
            let ok = inj.success != 0;
            let note = if ok {
                format!(
                    "VM-entry 事件注入成功：{} 轮 #BP（向量 {}、类型 {}）注入，中断信息 0x{:x} 回读 0x{:x}，客户机 IDT 桩命中 {} 次、内存计数 {}，返回栈帧 RIP=0x{:x}/CS=0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    inj.iterations, inj.event_vector, inj.event_type, inj.event_intr_info,
                    inj.event_intr_info_readback, inj.handler_deliveries, inj.handler_counter,
                    inj.handler_return_rip, inj.handler_return_cs
                )
            } else if (f & (1 << 4)) != 0 {
                "VM-entry 事件注入未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "VM-entry 事件注入未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    inj.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 23)) != 0 {
                format!(
                    "客户机 IDT 配置不一致：base 目标 0x{:x} 回读 0x{:x}，limit 目标 0x{:x} 回读 0x{:x}，字段 0x{:x}",
                    inj.idt_base, inj.idt_base_readback, inj.idt_limit, inj.idt_limit_readback,
                    inj.failed_field
                )
            } else if (f & (1 << 24)) != 0 {
                format!(
                    "VM-entry 事件字段配置不一致：目标 0x{:x}、回读 0x{:x}，字段 0x{:x}",
                    inj.event_intr_info, inj.event_intr_info_readback, inj.failed_field
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "事件注入自检失败：处理桩计数 {} 与期望 {} 不符（第 {} 轮）",
                    inj.handler_counter, inj.handler_expected, inj.iterations
                )
            } else if (f & (1 << 25)) != 0 {
                format!(
                    "事件注入自检失败：返回栈帧 RSP=0x{:x} 不在客户机栈范围或未对齐",
                    inj.handler_last_rsp
                )
            } else if (f & (1 << 16)) != 0 {
                format!(
                    "事件注入自检失败：返回栈帧 RIP=0x{:x}、CS=0x{:x} 与期望 0x400000/0x10 不符",
                    inj.handler_return_rip, inj.handler_return_cs
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "事件注入循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    inj.vm_resume_rc, inj.vm_instruction_error, inj.iterations
                )
            } else if (f & (1 << 19)) != 0 {
                format!(
                    "事件注入自检等待超时：当前 {} 轮、VMCALL {} 次，清理={}",
                    inj.iterations, inj.vmcall_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "VM-entry 事件注入未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，VMCALL {}，处理桩命中 {}，退出原因 {}，清理={}",
                    inj.last_step, f, inj.iterations, inj.target_iterations, inj.vmcall_exits,
                    inj.handler_deliveries, inj.last_exit_reason,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": inj.stage,
                "attempted": inj.attempted != 0,
                "running": inj.running != 0,
                "success": ok,
                "iterations": inj.iterations,
                "target_iterations": inj.target_iterations,
                "vmcall_exits": inj.vmcall_exits,
                "handler_deliveries": inj.handler_deliveries,
                "exit_count": inj.exit_count,
                "exits_handled": inj.exits_handled,
                "event_injections": inj.event_injections
            });
            out["handler_counter"] = json!(inj.handler_counter);
            out["handler_expected"] = json!(inj.handler_expected);
            out["handler_last_rsp"] = json!(inj.handler_last_rsp);
            out["handler_return_rip"] = json!(inj.handler_return_rip);
            out["handler_return_cs"] = json!(inj.handler_return_cs);
            out["handler_vmcall_rip"] = json!(inj.handler_vmcall_rip);
            out["exception_bitmap"] = json!(inj.exception_bitmap);
            out["event_vector"] = json!(inj.event_vector);
            out["event_type"] = json!(inj.event_type);
            out["event_intr_info"] = json!(inj.event_intr_info);
            out["event_intr_info_readback"] = json!(inj.event_intr_info_readback);
            out["idt_base"] = json!(inj.idt_base);
            out["idt_base_readback"] = json!(inj.idt_base_readback);
            out["idt_limit"] = json!(inj.idt_limit);
            out["idt_limit_readback"] = json!(inj.idt_limit_readback);
            out["guest_rip_set"] = json!(inj.guest_rip_set);
            out["guest_rsp_set"] = json!(inj.guest_rsp_set);
            out["handler_entry_rip"] = json!(inj.handler_entry_rip);
            out["last_exit_reason"] = json!(inj.last_exit_reason);
            out["first_exit_reason"] = json!(inj.first_exit_reason);
            out["reason_bitmap"] = json!(inj.reason_bitmap);
            out["vmxon_rc"] = json!(inj.vmxon_rc);
            out["vmclear_rc"] = json!(inj.vmclear_rc);
            out["vmptrld_rc"] = json!(inj.vmptrld_rc);
            out["vm_launch_rc"] = json!(inj.vm_launch_rc);
            out["vm_resume_rc"] = json!(inj.vm_resume_rc);
            out["vm_instruction_error"] = json!(inj.vm_instruction_error);
            out["fields_written"] = json!(inj.fields_written);
            out["fields_verified"] = json!(inj.fields_verified);
            out["failed_field"] = json!(inj.failed_field);
            out["cr4_before"] = json!(inj.cr4_before);
            out["cr4_after"] = json!(inj.cr4_after);
            out["last_step"] = json!(inj.last_step);
            out["flags"] = json!(f);
            out["event_configured"] = json!((f & (1 << 8)) != 0);
            out["event_injected"] = json!((f & (1 << 9)) != 0);
            out["idt_configured"] = json!((f & (1 << 10)) != 0);
            out["handler_match"] = json!((f & (1 << 11)) != 0);
            out["handler_counter_match"] = json!((f & (1 << 12)) != 0);
            out["handler_return_rip_match"] = json!((f & (1 << 13)) != 0);
            out["handler_return_cs_match"] = json!((f & (1 << 14)) != 0);
            out["counter_mismatch"] = json!((f & (1 << 15)) != 0);
            out["frame_mismatch"] = json!((f & (1 << 16)) != 0);
            out["policy_active"] = json!((f & (1 << 26)) != 0);
            out["persistent_loop"] = json!((f & (1 << 27)) != 0);
            out["auto_stopped"] = json!((f & (1 << 28)) != 0);
            out["user_stopped"] = json!((f & (1 << 29)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["return_frame_ready"] = json!((f & (1 << 30)) != 0);
            out["event_vector_match"] = json!((f & (1 << 31)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "mtf" || action == "step" || action == "single" {
            crate::security::require_admin("运行 HVM MTF 单步执行自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_MTF_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_MTF,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 MTF 单步执行自检失败：{e}"))?;
            let mtf = read_mtf_raw().unwrap_or_default();
            let f = mtf.flags;
            let ok = mtf.success != 0;
            let note = if ok {
                format!(
                    "MTF 单步执行成功：{} 轮共 {} 次 MTF 退出（原因 37）与 {} 次 VMCALL（原因 18），内存计数 {}，主控 0x{:x} 回读 0x{:x}，单步 RIP 0x{:x}→0x{:x}→0x{:x}→0x{:x} 全部匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    mtf.iterations, mtf.mtf_exits, mtf.vmcall_exits, mtf.counter_last,
                    mtf.control_mtf, mtf.control_readback,
                    mtf.rip_after_nop1, mtf.rip_after_inc, mtf.rip_after_nop2, mtf.rip_after_nop3
                )
            } else if (f & (1 << 4)) != 0 {
                "MTF 单步自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "MTF 单步自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 12)) != 0 {
                "MTF 单步自检未执行：当前 CPU 主控不允许监控陷阱标志（bit27）".to_string()
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    mtf.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 19)) != 0 {
                format!(
                    "MTF 主控位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    mtf.control_base, mtf.control_mtf, mtf.control_readback,
                    mtf.post_exit_readback, mtf.failed_field
                )
            } else if (f & (1 << 20)) != 0 {
                format!(
                    "MTF 单步 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，不匹配 {} 次",
                    mtf.last_mtf_rip, mtf.expected_mtf_rip, mtf.step_in_round, mtf.rip_mismatches
                )
            } else if (f & (1 << 21)) != 0 {
                format!(
                    "MTF 单步内存计数不符：观测 {}、期望 {}，不匹配 {} 次",
                    mtf.counter_last, mtf.counter_expected, mtf.counter_mismatches
                )
            } else if (f & (1 << 16)) != 0 {
                format!(
                    "MTF 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    mtf.last_exit_reason, mtf.last_step
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "MTF 循环中出现意外退出：原因 {}（位图 0x{:x}），RIP=0x{:x}，已完成 {} 轮",
                    mtf.last_exit_reason, mtf.reason_bitmap, mtf.last_mtf_rip, mtf.iterations
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "MTF 单步循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    mtf.vm_resume_rc, mtf.vm_instruction_error, mtf.iterations
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "MTF 单步自检等待超时：当前 {} 轮、MTF 退出 {} 次，清理={}",
                    mtf.iterations, mtf.mtf_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "MTF 单步自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，MTF 退出 {}，VMCALL {}，步进 {}，计数 {}，清理={}",
                    mtf.last_step, f, mtf.iterations, mtf.target_iterations,
                    mtf.mtf_exits, mtf.vmcall_exits, mtf.step_in_round, mtf.counter_last,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": mtf.stage,
                "attempted": mtf.attempted != 0,
                "running": mtf.running != 0,
                "success": ok,
                "iterations": mtf.iterations,
                "target_iterations": mtf.target_iterations,
                "mtf_exits": mtf.mtf_exits,
                "vmcall_exits": mtf.vmcall_exits,
                "exit_count": mtf.exit_count,
                "exits_handled": mtf.exits_handled,
                "entries": mtf.entries,
                "step_in_round": mtf.step_in_round,
                "counter_last": mtf.counter_last,
                "counter_expected": mtf.counter_expected
            });
            out["control_sets"] = json!(mtf.control_sets);
            out["control_clears"] = json!(mtf.control_clears);
            out["control_base"] = json!(mtf.control_base);
            out["control_mtf"] = json!(mtf.control_mtf);
            out["control_readback"] = json!(mtf.control_readback);
            out["post_exit_control"] = json!(mtf.post_exit_control);
            out["post_exit_readback"] = json!(mtf.post_exit_readback);
            out["first_exit_reason"] = json!(mtf.first_exit_reason);
            out["last_exit_reason"] = json!(mtf.last_exit_reason);
            out["reason_bitmap"] = json!(mtf.reason_bitmap);
            out["first_mtf_rip"] = json!(mtf.first_mtf_rip);
            out["last_mtf_rip"] = json!(mtf.last_mtf_rip);
            out["expected_mtf_rip"] = json!(mtf.expected_mtf_rip);
            out["rip_after_nop1"] = json!(mtf.rip_after_nop1);
            out["rip_after_inc"] = json!(mtf.rip_after_inc);
            out["rip_after_nop2"] = json!(mtf.rip_after_nop2);
            out["rip_after_nop3"] = json!(mtf.rip_after_nop3);
            out["vmcall_rip"] = json!(mtf.vmcall_rip);
            out["counter_checks"] = json!(mtf.counter_checks);
            out["counter_mismatches"] = json!(mtf.counter_mismatches);
            out["rip_mismatches"] = json!(mtf.rip_mismatches);
            out["vmxon_rc"] = json!(mtf.vmxon_rc);
            out["vmclear_rc"] = json!(mtf.vmclear_rc);
            out["vmptrld_rc"] = json!(mtf.vmptrld_rc);
            out["vm_launch_rc"] = json!(mtf.vm_launch_rc);
            out["vm_resume_rc"] = json!(mtf.vm_resume_rc);
            out["vm_instruction_error"] = json!(mtf.vm_instruction_error);
            out["fields_written"] = json!(mtf.fields_written);
            out["fields_verified"] = json!(mtf.fields_verified);
            out["failed_field"] = json!(mtf.failed_field);
            out["cr4_before"] = json!(mtf.cr4_before);
            out["cr4_after"] = json!(mtf.cr4_after);
            out["last_step"] = json!(mtf.last_step);
            out["flags"] = json!(f);
            out["exit_mtf"] = json!((f & (1 << 1)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["control_cleared"] = json!((f & (1 << 10)) != 0);
            out["control_reenabled"] = json!((f & (1 << 11)) != 0);
            out["unsupported"] = json!((f & (1 << 12)) != 0);
            out["control_mismatch"] = json!((f & (1 << 19)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 20)) != 0);
            out["counter_mismatch"] = json!((f & (1 << 21)) != 0);
            out["policy_active"] = json!((f & (1 << 22)) != 0);
            out["persistent_loop"] = json!((f & (1 << 23)) != 0);
            out["auto_stopped"] = json!((f & (1 << 24)) != 0);
            out["user_stopped"] = json!((f & (1 << 25)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 26)) != 0);
            out["round_complete"] = json!((f & (1 << 27)) != 0);
            out["mtf_count_match"] = json!((f & (1 << 28)) != 0);
            out["step_match"] = json!((f & (1 << 29)) != 0);
            out["final_counter_match"] = json!((f & (1 << 30)) != 0);
            out["control_path_ok"] = json!((f & (1 << 31)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "pause" || action == "pauseloop" {
            crate::security::require_admin("运行 HVM PAUSE 退出拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_PAUSE_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_PAUSE,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 PAUSE 退出拦截自检失败：{e}"))?;
            let pause = read_pause_raw().unwrap_or_default();
            let f = pause.flags;
            let ok = pause.success != 0;
            let note = if ok {
                format!(
                    "PAUSE 退出拦截成功：{} 轮共 {} 次 PAUSE 退出（原因 40）与 {} 次 VMCALL（原因 18），主控 0x{:x} 回读 0x{:x}，PAUSE RIP 0x{:x}/0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    pause.iterations, pause.pause_exits, pause.vmcall_exits,
                    pause.control_pause, pause.control_readback, pause.pause1_rip, pause.pause2_rip
                )
            } else if (f & (1 << 4)) != 0 {
                "PAUSE 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "PAUSE 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "PAUSE 退出自检未执行：当前 CPU 二级控制不允许 PAUSE exiting（bit10）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    pause.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "PAUSE 二级控制位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    pause.control_base, pause.control_pause, pause.control_readback,
                    pause.post_exit_readback, pause.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "PAUSE 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    pause.last_pause_rip, pause.expected_pause_rip, pause.step_in_round, pause.vmcall_rip
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "PAUSE 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    pause.last_exit_reason, pause.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "PAUSE 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    pause.last_exit_reason, pause.reason_bitmap, pause.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "PAUSE 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    pause.vm_resume_rc, pause.vm_instruction_error, pause.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "PAUSE 退出自检等待超时：当前 {} 轮、PAUSE 退出 {} 次，清理={}",
                    pause.iterations, pause.pause_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "PAUSE 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，PAUSE 退出 {}，VMCALL {}，步进 {}，清理={}",
                    pause.last_step, f, pause.iterations, pause.target_iterations,
                    pause.pause_exits, pause.vmcall_exits, pause.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": pause.stage,
                "attempted": pause.attempted != 0,
                "running": pause.running != 0,
                "success": ok,
                "iterations": pause.iterations,
                "target_iterations": pause.target_iterations,
                "pause_exits": pause.pause_exits,
                "vmcall_exits": pause.vmcall_exits,
                "exit_count": pause.exit_count,
                "exits_handled": pause.exits_handled,
                "entries": pause.entries,
                "step_in_round": pause.step_in_round
            });
            out["launched"] = json!(pause.launched);
            out["stop_requested"] = json!(pause.stop_requested);
            out["stop_reason"] = json!(pause.stop_reason);
            out["control_base"] = json!(pause.control_base);
            out["control_pause"] = json!(pause.control_pause);
            out["control_readback"] = json!(pause.control_readback);
            out["post_exit_control"] = json!(pause.post_exit_control);
            out["post_exit_readback"] = json!(pause.post_exit_readback);
            out["last_exit_reason"] = json!(pause.last_exit_reason);
            out["first_exit_reason"] = json!(pause.first_exit_reason);
            out["reason_bitmap"] = json!(pause.reason_bitmap);
            out["first_pause_rip"] = json!(pause.first_pause_rip);
            out["last_pause_rip"] = json!(pause.last_pause_rip);
            out["expected_pause_rip"] = json!(pause.expected_pause_rip);
            out["pause1_rip"] = json!(pause.pause1_rip);
            out["pause2_rip"] = json!(pause.pause2_rip);
            out["vmcall_rip"] = json!(pause.vmcall_rip);
            out["guest_rip_set"] = json!(pause.guest_rip_set);
            out["guest_rsp_set"] = json!(pause.guest_rsp_set);
            out["vmxon_rc"] = json!(pause.vmxon_rc);
            out["vmclear_rc"] = json!(pause.vmclear_rc);
            out["vmptrld_rc"] = json!(pause.vmptrld_rc);
            out["vm_launch_rc"] = json!(pause.vm_launch_rc);
            out["vm_resume_rc"] = json!(pause.vm_resume_rc);
            out["vm_instruction_error"] = json!(pause.vm_instruction_error);
            out["fields_written"] = json!(pause.fields_written);
            out["fields_verified"] = json!(pause.fields_verified);
            out["failed_field"] = json!(pause.failed_field);
            out["cr4_before"] = json!(pause.cr4_before);
            out["cr4_after"] = json!(pause.cr4_after);
            out["start_tick"] = json!(pause.start_tick);
            out["end_tick"] = json!(pause.end_tick);
            out["last_step"] = json!(pause.last_step);
            out["reserved0"] = json!(pause.reserved0);
            out["reserved1"] = json!(pause.reserved1);
            out["reserved2"] = json!(pause.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_pause"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["pause_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["pause1_rip_match"] = json!((f & (1 << 28)) != 0);
            out["pause2_rip_match"] = json!((f & (1 << 29)) != 0);
            out["final_round_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "wbinvd" || action == "wbinvdloop" {
            crate::security::require_admin("运行 HVM WBINVD 退出拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_WBINVD_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_WBINVD,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 WBINVD 退出拦截自检失败：{e}"))?;
            let wbinvd = read_wbinvd_raw().unwrap_or_default();
            let f = wbinvd.flags;
            let ok = wbinvd.success != 0;
            let note = if ok {
                format!(
                    "WBINVD 退出拦截成功：{} 轮共 {} 次 WBINVD 退出（原因 54）与 {} 次 VMCALL（原因 18），主控 0x{:x} 回读 0x{:x}，WBINVD RIP 0x{:x}/0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    wbinvd.iterations, wbinvd.wbinvd_exits, wbinvd.vmcall_exits,
                    wbinvd.control_wbinvd, wbinvd.control_readback, wbinvd.wbinvd1_rip, wbinvd.wbinvd2_rip
                )
            } else if (f & (1 << 4)) != 0 {
                "WBINVD 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "WBINVD 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "WBINVD 退出自检未执行：当前 CPU 二级控制不允许 WBINVD exiting（bit6）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    wbinvd.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "WBINVD 二级控制位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    wbinvd.control_base, wbinvd.control_wbinvd, wbinvd.control_readback,
                    wbinvd.post_exit_readback, wbinvd.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "WBINVD 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    wbinvd.last_wbinvd_rip, wbinvd.expected_wbinvd_rip, wbinvd.step_in_round, wbinvd.vmcall_rip
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "WBINVD 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    wbinvd.last_exit_reason, wbinvd.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "WBINVD 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    wbinvd.last_exit_reason, wbinvd.reason_bitmap, wbinvd.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "WBINVD 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    wbinvd.vm_resume_rc, wbinvd.vm_instruction_error, wbinvd.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "WBINVD 退出自检等待超时：当前 {} 轮、WBINVD 退出 {} 次，清理={}",
                    wbinvd.iterations, wbinvd.wbinvd_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "WBINVD 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，WBINVD 退出 {}，VMCALL {}，步进 {}，清理={}",
                    wbinvd.last_step, f, wbinvd.iterations, wbinvd.target_iterations,
                    wbinvd.wbinvd_exits, wbinvd.vmcall_exits, wbinvd.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": wbinvd.stage,
                "attempted": wbinvd.attempted != 0,
                "running": wbinvd.running != 0,
                "success": ok,
                "iterations": wbinvd.iterations,
                "target_iterations": wbinvd.target_iterations,
                "wbinvd_exits": wbinvd.wbinvd_exits,
                "vmcall_exits": wbinvd.vmcall_exits,
                "exit_count": wbinvd.exit_count,
                "exits_handled": wbinvd.exits_handled,
                "entries": wbinvd.entries,
                "step_in_round": wbinvd.step_in_round
            });
            out["launched"] = json!(wbinvd.launched);
            out["stop_requested"] = json!(wbinvd.stop_requested);
            out["stop_reason"] = json!(wbinvd.stop_reason);
            out["control_base"] = json!(wbinvd.control_base);
            out["control_wbinvd"] = json!(wbinvd.control_wbinvd);
            out["control_readback"] = json!(wbinvd.control_readback);
            out["post_exit_control"] = json!(wbinvd.post_exit_control);
            out["post_exit_readback"] = json!(wbinvd.post_exit_readback);
            out["last_exit_reason"] = json!(wbinvd.last_exit_reason);
            out["first_exit_reason"] = json!(wbinvd.first_exit_reason);
            out["reason_bitmap"] = json!(wbinvd.reason_bitmap);
            out["first_wbinvd_rip"] = json!(wbinvd.first_wbinvd_rip);
            out["last_wbinvd_rip"] = json!(wbinvd.last_wbinvd_rip);
            out["expected_wbinvd_rip"] = json!(wbinvd.expected_wbinvd_rip);
            out["wbinvd1_rip"] = json!(wbinvd.wbinvd1_rip);
            out["wbinvd2_rip"] = json!(wbinvd.wbinvd2_rip);
            out["vmcall_rip"] = json!(wbinvd.vmcall_rip);
            out["guest_rip_set"] = json!(wbinvd.guest_rip_set);
            out["guest_rsp_set"] = json!(wbinvd.guest_rsp_set);
            out["vmxon_rc"] = json!(wbinvd.vmxon_rc);
            out["vmclear_rc"] = json!(wbinvd.vmclear_rc);
            out["vmptrld_rc"] = json!(wbinvd.vmptrld_rc);
            out["vm_launch_rc"] = json!(wbinvd.vm_launch_rc);
            out["vm_resume_rc"] = json!(wbinvd.vm_resume_rc);
            out["vm_instruction_error"] = json!(wbinvd.vm_instruction_error);
            out["fields_written"] = json!(wbinvd.fields_written);
            out["fields_verified"] = json!(wbinvd.fields_verified);
            out["failed_field"] = json!(wbinvd.failed_field);
            out["cr4_before"] = json!(wbinvd.cr4_before);
            out["cr4_after"] = json!(wbinvd.cr4_after);
            out["start_tick"] = json!(wbinvd.start_tick);
            out["end_tick"] = json!(wbinvd.end_tick);
            out["last_step"] = json!(wbinvd.last_step);
            out["reserved0"] = json!(wbinvd.reserved0);
            out["reserved1"] = json!(wbinvd.reserved1);
            out["reserved2"] = json!(wbinvd.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_wbinvd"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["wbinvd_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["wbinvd1_rip_match"] = json!((f & (1 << 28)) != 0);
            out["wbinvd2_rip_match"] = json!((f & (1 << 29)) != 0);
            out["final_round_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "xsetbv" || action == "xsetbvloop" {
            crate::security::require_admin("运行 HVM XSETBV 退出拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_XSETBV_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_XSETBV,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 XSETBV 退出拦截自检失败：{e}"))?;
            let xsetbv = read_xsetbv_raw().unwrap_or_default();
            let f = xsetbv.flags;
            let ok = xsetbv.success != 0;
            let note = if ok {
                format!(
                    "XSETBV 退出拦截成功：{} 轮共 {} 次 XSETBV 退出（原因 55）与 {} 次 VMCALL（原因 18），二级控制 0x{:x} 回读 0x{:x}，XSETBV RIP 0x{:x}/0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    xsetbv.iterations, xsetbv.xsetbv_exits, xsetbv.vmcall_exits,
                    xsetbv.control_xsetbv, xsetbv.control_readback, xsetbv.xsetbv1_rip, xsetbv.xsetbv2_rip
                )
            } else if (f & (1 << 4)) != 0 {
                "XSETBV 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "XSETBV 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "XSETBV 退出自检未执行：当前 CPU 二级控制不允许 XSETBV exiting（bit20）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    xsetbv.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "XSETBV 二级控制位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    xsetbv.control_base, xsetbv.control_xsetbv, xsetbv.control_readback,
                    xsetbv.post_exit_readback, xsetbv.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "XSETBV 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    xsetbv.last_xsetbv_rip, xsetbv.expected_xsetbv_rip, xsetbv.step_in_round, xsetbv.vmcall_rip
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "XSETBV 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    xsetbv.last_exit_reason, xsetbv.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "XSETBV 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    xsetbv.last_exit_reason, xsetbv.reason_bitmap, xsetbv.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "XSETBV 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    xsetbv.vm_resume_rc, xsetbv.vm_instruction_error, xsetbv.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "XSETBV 退出自检等待超时：当前 {} 轮、XSETBV 退出 {} 次，清理={}",
                    xsetbv.iterations, xsetbv.xsetbv_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "XSETBV 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，XSETBV 退出 {}，VMCALL {}，步进 {}，清理={}",
                    xsetbv.last_step, f, xsetbv.iterations, xsetbv.target_iterations,
                    xsetbv.xsetbv_exits, xsetbv.vmcall_exits, xsetbv.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": xsetbv.stage,
                "attempted": xsetbv.attempted != 0,
                "running": xsetbv.running != 0,
                "success": ok,
                "iterations": xsetbv.iterations,
                "target_iterations": xsetbv.target_iterations,
                "xsetbv_exits": xsetbv.xsetbv_exits,
                "vmcall_exits": xsetbv.vmcall_exits,
                "exit_count": xsetbv.exit_count,
                "exits_handled": xsetbv.exits_handled,
                "entries": xsetbv.entries,
                "step_in_round": xsetbv.step_in_round
            });
            out["launched"] = json!(xsetbv.launched);
            out["stop_requested"] = json!(xsetbv.stop_requested);
            out["stop_reason"] = json!(xsetbv.stop_reason);
            out["control_base"] = json!(xsetbv.control_base);
            out["control_xsetbv"] = json!(xsetbv.control_xsetbv);
            out["control_readback"] = json!(xsetbv.control_readback);
            out["post_exit_control"] = json!(xsetbv.post_exit_control);
            out["post_exit_readback"] = json!(xsetbv.post_exit_readback);
            out["last_exit_reason"] = json!(xsetbv.last_exit_reason);
            out["first_exit_reason"] = json!(xsetbv.first_exit_reason);
            out["reason_bitmap"] = json!(xsetbv.reason_bitmap);
            out["first_xsetbv_rip"] = json!(xsetbv.first_xsetbv_rip);
            out["last_xsetbv_rip"] = json!(xsetbv.last_xsetbv_rip);
            out["expected_xsetbv_rip"] = json!(xsetbv.expected_xsetbv_rip);
            out["xsetbv1_rip"] = json!(xsetbv.xsetbv1_rip);
            out["xsetbv2_rip"] = json!(xsetbv.xsetbv2_rip);
            out["vmcall_rip"] = json!(xsetbv.vmcall_rip);
            out["guest_rip_set"] = json!(xsetbv.guest_rip_set);
            out["guest_rsp_set"] = json!(xsetbv.guest_rsp_set);
            out["vmxon_rc"] = json!(xsetbv.vmxon_rc);
            out["vmclear_rc"] = json!(xsetbv.vmclear_rc);
            out["vmptrld_rc"] = json!(xsetbv.vmptrld_rc);
            out["vm_launch_rc"] = json!(xsetbv.vm_launch_rc);
            out["vm_resume_rc"] = json!(xsetbv.vm_resume_rc);
            out["vm_instruction_error"] = json!(xsetbv.vm_instruction_error);
            out["fields_written"] = json!(xsetbv.fields_written);
            out["fields_verified"] = json!(xsetbv.fields_verified);
            out["failed_field"] = json!(xsetbv.failed_field);
            out["cr4_before"] = json!(xsetbv.cr4_before);
            out["cr4_after"] = json!(xsetbv.cr4_after);
            out["start_tick"] = json!(xsetbv.start_tick);
            out["end_tick"] = json!(xsetbv.end_tick);
            out["last_step"] = json!(xsetbv.last_step);
            out["reserved0"] = json!(xsetbv.reserved0);
            out["reserved1"] = json!(xsetbv.reserved1);
            out["reserved2"] = json!(xsetbv.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_xsetbv"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["xsetbv_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["xsetbv1_rip_match"] = json!((f & (1 << 28)) != 0);
            out["xsetbv2_rip_match"] = json!((f & (1 << 29)) != 0);
            out["final_round_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "rdseed" || action == "rdseedloop" {
            crate::security::require_admin("运行 HVM RDSEED 退出拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_RDSEED_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_RDSEED,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 RDSEED 退出拦截自检失败：{e}"))?;
            let rdseed = read_rdseed_raw().unwrap_or_default();
            let f = rdseed.flags;
            let ok = rdseed.success != 0;
            let note = if ok {
                format!(
                    "RDSEED 退出拦截成功：{} 轮共 {} 次 RDSEED 退出（原因 61）与 {} 次 VMCALL（原因 18），二级控制 0x{:x} 回读 0x{:x}，RDSEED RIP 0x{:x}/0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    rdseed.iterations, rdseed.rdseed_exits, rdseed.vmcall_exits,
                    rdseed.control_rdseed, rdseed.control_readback, rdseed.rdseed1_rip, rdseed.rdseed2_rip
                )
            } else if (f & (1 << 4)) != 0 {
                "RDSEED 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "RDSEED 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "RDSEED 退出自检未执行：当前 CPU 二级控制不允许 RDSEED exiting（bit16）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    rdseed.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "RDSEED 二级控制位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    rdseed.control_base, rdseed.control_rdseed, rdseed.control_readback,
                    rdseed.post_exit_readback, rdseed.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "RDSEED 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    rdseed.last_rdseed_rip, rdseed.expected_rdseed_rip, rdseed.step_in_round, rdseed.vmcall_rip
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "RDSEED 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    rdseed.last_exit_reason, rdseed.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "RDSEED 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    rdseed.last_exit_reason, rdseed.reason_bitmap, rdseed.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "RDSEED 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    rdseed.vm_resume_rc, rdseed.vm_instruction_error, rdseed.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "RDSEED 退出自检等待超时：当前 {} 轮、RDSEED 退出 {} 次，清理={}",
                    rdseed.iterations, rdseed.rdseed_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "RDSEED 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，RDSEED 退出 {}，VMCALL {}，步进 {}，清理={}",
                    rdseed.last_step, f, rdseed.iterations, rdseed.target_iterations,
                    rdseed.rdseed_exits, rdseed.vmcall_exits, rdseed.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": rdseed.stage,
                "attempted": rdseed.attempted != 0,
                "running": rdseed.running != 0,
                "success": ok,
                "iterations": rdseed.iterations,
                "target_iterations": rdseed.target_iterations,
                "rdseed_exits": rdseed.rdseed_exits,
                "vmcall_exits": rdseed.vmcall_exits,
                "exit_count": rdseed.exit_count,
                "exits_handled": rdseed.exits_handled,
                "entries": rdseed.entries,
                "step_in_round": rdseed.step_in_round
            });
            out["launched"] = json!(rdseed.launched);
            out["stop_requested"] = json!(rdseed.stop_requested);
            out["stop_reason"] = json!(rdseed.stop_reason);
            out["control_base"] = json!(rdseed.control_base);
            out["control_rdseed"] = json!(rdseed.control_rdseed);
            out["control_readback"] = json!(rdseed.control_readback);
            out["post_exit_control"] = json!(rdseed.post_exit_control);
            out["post_exit_readback"] = json!(rdseed.post_exit_readback);
            out["last_exit_reason"] = json!(rdseed.last_exit_reason);
            out["first_exit_reason"] = json!(rdseed.first_exit_reason);
            out["reason_bitmap"] = json!(rdseed.reason_bitmap);
            out["first_rdseed_rip"] = json!(rdseed.first_rdseed_rip);
            out["last_rdseed_rip"] = json!(rdseed.last_rdseed_rip);
            out["expected_rdseed_rip"] = json!(rdseed.expected_rdseed_rip);
            out["rdseed1_rip"] = json!(rdseed.rdseed1_rip);
            out["rdseed2_rip"] = json!(rdseed.rdseed2_rip);
            out["vmcall_rip"] = json!(rdseed.vmcall_rip);
            out["guest_rip_set"] = json!(rdseed.guest_rip_set);
            out["guest_rsp_set"] = json!(rdseed.guest_rsp_set);
            out["vmxon_rc"] = json!(rdseed.vmxon_rc);
            out["vmclear_rc"] = json!(rdseed.vmclear_rc);
            out["vmptrld_rc"] = json!(rdseed.vmptrld_rc);
            out["vm_launch_rc"] = json!(rdseed.vm_launch_rc);
            out["vm_resume_rc"] = json!(rdseed.vm_resume_rc);
            out["vm_instruction_error"] = json!(rdseed.vm_instruction_error);
            out["fields_written"] = json!(rdseed.fields_written);
            out["fields_verified"] = json!(rdseed.fields_verified);
            out["failed_field"] = json!(rdseed.failed_field);
            out["cr4_before"] = json!(rdseed.cr4_before);
            out["cr4_after"] = json!(rdseed.cr4_after);
            out["start_tick"] = json!(rdseed.start_tick);
            out["end_tick"] = json!(rdseed.end_tick);
            out["last_step"] = json!(rdseed.last_step);
            out["reserved0"] = json!(rdseed.reserved0);
            out["reserved1"] = json!(rdseed.reserved1);
            out["reserved2"] = json!(rdseed.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_rdseed"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["rdseed_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["rdseed1_rip_match"] = json!((f & (1 << 28)) != 0);
            out["rdseed2_rip_match"] = json!((f & (1 << 29)) != 0);
            out["final_round_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "rdrand" || action == "rdrandloop" {
            crate::security::require_admin("运行 HVM RDRAND 退出拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_RDRAND_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_RDRAND,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 RDRAND 退出拦截自检失败：{e}"))?;
            let rdrand = read_rdrand_raw().unwrap_or_default();
            let f = rdrand.flags;
            let ok = rdrand.success != 0;
            let note = if ok {
                format!(
                    "RDRAND 退出拦截成功：{} 轮共 {} 次 RDRAND 退出（原因 57）与 {} 次 VMCALL（原因 18），二级控制 0x{:x} 回读 0x{:x}，RDRAND RIP 0x{:x}/0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    rdrand.iterations, rdrand.rdrand_exits, rdrand.vmcall_exits,
                    rdrand.control_rdrand, rdrand.control_readback, rdrand.rdrand1_rip, rdrand.rdrand2_rip
                )
            } else if (f & (1 << 4)) != 0 {
                "RDRAND 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "RDRAND 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "RDRAND 退出自检未执行：当前 CPU 二级控制不允许 RDRAND exiting（bit11）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    rdrand.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "RDRAND 二级控制位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    rdrand.control_base, rdrand.control_rdrand, rdrand.control_readback,
                    rdrand.post_exit_readback, rdrand.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "RDRAND 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    rdrand.last_rdrand_rip, rdrand.expected_rdrand_rip, rdrand.step_in_round, rdrand.vmcall_rip
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "RDRAND 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    rdrand.last_exit_reason, rdrand.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "RDRAND 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    rdrand.last_exit_reason, rdrand.reason_bitmap, rdrand.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "RDRAND 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    rdrand.vm_resume_rc, rdrand.vm_instruction_error, rdrand.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "RDRAND 退出自检等待超时：当前 {} 轮、RDRAND 退出 {} 次，清理={}",
                    rdrand.iterations, rdrand.rdrand_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "RDRAND 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，RDRAND 退出 {}，VMCALL {}，步进 {}，清理={}",
                    rdrand.last_step, f, rdrand.iterations, rdrand.target_iterations,
                    rdrand.rdrand_exits, rdrand.vmcall_exits, rdrand.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": rdrand.stage,
                "attempted": rdrand.attempted != 0,
                "running": rdrand.running != 0,
                "success": ok,
                "iterations": rdrand.iterations,
                "target_iterations": rdrand.target_iterations,
                "rdrand_exits": rdrand.rdrand_exits,
                "vmcall_exits": rdrand.vmcall_exits,
                "exit_count": rdrand.exit_count,
                "exits_handled": rdrand.exits_handled,
                "entries": rdrand.entries,
                "step_in_round": rdrand.step_in_round
            });
            out["launched"] = json!(rdrand.launched);
            out["stop_requested"] = json!(rdrand.stop_requested);
            out["stop_reason"] = json!(rdrand.stop_reason);
            out["control_base"] = json!(rdrand.control_base);
            out["control_rdrand"] = json!(rdrand.control_rdrand);
            out["control_readback"] = json!(rdrand.control_readback);
            out["post_exit_control"] = json!(rdrand.post_exit_control);
            out["post_exit_readback"] = json!(rdrand.post_exit_readback);
            out["last_exit_reason"] = json!(rdrand.last_exit_reason);
            out["first_exit_reason"] = json!(rdrand.first_exit_reason);
            out["reason_bitmap"] = json!(rdrand.reason_bitmap);
            out["first_rdrand_rip"] = json!(rdrand.first_rdrand_rip);
            out["last_rdrand_rip"] = json!(rdrand.last_rdrand_rip);
            out["expected_rdrand_rip"] = json!(rdrand.expected_rdrand_rip);
            out["rdrand1_rip"] = json!(rdrand.rdrand1_rip);
            out["rdrand2_rip"] = json!(rdrand.rdrand2_rip);
            out["vmcall_rip"] = json!(rdrand.vmcall_rip);
            out["guest_rip_set"] = json!(rdrand.guest_rip_set);
            out["guest_rsp_set"] = json!(rdrand.guest_rsp_set);
            out["vmxon_rc"] = json!(rdrand.vmxon_rc);
            out["vmclear_rc"] = json!(rdrand.vmclear_rc);
            out["vmptrld_rc"] = json!(rdrand.vmptrld_rc);
            out["vm_launch_rc"] = json!(rdrand.vm_launch_rc);
            out["vm_resume_rc"] = json!(rdrand.vm_resume_rc);
            out["vm_instruction_error"] = json!(rdrand.vm_instruction_error);
            out["fields_written"] = json!(rdrand.fields_written);
            out["fields_verified"] = json!(rdrand.fields_verified);
            out["failed_field"] = json!(rdrand.failed_field);
            out["cr4_before"] = json!(rdrand.cr4_before);
            out["cr4_after"] = json!(rdrand.cr4_after);
            out["start_tick"] = json!(rdrand.start_tick);
            out["end_tick"] = json!(rdrand.end_tick);
            out["last_step"] = json!(rdrand.last_step);
            out["reserved0"] = json!(rdrand.reserved0);
            out["reserved1"] = json!(rdrand.reserved1);
            out["reserved2"] = json!(rdrand.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_rdrand"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["rdrand_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["rdrand1_rip_match"] = json!((f & (1 << 28)) != 0);
            out["rdrand2_rip_match"] = json!((f & (1 << 29)) != 0);
            out["final_round_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "rdtscp" || action == "rdtscploop" {
            crate::security::require_admin("运行 HVM RDTSCP 退出拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_RDTSCP_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_RDTSCP,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 RDTSCP 退出拦截自检失败：{e}"))?;
            let rdtscp = read_rdtscp_raw().unwrap_or_default();
            let f = rdtscp.flags;
            let ok = rdtscp.success != 0;
            let note = if ok {
                format!(
                    "RDTSCP 退出拦截成功：{} 轮共 {} 次 RDTSCP 退出（原因 51）与 {} 次 VMCALL（原因 18），二级控制 0x{:x} 回读 0x{:x}，RDTSCP RIP 0x{:x}/0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    rdtscp.iterations, rdtscp.rdtscp_exits, rdtscp.vmcall_exits,
                    rdtscp.control_rdtscp, rdtscp.control_readback, rdtscp.rdtscp1_rip, rdtscp.rdtscp2_rip
                )
            } else if (f & (1 << 4)) != 0 {
                "RDTSCP 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "RDTSCP 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "RDTSCP 退出自检未执行：当前 CPU 二级控制不允许 RDTSCP exiting（bit3）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    rdtscp.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "RDTSCP 二级控制位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    rdtscp.control_base, rdtscp.control_rdtscp, rdtscp.control_readback,
                    rdtscp.post_exit_readback, rdtscp.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "RDTSCP 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    rdtscp.last_rdtscp_rip, rdtscp.expected_rdtscp_rip, rdtscp.step_in_round, rdtscp.vmcall_rip
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "RDTSCP 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    rdtscp.last_exit_reason, rdtscp.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "RDTSCP 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    rdtscp.last_exit_reason, rdtscp.reason_bitmap, rdtscp.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "RDTSCP 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    rdtscp.vm_resume_rc, rdtscp.vm_instruction_error, rdtscp.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "RDTSCP 退出自检等待超时：当前 {} 轮、RDTSCP 退出 {} 次，清理={}",
                    rdtscp.iterations, rdtscp.rdtscp_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "RDTSCP 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，RDTSCP 退出 {}，VMCALL {}，步进 {}，清理={}",
                    rdtscp.last_step, f, rdtscp.iterations, rdtscp.target_iterations,
                    rdtscp.rdtscp_exits, rdtscp.vmcall_exits, rdtscp.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": rdtscp.stage,
                "attempted": rdtscp.attempted != 0,
                "running": rdtscp.running != 0,
                "success": ok,
                "iterations": rdtscp.iterations,
                "target_iterations": rdtscp.target_iterations,
                "rdtscp_exits": rdtscp.rdtscp_exits,
                "vmcall_exits": rdtscp.vmcall_exits,
                "exit_count": rdtscp.exit_count,
                "exits_handled": rdtscp.exits_handled,
                "entries": rdtscp.entries,
                "step_in_round": rdtscp.step_in_round
            });
            out["launched"] = json!(rdtscp.launched);
            out["stop_requested"] = json!(rdtscp.stop_requested);
            out["stop_reason"] = json!(rdtscp.stop_reason);
            out["control_base"] = json!(rdtscp.control_base);
            out["control_rdtscp"] = json!(rdtscp.control_rdtscp);
            out["control_readback"] = json!(rdtscp.control_readback);
            out["post_exit_control"] = json!(rdtscp.post_exit_control);
            out["post_exit_readback"] = json!(rdtscp.post_exit_readback);
            out["last_exit_reason"] = json!(rdtscp.last_exit_reason);
            out["first_exit_reason"] = json!(rdtscp.first_exit_reason);
            out["reason_bitmap"] = json!(rdtscp.reason_bitmap);
            out["first_rdtscp_rip"] = json!(rdtscp.first_rdtscp_rip);
            out["last_rdtscp_rip"] = json!(rdtscp.last_rdtscp_rip);
            out["expected_rdtscp_rip"] = json!(rdtscp.expected_rdtscp_rip);
            out["rdtscp1_rip"] = json!(rdtscp.rdtscp1_rip);
            out["rdtscp2_rip"] = json!(rdtscp.rdtscp2_rip);
            out["vmcall_rip"] = json!(rdtscp.vmcall_rip);
            out["guest_rip_set"] = json!(rdtscp.guest_rip_set);
            out["guest_rsp_set"] = json!(rdtscp.guest_rsp_set);
            out["vmxon_rc"] = json!(rdtscp.vmxon_rc);
            out["vmclear_rc"] = json!(rdtscp.vmclear_rc);
            out["vmptrld_rc"] = json!(rdtscp.vmptrld_rc);
            out["vm_launch_rc"] = json!(rdtscp.vm_launch_rc);
            out["vm_resume_rc"] = json!(rdtscp.vm_resume_rc);
            out["vm_instruction_error"] = json!(rdtscp.vm_instruction_error);
            out["fields_written"] = json!(rdtscp.fields_written);
            out["fields_verified"] = json!(rdtscp.fields_verified);
            out["failed_field"] = json!(rdtscp.failed_field);
            out["cr4_before"] = json!(rdtscp.cr4_before);
            out["cr4_after"] = json!(rdtscp.cr4_after);
            out["start_tick"] = json!(rdtscp.start_tick);
            out["end_tick"] = json!(rdtscp.end_tick);
            out["last_step"] = json!(rdtscp.last_step);
            out["reserved0"] = json!(rdtscp.reserved0);
            out["reserved1"] = json!(rdtscp.reserved1);
            out["reserved2"] = json!(rdtscp.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_rdtscp"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["rdtscp_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["rdtscp1_rip_match"] = json!((f & (1 << 28)) != 0);
            out["rdtscp2_rip_match"] = json!((f & (1 << 29)) != 0);
            out["final_round_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "invpcid" || action == "invpcidloop" {
            crate::security::require_admin("运行 HVM INVPCID 退出拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_INVPCID_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_INVPCID,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 INVPCID 退出拦截自检失败：{e}"))?;
            let invpcid = read_invpcid_raw().unwrap_or_default();
            let f = invpcid.flags;
            let ok = invpcid.success != 0;
            let note = if ok {
                format!(
                    "INVPCID 退出拦截成功（客户机每轮先清零 EAX、RBX 指向 0x402000 描述符）：{} 轮共 {} 次 INVPCID 退出（原因 58）与 {} 次 VMCALL（原因 18），二级控制 0x{:x} 回读 0x{:x}，INVPCID RIP 0x{:x}/0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    invpcid.iterations, invpcid.invpcid_exits, invpcid.vmcall_exits,
                    invpcid.control_invpcid, invpcid.control_readback, invpcid.invpcid1_rip, invpcid.invpcid2_rip
                )
            } else if (f & (1 << 4)) != 0 {
                "INVPCID 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "INVPCID 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "INVPCID 退出自检未执行：当前 CPU 二级控制不允许 INVPCID exiting（bit3）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    invpcid.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "INVPCID 二级控制位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    invpcid.control_base, invpcid.control_invpcid, invpcid.control_readback,
                    invpcid.post_exit_readback, invpcid.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "INVPCID 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    invpcid.last_invpcid_rip, invpcid.expected_invpcid_rip, invpcid.step_in_round, invpcid.vmcall_rip
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "INVPCID 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    invpcid.last_exit_reason, invpcid.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "INVPCID 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    invpcid.last_exit_reason, invpcid.reason_bitmap, invpcid.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "INVPCID 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    invpcid.vm_resume_rc, invpcid.vm_instruction_error, invpcid.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "INVPCID 退出自检等待超时：当前 {} 轮、INVPCID 退出 {} 次，清理={}",
                    invpcid.iterations, invpcid.invpcid_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "INVPCID 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，INVPCID 退出 {}，VMCALL {}，步进 {}，清理={}",
                    invpcid.last_step, f, invpcid.iterations, invpcid.target_iterations,
                    invpcid.invpcid_exits, invpcid.vmcall_exits, invpcid.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": invpcid.stage,
                "attempted": invpcid.attempted != 0,
                "running": invpcid.running != 0,
                "success": ok,
                "iterations": invpcid.iterations,
                "target_iterations": invpcid.target_iterations,
                "invpcid_exits": invpcid.invpcid_exits,
                "vmcall_exits": invpcid.vmcall_exits,
                "exit_count": invpcid.exit_count,
                "exits_handled": invpcid.exits_handled,
                "entries": invpcid.entries,
                "step_in_round": invpcid.step_in_round
            });
            out["launched"] = json!(invpcid.launched);
            out["stop_requested"] = json!(invpcid.stop_requested);
            out["stop_reason"] = json!(invpcid.stop_reason);
            out["control_base"] = json!(invpcid.control_base);
            out["control_invpcid"] = json!(invpcid.control_invpcid);
            out["control_readback"] = json!(invpcid.control_readback);
            out["post_exit_control"] = json!(invpcid.post_exit_control);
            out["post_exit_readback"] = json!(invpcid.post_exit_readback);
            out["last_exit_reason"] = json!(invpcid.last_exit_reason);
            out["first_exit_reason"] = json!(invpcid.first_exit_reason);
            out["reason_bitmap"] = json!(invpcid.reason_bitmap);
            out["first_invpcid_rip"] = json!(invpcid.first_invpcid_rip);
            out["last_invpcid_rip"] = json!(invpcid.last_invpcid_rip);
            out["expected_invpcid_rip"] = json!(invpcid.expected_invpcid_rip);
            out["invpcid1_rip"] = json!(invpcid.invpcid1_rip);
            out["invpcid2_rip"] = json!(invpcid.invpcid2_rip);
            out["vmcall_rip"] = json!(invpcid.vmcall_rip);
            out["guest_rip_set"] = json!(invpcid.guest_rip_set);
            out["guest_rsp_set"] = json!(invpcid.guest_rsp_set);
            out["vmxon_rc"] = json!(invpcid.vmxon_rc);
            out["vmclear_rc"] = json!(invpcid.vmclear_rc);
            out["vmptrld_rc"] = json!(invpcid.vmptrld_rc);
            out["vm_launch_rc"] = json!(invpcid.vm_launch_rc);
            out["vm_resume_rc"] = json!(invpcid.vm_resume_rc);
            out["vm_instruction_error"] = json!(invpcid.vm_instruction_error);
            out["fields_written"] = json!(invpcid.fields_written);
            out["fields_verified"] = json!(invpcid.fields_verified);
            out["failed_field"] = json!(invpcid.failed_field);
            out["cr4_before"] = json!(invpcid.cr4_before);
            out["cr4_after"] = json!(invpcid.cr4_after);
            out["start_tick"] = json!(invpcid.start_tick);
            out["end_tick"] = json!(invpcid.end_tick);
            out["last_step"] = json!(invpcid.last_step);
            out["reserved0"] = json!(invpcid.reserved0);
            out["reserved1"] = json!(invpcid.reserved1);
            out["reserved2"] = json!(invpcid.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_invpcid"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["invpcid_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["invpcid1_rip_match"] = json!((f & (1 << 28)) != 0);
            out["invpcid2_rip_match"] = json!((f & (1 << 29)) != 0);
            out["final_round_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "sgdt" || action == "sgdtloop" {
            crate::security::require_admin("运行 HVM SGDT 退出拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_SGDT_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_SGDT,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 SGDT 退出拦截自检失败：{e}"))?;
            let sgdt = read_sgdt_raw().unwrap_or_default();
            let f = sgdt.flags;
            let ok = sgdt.success != 0;
            let note = if ok {
                format!(
                    "SGDT 退出拦截成功（客户机每轮先 mov eax,0x402000 再执行 SGDT/SGDT/VMCALL）：{} 轮共 {} 次 SGDT 退出（原因 46）与 {} 次 VMCALL（原因 18），二级控制 0x{:x} 回读 0x{:x}，SGDT RIP 0x{:x}/0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    sgdt.iterations, sgdt.sgdt_exits, sgdt.vmcall_exits,
                    sgdt.control_sgdt, sgdt.control_readback, sgdt.sgdt1_rip, sgdt.sgdt2_rip
                )
            } else if (f & (1 << 4)) != 0 {
                "SGDT 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "SGDT 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "SGDT 退出自检未执行：当前 CPU 二级控制不允许 SGDT 描述符表退出（二级控制 bit2）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    sgdt.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "SGDT 二级控制位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    sgdt.control_base, sgdt.control_sgdt, sgdt.control_readback,
                    sgdt.post_exit_readback, sgdt.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "SGDT 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    sgdt.last_sgdt_rip, sgdt.expected_sgdt_rip, sgdt.step_in_round, sgdt.vmcall_rip
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "SGDT 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    sgdt.last_exit_reason, sgdt.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "SGDT 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    sgdt.last_exit_reason, sgdt.reason_bitmap, sgdt.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "SGDT 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    sgdt.vm_resume_rc, sgdt.vm_instruction_error, sgdt.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "SGDT 退出自检等待超时：当前 {} 轮、SGDT 退出 {} 次，清理={}",
                    sgdt.iterations, sgdt.sgdt_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "SGDT 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，SGDT 退出 {}，VMCALL {}，步进 {}，清理={}",
                    sgdt.last_step, f, sgdt.iterations, sgdt.target_iterations,
                    sgdt.sgdt_exits, sgdt.vmcall_exits, sgdt.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": sgdt.stage,
                "attempted": sgdt.attempted != 0,
                "running": sgdt.running != 0,
                "success": ok,
                "iterations": sgdt.iterations,
                "target_iterations": sgdt.target_iterations,
                "sgdt_exits": sgdt.sgdt_exits,
                "vmcall_exits": sgdt.vmcall_exits,
                "exit_count": sgdt.exit_count,
                "exits_handled": sgdt.exits_handled,
                "entries": sgdt.entries,
                "step_in_round": sgdt.step_in_round
            });
            out["launched"] = json!(sgdt.launched);
            out["stop_requested"] = json!(sgdt.stop_requested);
            out["stop_reason"] = json!(sgdt.stop_reason);
            out["control_base"] = json!(sgdt.control_base);
            out["control_sgdt"] = json!(sgdt.control_sgdt);
            out["control_readback"] = json!(sgdt.control_readback);
            out["post_exit_control"] = json!(sgdt.post_exit_control);
            out["post_exit_readback"] = json!(sgdt.post_exit_readback);
            out["last_exit_reason"] = json!(sgdt.last_exit_reason);
            out["first_exit_reason"] = json!(sgdt.first_exit_reason);
            out["reason_bitmap"] = json!(sgdt.reason_bitmap);
            out["first_sgdt_rip"] = json!(sgdt.first_sgdt_rip);
            out["last_sgdt_rip"] = json!(sgdt.last_sgdt_rip);
            out["expected_sgdt_rip"] = json!(sgdt.expected_sgdt_rip);
            out["sgdt1_rip"] = json!(sgdt.sgdt1_rip);
            out["sgdt2_rip"] = json!(sgdt.sgdt2_rip);
            out["vmcall_rip"] = json!(sgdt.vmcall_rip);
            out["guest_rip_set"] = json!(sgdt.guest_rip_set);
            out["guest_rsp_set"] = json!(sgdt.guest_rsp_set);
            out["vmxon_rc"] = json!(sgdt.vmxon_rc);
            out["vmclear_rc"] = json!(sgdt.vmclear_rc);
            out["vmptrld_rc"] = json!(sgdt.vmptrld_rc);
            out["vm_launch_rc"] = json!(sgdt.vm_launch_rc);
            out["vm_resume_rc"] = json!(sgdt.vm_resume_rc);
            out["vm_instruction_error"] = json!(sgdt.vm_instruction_error);
            out["fields_written"] = json!(sgdt.fields_written);
            out["fields_verified"] = json!(sgdt.fields_verified);
            out["failed_field"] = json!(sgdt.failed_field);
            out["cr4_before"] = json!(sgdt.cr4_before);
            out["cr4_after"] = json!(sgdt.cr4_after);
            out["start_tick"] = json!(sgdt.start_tick);
            out["end_tick"] = json!(sgdt.end_tick);
            out["last_step"] = json!(sgdt.last_step);
            out["reserved0"] = json!(sgdt.reserved0);
            out["reserved1"] = json!(sgdt.reserved1);
            out["reserved2"] = json!(sgdt.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_sgdt"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["sgdt_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["sgdt1_rip_match"] = json!((f & (1 << 28)) != 0);
            out["sgdt2_rip_match"] = json!((f & (1 << 29)) != 0);
            out["final_round_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "rdpmc" || action == "rdpmcloop" {
            crate::security::require_admin("运行 HVM RDPMC 退出拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_RDPMC_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_RDPMC,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 RDPMC 退出拦截自检失败：{e}"))?;
            let rdpmc = read_rdpmc_raw().unwrap_or_default();
            let f = rdpmc.flags;
            let ok = rdpmc.success != 0;
            let note = if ok {
                format!(
                    "RDPMC 退出拦截成功：{} 轮共 {} 次 RDPMC 退出（原因 15）与 {} 次 VMCALL（原因 18），主控 0x{:x} 回读 0x{:x}，RDPMC RIP 0x{:x}/0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    rdpmc.iterations, rdpmc.rdpmc_exits, rdpmc.vmcall_exits,
                    rdpmc.control_rdpmc, rdpmc.control_readback, rdpmc.rdpmc1_rip, rdpmc.rdpmc2_rip
                )
            } else if (f & (1 << 4)) != 0 {
                "RDPMC 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "RDPMC 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "RDPMC 退出自检未执行：当前 CPU 主控不允许 RDPMC exiting（bit3）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    rdpmc.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "RDPMC 主控位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    rdpmc.control_base, rdpmc.control_rdpmc, rdpmc.control_readback,
                    rdpmc.post_exit_readback, rdpmc.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "RDPMC 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    rdpmc.last_rdpmc_rip, rdpmc.expected_rdpmc_rip, rdpmc.step_in_round, rdpmc.vmcall_rip
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "RDPMC 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    rdpmc.last_exit_reason, rdpmc.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "RDPMC 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    rdpmc.last_exit_reason, rdpmc.reason_bitmap, rdpmc.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "RDPMC 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    rdpmc.vm_resume_rc, rdpmc.vm_instruction_error, rdpmc.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "RDPMC 退出自检等待超时：当前 {} 轮、RDPMC 退出 {} 次，清理={}",
                    rdpmc.iterations, rdpmc.rdpmc_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "RDPMC 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，RDPMC 退出 {}，VMCALL {}，步进 {}，清理={}",
                    rdpmc.last_step, f, rdpmc.iterations, rdpmc.target_iterations,
                    rdpmc.rdpmc_exits, rdpmc.vmcall_exits, rdpmc.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": rdpmc.stage,
                "attempted": rdpmc.attempted != 0,
                "running": rdpmc.running != 0,
                "success": ok,
                "iterations": rdpmc.iterations,
                "target_iterations": rdpmc.target_iterations,
                "rdpmc_exits": rdpmc.rdpmc_exits,
                "vmcall_exits": rdpmc.vmcall_exits,
                "exit_count": rdpmc.exit_count,
                "exits_handled": rdpmc.exits_handled,
                "entries": rdpmc.entries,
                "step_in_round": rdpmc.step_in_round
            });
            out["launched"] = json!(rdpmc.launched);
            out["stop_requested"] = json!(rdpmc.stop_requested);
            out["stop_reason"] = json!(rdpmc.stop_reason);
            out["control_base"] = json!(rdpmc.control_base);
            out["control_rdpmc"] = json!(rdpmc.control_rdpmc);
            out["control_readback"] = json!(rdpmc.control_readback);
            out["post_exit_control"] = json!(rdpmc.post_exit_control);
            out["post_exit_readback"] = json!(rdpmc.post_exit_readback);
            out["last_exit_reason"] = json!(rdpmc.last_exit_reason);
            out["first_exit_reason"] = json!(rdpmc.first_exit_reason);
            out["reason_bitmap"] = json!(rdpmc.reason_bitmap);
            out["first_rdpmc_rip"] = json!(rdpmc.first_rdpmc_rip);
            out["last_rdpmc_rip"] = json!(rdpmc.last_rdpmc_rip);
            out["expected_rdpmc_rip"] = json!(rdpmc.expected_rdpmc_rip);
            out["rdpmc1_rip"] = json!(rdpmc.rdpmc1_rip);
            out["rdpmc2_rip"] = json!(rdpmc.rdpmc2_rip);
            out["vmcall_rip"] = json!(rdpmc.vmcall_rip);
            out["guest_rip_set"] = json!(rdpmc.guest_rip_set);
            out["guest_rsp_set"] = json!(rdpmc.guest_rsp_set);
            out["vmxon_rc"] = json!(rdpmc.vmxon_rc);
            out["vmclear_rc"] = json!(rdpmc.vmclear_rc);
            out["vmptrld_rc"] = json!(rdpmc.vmptrld_rc);
            out["vm_launch_rc"] = json!(rdpmc.vm_launch_rc);
            out["vm_resume_rc"] = json!(rdpmc.vm_resume_rc);
            out["vm_instruction_error"] = json!(rdpmc.vm_instruction_error);
            out["fields_written"] = json!(rdpmc.fields_written);
            out["fields_verified"] = json!(rdpmc.fields_verified);
            out["failed_field"] = json!(rdpmc.failed_field);
            out["cr4_before"] = json!(rdpmc.cr4_before);
            out["cr4_after"] = json!(rdpmc.cr4_after);
            out["start_tick"] = json!(rdpmc.start_tick);
            out["end_tick"] = json!(rdpmc.end_tick);
            out["last_step"] = json!(rdpmc.last_step);
            out["reserved0"] = json!(rdpmc.reserved0);
            out["reserved1"] = json!(rdpmc.reserved1);
            out["reserved2"] = json!(rdpmc.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_rdpmc"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["rdpmc_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["rdpmc1_rip_match"] = json!((f & (1 << 28)) != 0);
            out["rdpmc2_rip_match"] = json!((f & (1 << 29)) != 0);
            out["final_round_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "monitor" || action == "monitorloop" {
            crate::security::require_admin("运行 HVM MONITOR 退出拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_MONITOR_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_MONITOR,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 MONITOR 退出拦截自检失败：{e}"))?;
            let monitor = read_monitor_raw().unwrap_or_default();
            let f = monitor.flags;
            let ok = monitor.success != 0;
            let note = if ok {
                format!(
                    "MONITOR 退出拦截成功：{} 轮共 {} 次 MONITOR 退出（原因 39）与 {} 次 VMCALL（原因 18），主控 0x{:x} 回读 0x{:x}，MONITOR RIP 0x{:x}/0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    monitor.iterations, monitor.monitor_exits, monitor.vmcall_exits,
                    monitor.control_monitor, monitor.control_readback, monitor.monitor1_rip, monitor.monitor2_rip
                )
            } else if (f & (1 << 4)) != 0 {
                "MONITOR 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "MONITOR 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "MONITOR 退出自检未执行：当前 CPU 主控不允许 MONITOR exiting（bit29）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    monitor.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "MONITOR 主控位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    monitor.control_base, monitor.control_monitor, monitor.control_readback,
                    monitor.post_exit_readback, monitor.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "MONITOR 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    monitor.last_monitor_rip, monitor.expected_monitor_rip, monitor.step_in_round, monitor.vmcall_rip
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "MONITOR 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    monitor.last_exit_reason, monitor.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "MONITOR 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    monitor.last_exit_reason, monitor.reason_bitmap, monitor.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "MONITOR 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    monitor.vm_resume_rc, monitor.vm_instruction_error, monitor.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "MONITOR 退出自检等待超时：当前 {} 轮、MONITOR 退出 {} 次，清理={}",
                    monitor.iterations, monitor.monitor_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "MONITOR 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，MONITOR 退出 {}，VMCALL {}，步进 {}，清理={}",
                    monitor.last_step, f, monitor.iterations, monitor.target_iterations,
                    monitor.monitor_exits, monitor.vmcall_exits, monitor.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": monitor.stage,
                "attempted": monitor.attempted != 0,
                "running": monitor.running != 0,
                "success": ok,
                "iterations": monitor.iterations,
                "target_iterations": monitor.target_iterations,
                "monitor_exits": monitor.monitor_exits,
                "vmcall_exits": monitor.vmcall_exits,
                "exit_count": monitor.exit_count,
                "exits_handled": monitor.exits_handled,
                "entries": monitor.entries,
                "step_in_round": monitor.step_in_round
            });
            out["launched"] = json!(monitor.launched);
            out["stop_requested"] = json!(monitor.stop_requested);
            out["stop_reason"] = json!(monitor.stop_reason);
            out["control_base"] = json!(monitor.control_base);
            out["control_monitor"] = json!(monitor.control_monitor);
            out["control_readback"] = json!(monitor.control_readback);
            out["post_exit_control"] = json!(monitor.post_exit_control);
            out["post_exit_readback"] = json!(monitor.post_exit_readback);
            out["last_exit_reason"] = json!(monitor.last_exit_reason);
            out["first_exit_reason"] = json!(monitor.first_exit_reason);
            out["reason_bitmap"] = json!(monitor.reason_bitmap);
            out["first_monitor_rip"] = json!(monitor.first_monitor_rip);
            out["last_monitor_rip"] = json!(monitor.last_monitor_rip);
            out["expected_monitor_rip"] = json!(monitor.expected_monitor_rip);
            out["monitor1_rip"] = json!(monitor.monitor1_rip);
            out["monitor2_rip"] = json!(monitor.monitor2_rip);
            out["vmcall_rip"] = json!(monitor.vmcall_rip);
            out["guest_rip_set"] = json!(monitor.guest_rip_set);
            out["guest_rsp_set"] = json!(monitor.guest_rsp_set);
            out["vmxon_rc"] = json!(monitor.vmxon_rc);
            out["vmclear_rc"] = json!(monitor.vmclear_rc);
            out["vmptrld_rc"] = json!(monitor.vmptrld_rc);
            out["vm_launch_rc"] = json!(monitor.vm_launch_rc);
            out["vm_resume_rc"] = json!(monitor.vm_resume_rc);
            out["vm_instruction_error"] = json!(monitor.vm_instruction_error);
            out["fields_written"] = json!(monitor.fields_written);
            out["fields_verified"] = json!(monitor.fields_verified);
            out["failed_field"] = json!(monitor.failed_field);
            out["cr4_before"] = json!(monitor.cr4_before);
            out["cr4_after"] = json!(monitor.cr4_after);
            out["start_tick"] = json!(monitor.start_tick);
            out["end_tick"] = json!(monitor.end_tick);
            out["last_step"] = json!(monitor.last_step);
            out["reserved0"] = json!(monitor.reserved0);
            out["reserved1"] = json!(monitor.reserved1);
            out["reserved2"] = json!(monitor.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_monitor"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["monitor_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["monitor1_rip_match"] = json!((f & (1 << 28)) != 0);
            out["monitor2_rip_match"] = json!((f & (1 << 29)) != 0);
            out["final_round_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "invlpg" || action == "invlpgloop" {
            crate::security::require_admin("运行 HVM INVLPG 退出拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_INVLPG_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_INVLPG,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 INVLPG 退出拦截自检失败：{e}"))?;
            let invlpg = read_invlpg_raw().unwrap_or_default();
            let f = invlpg.flags;
            let ok = invlpg.success != 0;
            let note = if ok {
                format!(
                    "INVLPG 退出拦截成功：{} 轮共 {} 次 INVLPG 退出（原因 14）与 {} 次 VMCALL（原因 18），主控 0x{:x} 回读 0x{:x}，INVLPG RIP 0x{:x}/0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    invlpg.iterations, invlpg.invlpg_exits, invlpg.vmcall_exits,
                    invlpg.control_invlpg, invlpg.control_readback, invlpg.invlpg1_rip, invlpg.invlpg2_rip
                )
            } else if (f & (1 << 4)) != 0 {
                "INVLPG 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "INVLPG 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "INVLPG 退出自检未执行：当前 CPU 主控不允许 INVLPG exiting（bit9）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    invlpg.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "INVLPG 主控位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    invlpg.control_base, invlpg.control_invlpg, invlpg.control_readback,
                    invlpg.post_exit_readback, invlpg.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "INVLPG 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    invlpg.last_invlpg_rip, invlpg.expected_invlpg_rip, invlpg.step_in_round, invlpg.vmcall_rip
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "INVLPG 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    invlpg.last_exit_reason, invlpg.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "INVLPG 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    invlpg.last_exit_reason, invlpg.reason_bitmap, invlpg.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "INVLPG 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    invlpg.vm_resume_rc, invlpg.vm_instruction_error, invlpg.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "INVLPG 退出自检等待超时：当前 {} 轮、INVLPG 退出 {} 次，清理={}",
                    invlpg.iterations, invlpg.invlpg_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "INVLPG 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，INVLPG 退出 {}，VMCALL {}，步进 {}，清理={}",
                    invlpg.last_step, f, invlpg.iterations, invlpg.target_iterations,
                    invlpg.invlpg_exits, invlpg.vmcall_exits, invlpg.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": invlpg.stage,
                "attempted": invlpg.attempted != 0,
                "running": invlpg.running != 0,
                "success": ok,
                "iterations": invlpg.iterations,
                "target_iterations": invlpg.target_iterations,
                "invlpg_exits": invlpg.invlpg_exits,
                "vmcall_exits": invlpg.vmcall_exits,
                "exit_count": invlpg.exit_count,
                "exits_handled": invlpg.exits_handled,
                "entries": invlpg.entries,
                "step_in_round": invlpg.step_in_round
            });
            out["launched"] = json!(invlpg.launched);
            out["stop_requested"] = json!(invlpg.stop_requested);
            out["stop_reason"] = json!(invlpg.stop_reason);
            out["control_base"] = json!(invlpg.control_base);
            out["control_invlpg"] = json!(invlpg.control_invlpg);
            out["control_readback"] = json!(invlpg.control_readback);
            out["post_exit_control"] = json!(invlpg.post_exit_control);
            out["post_exit_readback"] = json!(invlpg.post_exit_readback);
            out["last_exit_reason"] = json!(invlpg.last_exit_reason);
            out["first_exit_reason"] = json!(invlpg.first_exit_reason);
            out["reason_bitmap"] = json!(invlpg.reason_bitmap);
            out["first_invlpg_rip"] = json!(invlpg.first_invlpg_rip);
            out["last_invlpg_rip"] = json!(invlpg.last_invlpg_rip);
            out["expected_invlpg_rip"] = json!(invlpg.expected_invlpg_rip);
            out["invlpg1_rip"] = json!(invlpg.invlpg1_rip);
            out["invlpg2_rip"] = json!(invlpg.invlpg2_rip);
            out["vmcall_rip"] = json!(invlpg.vmcall_rip);
            out["guest_rip_set"] = json!(invlpg.guest_rip_set);
            out["guest_rsp_set"] = json!(invlpg.guest_rsp_set);
            out["vmxon_rc"] = json!(invlpg.vmxon_rc);
            out["vmclear_rc"] = json!(invlpg.vmclear_rc);
            out["vmptrld_rc"] = json!(invlpg.vmptrld_rc);
            out["vm_launch_rc"] = json!(invlpg.vm_launch_rc);
            out["vm_resume_rc"] = json!(invlpg.vm_resume_rc);
            out["vm_instruction_error"] = json!(invlpg.vm_instruction_error);
            out["fields_written"] = json!(invlpg.fields_written);
            out["fields_verified"] = json!(invlpg.fields_verified);
            out["failed_field"] = json!(invlpg.failed_field);
            out["cr4_before"] = json!(invlpg.cr4_before);
            out["cr4_after"] = json!(invlpg.cr4_after);
            out["start_tick"] = json!(invlpg.start_tick);
            out["end_tick"] = json!(invlpg.end_tick);
            out["last_step"] = json!(invlpg.last_step);
            out["reserved0"] = json!(invlpg.reserved0);
            out["reserved1"] = json!(invlpg.reserved1);
            out["reserved2"] = json!(invlpg.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_invlpg"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["invlpg_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["invlpg1_rip_match"] = json!((f & (1 << 28)) != 0);
            out["invlpg2_rip_match"] = json!((f & (1 << 29)) != 0);
            out["final_round_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "mwait" || action == "mwaitloop" {
            crate::security::require_admin("运行 HVM MWAIT 退出拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_MWAIT_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_MWAIT,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 MWAIT 退出拦截自检失败：{e}"))?;
            let mwait = read_mwait_raw().unwrap_or_default();
            let f = mwait.flags;
            let ok = mwait.success != 0;
            let note = if ok {
                format!(
                    "MWAIT 退出拦截成功：{} 轮共 {} 次 MWAIT 退出（原因 36）与 {} 次 VMCALL（原因 18），主控 0x{:x} 回读 0x{:x}，MWAIT RIP 0x{:x}/0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    mwait.iterations, mwait.mwait_exits, mwait.vmcall_exits,
                    mwait.control_mwait, mwait.control_readback, mwait.mwait1_rip, mwait.mwait2_rip
                )
            } else if (f & (1 << 4)) != 0 {
                "MWAIT 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "MWAIT 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "MWAIT 退出自检未执行：当前 CPU 主控不允许 MWAIT exiting（bit10）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    mwait.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "MWAIT 主控位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    mwait.control_base, mwait.control_mwait, mwait.control_readback,
                    mwait.post_exit_readback, mwait.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "MWAIT 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    mwait.last_mwait_rip, mwait.expected_mwait_rip, mwait.step_in_round, mwait.vmcall_rip
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "MWAIT 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    mwait.last_exit_reason, mwait.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "MWAIT 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    mwait.last_exit_reason, mwait.reason_bitmap, mwait.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "MWAIT 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    mwait.vm_resume_rc, mwait.vm_instruction_error, mwait.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "MWAIT 退出自检等待超时：当前 {} 轮、MWAIT 退出 {} 次，清理={}",
                    mwait.iterations, mwait.mwait_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "MWAIT 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，MWAIT 退出 {}，VMCALL {}，步进 {}，清理={}",
                    mwait.last_step, f, mwait.iterations, mwait.target_iterations,
                    mwait.mwait_exits, mwait.vmcall_exits, mwait.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": mwait.stage,
                "attempted": mwait.attempted != 0,
                "running": mwait.running != 0,
                "success": ok,
                "iterations": mwait.iterations,
                "target_iterations": mwait.target_iterations,
                "mwait_exits": mwait.mwait_exits,
                "vmcall_exits": mwait.vmcall_exits,
                "exit_count": mwait.exit_count,
                "exits_handled": mwait.exits_handled,
                "entries": mwait.entries,
                "step_in_round": mwait.step_in_round
            });
            out["launched"] = json!(mwait.launched);
            out["stop_requested"] = json!(mwait.stop_requested);
            out["stop_reason"] = json!(mwait.stop_reason);
            out["control_base"] = json!(mwait.control_base);
            out["control_mwait"] = json!(mwait.control_mwait);
            out["control_readback"] = json!(mwait.control_readback);
            out["post_exit_control"] = json!(mwait.post_exit_control);
            out["post_exit_readback"] = json!(mwait.post_exit_readback);
            out["last_exit_reason"] = json!(mwait.last_exit_reason);
            out["first_exit_reason"] = json!(mwait.first_exit_reason);
            out["reason_bitmap"] = json!(mwait.reason_bitmap);
            out["first_mwait_rip"] = json!(mwait.first_mwait_rip);
            out["last_mwait_rip"] = json!(mwait.last_mwait_rip);
            out["expected_mwait_rip"] = json!(mwait.expected_mwait_rip);
            out["mwait1_rip"] = json!(mwait.mwait1_rip);
            out["mwait2_rip"] = json!(mwait.mwait2_rip);
            out["vmcall_rip"] = json!(mwait.vmcall_rip);
            out["guest_rip_set"] = json!(mwait.guest_rip_set);
            out["guest_rsp_set"] = json!(mwait.guest_rsp_set);
            out["vmxon_rc"] = json!(mwait.vmxon_rc);
            out["vmclear_rc"] = json!(mwait.vmclear_rc);
            out["vmptrld_rc"] = json!(mwait.vmptrld_rc);
            out["vm_launch_rc"] = json!(mwait.vm_launch_rc);
            out["vm_resume_rc"] = json!(mwait.vm_resume_rc);
            out["vm_instruction_error"] = json!(mwait.vm_instruction_error);
            out["fields_written"] = json!(mwait.fields_written);
            out["fields_verified"] = json!(mwait.fields_verified);
            out["failed_field"] = json!(mwait.failed_field);
            out["cr4_before"] = json!(mwait.cr4_before);
            out["cr4_after"] = json!(mwait.cr4_after);
            out["start_tick"] = json!(mwait.start_tick);
            out["end_tick"] = json!(mwait.end_tick);
            out["last_step"] = json!(mwait.last_step);
            out["reserved0"] = json!(mwait.reserved0);
            out["reserved1"] = json!(mwait.reserved1);
            out["reserved2"] = json!(mwait.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_mwait"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["mwait_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["mwait1_rip_match"] = json!((f & (1 << 28)) != 0);
            out["mwait2_rip_match"] = json!((f & (1 << 29)) != 0);
            out["final_round_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "hlt" || action == "hltloop" {
            crate::security::require_admin("运行 HVM HLT 退出拦截自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_HLT_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_HLT,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 HLT 退出拦截自检失败：{e}"))?;
            let hlt = read_hlt_raw().unwrap_or_default();
            let f = hlt.flags;
            let ok = hlt.success != 0;
            let note = if ok {
                format!(
                    "HLT 退出拦截成功：{} 轮共 {} 次 HLT 退出（原因 12）与 {} 次 VMCALL（原因 18），主控 0x{:x} 回读 0x{:x}，HLT RIP 0x{:x}/0x{:x} 匹配，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    hlt.iterations, hlt.hlt_exits, hlt.vmcall_exits,
                    hlt.control_hlt, hlt.control_readback, hlt.hlt1_rip, hlt.hlt2_rip
                )
            } else if (f & (1 << 4)) != 0 {
                "HLT 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "HLT 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "HLT 退出自检未执行：当前 CPU 主控不允许 HLT exiting（bit7）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    hlt.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "HLT 主控位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    hlt.control_base, hlt.control_hlt, hlt.control_readback,
                    hlt.post_exit_readback, hlt.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "HLT 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    hlt.last_hlt_rip, hlt.expected_hlt_rip, hlt.step_in_round, hlt.vmcall_rip
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "HLT 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    hlt.last_exit_reason, hlt.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "HLT 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    hlt.last_exit_reason, hlt.reason_bitmap, hlt.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "HLT 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    hlt.vm_resume_rc, hlt.vm_instruction_error, hlt.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "HLT 退出自检等待超时：当前 {} 轮、HLT 退出 {} 次，清理={}",
                    hlt.iterations, hlt.hlt_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "HLT 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，HLT 退出 {}，VMCALL {}，步进 {}，清理={}",
                    hlt.last_step, f, hlt.iterations, hlt.target_iterations,
                    hlt.hlt_exits, hlt.vmcall_exits, hlt.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": hlt.stage,
                "attempted": hlt.attempted != 0,
                "running": hlt.running != 0,
                "success": ok,
                "iterations": hlt.iterations,
                "target_iterations": hlt.target_iterations,
                "hlt_exits": hlt.hlt_exits,
                "vmcall_exits": hlt.vmcall_exits,
                "exit_count": hlt.exit_count,
                "exits_handled": hlt.exits_handled,
                "entries": hlt.entries,
                "step_in_round": hlt.step_in_round
            });
            out["launched"] = json!(hlt.launched);
            out["stop_requested"] = json!(hlt.stop_requested);
            out["stop_reason"] = json!(hlt.stop_reason);
            out["control_base"] = json!(hlt.control_base);
            out["control_hlt"] = json!(hlt.control_hlt);
            out["control_readback"] = json!(hlt.control_readback);
            out["post_exit_control"] = json!(hlt.post_exit_control);
            out["post_exit_readback"] = json!(hlt.post_exit_readback);
            out["last_exit_reason"] = json!(hlt.last_exit_reason);
            out["first_exit_reason"] = json!(hlt.first_exit_reason);
            out["reason_bitmap"] = json!(hlt.reason_bitmap);
            out["first_hlt_rip"] = json!(hlt.first_hlt_rip);
            out["last_hlt_rip"] = json!(hlt.last_hlt_rip);
            out["expected_hlt_rip"] = json!(hlt.expected_hlt_rip);
            out["hlt1_rip"] = json!(hlt.hlt1_rip);
            out["hlt2_rip"] = json!(hlt.hlt2_rip);
            out["vmcall_rip"] = json!(hlt.vmcall_rip);
            out["guest_rip_set"] = json!(hlt.guest_rip_set);
            out["guest_rsp_set"] = json!(hlt.guest_rsp_set);
            out["vmxon_rc"] = json!(hlt.vmxon_rc);
            out["vmclear_rc"] = json!(hlt.vmclear_rc);
            out["vmptrld_rc"] = json!(hlt.vmptrld_rc);
            out["vm_launch_rc"] = json!(hlt.vm_launch_rc);
            out["vm_resume_rc"] = json!(hlt.vm_resume_rc);
            out["vm_instruction_error"] = json!(hlt.vm_instruction_error);
            out["fields_written"] = json!(hlt.fields_written);
            out["fields_verified"] = json!(hlt.fields_verified);
            out["failed_field"] = json!(hlt.failed_field);
            out["cr4_before"] = json!(hlt.cr4_before);
            out["cr4_after"] = json!(hlt.cr4_after);
            out["start_tick"] = json!(hlt.start_tick);
            out["end_tick"] = json!(hlt.end_tick);
            out["last_step"] = json!(hlt.last_step);
            out["reserved0"] = json!(hlt.reserved0);
            out["reserved1"] = json!(hlt.reserved1);
            out["reserved2"] = json!(hlt.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_hlt"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["hlt_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["hlt1_rip_match"] = json!((f & (1 << 28)) != 0);
            out["hlt2_rip_match"] = json!((f & (1 << 29)) != 0);
            out["final_round_match"] = json!((f & (1 << 30)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "rdtsc" || action == "rdtscloop" {
            crate::security::require_admin("运行 HVM RDTSC 退出拦截与仿真自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_RDTSC_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_RDTSC,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 RDTSC 退出拦截与仿真自检失败：{e}"))?;
            let rdtsc = read_rdtsc_raw().unwrap_or_default();
            let f = rdtsc.flags;
            let ok = rdtsc.success != 0;
            let note = if ok {
                format!(
                    "RDTSC 退出拦截与仿真成功：{} 轮共 {} 次 RDTSC 退出（原因 16）与 {} 次 VMCALL（原因 18），主控 0x{:x} 回读 0x{:x}，仿真 RAX=0x{:x} RDX=0x{:x}，GPR 校验 {} 次，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    rdtsc.iterations, rdtsc.rdtsc_exits, rdtsc.vmcall_exits,
                    rdtsc.control_rdtsc, rdtsc.control_readback,
                    rdtsc.emulated_rax, rdtsc.emulated_rdx, rdtsc.gpr_checks
                )
            } else if (f & (1 << 4)) != 0 {
                "RDTSC 退出自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "RDTSC 退出自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 10)) != 0 {
                "RDTSC 退出自检未执行：当前 CPU 主控不允许 RDTSC exiting（bit12）".to_string()
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    rdtsc.vm_instruction_error,
                    if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "RDTSC 主控位回读不一致：原始 0x{:x}、启用目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，字段 0x{:x}",
                    rdtsc.control_base, rdtsc.control_rdtsc, rdtsc.control_readback,
                    rdtsc.post_exit_readback, rdtsc.failed_field
                )
            } else if (f & (1 << 18)) != 0 {
                format!(
                    "RDTSC 退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，本轮步进 {}，VMCALL 0x{:x}",
                    rdtsc.rdtsc_rip, rdtsc.expected_rdtsc_rip, rdtsc.step_in_round, rdtsc.vmcall_rip
                )
            } else if (f & (1 << 32)) != 0 {
                format!(
                    "RDTSC 仿真或 GPR 校验不符：仿真 RAX=0x{:x}/RDX=0x{:x}，观测 RAX=0x{:x}/RDX=0x{:x}，错配 {} 次",
                    rdtsc.emulated_rax, rdtsc.emulated_rdx, rdtsc.observed_rax, rdtsc.observed_rdx,
                    rdtsc.gpr_mismatches
                )
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "RDTSC 入口失败：首退出原因原始值 0x{:x}，步骤 {}",
                    rdtsc.last_exit_reason, rdtsc.last_step
                )
            } else if (f & (1 << 15)) != 0 {
                format!(
                    "RDTSC 循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    rdtsc.last_exit_reason, rdtsc.reason_bitmap, rdtsc.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "RDTSC 循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    rdtsc.vm_resume_rc, rdtsc.vm_instruction_error, rdtsc.iterations
                )
            } else if (f & (1 << 13)) != 0 {
                format!(
                    "RDTSC 退出自检等待超时：当前 {} 轮、RDTSC 退出 {} 次，清理={}",
                    rdtsc.iterations, rdtsc.rdtsc_exits,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "RDTSC 退出自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，RDTSC 退出 {}，VMCALL {}，步进 {}，清理={}",
                    rdtsc.last_step, f, rdtsc.iterations, rdtsc.target_iterations,
                    rdtsc.rdtsc_exits, rdtsc.vmcall_exits, rdtsc.step_in_round,
                    if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({
                "stage": rdtsc.stage,
                "attempted": rdtsc.attempted != 0,
                "running": rdtsc.running != 0,
                "success": ok,
                "iterations": rdtsc.iterations,
                "target_iterations": rdtsc.target_iterations,
                "rdtsc_exits": rdtsc.rdtsc_exits,
                "vmcall_exits": rdtsc.vmcall_exits,
                "exit_count": rdtsc.exit_count,
                "exits_handled": rdtsc.exits_handled,
                "entries": rdtsc.entries,
                "step_in_round": rdtsc.step_in_round
            });
            out["stop_requested"] = json!(rdtsc.stop_requested);
            out["stop_reason"] = json!(rdtsc.stop_reason);
            out["control_base"] = json!(rdtsc.control_base);
            out["control_rdtsc"] = json!(rdtsc.control_rdtsc);
            out["control_readback"] = json!(rdtsc.control_readback);
            out["post_exit_control"] = json!(rdtsc.post_exit_control);
            out["post_exit_readback"] = json!(rdtsc.post_exit_readback);
            out["last_exit_reason"] = json!(rdtsc.last_exit_reason);
            out["first_exit_reason"] = json!(rdtsc.first_exit_reason);
            out["reason_bitmap"] = json!(rdtsc.reason_bitmap);
            out["rdtsc_rip"] = json!(rdtsc.rdtsc_rip);
            out["expected_rdtsc_rip"] = json!(rdtsc.expected_rdtsc_rip);
            out["vmcall_rip"] = json!(rdtsc.vmcall_rip);
            out["guest_rip_set"] = json!(rdtsc.guest_rip_set);
            out["guest_rsp_set"] = json!(rdtsc.guest_rsp_set);
            out["initial_rax"] = json!(rdtsc.initial_rax);
            out["initial_rdx"] = json!(rdtsc.initial_rdx);
            out["emulated_rax"] = json!(rdtsc.emulated_rax);
            out["emulated_rdx"] = json!(rdtsc.emulated_rdx);
            out["observed_rax"] = json!(rdtsc.observed_rax);
            out["observed_rdx"] = json!(rdtsc.observed_rdx);
            out["gpr_checks"] = json!(rdtsc.gpr_checks);
            out["gpr_mismatches"] = json!(rdtsc.gpr_mismatches);
            out["vmxon_rc"] = json!(rdtsc.vmxon_rc);
            out["vmclear_rc"] = json!(rdtsc.vmclear_rc);
            out["vmptrld_rc"] = json!(rdtsc.vmptrld_rc);
            out["vm_launch_rc"] = json!(rdtsc.vm_launch_rc);
            out["vm_resume_rc"] = json!(rdtsc.vm_resume_rc);
            out["vm_instruction_error"] = json!(rdtsc.vm_instruction_error);
            out["fields_written"] = json!(rdtsc.fields_written);
            out["fields_verified"] = json!(rdtsc.fields_verified);
            out["failed_field"] = json!(rdtsc.failed_field);
            out["cr4_before"] = json!(rdtsc.cr4_before);
            out["cr4_after"] = json!(rdtsc.cr4_after);
            out["start_tick"] = json!(rdtsc.start_tick);
            out["end_tick"] = json!(rdtsc.end_tick);
            out["last_step"] = json!(rdtsc.last_step);
            out["reserved0"] = json!(rdtsc.reserved0);
            out["reserved1"] = json!(rdtsc.reserved1);
            out["reserved2"] = json!(rdtsc.reserved2);
            out["flags"] = json!(f);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_rdtsc"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["exit_vmcall"] = json!((f & (1 << 9)) != 0);
            out["unsupported"] = json!((f & (1 << 10)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 11)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 12)) != 0);
            out["timeout"] = json!((f & (1 << 13)) != 0);
            out["entry_failure"] = json!((f & (1 << 14)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 15)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 16)) != 0);
            out["control_mismatch"] = json!((f & (1 << 17)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 18)) != 0);
            out["policy_active"] = json!((f & (1 << 19)) != 0);
            out["persistent_loop"] = json!((f & (1 << 20)) != 0);
            out["auto_stopped"] = json!((f & (1 << 21)) != 0);
            out["user_stopped"] = json!((f & (1 << 22)) != 0);
            out["vmcall_rip_match"] = json!((f & (1 << 23)) != 0);
            out["round_complete"] = json!((f & (1 << 24)) != 0);
            out["rdtsc_count_match"] = json!((f & (1 << 25)) != 0);
            out["step_match"] = json!((f & (1 << 26)) != 0);
            out["control_path_ok"] = json!((f & (1 << 27)) != 0);
            out["rdtsc_rip_match"] = json!((f & (1 << 28)) != 0);
            out["emulated_rax_match"] = json!((f & (1 << 29)) != 0);
            out["emulated_rdx_match"] = json!((f & (1 << 30)) != 0);
            out["gpr_preserved"] = json!((f & (1 << 31)) != 0);
            out["gpr_mismatch"] = json!((f & (1 << 32)) != 0);
            out["final_round_match"] = json!((f & (1 << 33)) != 0);
            out["note"] = json!(note);
            Ok(out)
        } else if action == "timer" || action == "timerloop" {
            crate::security::require_admin("运行 HVM VMX 抢占定时器退出自检")?;
            let h = crate::kdrv::open_named("QWGuardHvm")?;
            let mut magic: u64 = QW_HVM_TIMER_MAGIC;
            let r = unsafe {
                crate::kdrv::ioctl(
                    h,
                    QW_HVM_IOCTL_RUN_TIMER,
                    &mut magic as *mut u64 as *mut core::ffi::c_void,
                    8,
                    std::ptr::null_mut(),
                    0,
                )
            };
            crate::kdrv::close(h);
            r.map_err(|e| format!("运行 VMX 抢占定时器退出自检失败：{e}"))?;
            let timer = read_timer_raw().unwrap_or_default();
            let f = timer.flags;
            let ok = timer.success != 0;
            let note = if ok {
                format!(
                    "VMX 抢占定时器退出自检成功：{} 轮共 {} 次定时器退出（原因 52），Pin 主控 0x{:x} 回读 0x{:x}，定时器值 0x{:x}，已清理并恢复 CR4（仅专用线程驻留，未拦截系统进程）",
                    timer.iterations, timer.timer_exits, timer.control_timer,
                    timer.control_readback, timer.timer_value_initial
                )
            } else if (f & (1 << 4)) != 0 {
                "抢占定时器自检未执行：硬件/固件/客户机内存前提不满足".to_string()
            } else if (f & (1 << 5)) != 0 {
                "抢占定时器自检未执行：CR4.VMXE 已为 1，拒绝干扰现有 hypervisor".to_string()
            } else if (f & (1 << 9)) != 0 {
                "抢占定时器自检未执行：当前 CPU Pin 主控不允许 VMX 抢占定时器（bit5）".to_string()
            } else if (f & (1 << 10)) != 0 {
                format!(
                    "VMLAUNCH 返回失败：VM_INSTRUCTION_ERROR=0x{:x}，CR4 恢复={}",
                    timer.vm_instruction_error, if (f & (1 << 3)) != 0 { "是" } else { "否" }
                )
            } else if (f & (1 << 16)) != 0 {
                format!(
                    "抢占定时器控制/计数值不一致：Pin 原始 0x{:x}、目标 0x{:x}、回读 0x{:x}、退出后回读 0x{:x}，失败字段 0x{:x}",
                    timer.control_base, timer.control_timer, timer.control_readback,
                    timer.post_exit_readback, timer.failed_field
                )
            } else if (f & (1 << 17)) != 0 {
                format!(
                    "抢占定时器退出 RIP 不符：观测 0x{:x}、期望 0x{:x}，退出 {} 次，错配 {} 次",
                    timer.observed_guest_rip, timer.loop_rip, timer.timer_exits, timer.rip_mismatches
                )
            } else if (f & (1 << 13)) != 0 {
                format!("抢占定时器入口失败：首退出原因原始值 0x{:x}，步骤 {}", timer.last_exit_reason, timer.last_step)
            } else if (f & (1 << 14)) != 0 {
                format!(
                    "抢占定时器循环中出现意外退出：原因 {}（位图 0x{:x}），已完成 {} 轮",
                    timer.last_exit_reason, timer.reason_bitmap, timer.iterations
                )
            } else if (f & (1 << 11)) != 0 {
                format!(
                    "抢占定时器循环中 VMRESUME 返回失败：RFLAGS=0x{:x}，VM_INSTRUCTION_ERROR=0x{:x}，已完成 {} 轮",
                    timer.vm_resume_rc, timer.vm_instruction_error, timer.iterations
                )
            } else if (f & (1 << 12)) != 0 {
                format!(
                    "抢占定时器自检等待超时：当前 {} 轮、定时器退出 {} 次，清理={}",
                    timer.iterations, timer.timer_exits, if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            } else {
                format!(
                    "抢占定时器自检未成功：步骤 {}，flags=0x{:x}，轮次 {}/{}，定时器退出 {}，入口 {}，清理={}",
                    timer.last_step, f, timer.iterations, timer.target_iterations, timer.timer_exits,
                    timer.entries, if (f & (1 << 7)) != 0 { "成功" } else { "未完成" }
                )
            };
            let mut out = json!({"note": note});
            out["version"] = json!(timer.version);
            out["stage"] = json!(timer.stage);
            out["attempted"] = json!(timer.attempted);
            out["launched"] = json!(timer.launched);
            out["running"] = json!(timer.running);
            out["success"] = json!(timer.success);
            out["stop_requested"] = json!(timer.stop_requested);
            out["stop_reason"] = json!(timer.stop_reason);
            out["iterations"] = json!(timer.iterations);
            out["target_iterations"] = json!(timer.target_iterations);
            out["timer_exits"] = json!(timer.timer_exits);
            out["exit_count"] = json!(timer.exit_count);
            out["exits_handled"] = json!(timer.exits_handled);
            out["entries"] = json!(timer.entries);
            out["control_base"] = json!(timer.control_base);
            out["control_timer"] = json!(timer.control_timer);
            out["control_readback"] = json!(timer.control_readback);
            out["post_exit_control"] = json!(timer.post_exit_control);
            out["post_exit_readback"] = json!(timer.post_exit_readback);
            out["timer_value_initial"] = json!(timer.timer_value_initial);
            out["timer_value_readback"] = json!(timer.timer_value_readback);
            out["timer_value_after_exit"] = json!(timer.timer_value_after_exit);
            out["last_exit_reason"] = json!(timer.last_exit_reason);
            out["first_exit_reason"] = json!(timer.first_exit_reason);
            out["reason_bitmap"] = json!(timer.reason_bitmap);
            out["guest_rip_set"] = json!(timer.guest_rip_set);
            out["guest_rsp_set"] = json!(timer.guest_rsp_set);
            out["loop_rip"] = json!(timer.loop_rip);
            out["observed_guest_rip"] = json!(timer.observed_guest_rip);
            out["rip_mismatches"] = json!(timer.rip_mismatches);
            out["vmxon_rc"] = json!(timer.vmxon_rc);
            out["vmclear_rc"] = json!(timer.vmclear_rc);
            out["vmptrld_rc"] = json!(timer.vmptrld_rc);
            out["vm_launch_rc"] = json!(timer.vm_launch_rc);
            out["vm_resume_rc"] = json!(timer.vm_resume_rc);
            out["vm_instruction_error"] = json!(timer.vm_instruction_error);
            out["fields_written"] = json!(timer.fields_written);
            out["fields_verified"] = json!(timer.fields_verified);
            out["failed_field"] = json!(timer.failed_field);
            out["cr4_before"] = json!(timer.cr4_before);
            out["cr4_after"] = json!(timer.cr4_after);
            out["start_tick"] = json!(timer.start_tick);
            out["end_tick"] = json!(timer.end_tick);
            out["last_step"] = json!(timer.last_step);
            out["flags"] = json!(timer.flags);
            out["reserved0"] = json!(timer.reserved0);
            out["reserved1"] = json!(timer.reserved1);
            out["reserved2"] = json!(timer.reserved2);
            out["launched"] = json!((f & (1 << 0)) != 0);
            out["exit_timer"] = json!((f & (1 << 1)) != 0);
            out["vmxoff_done"] = json!((f & (1 << 2)) != 0);
            out["cr4_restored"] = json!((f & (1 << 3)) != 0);
            out["not_ready"] = json!((f & (1 << 4)) != 0);
            out["vmxe_already_set"] = json!((f & (1 << 5)) != 0);
            out["thread_failed"] = json!((f & (1 << 6)) != 0);
            out["cleanup_ok"] = json!((f & (1 << 7)) != 0);
            out["control_configured"] = json!((f & (1 << 8)) != 0);
            out["unsupported"] = json!((f & (1 << 9)) != 0);
            out["fail_vmlaunch"] = json!((f & (1 << 10)) != 0);
            out["fail_vmresume"] = json!((f & (1 << 11)) != 0);
            out["timeout"] = json!((f & (1 << 12)) != 0);
            out["entry_failure"] = json!((f & (1 << 13)) != 0);
            out["unexpected_exit"] = json!((f & (1 << 14)) != 0);
            out["vmcs_fault"] = json!((f & (1 << 15)) != 0);
            out["control_mismatch"] = json!((f & (1 << 16)) != 0);
            out["rip_mismatch"] = json!((f & (1 << 17)) != 0);
            out["policy_active"] = json!((f & (1 << 18)) != 0);
            out["persistent_loop"] = json!((f & (1 << 19)) != 0);
            out["auto_stopped"] = json!((f & (1 << 20)) != 0);
            out["user_stopped"] = json!((f & (1 << 21)) != 0);
            out["timer_rearmed"] = json!((f & (1 << 22)) != 0);
            out["exit_count_match"] = json!((f & (1 << 23)) != 0);
            out["control_path_ok"] = json!((f & (1 << 24)) != 0);
            out["timer_field_match"] = json!((f & (1 << 25)) != 0);
            out["timer_count_match"] = json!((f & (1 << 26)) != 0);
            out["rearm_match"] = json!((f & (1 << 27)) != 0);
            out["final_round_match"] = json!((f & (1 << 28)) != 0);
            Ok(out)
        } else if action == "status" {
            Ok(kernel_status())
        } else {
            Err("未知操作".to_string())
        }
    }
    #[cfg(not(windows))]
    {
        let _ = action;
        Err("HVM 内核驱动仅支持 Windows".to_string())
    }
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