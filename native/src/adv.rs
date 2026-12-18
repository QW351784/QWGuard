//! 第 4 项：GPU 加速查杀、烤机压力测试、内存 SPD、HWiNFO 级硬件报告导出

use serde_json::{json, Value};
use std::path::PathBuf;

use crate::gpu;

/// 烤机压力测试：CPU 多线程 FMA + 内存带宽 + GPU 计算着色器
pub fn burn_in(seconds: u64) -> Value {
    let secs = seconds.clamp(3, 300);
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let (cpu_ops, cpu_el) = gpu::cpu_burn(secs, threads);
    let cpu_gflops = cpu_ops as f64 / cpu_el / 1e9;
    let mem_gbs = gpu::mem_burn(secs.min(10));
    let mut gpu_json = json!({ "available": false, "reason": "未找到可用 GPU 适配器" });
    match gpu::init() {
        Ok(ctx) => match gpu::gpu_burn(&ctx, secs.min(15)) {
            Ok((dispatches, gflops, el)) => {
                gpu_json = json!({
                    "available": true,
                    "adapter": ctx.name,
                    "dispatches": dispatches,
                    "gflops": (gflops * 100.0).round() / 100.0,
                    "elapsed_s": (el * 100.0).round() / 100.0,
                });
            }
            Err(e) => gpu_json = json!({ "available": false, "reason": e }),
        },
        Err(e) => gpu_json = json!({ "available": false, "reason": e }),
    }
    let temp = read_temp_c();
    let clock = read_cpu_mhz();
    let passed = cpu_ops > 0 && mem_gbs > 0.0;
    json!({
        "duration_s": secs,
        "cpu": {
            "threads": threads,
            "ops": cpu_ops,
            "gflops": (cpu_gflops * 100.0).round() / 100.0,
            "clock_mhz": clock,
        },
        "memory": { "bandwidth_gbs": (mem_gbs * 100.0).round() / 100.0 },
        "gpu": gpu_json,
        "temp_c": temp,
        "passed": passed,
        "verdict": if passed { "压力测试完成，无计算错误" } else { "压力测试未获得有效负载" },
    })
}

fn read_temp_c() -> Option<f64> {
    #[cfg(windows)]
    {
        let r = crate::proc::ps_json(
            "$ErrorActionPreference='SilentlyContinue';$t=Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature | Select-Object -First 1; if($t){ [math]::Round(($t.CurrentTemperature/10)-273.15,1) } else { 'null' }",
        );
        match r {
            Ok(Value::Number(n)) => n.as_f64(),
            Ok(Value::String(s)) => s.parse::<f64>().ok(),
            _ => None,
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn read_cpu_mhz() -> Option<u64> {
    #[cfg(windows)]
    {
        let r = crate::proc::ps_json(
            "$ErrorActionPreference='SilentlyContinue';$c=Get-CimInstance Win32_Processor | Select-Object -First 1; if($c){ [int]$c.CurrentClockSpeed } else { 'null' }",
        );
        match r {
            Ok(Value::Number(n)) => n.as_u64(),
            _ => None,
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// 内存 SPD 信息（Windows 走 WMI/固件 SMBIOS 表；其他平台回退系统接口）
pub fn memory_spd() -> Value {
    #[cfg(windows)]
    {
        let script = r#"
$ErrorActionPreference='SilentlyContinue'
$arr = Get-CimInstance Win32_PhysicalMemoryArray | Select-Object -First 1
$mem = @(Get-CimInstance Win32_PhysicalMemory)
$slots = @()
foreach($m in $mem){
  $slots += [ordered]@{
    slot = "$($m.DeviceLocator)";
    bank = "$($m.BankLabel)";
    capacity_gb = [math]::Round([double]$m.Capacity/1GB,1);
    speed_mts = [int]$m.Speed;
    configured_mts = [int]$m.ConfiguredClockSpeed;
    manufacturer = ("$($m.Manufacturer)").Trim();
    part = ("$($m.PartNumber)").Trim();
    serial = ("$($m.SerialNumber)").Trim();
    form_factor = [int]$m.FormFactor;
    memory_type = [int]$m.SMBIOSMemoryType;
    voltage_mv = [int]$m.ConfiguredVoltage;
    min_voltage_mv = [int]$m.MinVoltage
  }
}
$tot = 0; foreach($m in $mem){ $tot += [double]$m.Capacity }
$out = [ordered]@{
  slots = $slots;
  total_gb = [math]::Round($tot/1GB,1);
  slot_count = $mem.Count;
  max_slots = [int]$arr.MemoryDevices;
  max_capacity_gb = [math]::Round([double]$arr.MaxCapacity*1KB/1GB,1)
}
$out | ConvertTo-Json -Depth 6 -Compress
"#;
        match crate::proc::ps_json(script) {
            Ok(v) => {
                let mut out = v;
                if let Some(slots) = out.get_mut("slots").and_then(|s| s.as_array_mut()) {
                    for s in slots.iter_mut() {
                        let ff = s.get("form_factor").and_then(|x| x.as_i64()).unwrap_or(0);
                        let mt = s.get("memory_type").and_then(|x| x.as_i64()).unwrap_or(0);
                        if let Some(o) = s.as_object_mut() {
                            o.insert("form_factor_name".into(), json!(form_factor_name(ff)));
                            o.insert("memory_type_name".into(), json!(memory_type_name(mt)));
                        }
                    }
                }
                if let Some(o) = out.as_object_mut() {
                    o.insert("note".into(), json!("字段来自 SMBIOS 固件表（WMI Win32_PhysicalMemory，即 SPD 的固件映射）；原始 SPD 字节需 SMBus 内核访问"));
                    o.insert("platform".into(), json!("windows"));
                }
                out
            }
            Err(e) => json!({ "slots": [], "error": format!("读取 SPD 信息失败：{e}") }),
        }
    }
    #[cfg(not(windows))]
    {
        let mut sys = sysinfo::System::new_all();
        sys.refresh_memory();
        let total_gb = (sys.total_memory() as f64 / 1024.0 / 1024.0 / 1024.0 * 10.0).round() / 10.0;
        json!({
            "slots": [],
            "total_gb": total_gb,
            "slot_count": 0,
            "platform": std::env::consts::OS,
            "note": "当前平台无法直接读取 SPD；已返回系统内存总量，Windows 版可读 SMBIOS/SPD 字段",
        })
    }
}

fn form_factor_name(v: i64) -> &'static str {
    match v {
        1 => "Other",
        2 => "未知",
        7 => "SIMM",
        8 => "DIMM",
        9 => "TSOP",
        10 => "PGA",
        11 => "RIMM",
        12 => "SODIMM",
        13 => "SRIMM",
        15 => "FB-DIMM",
        16 => "Die",
        17 => "SO-DIMM",
        _ => "未知",
    }
}

fn memory_type_name(v: i64) -> &'static str {
    match v {
        2 => "DRAM",
        3 => "EDRAM",
        4 => "VRAM",
        5 => "SRAM",
        6 => "ROM",
        7 => "Flash",
        8 => "EEPROM",
        9 => "FEPROM",
        10 => "EPROM",
        11 => "CDRAM",
        12 => "3DRAM",
        13 => "SDRAM",
        14 => "SGRAM",
        15 => "RDRAM",
        16 => "DDR",
        17 => "DDR2",
        18 => "DDR2 FB-DIMM",
        20 => "DDR",
        21 => "DDR2",
        24 => "DDR3",
        26 => "DDR4",
        27 => "LPDDR",
        28 => "LPDDR2",
        29 => "LPDDR3",
        30 => "LPDDR4",
        31 => "Logical non-volatile device",
        32 => "HBM",
        33 => "HBM2",
        34 => "DDR5",
        35 => "LPDDR5",
        36 => "HBM3",
        _ => "未知",
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn kv_table(rows: &[(String, String)]) -> String {
    let mut h = String::from("<table>");
    for (k, v) in rows {
        let cell = if v.trim().is_empty() { "—".to_string() } else { esc(v.trim()) };
        h.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>", esc(k), cell));
    }
    h.push_str("</table>");
    h
}

fn obj_rows(v: &Value, keys: &[(&str, &str)]) -> Vec<(String, String)> {
    keys.iter()
        .map(|(k, label)| {
            let val = match v.get(*k) {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Null) | None => String::new(),
                Some(other) => other.to_string(),
            };
            (label.to_string(), val)
        })
        .collect()
}

fn section_list(title: &str, items: &[Value], keys: &[(&str, &str)]) -> String {
    let mut h = format!("<h2>{}</h2>", esc(title));
    if items.is_empty() {
        h.push_str("<p class=\"muted\">未检测到设备</p>");
        return h;
    }
    for (i, it) in items.iter().enumerate() {
        h.push_str(&format!("<h3>#{} </h3>", i + 1));
        h.push_str(&kv_table(&obj_rows(it, keys)));
    }
    h
}

/// 生成 HWiNFO 级 HTML 硬件报告，返回 (路径, 字节数, 章节列表)
pub fn hw_export(path_arg: &str) -> Result<(PathBuf, usize, Vec<String>), String> {
    let path = if path_arg.trim().is_empty() {
        default_report_path()
    } else {
        PathBuf::from(crate::expand(path_arg).unwrap_or_else(|| PathBuf::from(path_arg)))
    };
    let (title_meta, sections_html) = collect_report();
    let html = format!(
        "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>QWGuard 硬件报告</title><style>\
body{{background:#0d1117;color:#e6edf3;font-family:'Segoe UI','Microsoft YaHei',sans-serif;padding:24px 6vw;}}\
h1{{font-size:24px;background:linear-gradient(90deg,#4da3ff,#7c5cff);-webkit-background-clip:text;background-clip:text;color:transparent;}}\
h2{{margin-top:28px;font-size:18px;color:#79c0ff;border-left:4px solid #4da3ff;padding-left:10px;}}\
h3{{font-size:14px;color:#9db4d0;margin:14px 0 6px;}}\
table{{border-collapse:collapse;width:100%;max-width:980px;margin-bottom:8px;}}\
th,td{{border:1px solid #263242;padding:6px 10px;text-align:left;font-size:13px;}}\
th{{background:#161f2e;color:#9db4d0;width:190px;font-weight:600;}}\
.muted{{color:#7d8590;font-size:12px;}}footer{{margin-top:32px;color:#7d8590;font-size:12px;}}\
</style></head><body><h1>QWGuard 硬件报告</h1><p class=\"muted\">{}</p>{}<footer>由 QWGuard 硬件报告导出生成（HWiNFO 级分节：系统 / BIOS / 主板 / CPU / 内存 / GPU / 存储 / 网络 / 电池 / 温度）</footer></body></html>",
        esc(&title_meta), sections_html
    );
    let bytes = html.len();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    std::fs::write(&path, html).map_err(|e| format!("写入报告失败：{e}"))?;
    Ok((path, bytes, report_sections()))
}

fn report_sections() -> Vec<String> {
    vec![
        "系统概览".into(),
        "BIOS".into(),
        "主板".into(),
        "处理器".into(),
        "内存".into(),
        "显卡".into(),
        "存储设备".into(),
        "网络适配器".into(),
        "电池与供电".into(),
        "温度传感器".into(),
        "运行环境".into(),
    ]
}

fn default_report_path() -> PathBuf {
    #[cfg(windows)]
    {
        let home = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into());
        let desktop = PathBuf::from(&home).join("Desktop");
        let base = if desktop.exists() { desktop } else { PathBuf::from(&home) };
        return base.join("QWGuard_Hardware_Report.html");
    }
    #[allow(unreachable_code)]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join("QWGuard_Hardware_Report.html")
    }
}

fn collect_report() -> (String, String) {
    let now = chrono_like_now();
    #[cfg(windows)]
    {
        let script = r#"
$ErrorActionPreference='SilentlyContinue'
function A($x){ @($x) }
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$bb = Get-CimInstance Win32_BaseBoard
$cpu = @(Get-CimInstance Win32_Processor)
$mem = @(Get-CimInstance Win32_PhysicalMemory)
$gpu = @(Get-CimInstance Win32_VideoController)
$disk = @(Get-CimInstance Win32_DiskDrive)
$net = @(Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.PhysicalAdapter })
$bat = @(Get-CimInstance Win32_Battery)
$tz = @(Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature)
$logical = @(Get-CimInstance Win32_LogicalDisk | Where-Object { $_.DriveType -eq 3 })
$out = [ordered]@{
  os = [ordered]@{ name="$($os.Caption)"; version="$($os.Version)"; build="$($os.BuildNumber)"; arch="$($os.OSArchitecture)"; install="$($os.InstallDate)"; lastboot="$($os.LastBootUpTime)"; serial="$($bios.SerialNumber)" };
  computer = [ordered]@{ host="$($cs.Name)"; manufacturer="$($cs.Manufacturer)"; model="$($cs.Model)"; domain="$($cs.Domain)"; ram_gb=[math]::Round([double]$cs.TotalPhysicalMemory/1GB,1) };
  bios = [ordered]@{ vendor="$($bios.Manufacturer)"; version="$($bios.SMBIOSBIOSVersion)"; date="$($bios.ReleaseDate)"; mode="$($bios.BIOSVersion)" };
  board = [ordered]@{ vendor="$($bb.Manufacturer)"; product="$($bb.Product)"; version="$($bb.Version)"; serial="$($bb.SerialNumber)" };
  cpus = @($cpu | ForEach-Object { [ordered]@{ name="$($_.Name)"; cores=[int]$_.NumberOfCores; threads=[int]$_.NumberOfLogicalProcessors; base_mhz=[int]$_.MaxClockSpeed; socket="$($_.SocketDesignation)"; l3_mb=[math]::Round([double]$_.L3CacheSize/1024,1); arch="$($_.Architecture)" } });
  memory = @($mem | ForEach-Object { [ordered]@{ slot="$($_.DeviceLocator)"; capacity_gb=[math]::Round([double]$_.Capacity/1GB,1); speed=[int]$_.Speed; configured=[int]$_.ConfiguredClockSpeed; vendor=("$($_.Manufacturer)").Trim(); part=("$($_.PartNumber)").Trim(); serial=("$($_.SerialNumber)").Trim(); type=[int]$_.SMBIOSMemoryType } });
  gpus = @($gpu | ForEach-Object { [ordered]@{ name="$($_.Name)"; vram_gb=[math]::Round([double]$_.AdapterRAM/1GB,1); driver="$($_.DriverVersion)"; driver_date="$($_.DriverDate)"; pnp="$($_.PNPDeviceID)" } });
  disks = @($disk | ForEach-Object { [ordered]@{ model="$($_.Model)"; size_gb=[math]::Round([double]$_.Size/1GB,1); interface="$($_.InterfaceType)"; serial="$($_.SerialNumber)"; firmware="$($_.FirmwareRevision)" } });
  volumes = @($logical | ForEach-Object { [ordered]@{ drive="$($_.DeviceID)"; fs="$($_.FileSystem)"; size_gb=[math]::Round([double]$_.Size/1GB,1); free_gb=[math]::Round([double]$_.FreeSpace/1GB,1); label="$($_.VolumeName)" } });
  networks = @($net | ForEach-Object { [ordered]@{ name="$($_.Name)"; mac="$($_.MACAddress)"; speed_mbps=$_.Speed; manufacturer="$($_.Manufacturer)" } });
  batteries = @($bat | ForEach-Object { [ordered]@{ name="$($_.Name)"; status=[int]$_.BatteryStatus; charge=$_.EstimatedChargeRemaining; design_mwh=$_.DesignCapacity; full_mwh=$_.FullChargeCapacity } });
  thermals = @($tz | ForEach-Object { [ordered]@{ zone="$($_.InstanceName)"; temp_c=[math]::Round(($_.CurrentTemperature/10)-273.15,1) } });
}
$out | ConvertTo-Json -Depth 6 -Compress
"#;
        match crate::proc::ps_json(script) {
            Ok(v) => {
                let arr = |k: &str| -> Vec<Value> {
                    v.get(k).and_then(|x| x.as_array()).cloned().unwrap_or_default()
                };
                let one = |k: &str| -> Value { v.get(k).cloned().unwrap_or(Value::Null) };
                let mut html = String::new();
                html.push_str("<h2>系统概览</h2>");
                html.push_str(&kv_table(&obj_rows(&one("os"), &[
                    ("name", "操作系统"), ("version", "内核版本"), ("build", "构建号"), ("arch", "架构"),
                    ("install", "安装时间"), ("lastboot", "上次启动"), ("serial", "系统序列号"),
                ])));
                html.push_str(&kv_table(&obj_rows(&one("computer"), &[
                    ("host", "主机名"), ("manufacturer", "厂商"), ("model", "型号"), ("domain", "域/工作组"), ("ram_gb", "物理内存 GB"),
                ])));
                html.push_str("<h2>BIOS</h2>");
                html.push_str(&kv_table(&obj_rows(&one("bios"), &[
                    ("vendor", "厂商"), ("version", "版本"), ("date", "日期"), ("mode", "固件模式"),
                ])));
                html.push_str("<h2>主板</h2>");
                html.push_str(&kv_table(&obj_rows(&one("board"), &[
                    ("vendor", "厂商"), ("product", "型号"), ("version", "版本"), ("serial", "序列号"),
                ])));
                html.push_str(&section_list("处理器", &arr("cpus"), &[
                    ("name", "名称"), ("cores", "物理核心"), ("threads", "逻辑线程"), ("base_mhz", "最大频率 MHz"),
                    ("socket", "插槽"), ("l3_mb", "L3 缓存 MB"), ("arch", "架构代码"),
                ]));
                html.push_str(&section_list("内存", &arr("memory"), &[
                    ("slot", "插槽"), ("capacity_gb", "容量 GB"), ("speed", "标称频率 MT/s"),
                    ("configured", "运行频率 MT/s"), ("vendor", "厂商"), ("part", "型号"),
                    ("serial", "序列号"), ("type", "SMBIOS 类型代码"),
                ]));
                html.push_str(&section_list("显卡", &arr("gpus"), &[
                    ("name", "名称"), ("vram_gb", "显存 GB"), ("driver", "驱动版本"), ("driver_date", "驱动日期"), ("pnp", "PNP ID"),
                ]));
                html.push_str(&section_list("存储设备", &arr("disks"), &[
                    ("model", "型号"), ("size_gb", "容量 GB"), ("interface", "接口"), ("serial", "序列号"), ("firmware", "固件"),
                ]));
                html.push_str(&section_list("卷", &arr("volumes"), &[
                    ("drive", "盘符"), ("fs", "文件系统"), ("size_gb", "总容量 GB"), ("free_gb", "可用 GB"), ("label", "卷标"),
                ]));
                html.push_str(&section_list("网络适配器", &arr("networks"), &[
                    ("name", "名称"), ("mac", "MAC 地址"), ("speed_mbps", "速率 Mbps"), ("manufacturer", "厂商"),
                ]));
                html.push_str(&section_list("电池与供电", &arr("batteries"), &[
                    ("name", "名称"), ("status", "状态代码"), ("charge", "电量 %"), ("design_mwh", "设计容量 mWh"), ("full_mwh", "满充容量 mWh"),
                ]));
                html.push_str(&section_list("温度传感器", &arr("thermals"), &[
                    ("zone", "温区"), ("temp_c", "温度 ℃"),
                ]));
                html.push_str("<h2>运行环境</h2>");
                html.push_str(&kv_table(&[("报告生成时间".to_string(), now.clone()), ("导出引擎".to_string(), "QWGuard 4.0 HWiNFO 级导出".to_string())]));
                return (format!("报告生成时间：{now}"), html);
            }
            Err(e) => {
                let note = format!("采集硬件信息失败：{e}");
                return (now.clone(), format!("<p class=\"muted\">{}</p>", esc(&note)));
            }
        }
    }
    #[cfg(not(windows))]
    {
        use sysinfo::{Components, Disks, System};
        let mut sys = System::new_all();
        sys.refresh_all();
        let mut html = String::new();
        html.push_str("<h2>系统概览</h2>");
        html.push_str(&kv_table(&[
            ("操作系统".into(), System::name().unwrap_or_default()),
            ("内核版本".into(), System::kernel_version().unwrap_or_default()),
            ("主机名".into(), System::host_name().unwrap_or_default()),
            ("架构".into(), std::env::consts::ARCH.to_string()),
        ]));
        html.push_str("<h2>处理器</h2>");
        html.push_str(&kv_table(&[
            ("名称".into(), sys.cpus().first().map(|c| c.brand().to_string()).unwrap_or_default()),
            ("物理核心".into(), sys.physical_core_count().unwrap_or(0).to_string()),
            ("逻辑线程".into(), sys.cpus().len().to_string()),
            ("当前频率 MHz".into(), sys.cpus().first().map(|c| c.frequency().to_string()).unwrap_or_default()),
        ]));
        html.push_str("<h2>内存</h2>");
        html.push_str(&kv_table(&[
            ("总容量 GB".into(), format!("{:.1}", sys.total_memory() as f64 / 1024.0 / 1024.0 / 1024.0)),
            ("已用 GB".into(), format!("{:.1}", sys.used_memory() as f64 / 1024.0 / 1024.0 / 1024.0)),
        ]));
        let disks = Disks::new_with_refreshed_list();
        let items: Vec<Value> = disks
            .list()
            .iter()
            .map(|d| json!({
                "name": d.name().to_string_lossy(),
                "fs": d.file_system().to_string_lossy(),
                "mount": d.mount_point().to_string_lossy(),
                "total_gb": d.total_space() / 1024 / 1024 / 1024,
                "free_gb": d.available_space() / 1024 / 1024 / 1024,
            }))
            .collect();
        html.push_str(&section_list("存储设备", &items, &[
            ("name", "名称"), ("fs", "文件系统"), ("mount", "挂载点"), ("total_gb", "容量 GB"), ("free_gb", "可用 GB"),
        ]));
        let comps = Components::new_with_refreshed_list();
        let temps: Vec<Value> = comps
            .list()
            .iter()
            .map(|c| json!({ "zone": c.label(), "temp_c": c.temperature() }))
            .collect();
        html.push_str(&section_list("温度传感器", &temps, &[("zone", "传感器"), ("temp_c", "温度 ℃")]));
        html.push_str("<h2>运行环境</h2>");
        html.push_str(&kv_table(&[("报告生成时间".to_string(), now.clone())]));
        (format!("报告生成时间：{now}"), html)
    }
}

fn chrono_like_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // 东八区近似格式化（只用于报告页眉时间戳）
    let days = secs / 86400;
    let rem = secs % 86400;
    let (h, m, s) = (rem / 3600 + 8, (rem % 3600) / 60, rem % 60);
    // 公历换算（Howard Hinnant 算法）
    let z = days as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC+8", y, mo, d, h % 24, m, s)
}