# Windows 端功能补齐状态（2026-12-27）

## 已代码补齐 / 已接入 CI

1. **卸载注册项未落盘**：`native/src/installer.rs` 改用 PowerShell 注册表提供程序（`HKCU:\...`）写入自启动项、控制面板卸载项并回读校验；`Test task4 installer` 在 `windows-latest` 上静默安装后校验注册项、卸载后校验清理。
2. **detect-render.ps1 误判**：保留三态探测（仅明确不支持才返回 `d3d11`，WMI/D3D12 异常返回未知并默认 `d3d12`）；新增 `installer/test-render-probe.ps1` 覆盖 WMI 异常、D3D12 异常、无物理显卡、D3D12 明确不可用等确定性用例，并接入 `Test installer render probe`。
3. **驱动正式签名流水线**：新增 `kernel/sign-drivers.ps1` 与工作流 Secrets 接入（`QWGUARD_SIGN_PFX_BASE64`、`QWGUARD_SIGN_PFX_PASSWORD`、`QWGUARD_SIGN_CROSS_CERT_B64`、`QWGUARD_ELAM_PFX_BASE64`、`QWGUARD_ELAM_PFX_PASSWORD`）。有 EV 证书时对 4 个 `.sys` 做 SHA-256 + 时间戳签名并 `signtool verify /pa`；未配置时回退测试自签名并输出 `signing-mode.txt`。
4. **Windows 硬件虚拟化加固（系统 VBS/HVCI）**：新增 `native/src/hvm.rs` 与 FFI `hvm_status`/`hvm_configure`，防护中心“核晶硬件虚拟化防护”开关可读取 VBS 状态、HVCI 注册表与 `bcdedit` 启动策略，写前备份状态到 `<cfg_dir>/hvm_backup/`，启用时写入 HVCI 并执行 `bcdedit /set hypervisorlaunchtype auto`，锁定/非 Windows/无 VT-x 时拒绝修改。它是 Windows 自带内核隔离，不是自研 HVM 驱动。
5. **应用/安装包正式签名接入**：新增 `installer/sign-windows-release.ps1`，在 `build-windows.yml`、`build-windows-task4.yml`、`build-windows-arm64.yml` 中对 `QWGuard.exe`、`toolkit_native.dll`、可选 `qw_mcp.exe` 及三个安装包执行 SHA-256 + 时间戳签名与 `signtool verify /pa`，未配置证书时写入 `unsigned-skipped` 模式文件不阻塞 CI；修复 ELAM 专用证书不再误带主证书交叉证书。
6. **新增自动化探针**：`installer/test-hvm-status.ps1` 在 `windows-latest` 上从 `hvm.rs` 提取并执行 `STATUS_SCRIPT`，校验 VBS/HVCI 状态 JSON 字段，接入 `Test installer render probe`。
7. **既有已集成能力**：360/火绒/腾讯/YARA 逆向得出的启动项与持久化查杀、YARA-X 26 条内置规则 + 自定义规则导入/热重载/在线更新、winapp2.ini 兼容清理、24 类清理、云查杀多源聚合、防御体检、系统加固体检与修复、实时防护/行为拦截、反注入扫描与处置、文档防勒索快照、U 盘自动运行清理/快速查杀、文件粉碎、弹窗拦截、断网修复、漏洞扫描、MBR/文件关联/图标修复、PE 感染型专杀、自动垃圾清理、DNS 优化，以及内核进程拦截/自保护、注册表 HIPS、Minifilter 文件 HIPS、WFP IP 拦截、ELAM 驱动框架。

## 仍受外部条件阻塞（不能伪造为已完成）

| 项目 | 现状 | 阻塞原因 / 所需条件 |
| --- | --- | --- |
| 360 / 火绒 / 腾讯私有云协议 | 已有 PYAS、VirusTotal、通用 HTTP、私有云 HMAC 网关；没有三家厂商专用协议适配器 | 其云查接口属于私有协议/鉴权，公开资料无完整请求签名与测试凭据；需要抓包/逆向出可验证协议或厂商开放 API 后再实现适配器，不能仅凭 URL 猜测参数 |
| 360 核晶式硬件虚拟化防护 | 已补 Windows 自带 VBS/HVCI 状态查询与开关；新增自研 HVM 驱动阶段二十九 `kernel/qwguard_hvm.c`（能力矩阵 + VMX 控制位计算 + 预分配 VMXON/VMCS 区域 + 4GB EPT 恒等映射 + SVM/NPT 规划 + 管理员显式触发的单核 VMXON/VMCLEAR/VMPTRLD + 完整 64 位 VMCS 状态约 99 字段写入/回读 + 受控 VMLAUNCH + CPUID VM-exit 分发/VMRESUME + 专用系统线程内持久 VMX 根模式循环分发 + 完整 15 个客户机 GPR 保存/恢复 + CPUID 仿真隐藏 hypervisor 位/自有签名/阻断未知 hypervisor leaf + VMCALL GPR 跨退出校验 + EPT 2MB 大页拆分为 4KB 页表并清除目标数据页 W 位、INVEPT 刷新、EPT violation 写拦截与跳过写指令、哨兵数据与 GPR 校验、恢复 EPT 大页项 + MSR 位图拦截 IA32_FEATURE_CONTROL 读写、RDMSR 仿真隐藏 VMX 能力、WRMSR 阻断并校验宿主机 MSR 未变、VMCALL 校验全部 GPR 与仿真值 + I/O 端口位图拦截（Use I/O Bitmaps，IO_BITMAP_A/B，拦截端口 0x80 的 IN/OUT，仿真 IN 返回 0x5A、跳过 OUT 写入，VMCALL 校验全部 GPR 与仿真值）+ CR0/CR4 guest/host mask 写保护拦截（CR0.WP、CR4.PGE 宿主机所有，客户机清除尝试触发 CR access 退出并被阻止、RIP 推进，VMCALL 校验全部 GPR 与 CR 未变）+ 异常位图 #UD 拦截（仅拦截向量 6，客户机两条 UD2 触发异常退出并被跳过，VMCALL 校验全部 GPR 与中断信息/RIP，16 轮或 STOP 后清理）+ VM-entry 事件注入（异常位图保持仅拦截 #UD，Guest IDTR 指向客户机数据页 0x402000 并安装向量 3 中断门，入口前向 0x4016 写入 #BP=0x80000303 注入客户机，处理桩计数自增并 VMCALL，校验计数与返回栈帧 RIP/CS，16 轮或 STOP 后清理）+ 监控陷阱标志 MTF 单步执行（主控 bit27，客户机每轮 NOP/inc qword ptr [0x402800]/NOP/NOP/VMCALL，逐条触发 MTF 退出原因 37 并校验 RIP 与内存计数，清除并回读 MTF 位后重置 VMRESUME，VMCALL 复核计数，16 轮共 64 次 MTF 退出后清理并恢复 CR4）+ PAUSE 退出拦截（二级控制 0x401E bit10，客户机每轮 PAUSE/PAUSE/VMCALL，逐条触发 PAUSE 退出原因 40 并校验 RIP，VMCALL 复核每轮两次退出，16 轮共 32 次 PAUSE 退出后清理并恢复 CR4）+ MWAIT 退出拦截（主控 0x4002 bit10，客户机每轮 MWAIT/MWAIT/VMCALL，逐条触发 MWAIT 退出原因 36 并校验 RIP，VMCALL 复核每轮两次退出，16 轮共 32 次 MWAIT 退出后清理并恢复 CR4）+ HLT 退出拦截（主控 0x4002 bit7，客户机每轮 HLT/HLT/VMCALL，逐条触发 HLT 退出原因 12 并校验 RIP，VMCALL 复核每轮两次退出，16 轮共 32 次 HLT 退出后清理并恢复 CR4）+ RDTSC 退出拦截与仿真（主控 0x4002 bit12，客户机每轮强制触发 RDTSC 退出原因 16，校验 RIP 与 RAX/RDX 初值并仿真 EAX/EDX=0x9ABCDEF0/0x12345678，VMCALL 校验全部 15 个 GPR 与仿真值，16 轮共 16 次 RDTSC 退出后清理并恢复 CR4）+ VMX 抢占定时器退出拦截（Pin 主控 0x4000 bit5，向 0x482E 写入计数值 0x2000，客户机 jmp $ 循环连续 16 次触发原因 52 退出并重装计数值后清理并恢复 CR4）+ WBINVD 退出拦截（二级控制 0x401E bit6，客户机每轮 WBINVD/WBINVD/VMCALL，逐条触发原因 54 并校验 RIP，16 轮共 32 次 WBINVD 退出后清理并恢复 CR4）+ XSETBV 退出拦截（二级控制 0x401E bit20，客户机每轮 XSETBV/XSETBV/VMCALL，逐条触发原因 55 并校验 RIP，16 轮共 32 次 XSETBV 退出后清理并恢复 CR4） + RDSEED 退出拦截（二级控制 0x401E bit16，客户机每轮 RDSEED/RDSEED/VMCALL，逐条触发原因 61 并校验 RIP，16 轮共 32 次 RDSEED 退出后清理并恢复 CR4）+ RDRAND 退出拦截（二级控制 0x401E bit11，客户机每轮 RDRAND/RDRAND/VMCALL，逐条触发原因 57 并校验 RIP，16 轮共 32 次 RDRAND 退出后清理并恢复 CR4）+ RDTSCP 退出拦截（二级控制 0x401E bit3，客户机每轮 RDTSCP/RDTSCP/VMCALL，逐条触发原因 51 并校验 RIP，16 轮共 32 次 RDTSCP 退出后清理并恢复 CR4）+ INVPCID 退出拦截（二级控制 0x401E bit12，客户机每轮先清零 EAX、RBX 指向 0x402000 描述符，再 INVPCID/INVPCID/VMCALL，逐条触发原因 58 并校验 RIP，16 轮共 32 次 INVPCID 退出后清理并恢复 CR4）+ RDPMC 退出拦截（主控 0x4002 bit11、退出原因 15、指令 0F 33，每轮 RDPMC/RDPMC/VMCALL，16 轮共 32 次 RDPMC 退出后清理并恢复 CR4）；默认不执行，不拦截系统进程），全系统持久根模式与自保护策略仍未实现 | 自检仅通过 CI 编译/签名，需在支持 VT-x 的 Windows 真机验证；全系统根模式驻留、客户机启动与自保护策略仍需真机调试，Linux 云主机无法完成 |
| EV / WHQL / ELAM 正式签名 | 驱动、应用与三个安装包的签名脚本及 CI Secrets 通道已就绪，无证书时跳过并记录模式 | 需要实际购买/持有 EV 代码签名证书、提交微软 Hardware Dev Center 做 WHQL/Attestation；ELAM 还需微软 ELAM 证书签名与审核。仓库内无证书私钥，不能用自签名冒充 |
| 真机视觉与硬件验收 | 卸载注册项与 render 探测已加 CI 自动化；D3D12 半屏黑/白蒙层、旧式标题栏/宋体回退、安装器五语言界面、Win7–8.1 运行库补丁实跑、驱动 Secure Boot 加载仍待真机 | GitHub 托管 runner 无真实 GPU/无 Win7–8.1 环境；用户本地电脑禁止操作；需在允许的 Windows 物理机/虚拟机或专门硬件测试环境验收 |
| 高风险默认关闭项 | 实时行为拦截、内核注册表 HIPS、文档自动快照等默认关闭；IFEO/WMI/Winlogon Notify/BootExecute 只读 | 属于安全设计：避免误拦截/误修复导致系统不可用；不改为默认开启，文档与开关均已保留 |

## 验证结果（2026-12-27）

- `76b4642`：`Build Windows`、`Build Windows task4 installer`、`Test task4 installer`、`Build Windows ARM64`、`Build Kernel Driver`、`Test installer render probe`、`Build Windows WinUI3 shell`、`Build Rust + Flutter multi-platform`、`Build Linux GTK4 shell`、`Build Linux ARM64`、`Build HarmonyOS PC HAP` 全部 success。
- `Test task4 installer` 实跑日志确认 `uninstall-result: OK: Protection removed; install folder and registry cleaned`、`uninstall-cleanup-ok=true`。
- `Test installer render probe` 输出 `PASS hvm-status-probe vbs_status=2 hvci_enabled= locked=False launch_auto=True`；三个 Windows 工作流在无 EV 证书时输出 `release artifact signing skipped: QWGUARD_SIGN_PFX_BASE64 not configured` 并写入跳过模式文件。
- `044ed81`：macOS SwiftUI x64（34分30秒）与 arm64（5分53秒，容量重跑）均 success，并上传 `qwguard-macos-swiftui-x64`、`qwguard-macos-swiftui-arm64`。

## 下一步

- 对外部阻塞项，待提供协议样本/证书/真机测试环境后继续；不在当前环境伪造通过。