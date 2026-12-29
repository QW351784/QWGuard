# QWGuard 内核防护驱动（x64 / WDM）

`qwguard_kernel.sys` 是纯内核态 WDM 驱动，提供：

- 进程创建回调（`PsSetCreateProcessNotifyRoutineEx2`）：记录每个新建进程（PID、父 PID、镜像路径、是否被拦截）。
- 内核态拦截：用户态通过 IOCTL 下发“文件名子串”黑名单（最多 32 条），命中时把 `CreationStatus` 置为 `STATUS_ACCESS_DENIED`，进程创建在内核阶段直接被拒绝。
- 进程自我保护：`ObRegisterCallbacks` 预操作回调，保护用户态下发的 QWGuard PID，剥离其它进程打开该 PID 时的 `PROCESS_TERMINATE` / `PROCESS_VM_WRITE` 权限；用户态安装驱动后自动保护当前 QWGuard 进程。
- 控制设备：`\Device\QWGuardKernel`（符号链接 `\DosDevices\QWGuardKernel`，用户态打开 `\\.\QWGuardKernel`）。

## IOCTL 约定（METHOD_BUFFERED）

| 功能 | CTL_CODE | 输入 | 输出 |
| --- | --- | --- | --- |
| 取进程事件 | `FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_READ_DATA` | 无 | `ULONG Count` + `QW_EVENT[Count]` |
| 下发拦截名单 | `FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, FILE_WRITE_DATA` | `QW_BLOCK_RULES`（`ULONG Count; WCHAR Names[32][64]`） | 无 |
| 取统计 | `FILE_DEVICE_UNKNOWN, 0x812, METHOD_BUFFERED, FILE_READ_DATA` | 无 | `QW_STATS`（共 32 字节） |
| 清空事件队列 | `FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, FILE_WRITE_DATA` | 无 | 无 |
| 设置受保护 PID | `FILE_DEVICE_UNKNOWN, 0x814, METHOD_BUFFERED, FILE_WRITE_DATA` | `ULONG Pid`（0=取消） | 无；未注册 Ob 回调时返回 `STATUS_NOT_SUPPORTED` |

结构体定义见 `qwguard_kernel.c`（x64 自然对齐：`QW_EVENT` 544 字节 = `LONGLONG Time + PID/ParentPid/Blocked/Reserved + WCHAR[260]`；`QW_STATS` 40 字节，含 `Flags` bit0=自我保护回调就绪、`ProtectedPid`）。

> 注意：用户态必须按 `CTL_CODE(0x22, 0x810..0x814, METHOD_BUFFERED, FILE_READ/WRITE_DATA)` 计算完整值，access 位位于 bit14-15，例如取事件为 `0x00226041`、下发规则为 `0x0022A044`。旧版本漏算 access 位会导致 `DeviceIoControl` 返回 `ERROR_INVALID_FUNCTION`。

Windows x64 的 `build-windows.yml` / `build-windows-task4.yml` 会先在 CI 重新编译驱动，再由 `kernel/sign-drivers.ps1` 签名（正式 EV 证书可用时走正式签名并 `signtool verify /pa`，否则回退测试自签名），然后覆盖 `native/kernel/*.sys` 后编译 Rust 核心，保证嵌入 DLL 的驱动与 `kernel/*.c` 同源。`Build Kernel Driver` 上传 `kernel/out/signing-mode.txt` 记录本次签名模式。

## 签名密钥（GitHub Actions Secrets）

- `QWGUARD_SIGN_PFX_BASE64`：EV/WHQL 代码签名证书 PFX 的 Base64；`QWGUARD_SIGN_PFX_PASSWORD`：PFX 密码。
- `QWGUARD_SIGN_CROSS_CERT_B64`：可选，交叉证书 `.cer` 的 Base64（传给 `signtool /ac`）。
- `QWGUARD_ELAM_PFX_BASE64` / `QWGUARD_ELAM_PFX_PASSWORD`：可选，微软 ELAM 审核通过后的专用 ELAM 证书；未提供时 ELAM 沿用主签名证书，但 Secure Boot 环境正式加载仍需微软 ELAM 证书和审核。
- `QWGUARD_SIGN_TIMESTAMP_URL`：可选，时间戳服务地址；默认 `http://timestamp.digicert.com`，设为 `none` 可关闭。

未配置正式密钥时 CI 仍会自动回退 `CN=QWGuard Test Driver` 测试自签名，不会阻塞构建；测试签名不能替代 EV + WHQL/Attestation 正式分发签名。

驱动之外，`installer/sign-windows-release.ps1` 在 `build-windows.yml`、`build-windows-task4.yml`、`build-windows-arm64.yml` 中复用同一组 Secrets，对 `QWGuard.exe`、`toolkit_native.dll`、可选 `qw_mcp.exe` 及三个安装包做 SHA-256 时间戳签名并 `signtool verify /pa`。未配置 `QWGUARD_SIGN_PFX_BASE64` 时跳过并输出 `unsigned-skipped` 模式文件。ELAM 专用证书仅使用时间戳参数，不会附带主证书交叉证书。

## 安装（需要管理员 + 测试签名）

当前产物用 CI 生成的自签名证书签名，仅用于测试。加载前在目标机执行：

```powershell
bcdedit /set testsigning on
# 重启后
sc.exe create QWGuardKernel type= kernel binPath= C:\Windows\System32\drivers\qwguard_kernel.sys start= demand
copy qwguard_kernel.sys C:\Windows\System32\drivers\qwguard_kernel.sys
sc.exe start QWGuardKernel
```

正式分发需要 EV 代码签名证书 + Microsoft Hardware Dev Center 的 WHQL/Attestation 签名；未签名的普通驱动无法在默认开启 Secure Boot 的 Win10/11 上加载。

## 卸载

```powershell
sc.exe stop QWGuardKernel
sc.exe delete QWGuardKernel
bcdedit /set testsigning off
```
## qwguard_wfp.sys（1.0.0，2026-12-20）
- 内核 WFP 呼出驱动：在 ALE_AUTH_CONNECT_V4 层按用户态下发的 IPv4 黑名单阻止出站连接。
- 控制设备 `\\.\QWGuardWfp`；IOCTL：GET_STATS `0x002260C0`（结构 QW_WFP_STATS 24 字节）、SET_IPS `0x0022A0C4`（结构 QW_WFP_IPS：Count+Reserved+64×ULONG）。
- 服务名 `QWGuardWfp`（kernel 类型，按需启动）；仅测试自签名，需测试签名模式 + 管理员权限。

## qwguard_elam.sys（1.0.0，2026-12-20）
- ELAM 早期启动驱动：boot 阶段注册 `IoRegisterBootDriverCallback`，将临时/下载/公共/回收站路径的启动驱动镜像标记为 `BdCbClassificationKnownBadImage`。
- 控制设备 `\\.\QWGuardElam`；IOCTL GET_STATS `0x00226100`（QW_ELAM_STATS：TotalImages u64 + Suspicious u64 + DriverVersion u32 + CallbackActive u32）。
- 服务名 `QWGuardElam`（boot 启动，Early-Launch 组）；正式加载必须由微软 ELAM 证书签名并通过审核。

## qwguard_hvm.sys（1.0.16，阶段十六，2026-12-29）
- 自研 HVM 驱动基础层：阶段一/二在只读探测 CPU 供应商、VT-x/SVM、`IA32_FEATURE_CONTROL`、VMCS 版本与大小、VMX 控制位、CR0/CR4 固定位、EPT/NPT 等能力；阶段三继续完成 VMX 启动规划：
  - 按 Intel SDM allowed-0/allowed-1 规则计算 Pin/Proc/Exit/Entry/Secondary 控制位（EPT、VPID、无限制客户机、IA-32e 客户机），规划 Host/Guest CR0/CR4；
  - 预分配并初始化 4KB VMXON 区域与 4KB VMCS 区域（写入 VMCS revision，**不执行 VMXON/VMPTRLD**）；
  - 构建 4GB 2MB 大页 EPT 恒等映射（PML4+PDPT+4×PD + 1 页 4KB 拆分预留共 7 页，EPTP 规划值 0x1E 标志）以及 AMD SVM/NPT VMCB 规划标记；
  - 阶段三本身不写 MSR、不修改 CR4、不执行 VMXON/VMRUN、不进入 VMX/SVM 根模式；预构建内存仅在驱动卸载时释放。
- 控制设备 `\\.\QWGuardHvm`；IOCTL GET_CAPS `0x00226140`（`QW_HVM_CAPS` 16×ULONG = 64 字节）、GET_DETAILS `0x00226144`（`QW_HVM_DETAILS` 24×ULONGLONG = 192 字节）、GET_PLAN `0x00226148`（`QW_HVM_PLAN` 25×ULONGLONG = 200 字节）、GET_SELFTEST `0x0022614C` / RUN_SELFTEST `0x0022A150`（`QW_HVM_SELFTEST` 30×ULONGLONG = 240 字节）、GET_LAUNCH `0x00226154` / RUN_LAUNCH `0x0022A158`（`QW_HVM_LAUNCH` 26×ULONGLONG = 208 字节）、GET_DISPATCH `0x0022615C` / RUN_DISPATCH `0x0022A160`（`QW_HVM_DISPATCH` 32×ULONGLONG = 256 字节）、GET_PERSIST `0x00226164` / RUN_PERSIST `0x0022A168` / STOP_PERSIST `0x0022A16C`（`QW_HVM_PERSIST` 40×ULONGLONG = 320 字节）、GET_PROTECT `0x00226170` / RUN_PROTECT `0x0022A174` / STOP_PROTECT `0x0022A178`（`QW_HVM_PROTECT` 48×ULONGLONG = 384 字节）、GET_GUARD `0x0022617C` / RUN_GUARD `0x0022A180` / STOP_GUARD `0x0022A184`（`QW_HVM_GUARD` 54×ULONGLONG = 432 字节）、GET_MSR `0x00226188` / RUN_MSR `0x0022A18C` / STOP_MSR `0x0022A190`（`QW_HVM_MSR` 54×ULONGLONG = 432 字节）、GET_IO `0x00226194` / RUN_IO `0x0022A198` / STOP_IO `0x0022A19C`（`QW_HVM_IO` 54×ULONGLONG = 432 字节）。
- 服务名 `QWGuardHvm`（kernel 类型，按需启动）；仅测试自签名，需要测试签名模式 + 管理员权限。应用内入口：工具合集 → 网络与安全 → “HVM 内核能力探测（阶段十六）”。
- 阶段二修正：纠正 `0x48C` 误读为 `0x48B PROCBASED_CTLS2` / `0x48C EPT_VPID_CAP`；阶段三进一步修正 capability MSR 位定义——`IA32_VMX_PROCBASED_CTLS2` 的 EPT/VPID/无限制客户机应读 allowed-1 位 33/37/39，`IA32_VMX_EPT_VPID_CAP` 的 4 级页表/WB/2MB/1GB/INVEPT/INVVPID 分别位于 bit6/14/16/17/20/32。完整根模式进入、VM-exit 分发与自保护策略仍需真机调试，当前阶段不冒充完整核晶 HVM 替代。
- 阶段四（显式触发，默认不执行）：新增 GET_SELFTEST `0x0022614C` / RUN_SELFTEST `0x0022A150`（输入必须为魔数 `0x51574D5854455354`，需管理员）。运行逻辑：在 HIGH_LEVEL 下保存 CR4 -> 置 CR4.VMXE -> `VMXON` -> `VMCLEAR` -> `VMPTRLD` -> 对 VMCS 字段 `GUEST_CR0`(0x6800) 做 `VMWRITE/VMREAD` 回路校验（失败时读取 VM-instruction error 0x4400）-> `VMCLEAR` -> `VMXOFF` -> 恢复原 CR4。若 CR4.VMXE 已为 1 或启动规划未就绪则拒绝执行；不启动客户机。该自检目前仅通过 Windows CI 编译/签名，未在支持 VT-x 的真实 Windows 硬件上执行验证。
- 阶段五（显式触发，默认不执行）：版本升至 1.0.4；`QW_HVM_SELFTEST` 扩展 FieldsWritten/FieldsVerified/FailedField/Eptp，在单核自检中批量写入并回读 18 个 VMCS 控制/CR/EPTP 字段（Pin/Proc/Exception bitmap/PF mask+match/CR3 target count/Exit/Exit MSR counts/Entry/Entry MSR count/Entry intr info/Secondary/EPTP/Guest CR0+CR4/Host CR0+CR4），失败记录 FailedField/返回码并走清理路径；仍不 VMLAUNCH。
- 阶段六（显式触发，默认不执行）：版本升至 1.0.5；在阶段五基础上预置完整 64 位客户机/宿主机 VMCS 状态并回读校验（约 99 个字段）：VM-execution 控制位/异常位图/EPTP/VPID/VMCS link pointer/MSR 与 IO 位图表；客户机 CR0/CR3/CR4、GDTR/IDTR/TR/LDTR、CS/SS/DS/ES/FS/GS 段属性与选择子、DR7、RFLAGS、RSP/RIP、EFER/PAT；宿主机 CR0/CR3/CR4、FS/GS base、GDTR/IDTR/TR、段选择子、SYSENTER、EFER/PAT、RSP 与 RIP。新增非分页可执行桩页与客户机/宿主机栈；`QW_HVM_SELFTEST` 新增 VmentryFields/GuestRip/HostRip/GuestRsp/HostRsp/GuestCr3/HostCr3/GuestEfer/HostEfer/VmentryPrepared 以及 FULLSTATE_WRITE_OK/FULLSTATE_VERIFY_OK 标志。仅在 Windows CI 编译/签名，未在真实 VT-x 硬件运行。
- 阶段七（显式触发，默认不执行）：版本升至 1.0.6；新增 8 页连续物理内存（限制在 4GB 内，MmAllocateContiguousMemorySpecifyCache MmCached 可执行）作为客户机 PML4/PDPT/PD/PT、代码页与栈页，客户机页表将 GVA `0x400000`/`0x401000` 映射到块内物理页，配合 EPT 4GB 恒等映射；客户机 CR4 清除 VMXE/PCID/LA57/OSXSAVE/PKE/CET/PKS，GuestCr3 指向客户机 PML4 PA，GuestRip=0x400000、GuestRsp=0x401F00。宿主机退出桩 `g_exec_stubs+0x80` 替换为真实代码（and rsp,-16; sub rsp,0x20; mov rax,&QwHvmExitHandler; call rax; int3），宿主 RSP 在专用栈顶。新增 GET_LAUNCH `0x00226154` / RUN_LAUNCH `0x0022A158`（输入魔数 `0x51574C41554E4348`，需管理员）：RUN_LAUNCH 用 `PsCreateSystemThread` 创建专用系统线程，IOCTL 线程等待最多 15 秒；线程在 HIGH_LEVEL 下置 CR4.VMXE -> VMXON -> VMCLEAR -> VMPTRLD -> 写入并回读 99 字段 -> 调 `__vmx_vmlaunch()`；VMLAUNCH 失败返回时读 VM_INSTRUCTION_ERROR(0x4400) 并清理；成功时客户机执行 `VMCALL; HLT; JMP $`，CPU 退出到真实宿主桩并调用 `QwHvmExitHandler`，读取 VM_EXIT_REASON(0x4402)/EXIT_QUALIFICATION(0x6400)/EXIT_INTR_INFO(0x4404)/GUEST_RIP(0x681E)/GUEST_RSP(0x681C)/GUEST_CR0(0x6800)/GUEST_CR4(0x6804)，随后 VMCLEAR -> VMXOFF -> 恢复 CR4 -> KeLowerIrql -> 终止系统线程。`QW_HVM_LAUNCH` 记录 VmxOnRc/VmClearRc/VmPtrLdRc/VmLaunchRc/VmInstructionError/VmExitReason/VmExitQualification/VmExitIntrInfo/GuestRipAtExit/GuestRspAtExit/GuestCr0/Cr4/Cr4Before/Cr4After/FieldsWritten/FieldsVerified/FailedField/ExitCount/Flags；Success 要求真实进入客户机、退出原因为 VMCALL(18) 且清理与 CR4 恢复成功。仍不持久驻留根模式、不拦截系统进程，仅在 Windows CI 编译/签名，未在真实 VT-x 硬件运行。
- 阶段八（显式触发，默认不执行）：版本升至 1.0.7；新增独立分发退出桩 `g_exec_stubs+0xA0`（调用 `QwDispatchExitHandler`）与 `g_exec_stubs+0xC0` 的 VMRESUME 薄封装（`vmresume; pushfq; pop rax; ret`，成功进入客户机不返回，失败返回 RFLAGS CF/ZF）。客户机代码页改写为 `mov eax,1; cpuid; vmcall; hlt; jmp $`：首次 CPUID 退出由分发表记录原因 10、校验客户机 RIP=0x400005、推进 2 字节到 VMCALL 并写回 `GUEST_RIP`(0x681E)，再 VMRESUME 返回客户机；随后 VMCALL(原因 18) 退出并 VMCLEAR/VMXOFF/恢复 CR4。新增 GET_DISPATCH `0x0022615C` / RUN_DISPATCH `0x0022A160`（输入魔数 `0x5157444953504154`，需管理员，复用互斥忙标志与 15 秒等待）：`QW_HVM_DISPATCH` 32×ULONGLONG=256 字节记录 ExitCount/ExitsHandled/First/LastExitReason/ReasonBitmap/LastGuestRip/LastQualification/LastIntrInfo/VmLaunchRc/VmResumeRc/VmInstructionError/FieldsWritten/Verified/Flags 等；Success 要求恰好 2 次退出、2 次分发、CPUID+VMCALL 标志、无失败标志且清理与 CR4 恢复成功。仍不持久驻留根模式、不拦截系统进程，仅在 Windows CI 编译/签名，未在真实 VT-x 硬件运行。
- 阶段九（显式触发，默认不执行）：版本升至 1.0.8；主控控制位追加 `HLT exiting`（bit7，按 allowed-0/allowed-1 修正，计划标志 `QW_HVM_PLAN_F_HLT_EXIT_PLAN`）。新增独立持久分发退出桩 `g_exec_stubs+0xE0`（调用 `QwPersistExitHandler`）与 `QwPersistThread`：专用系统线程在 HIGH_LEVEL 下完成 VMXON/VMCLEAR/VMPTRLD/VMCS 写入校验并 VMLAUNCH 后，客户机循环执行 `mov eax,1; cpuid; vmcall; hlt; jmp 0x400000`；`QwPersistExitHandler` 通过三原因分发表（CPUID 10 / VMCALL 18 / HLT 12）分别推进客户机 RIP（CPUID +2、VMCALL +3、HLT +1）并调用 `QwCallVmResume` 返回客户机，持续保持 VMX 根模式；每轮在 VMCALL 退出累计 `Iterations`，达到默认 64 轮或收到 STOP 请求后退出循环并 VMCLEAR/VMXOFF、恢复 CR4；不支持 HLT exiting 时自动切换为 CPUID+VMCALL 循环并标记 `HLT_UNAVAILABLE`。新增 GET_PERSIST `0x00226164` / RUN_PERSIST `0x0022A168` / STOP_PERSIST `0x0022A16C`（输入魔数 `0x5157505253544553`，需管理员，RUN 等待最多 20 秒）：`QW_HVM_PERSIST` 40×ULONGLONG=320 字节，记录 Launched/Running/Success/StopReason/Iterations/TargetIterations/CPUID/VMCALL/HLT 退出计数、ExitCount/ExitsHandled、ReasonBitmap、VmLaunchRc/VmResumeRc/VmInstructionError、StartTick/EndTick、Flags 等；`Success` 要求达到 64 轮、三类退出计数与总退出数守恒、无失败标志且清理/CR4 恢复成功。仅在 Windows CI 编译/签名，未在真实 VT-x 硬件运行；仍只在专用线程内短暂驻留根模式、不拦截系统进程，不是完整核晶 HVM 替代。

- 阶段十（显式触发，默认不执行）：版本升至 1.0.10；新增完整客户机 GPR 保存/恢复桩（退出桩 `g_exec_stubs+0x180` 落盘 15 个 GPR 到同页 `0x200` 保存区，恢复桩 `g_exec_stubs+0x100` 在 VMRESUME 前恢复全部 GPR，`0x1F0` 存放处理函数指针）。新增 `QwProtectThread` 与 `QwProtectExitHandler`：客户机每轮装载 10 个不变 GPR 模式，依次执行 CPUID leaf 0 / 1 / 0x40000000 / 0x40000099 / 0x40000001、VMCALL、HLT 并跳回；处理函数仿真 CPUID：leaf 1 清除 ECX[31] 隐藏 hypervisor 位，leaf 0x40000000 返回自有签名 “QWGuardHVM  ”，leaf 0x40000001 返回接口 0x000A0001..0x000A0004，其余 hypervisor leaf 0x40000002..0x4FFFFFFF 全零阻断，其他 leaf 透传；每次退出按 2 字节指令长度推进 CPUID RIP（兼容保存 RIP 指向指令首或下一条），VMCALL/HLT 同理校验站点地址。VMCALL 退出时校验全部 15 个 GPR（4 个 CPUID 输出 + 11 个测试模式）跨退出保持并累计 GprChecks/GprMismatches，达到默认 16 轮或收到 STOP 请求后 VMCLEAR/VMXOFF/恢复 CR4；不支持 HLT exiting 时把客户机 HLT 替换为 NOP 并标记 `HLT_UNAVAILABLE`。新增 GET_PROTECT `0x00226170` / RUN_PROTECT `0x0022A174` / STOP_PROTECT `0x0022A178`（输入魔数 `0x515750524F544543`，需管理员，RUN 等待最多 20 秒）：`QW_HVM_PROTECT` 48×ULONGLONG=384 字节，记录轮次、CPUID/VMCALL/HLT 退出计数、Leaf1/Vendor/Interface/Blocked/Passthrough 计数、HypervisorBitSeen、GprChecks/GprMismatches、VMX 返回码、步骤与 Flags 等；Success 要求 16 轮、5 类 CPUID 站点各 16 次、GPR 校验全通过、无失败标志且清理/CR4 恢复成功。仅在 Windows CI 编译/签名，未在真实 VT-x 硬件运行；仍只在专用线程内短暂驻留根模式、不拦截系统进程，不是完整核晶 HVM 替代。

- 阶段十一（显式触发，默认不执行）：版本升至 1.0.11；新增 EPT 4KB 拆分写保护守卫自检。`g_ept` 预留第 7 页作为 4KB 拆分页表；客户机页表新增 GVA `0x402000` 映射到块内第 7 页（物理数据页，初始哨兵 `0x1122334455667788`）。`QwGuardThread` 在 VMCS 字段写入/回读完成后，把该数据页所在 2MB EPT 大页项拆为 4KB PT（512 个 PTE，`0x37` WB/RWX），把目标 PTE 改为 `0x35`（清除 W 位），写入新 PDE 后经 `g_exec_stubs+0x300` 的 `INVEPT rax, [rcx]` 单上下文刷新；客户机循环执行固定 148 字节代码：装载哨兵/地址并读取数据页、执行 `mov [rcx],rdx` 触发 EPT violation（RIP `0x400021`），处理函数校验 qualification 写位、线性地址 `0x402000`、GPA 与 RIP 后跳过 3 字节写指令（RIP→`0x400024`），再 VMCALL（`0x40008B`）校验全部 15 个 GPR 与哨兵未变；默认 16 轮后（或 STOP）先把原 2MB EPT PDE 写回并再次 INVEPT 恢复，再 `QwVmxCleanupCore` 执行 VMCLEAR/VMXOFF/CR4 恢复。`Success` 要求 16 轮、EPT 违规 16 次、VMCALL 16 次、退出总数 32 且全部处理、写拦截/哨兵完整/GPR 保持/EPT 拆分与恢复/INVEPT 均置位且无失败标志。新增 GET_GUARD `0x0022617C` / RUN_GUARD `0x0022A180` / STOP_GUARD `0x0022A184`（输入魔数 `0x3144524155475751`，需管理员，RUN 等待最多 20 秒）：`QW_HVM_GUARD` 54×ULONGLONG=432 字节，记录轮次、EPT 违规/VMCALL/退出计数、数据页 GPA、2MB 基址、PD/PT 索引、拆分前后 PDE/PTE 与回读、哨兵初始/违规/最终值、GPR 校验与错配、退出原因、VMX 返回码、步骤与 Flags 等。仅在 Windows CI 编译/签名，未在真实 VT-x 硬件运行；仍只在专用线程内短暂驻留根模式、不拦截系统进程，不是完整核晶 HVM 替代。
- 阶段十二（显式触发，默认不执行）：版本升至 1.0.12；新增 MSR 位图拦截与 RDMSR/WRMSR 仿真自检。CPU 允许主控 bit28（Use MSR Bitmaps）时，在启动规划中分配一页 4KB MSR 位图（物理地址写入 VMCS 字段 0x2004，ProcBasedCtls 置位 bit28），默认全零不拦截；`QwMsrThread` 在 VMCS 字段写入/回读校验后置位 `IA32_FEATURE_CONTROL`（0x3A）读区位图字节 7 掩码 0x04 与写区字节 2055 掩码 0x04。客户机循环执行固定 153 字节代码：设置 RCX=0x3A、EAX=EDX=0 → `rdmsr`；处理函数校验客户机 RIP、RCX 与预置 GPR，仿真返回 0（隐藏 VMX/VMXON 能力）并推进 RIP；客户机把返回的 RAX/RDX 复制到 RBX/RSI 后执行 `mov eax,0xDEADBEEF; mov edx,0x12345678; wrmsr`，处理函数校验写尝试值并跳过写指令，同时核对宿主机 `IA32_FEATURE_CONTROL` 前后未变；随后装载全部 GPR 标记并 VMCALL，处理函数校验 15 个 GPR、写尝试值与仿真返回值（RBX/RSI），默认 16 轮或 STOP 后清空位图、VMCLEAR/VMXOFF 并恢复 CR4。`Success` 要求 16 轮、RDMSR/WRMSR/VMCALL 各 16 次、退出总数 48 且全部处理、位图读写位/仿真隐藏 MSR 未变/GPR 保持/清理与 CR4 恢复均置位且无失败标志。新增 GET_MSR `0x00226188` / RUN_MSR `0x0022A18C` / STOP_MSR `0x0022A190`（输入魔数 `0x51574D5352485954`，需管理员，RUN 等待最多 20 秒）：`QW_HVM_MSR` 54×ULONGLONG=432 字节，记录 RDMSR/WRMSR/VMCALL 计数、位图地址与位掩码、宿主机 MSR 前后值、仿真返回与观察值、写尝试 EAX/EDX、GPR 校验、VMX 返回码、步骤与 Flags 等。仅在 Windows CI 编译/签名，未在真实 VT-x 硬件运行；仍只在专用线程内短暂驻留根模式、不拦截系统进程，不是完整核晶 HVM 替代。
- 阶段十四（显式触发，默认不执行）：版本升至 1.0.14；新增 CR0/CR4 写保护拦截自检。`QwCrThread` 在 VMCS 字段写入/回读校验后配置 CR0 guest/host mask/read shadow（字段 0x6000/0x6004，屏蔽 CR0.WP 位 16）与 CR4 guest/host mask/read shadow（字段 0x6002/0x6006，屏蔽 CR4.PGE 位 7），把客户机 CR0.WP 与 CR4.PGE 交由宿主机所有。客户机循环执行固定 176 字节代码：读取 CR0 后 `btr rax,16; mov cr0,rax` 触发 CR access 退出（原因 28，退出资格低 6 位/GP=RAX），处理函数校验退出资格、确认客户机 CR0 未变并推进 RIP；再读取 CR4 后 `btr rax,7; mov cr4,rax` 触发第二次 CR access 退出，处理函数校验 CR4 未变并推进 RIP；随后回读 CR0/CR4（受保护位仍为 1）、装载 13 个 GPR 标记并 VMCALL，校验全部 15 个 GPR（含 RSI=CR0 回读、RDI=CR4 回读）与客户机 CR0/CR4 未变，默认 16 轮或 STOP 后 VMCLEAR/VMXOFF 并恢复 CR4。`Success` 要求 16 轮、CR0/CR4/VMCALL 各 16 次、退出总数 48 且全部处理、CR0/CR4 写尝试各阻止 16 次、mask 就绪/CR 保持/GPR 保持/退出资格匹配/清理与 CR4 恢复均置位且无失败标志。新增 GET_CR `0x002261A0` / RUN_CR `0x0022A1A4` / STOP_CR `0x0022A1A8`（输入魔数 `0x51574352484D3031`，需管理员，RUN 等待最多 20 秒）：`QW_HVM_CR` 54×ULONGLONG=432 字节，记录 CR0/CR4 退出计数、mask/read shadow、客户机 CR0/CR4 前后值、被拦截尝试值、回读值、退出资格、阻止计数、GPR 校验、VMX 返回码、步骤与 Flags 等。仅在 Windows CI 编译/签名，未在真实 VT-x 硬件运行；仍只在专用线程内短暂驻留根模式、不拦截系统进程，不是完整核晶 HVM 替代。
- 阶段十六（显式触发，默认不执行）：版本升至 1.0.16；新增 VM-entry 事件注入自检。`QwInjThread` 在客户机代码页 0x400000 写入 `vmcall; jmp $`，在 0x400200 写入处理桩 `inc qword ptr [0x402800]; vmcall`（VMCALL 位于 0x400208），在数据页 0x402000 偏移 0x30 安装向量 3 的 64 位中断门（selector 0x10、type_attr 0x8E、offset 0x400200），清零客户机栈页并把入口 GuestRIP 设为 0x400000、GuestRSP 设为 0x401F00。除执行 `QwBuildVmcsFields` 全量字段写入/回读外，覆盖异常位图为 0x40（仅 #UD，保证注入的 #BP bit3=0 不被拦截）、Guest IDTR base=0x402000 / limit=0xFFF、GuestRIP/RSP 及 VM-entry 中断信息字段 0x4016=0x80000303（有效位 1、向量 3、硬件异常类型、无错误码），全部回读校验。`VMLAUNCH` 及每次 `VMRESUME` 前都重新写入 GuestRIP=0x400000、GuestRSP=0x401F00、0x4016=0x80000303。客户机收到注入的 #BP 后经 IDT 跳转到处理桩，执行内存计数自增与 VMCALL（退出原因 18）；处理函数校验 VMCALL RIP 为 0x400208/0x40020B、内存计数等于轮次+1、GuestRSP 位于客户机栈页 [0x401E00,0x401F00] 且 8 字节对齐、栈顶返回 RIP=0x400000 且 CS=0x10，默认 16 轮或 STOP 后 VMCLEAR/VMXOFF 并恢复 CR4。`Success` 要求 16 轮、VMCALL 16 次、处理桩命中 16 次、退出总数 16 且全部处理、事件注入 16 次、内存计数 16、IDT/事件字段/异常位图回读一致、栈帧 RIP/CS 匹配、清理与 CR4 恢复成功且无失败标志。新增 GET_INJ `0x002261B8` / RUN_INJ `0x0022A1BC` / STOP_INJ `0x0022A1C0`（输入魔数 `0x5157494E4A435431`，需管理员，RUN 等待最多 20 秒）：`QW_HVM_INJ` 54×ULONGLONG=432 字节，记录事件注入计数、处理桩命中/计数/栈帧、事件字段与 IDT 回读、VMX 返回码、步骤与 Flags 等。仅在 Windows CI 编译/签名，未在真实 VT-x 硬件运行；仍只在专用线程内短暂驻留根模式、不拦截系统进程，不是完整核晶 HVM 替代。
- 阶段十五（显式触发，默认不执行）：版本升至 1.0.15；新增异常位图 #UD 拦截自检。`QwExThread` 在 VMCS 字段写入/回读校验后读取默认异常位图（QwBuildVmcsFields 写为全 1），改写为仅拦截 #UD（向量 6，bit6=0x40）并回读校验。客户机循环执行固定 178 字节代码：先装载 15 个 GPR 标记（RAX=0x1111111111111100），顺序执行 `UD2`（0x4000A0）、`NOP`、`UD2`（0x4000A3）、`MOV RAX,0x11111111111111A0`、`VMCALL`（0x4000AF）。首次 UD2 触发异常退出（原因 0；退出中断信息 0x4404 校验低 12 位与有效位为 0x80000306：向量 6、类型 3 硬件异常、有效位 1、无错误码），处理函数确认 15 个 GPR 标记未变并将 GUEST_RIP 推进到 0x4000A2；第二条 UD2 同样触发退出并推进到 0x4000A5；随后客户机写入 RAX 最终标记并 VMCALL，校验全部 15 个 GPR，默认 16 轮或 STOP 后 VMCLEAR/VMXOFF 并恢复 CR4。`Success` 要求 16 轮、异常退出 32 次（首/次 UD2 各 16）、VMCALL 16 次、退出总数 48 且全部处理、GPR 校验 48 次无错配、异常位图 0x40 回读一致、向量/中断信息/RIP 匹配、清理与 CR4 恢复成功且无失败标志。新增 GET_EX `0x002261AC` / RUN_EX `0x0022A1B0` / STOP_EX `0x0022A1B4`（输入魔数 `0x5157455843505431`，需管理员，RUN 等待最多 20 秒）：`QW_HVM_EX` 51×ULONGLONG=408 字节，记录异常/UD2/VMCALL 退出计数、异常位图与回读、默认位图、UD2 退出资格/中断信息/向量/RIP、VMCALL RIP、GPR 校验与错配、VMX 返回码、步骤与 Flags 等。仅在 Windows CI 编译/签名，未在真实 VT-x 硬件运行；仍只在专用线程内短暂驻留根模式、不拦截系统进程，不是完整核晶 HVM 替代。
- 阶段十三（显式触发，默认不执行）：版本升至 1.0.13；新增 I/O 端口位图拦截与 IN/OUT 指令仿真自检。CPU 允许主控 bit24（Use I/O Bitmaps）时，启动规划分配 2 页连续 4KB 位图（IO_BITMAP_A/IO_BITMAP_B，物理地址写入 VMCS 字段 0x2000/0x2002，ProcBasedCtls 置位 bit24），默认全零不拦截；`QwIoThread` 在 VMCS 字段写入/回读校验后置位端口 0x80 在位图 A 字节 16 的掩码 0x01。客户机循环执行固定 151 字节代码：`mov rax,0x1111111111111100; mov edx,0x80; in al,dx` 触发 I/O 指令退出（原因 30），处理函数校验退出资格低 16 位端口号与位图位，仿真 IN 返回值 0x5A 并写回客户机 RAX，再执行 `mov rbx,rax; mov al,0xA5; out dx,al`，处理函数校验 RAX/RBX/RDX 前置值并跳过 OUT 写指令；随后装载全部 GPR 标记并 VMCALL，校验 15 个 GPR（RAX=0x11111111111111A5、RBX=0x111111111111115A、RDX=0x80 等）与仿真值，默认 16 轮或 STOP 后清空位图位、VMCLEAR/VMXOFF 并恢复 CR4。`Success` 要求 16 轮、IN/OUT/VMCALL 各 16 次、退出总数 48 且全部处理、位图位就绪/IN 仿真/OUT 跳过/端口匹配/GPR 保持/清理与 CR4 恢复均置位且无失败标志。新增 GET_IO `0x00226194` / RUN_IO `0x0022A198` / STOP_IO `0x0022A19C`（输入魔数 `0x5157494F424D5031`，需管理员，RUN 等待最多 20 秒）：`QW_HVM_IO` 54×ULONGLONG=432 字节，记录 IN/OUT/VMCALL 与总退出计数、IO_BITMAP_A/B 物理地址、端口/位图字节与掩码、IN/OUT 退出资格、IN 前后 RAX 与仿真值、OUT 写尝试 RAX、VMCALL 观察 RAX/RBX/RDX、写跳过计数、GPR 校验、VMX 返回码、步骤与 Flags 等。仅在 Windows CI 编译/签名，未在真实 VT-x 硬件运行；仍只在专用线程内短暂驻留根模式、不拦截系统进程，不是完整核晶 HVM 替代。
