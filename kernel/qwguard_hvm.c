// QWGuard HVM 硬件虚拟化驱动（阶段十七：监控陷阱标志 MTF 单步执行自检，Windows x64）
//
// 说明：本文件是自研核晶式 HVM 驱动的基础层。阶段一/二完成供应商、VMX/SVM、
// EPT/NPT、VMCS 版本/大小、VMX 控制位、CR0/CR4 固定位等硬件虚拟化能力探测；
// 阶段三在只读探测之上继续做 VMX 启动规划：按 CPU 能力 MSR 计算合法的 VMX
// 控制位、预分配并初始化 VMXON/VMCS 区域、构建 4GB 2MB 大页 EPT 恒等映射。
// 默认路径仍不执行 VMXON/VMRUN、不写 MSR/CR4；阶段四新增“管理员显式触发”的
// 单核 VMX 操作自检：短暂设置 CR4.VMXE，执行 VMXON -> VMCLEAR -> VMPTRLD ->
// VMWRITE/VMREAD 校验 -> VMCLEAR -> VMXOFF，并恢复原 CR4；阶段五把单字段校验
// 扩展为 18 个 VMCS 控制/CR/EPTP 字段的批量初始化与回读校验；阶段六继续把
// 完整 64 位客户机/宿主机状态（段寄存器、GDTR/IDTR/TR、CR3/EFER/PAT、栈与
// RIP 桩等）批量写入 VMCS 并回读校验；阶段七新增独立的受控 VMLAUNCH 动作：
// 在专用系统线程上执行单核 VMLAUNCH，客户机仅执行 VMCALL 触发 VM-exit，真实
// 退出桩调用 C 处理函数记录退出原因、清理 VMX 状态并终止线程；阶段八在阶段七
// 基础上新增受控多退出分发：客户机先执行 CPUID 触发 VM-exit，分发处理函数记录
// 并推进客户机 RIP 后通过 VMRESUME 返回客户机，再由 VMCALL 触发出本次会话的最后
// 一次 VM-exit 并清理；不持久驻留根模式、不拦截系统进程，预构建对象只在卸载时释放。
// 阶段十在阶段九之上加入完整客户机通用寄存器保存/恢复（15 个 GPR）与保护策略分发：
// 客户机多轮执行 CPUID 探针，退出处理函数仿真 CPUID（屏蔽 leaf1 ECX[31] 隐藏 hypervisor
// 位、提供 0x40000000/0x40000001 自有签名与接口、阻断未知 hypervisor leaf），并在
// VMCALL 退出时校验全部 GPR 跨退出保持，随后推进 RIP 并 VMRESUME，达到轮次上限后清理。
// 阶段十一新增 EPT 写保护守卫自检：把 4GB 大页 EPT 中客户机数据页所在 2MB 项拆分为
// 4KB 页表，清除目标页 EPT W 位并经 INVEPT 刷新；客户机尝试写入该页触发 EPT violation，
// 处理函数校验写访问/客户机线性地址/GPA 后跳过写指令并校验页面数据未变，随后 VMCALL
// 复核 GPR 跨退出保持并多轮循环，结束后恢复 EPT 原大页项并清理。
// 阶段十三新增 I/O 端口位图拦截自检：启用主控 Use I/O Bitmaps 并配置 IO_BITMAP_A/B，
// 客户机循环执行 IN AL,DX / OUT DX,AL 触发 I/O instruction VM-exit，处理函数校验
// 退出资格端口号与位图位，仿真 IN 返回值并跳过 OUT 写指令，随后 VMCALL 校验 15 个 GPR
// 与仿真值，达到轮次上限后清空位图位并 VMXOFF/恢复 CR4。
//
// 阶段十四新增 CR0/CR4 写保护拦截自检：通过 CR0/CR4 guest/host mask 与 read shadow
// 把客户机 CR0.WP 与 CR4.PGE 设为宿主机所有，客户机尝试清除时触发 CR access 退出，
// 处理函数校验退出资格、阻止修改并推进 RIP，随后 VMCALL 校验 15 个 GPR 与 CR 状态。
//
// 阶段十五新增异常位图 #UD 拦截自检：把 VMCS 异常位图（字段 0x4004）改写为仅拦截
// #UD（向量 6，bit6=0x40）并回读校验；客户机装载 15 个 GPR 标记后顺序执行两条 UD2
// 指令，处理函数校验异常退出原因 0、退出中断信息（向量 6、硬件异常类型、有效位）
// 与客户机 RIP，跳过 2 字节 UD2 后 VMRESUME，再由 VMCALL 校验 GPR 保持，16 轮后清理。
//
// 阶段十六新增 VM-entry 事件注入自检：保持异常位图仅拦截 #UD，把 Guest IDTR 指向
// 客户机数据页 0x402000（limit 0xFFF）并安装向量 3 的 64 位中断门（offset 0x400200）；
// 入口前向 VM-entry 中断信息字段（0x4016）写入 #BP（向量 3、硬件异常类型、有效位 1，
// 0x80000303）；客户机 IDT 处理桩执行 inc qword ptr [0x402800] 与 VMCALL，处理函数
// 校验返回值计数、栈帧 RIP=0x400000/CS=0x10，并重置 GuestRIP/RSP 与事件字段后
// VMRESUME 进行 16 轮，结束后 VMCLEAR/VMXOFF 并恢复 CR4。
//
// 阶段十七新增监控陷阱标志（MTF）单步执行自检：启用主控 bit27（监控陷阱标志），
// 客户机每轮按序执行 NOP、inc qword ptr [0x402800]、NOP、NOP、VMCALL；前四条
// 指令每条执行后触发 MTF VM-exit（原因 37），处理函数校验客户机 RIP 与内存计数，
// 清除并回读 MTF 位后重新启用 VMRESUME 单步，VMCALL（原因 18）时复核计数并重置
// GuestRIP/RSP 进入下一轮，完成 16 轮后恢复主控位、VMCLEAR/VMXOFF 并恢复 CR4。
//
// 安全约束：仅在确认 CPUID 支持 VMX/SVM 后才读取对应 MSR；驱动不写 MSR、
// 不修改 CR4，也不拦截系统进程。测试环境需要管理员 + 测试签名加载。

#include <ntddk.h>
#include <intrin.h>

#define QW_HVM_DEVICE_NAME L"\\Device\\QWGuardHvm"
#define QW_HVM_DOS_NAME    L"\\DosDevices\\QWGuardHvm"
#define QW_HVM_VERSION       0x00020000UL
#define QW_HVM_STAGE_CAPS    2UL
#define QW_HVM_STAGE_PLAN    3UL
#define QW_HVM_STAGE_VMCS    5UL
#define QW_HVM_STAGE_FULLSTATE 6UL
#define QW_HVM_STAGE_LAUNCH  7UL
#define QW_HVM_STAGE_DISPATCH 8UL
#define QW_HVM_STAGE_PERSIST 9UL
#define QW_HVM_STAGE_PROTECT 10UL
#define QW_HVM_STAGE_GUARD   11UL
#define QW_HVM_STAGE_MSR     12UL
#define QW_HVM_STAGE_IO      13UL
#define QW_HVM_STAGE_CR      14UL
#define QW_HVM_STAGE_EX      15UL
#define QW_HVM_STAGE_INJ     16UL
#define QW_HVM_STAGE_MTF     17UL
#define QW_HVM_STAGE_PAUSE   18UL
#define QW_HVM_STAGE_MWAIT   19UL
#define QW_HVM_STAGE_HLT     20UL
#define QW_HVM_STAGE_RDTSC   21UL
#define QW_HVM_STAGE_TIMER   22UL
#define QW_HVM_STAGE_WBINVD  23UL
#define QW_HVM_STAGE_XSETBV  24UL
#define QW_HVM_STAGE_RDSEED  25UL
#define QW_HVM_STAGE_RDRAND  26UL
#define QW_HVM_STAGE_RDTSCP  27UL
#define QW_HVM_STAGE_INVPCID 28UL
#define QW_HVM_STAGE_RDPMC   29UL
#define QW_HVM_STAGE_MONITOR 30UL
#define QW_HVM_STAGE_INVLPG  31UL
#define QW_HVM_STAGE_SGDT    32UL
#define QW_HVM_DETAILS_VER   0x00020000ULL
#define QW_HVM_PLAN_VER      0x00030000ULL
#define QW_HVM_SELFTEST_VER  0x00060000ULL
#define QW_HVM_LAUNCH_VER    0x00070000ULL
#define QW_HVM_DISPATCH_VER  0x00080000ULL
#define QW_HVM_PERSIST_VER   0x00090000ULL
#define QW_HVM_PROTECT_VER   0x000A0000ULL
#define QW_HVM_GUARD_VER     0x000B0000ULL
#define QW_HVM_MSR_VER       0x000C0000ULL
#define QW_HVM_IO_VER        0x000D0000ULL
#define QW_HVM_CR_VER        0x000E0000ULL
#define QW_HVM_EX_VER        0x000F0000ULL
#define QW_HVM_INJ_VER       0x00100000ULL
#define QW_HVM_MTF_VER       0x00110000ULL
#define QW_HVM_PAUSE_VER     0x00120000ULL
#define QW_HVM_MWAIT_VER     0x00130000ULL
#define QW_HVM_HLT_VER       0x00140000ULL
#define QW_HVM_RDTSC_VER     0x00150000ULL
#define QW_HVM_TIMER_VER     0x00160000ULL
#define QW_HVM_WBINVD_VER    0x00170000ULL
#define QW_HVM_XSETBV_VER    0x00180000ULL
#define QW_HVM_RDSEED_VER    0x00190000ULL
#define QW_HVM_RDRAND_VER    0x001A0000ULL
#define QW_HVM_RDTSCP_VER    0x001B0000ULL
#define QW_HVM_INVPCID_VER   0x001C0000ULL
#define QW_HVM_RDPMC_VER     0x001D0000ULL
#define QW_HVM_MONITOR_VER   0x001E0000ULL
#define QW_HVM_INVLPG_VER    0x001F0000ULL
#define QW_HVM_SGDT_VER      0x00200000ULL
#define QW_HVM_SELFTEST_MAGIC 0x51574D5854455354ULL
#define QW_HVM_LAUNCH_MAGIC   0x51574C41554E4348ULL
#define QW_HVM_DISPATCH_MAGIC 0x5157444953504154ULL
#define QW_HVM_PERSIST_MAGIC  0x5157505253544553ULL
#define QW_HVM_PROTECT_MAGIC  0x515750524F544543ULL
#define QW_HVM_GUARD_MAGIC    0x3144524155475751ULL
#define QW_HVM_MSR_MAGIC      0x51574D5352485954ULL
#define QW_HVM_IO_MAGIC       0x5157494F424D5031ULL
#define QW_HVM_CR_MAGIC       0x51574352484D3031ULL
#define QW_HVM_EX_MAGIC       0x5157455843505431ULL
#define QW_HVM_INJ_MAGIC      0x5157494E4A435431ULL
#define QW_HVM_MTF_MAGIC      0x51574D5446535431ULL
#define QW_HVM_PAUSE_MAGIC    0x5157504155534531ULL
#define QW_HVM_MWAIT_MAGIC    0x51574D5741495431ULL
#define QW_HVM_HLT_MAGIC      0x5157484C54535431ULL
#define QW_HVM_RDTSC_MAGIC    0x5157524454534331ULL
#define QW_HVM_TIMER_MAGIC    0x5157544D52535431ULL
#define QW_HVM_WBINVD_MAGIC   0x51575742494E5644ULL
#define QW_HVM_XSETBV_MAGIC   0x5157585345544256ULL
#define QW_HVM_RDSEED_MAGIC   0x5157524453454544ULL
#define QW_HVM_RDRAND_MAGIC   0x51575244524E4431ULL
#define QW_HVM_RDTSCP_MAGIC   0x5157545343503237ULL
#define QW_HVM_INVPCID_MAGIC  0x5157494E56504344ULL
#define QW_HVM_RDPMC_MAGIC    0x51575244504D4331ULL
#define QW_HVM_MONITOR_MAGIC  0x51574D4F4E495431ULL
#define QW_HVM_INVLPG_MAGIC   0x5157494E564C4731ULL
#define QW_HVM_SGDT_MAGIC     0x5157534744543231ULL
#define QW_HVM_TIMER_BIT      (1ULL << 5)
#define QW_HVM_TIMER_DEFAULT_ITERS 16ULL
#define QW_HVM_TIMER_VALUE    0x2000ULL
#define QW_HVM_TIMER_GUEST_RIP 0x400000ULL
#define QW_HVM_TIMER_GUEST_RSP 0x401F00ULL
#define QW_HVM_WBINVD_DEFAULT_ITERS 16ULL
#define QW_HVM_WBINVD_BIT (1ULL << 6)
#define QW_HVM_WBINVD1_RIP 0x400000ULL
#define QW_HVM_WBINVD1_NEXT 0x400002ULL
#define QW_HVM_WBINVD2_RIP 0x400002ULL
#define QW_HVM_WBINVD2_NEXT 0x400004ULL
#define QW_HVM_WBINVD_VMCALL_RIP 0x400004ULL
#define QW_HVM_WBINVD_VMCALL_NEXT 0x400007ULL
#define QW_HVM_WBINVD_GUEST_RIP 0x400000ULL
#define QW_HVM_WBINVD_GUEST_RSP 0x401F00ULL
#define QW_HVM_WBINVD_STEPS_PER_ROUND 2ULL
#define QW_HVM_WBINVD_ENTRIES_PER_ROUND 3ULL
#define QW_HVM_XSETBV_DEFAULT_ITERS 16ULL
#define QW_HVM_XSETBV_BIT (1ULL << 20)
#define QW_HVM_XSETBV1_RIP 0x400000ULL
#define QW_HVM_XSETBV1_NEXT 0x400003ULL
#define QW_HVM_XSETBV2_RIP 0x400003ULL
#define QW_HVM_XSETBV2_NEXT 0x400006ULL
#define QW_HVM_XSETBV_VMCALL_RIP 0x400006ULL
#define QW_HVM_XSETBV_VMCALL_NEXT 0x400009ULL
#define QW_HVM_XSETBV_GUEST_RIP 0x400000ULL
#define QW_HVM_XSETBV_GUEST_RSP 0x401F00ULL
#define QW_HVM_XSETBV_STEPS_PER_ROUND 2ULL
#define QW_HVM_XSETBV_ENTRIES_PER_ROUND 3ULL
#define QW_HVM_RDSEED_DEFAULT_ITERS 16ULL
#define QW_HVM_RDSEED_BIT (1ULL << 16)
#define QW_HVM_RDSEED1_RIP 0x400000ULL
#define QW_HVM_RDSEED1_NEXT 0x400003ULL
#define QW_HVM_RDSEED2_RIP 0x400003ULL
#define QW_HVM_RDSEED2_NEXT 0x400006ULL
#define QW_HVM_RDSEED_VMCALL_RIP 0x400006ULL
#define QW_HVM_RDSEED_VMCALL_NEXT 0x400009ULL
#define QW_HVM_RDSEED_GUEST_RIP 0x400000ULL
#define QW_HVM_RDSEED_GUEST_RSP 0x401F00ULL
#define QW_HVM_RDSEED_STEPS_PER_ROUND 2ULL
#define QW_HVM_RDSEED_ENTRIES_PER_ROUND 3ULL
#define QW_HVM_RDRAND_DEFAULT_ITERS 16ULL
#define QW_HVM_RDRAND_BIT (1ULL << 11)
#define QW_HVM_RDRAND1_RIP 0x400000ULL
#define QW_HVM_RDRAND1_NEXT 0x400003ULL
#define QW_HVM_RDRAND2_RIP 0x400003ULL
#define QW_HVM_RDRAND2_NEXT 0x400006ULL
#define QW_HVM_RDRAND_VMCALL_RIP 0x400006ULL
#define QW_HVM_RDRAND_VMCALL_NEXT 0x400009ULL
#define QW_HVM_RDRAND_GUEST_RIP 0x400000ULL
#define QW_HVM_RDRAND_GUEST_RSP 0x401F00ULL
#define QW_HVM_RDRAND_STEPS_PER_ROUND 2ULL
#define QW_HVM_RDRAND_ENTRIES_PER_ROUND 3ULL
#define QW_HVM_RDTSCP_DEFAULT_ITERS 16ULL
#define QW_HVM_RDTSCP_BIT (1ULL << 3)
#define QW_HVM_RDTSCP1_RIP 0x400000ULL
#define QW_HVM_RDTSCP1_NEXT 0x400003ULL
#define QW_HVM_RDTSCP2_RIP 0x400003ULL
#define QW_HVM_RDTSCP2_NEXT 0x400006ULL
#define QW_HVM_RDTSCP_VMCALL_RIP 0x400006ULL
#define QW_HVM_RDTSCP_VMCALL_NEXT 0x400009ULL
#define QW_HVM_RDTSCP_GUEST_RIP 0x400000ULL
#define QW_HVM_RDTSCP_GUEST_RSP 0x401F00ULL
#define QW_HVM_RDTSCP_STEPS_PER_ROUND 2ULL
#define QW_HVM_RDTSCP_ENTRIES_PER_ROUND 3ULL
#define QW_HVM_INVPCID_DEFAULT_ITERS 16ULL
#define QW_HVM_INVPCID_BIT (1ULL << 12)
#define QW_HVM_INVPCID1_RIP 0x400007ULL
#define QW_HVM_INVPCID1_NEXT 0x40000CULL
#define QW_HVM_INVPCID2_RIP 0x40000CULL
#define QW_HVM_INVPCID2_NEXT 0x400011ULL
#define QW_HVM_INVPCID_VMCALL_RIP 0x400011ULL
#define QW_HVM_INVPCID_VMCALL_NEXT 0x400014ULL
#define QW_HVM_INVPCID_GUEST_RIP 0x400000ULL
#define QW_HVM_INVPCID_GUEST_RSP 0x401F00ULL
#define QW_HVM_INVPCID_STEPS_PER_ROUND 2ULL
#define QW_HVM_INVPCID_ENTRIES_PER_ROUND 3ULL
#define QW_HVM_SGDT_DEFAULT_ITERS 16ULL
#define QW_HVM_SGDT_BIT (1ULL << 2)
#define QW_HVM_SGDT1_RIP 0x400005ULL
#define QW_HVM_SGDT1_NEXT 0x400008ULL
#define QW_HVM_SGDT2_RIP 0x400008ULL
#define QW_HVM_SGDT2_NEXT 0x40000BULL
#define QW_HVM_SGDT_VMCALL_RIP 0x40000BULL
#define QW_HVM_SGDT_VMCALL_NEXT 0x40000EULL
#define QW_HVM_SGDT_GUEST_RIP 0x400000ULL
#define QW_HVM_SGDT_GUEST_RSP 0x401F00ULL
#define QW_HVM_SGDT_STEPS_PER_ROUND 2ULL
#define QW_HVM_SGDT_ENTRIES_PER_ROUND 3ULL
#define QW_HVM_PERSIST_DEFAULT_ITERS 64ULL
#define QW_HVM_PROTECT_DEFAULT_ITERS 16ULL
#define QW_HVM_GUARD_DEFAULT_ITERS 16ULL
#define QW_HVM_GUARD_SENTINEL 0x1122334455667788ULL
#define QW_HVM_GUARD_FAULT_RIP 0x400021ULL
#define QW_HVM_GUARD_FAULT_NEXT 0x400024ULL
#define QW_HVM_GUARD_VMCALL_RIP 0x40008BULL
#define QW_HVM_GUARD_VMCALL_NEXT 0x40008EULL
#define QW_HVM_GUARD_GVA 0x402000ULL
#define QW_HVM_MSR_DEFAULT_ITERS 16ULL
#define QW_HVM_MSR_INDEX 0x3AULL
#define QW_HVM_MSR_HIDE_VALUE 0ULL
#define QW_HVM_MSR_WRITE_EAX 0xDEADBEEFULL
#define QW_HVM_MSR_WRITE_EDX 0x12345678ULL
#define QW_HVM_MSR_READ_BYTE 7UL
#define QW_HVM_MSR_WRITE_BYTE 2055UL
#define QW_HVM_MSR_READ_MASK 0x04ULL
#define QW_HVM_MSR_WRITE_MASK 0x04ULL
#define QW_HVM_MSR_RDMSR_RIP 0x400018ULL
#define QW_HVM_MSR_RDMSR_NEXT 0x40001AULL
#define QW_HVM_MSR_WRMSR_RIP 0x40002AULL
#define QW_HVM_MSR_WRMSR_NEXT 0x40002CULL
#define QW_HVM_MSR_VMCALL_RIP 0x400090ULL
#define QW_HVM_MSR_VMCALL_NEXT 0x400093ULL
#define QW_HVM_IO_DEFAULT_ITERS 16ULL
#define QW_HVM_IO_PORT 0x80ULL
#define QW_HVM_IO_READ_VALUE 0x5AULL
#define QW_HVM_IO_WRITE_VALUE 0xA5ULL
#define QW_HVM_IO_RAX_INITIAL 0x1111111111111100ULL
#define QW_HVM_IO_RAX_READ 0x111111111111115AULL
#define QW_HVM_IO_RAX_WRITE 0x11111111111111A5ULL
#define QW_HVM_IO_RAX_MASK 0xFFFFFFFFFFFFFF00ULL
#define QW_HVM_IO_BITMAP_BYTE (QW_HVM_IO_PORT / 8ULL)
#define QW_HVM_IO_BITMAP_MASK (1ULL << (QW_HVM_IO_PORT & 7ULL))
#define QW_HVM_IO_IN_RIP 0x40000FULL
#define QW_HVM_IO_IN_NEXT 0x400010ULL
#define QW_HVM_IO_OUT_RIP 0x400015ULL
#define QW_HVM_IO_OUT_NEXT 0x400016ULL
#define QW_HVM_IO_VMCALL_RIP 0x40008EULL
#define QW_HVM_IO_VMCALL_NEXT 0x400091ULL
#define QW_HVM_CR_DEFAULT_ITERS 16ULL
#define QW_HVM_CR0_WP_BIT 16ULL
#define QW_HVM_CR4_PGE_BIT 7ULL
#define QW_HVM_CR0_MASK (1ULL << QW_HVM_CR0_WP_BIT)
#define QW_HVM_CR4_MASK (1ULL << QW_HVM_CR4_PGE_BIT)
#define QW_HVM_CR_RAX_FINAL 0x11111111111111C0ULL
#define QW_HVM_CR_RBX_FINAL 0x5151515151515151ULL
#define QW_HVM_CR_RCX_FINAL 0x2222222222222222ULL
#define QW_HVM_CR_RDX_FINAL 0x3333333333333333ULL
#define QW_HVM_CR_RBP_FINAL 0x8888888888888888ULL
#define QW_HVM_CR_R8_FINAL  0x9999999999999999ULL
#define QW_HVM_CR_R9_FINAL  0xAAAAAAAAAAAAAAAAULL
#define QW_HVM_CR_R10_FINAL 0xBBBBBBBBBBBBBBBBULL
#define QW_HVM_CR_R11_FINAL 0xCCCCCCCCCCCCCCCCULL
#define QW_HVM_CR_R12_FINAL 0xDDDDDDDDDDDDDDDDULL
#define QW_HVM_CR_R13_FINAL 0xEEEEEEEEEEEEEEEEULL
#define QW_HVM_CR_R14_FINAL 0x1111222233334444ULL
#define QW_HVM_CR_R15_FINAL 0x5555666677778888ULL
#define QW_HVM_CR0_RIP 0x40006FULL
#define QW_HVM_CR0_NEXT 0x400072ULL
#define QW_HVM_CR4_RIP 0x40007DULL
#define QW_HVM_CR4_NEXT 0x400080ULL
#define QW_HVM_CR_VMCALL_RIP 0x4000ABULL
#define QW_HVM_CR_VMCALL_NEXT 0x4000AEULL
#define QW_HVM_EX_DEFAULT_ITERS 16ULL
#define QW_HVM_EX_VECTOR 6ULL
#define QW_HVM_EX_BITMAP (1ULL << QW_HVM_EX_VECTOR)
#define QW_HVM_EX_BITMAP_DEFAULT 0xFFFFFFFFULL
#define QW_HVM_EX_INTR_EXPECTED 0x80000306ULL
#define QW_HVM_EX_INTR_MASK 0x80000FFFULL
#define QW_HVM_EX_RAX_INITIAL 0x1111111111111100ULL
#define QW_HVM_EX_RAX_FINAL 0x11111111111111A0ULL
#define QW_HVM_EX_RBX_FINAL 0x5151515151515151ULL
#define QW_HVM_EX_RCX_FINAL 0x2222222222222222ULL
#define QW_HVM_EX_RDX_FINAL 0x3333333333333333ULL
#define QW_HVM_EX_RSI_FINAL 0x6666666666666666ULL
#define QW_HVM_EX_RDI_FINAL 0x7777777777777777ULL
#define QW_HVM_EX_RBP_FINAL 0x8888888888888888ULL
#define QW_HVM_EX_R8_FINAL  0x9999999999999999ULL
#define QW_HVM_EX_R9_FINAL  0xAAAAAAAAAAAAAAAAULL
#define QW_HVM_EX_R10_FINAL 0xBBBBBBBBBBBBBBBBULL
#define QW_HVM_EX_R11_FINAL 0xCCCCCCCCCCCCCCCCULL
#define QW_HVM_EX_R12_FINAL 0xDDDDDDDDDDDDDDDDULL
#define QW_HVM_EX_R13_FINAL 0xEEEEEEEEEEEEEEEEULL
#define QW_HVM_EX_R14_FINAL 0x1111222233334444ULL
#define QW_HVM_EX_R15_FINAL 0x5555666677778888ULL
#define QW_HVM_EX_UD2_FIRST_RIP 0x4000A0ULL
#define QW_HVM_EX_UD2_FIRST_NEXT 0x4000A2ULL
#define QW_HVM_EX_UD2_SECOND_RIP 0x4000A3ULL
#define QW_HVM_EX_UD2_SECOND_NEXT 0x4000A5ULL
#define QW_HVM_EX_VMCALL_RIP 0x4000AFULL
#define QW_HVM_EX_VMCALL_NEXT 0x4000B2ULL
#define QW_HVM_INJ_DEFAULT_ITERS 16ULL
#define QW_HVM_INJ_VECTOR 3ULL
#define QW_HVM_INJ_TYPE 3ULL
#define QW_HVM_INJ_INTR_INFO 0x80000303ULL
#define QW_HVM_INJ_BITMAP (1ULL << 6)
#define QW_HVM_INJ_IDT_BASE 0x402000ULL
#define QW_HVM_INJ_IDT_LIMIT 0xFFFULL
#define QW_HVM_INJ_IDT_OFFSET (QW_HVM_INJ_VECTOR * 16ULL)
#define QW_HVM_INJ_HANDLER_ENTRY 0x400200ULL
#define QW_HVM_INJ_HANDLER_VMCALL 0x400208ULL
#define QW_HVM_INJ_HANDLER_NEXT 0x40020BULL
#define QW_HVM_INJ_MAIN_RIP 0x400000ULL
#define QW_HVM_INJ_STACK_TOP 0x401F00ULL
#define QW_HVM_INJ_STACK_BOTTOM 0x401E00ULL
#define QW_HVM_INJ_COUNTER_GVA 0x402800ULL
#define QW_HVM_INJ_COUNTER_OFF (QW_HVM_INJ_COUNTER_GVA - QW_HVM_INJ_IDT_BASE)
#define QW_HVM_INJ_GATE_SELECTOR 0x10ULL
#define QW_HVM_INJ_GATE_TYPE 0x8EULL
#define QW_HVM_INJ_CS_SELECTOR 0x10ULL
#define QW_HVM_MTF_DEFAULT_ITERS 16ULL
#define QW_HVM_MTF_BIT (1ULL << 27)
#define QW_HVM_MTF_STEPS_PER_ROUND 4ULL
#define QW_HVM_MTF_ENTRIES_PER_ROUND 5ULL
#define QW_HVM_MTF_GUEST_RIP 0x400000ULL
#define QW_HVM_MTF_GUEST_RSP 0x401F00ULL
#define QW_HVM_MTF_AFTER_NOP1 0x400001ULL
#define QW_HVM_MTF_AFTER_INC 0x400009ULL
#define QW_HVM_MTF_AFTER_NOP2 0x40000AULL
#define QW_HVM_MTF_AFTER_NOP3 0x40000BULL
#define QW_HVM_MTF_VMCALL_RIP 0x40000BULL
#define QW_HVM_MTF_VMCALL_NEXT 0x40000EULL
#define QW_HVM_MTF_COUNTER_GVA 0x402800ULL
#define QW_HVM_MTF_COUNTER_BASE 0x402000ULL
#define QW_HVM_MTF_COUNTER_OFF (QW_HVM_MTF_COUNTER_GVA - QW_HVM_MTF_COUNTER_BASE)
#define QW_HVM_PAUSE_DEFAULT_ITERS 16ULL
#define QW_HVM_PAUSE_BIT (1ULL << 10)
#define QW_HVM_PAUSE1_RIP 0x400000ULL
#define QW_HVM_PAUSE1_NEXT 0x400002ULL
#define QW_HVM_PAUSE2_RIP 0x400002ULL
#define QW_HVM_PAUSE2_NEXT 0x400004ULL
#define QW_HVM_PAUSE_VMCALL_RIP 0x400004ULL
#define QW_HVM_PAUSE_VMCALL_NEXT 0x400007ULL
#define QW_HVM_PAUSE_GUEST_RIP 0x400000ULL
#define QW_HVM_PAUSE_GUEST_RSP 0x401F00ULL
#define QW_HVM_PAUSE_STEPS_PER_ROUND 2ULL
#define QW_HVM_PAUSE_ENTRIES_PER_ROUND 3ULL
#define QW_HVM_MWAIT_DEFAULT_ITERS 16ULL
#define QW_HVM_MWAIT_BIT (1ULL << 10)
#define QW_HVM_MWAIT1_RIP 0x400000ULL
#define QW_HVM_MWAIT1_NEXT 0x400003ULL
#define QW_HVM_MWAIT2_RIP 0x400003ULL
#define QW_HVM_MWAIT2_NEXT 0x400006ULL
#define QW_HVM_MWAIT_VMCALL_RIP 0x400006ULL
#define QW_HVM_MWAIT_VMCALL_NEXT 0x400009ULL
#define QW_HVM_MWAIT_GUEST_RIP 0x400000ULL
#define QW_HVM_MWAIT_GUEST_RSP 0x401F00ULL
#define QW_HVM_MWAIT_STEPS_PER_ROUND 2ULL
#define QW_HVM_MWAIT_ENTRIES_PER_ROUND 3ULL
#define QW_HVM_HLT_DEFAULT_ITERS 16ULL
#define QW_HVM_HLT_BIT (1ULL << 7)
#define QW_HVM_HLT1_RIP 0x400000ULL
#define QW_HVM_HLT1_NEXT 0x400001ULL
#define QW_HVM_HLT2_RIP 0x400001ULL
#define QW_HVM_HLT2_NEXT 0x400002ULL
#define QW_HVM_HLT_VMCALL_RIP 0x400002ULL
#define QW_HVM_HLT_VMCALL_NEXT 0x400005ULL
#define QW_HVM_HLT_GUEST_RIP 0x400000ULL
#define QW_HVM_HLT_GUEST_RSP 0x401F00ULL
#define QW_HVM_HLT_STEPS_PER_ROUND 2ULL
#define QW_HVM_HLT_ENTRIES_PER_ROUND 3ULL
#define QW_HVM_RDPMC_DEFAULT_ITERS 16ULL
#define QW_HVM_RDPMC_BIT (1ULL << 11)
#define QW_HVM_RDPMC1_RIP 0x400000ULL
#define QW_HVM_RDPMC1_NEXT 0x400002ULL
#define QW_HVM_RDPMC2_RIP 0x400002ULL
#define QW_HVM_RDPMC2_NEXT 0x400004ULL
#define QW_HVM_RDPMC_VMCALL_RIP 0x400004ULL
#define QW_HVM_RDPMC_VMCALL_NEXT 0x400007ULL
#define QW_HVM_RDPMC_GUEST_RIP 0x400000ULL
#define QW_HVM_RDPMC_GUEST_RSP 0x401F00ULL
#define QW_HVM_RDPMC_STEPS_PER_ROUND 2ULL
#define QW_HVM_RDPMC_ENTRIES_PER_ROUND 3ULL
#define QW_HVM_MONITOR_DEFAULT_ITERS 16ULL
#define QW_HVM_MONITOR_BIT (1ULL << 29)
#define QW_HVM_MONITOR1_RIP 0x400009ULL
#define QW_HVM_MONITOR1_NEXT 0x40000CULL
#define QW_HVM_MONITOR2_RIP 0x40000CULL
#define QW_HVM_MONITOR2_NEXT 0x40000FULL
#define QW_HVM_MONITOR_VMCALL_RIP 0x40000FULL
#define QW_HVM_MONITOR_VMCALL_NEXT 0x400012ULL
#define QW_HVM_MONITOR_GUEST_RIP 0x400000ULL
#define QW_HVM_MONITOR_GUEST_RSP 0x401F00ULL
#define QW_HVM_MONITOR_STEPS_PER_ROUND 2ULL
#define QW_HVM_MONITOR_ENTRIES_PER_ROUND 3ULL
#define QW_HVM_INVLPG_DEFAULT_ITERS 16ULL
#define QW_HVM_INVLPG_BIT (1ULL << 9)
#define QW_HVM_INVLPG1_RIP 0x400005ULL
#define QW_HVM_INVLPG1_NEXT 0x400008ULL
#define QW_HVM_INVLPG2_RIP 0x400008ULL
#define QW_HVM_INVLPG2_NEXT 0x40000BULL
#define QW_HVM_INVLPG_VMCALL_RIP 0x40000BULL
#define QW_HVM_INVLPG_VMCALL_NEXT 0x40000EULL
#define QW_HVM_INVLPG_GUEST_RIP 0x400000ULL
#define QW_HVM_INVLPG_GUEST_RSP 0x401F00ULL
#define QW_HVM_INVLPG_STEPS_PER_ROUND 2ULL
#define QW_HVM_INVLPG_ENTRIES_PER_ROUND 3ULL
#define QW_HVM_RDTSC_DEFAULT_ITERS 16ULL
#define QW_HVM_RDTSC_BIT (1ULL << 12)
#define QW_HVM_RDTSC_RAX_INITIAL 0x1111111111111100ULL
#define QW_HVM_RDTSC_RDX_INITIAL 0x2222222222222200ULL
#define QW_HVM_RDTSC_EMU_RAX 0x000000009ABCDEF0ULL
#define QW_HVM_RDTSC_EMU_RDX 0x0000000012345678ULL
#define QW_HVM_RDTSC_RAX_FINAL 0x00000000DEADBEEFULL
#define QW_HVM_RDTSC_RDX_FINAL 0x00000000CAFEBABEULL
#define QW_HVM_RDTSC_RCX_MARKER 0xA1A1A1A1A1A1A1A1ULL
#define QW_HVM_RDTSC_RDTSC_RIP 0x400014ULL
#define QW_HVM_RDTSC_RDTSC_NEXT 0x400016ULL
#define QW_HVM_RDTSC_VMCALL_RIP 0x400094ULL
#define QW_HVM_RDTSC_VMCALL_NEXT 0x400097ULL
#define QW_HVM_RDTSC_GUEST_RIP 0x400000ULL
#define QW_HVM_RDTSC_GUEST_RSP 0x401F00ULL
#define QW_HVM_RDTSC_STEPS_PER_ROUND 1ULL
#define QW_HVM_RDTSC_ENTRIES_PER_ROUND 2ULL

// 必须与用户态 hvm.rs 约定保持一致，总计 64 字节。
typedef struct _QW_HVM_CAPS {
    ULONG Version;
    ULONG Vendor;            // 1 = Intel, 2 = AMD, 0 = 其他
    ULONG HypervisorPresent; // CPUID.1:ECX[31]
    ULONG VmxSupported;      // CPUID.1:ECX[5]
    ULONG SvmSupported;      // CPUID.80000001h:ECX[2]
    ULONG VmxLocked;         // IA32_FEATURE_CONTROL[0]
    ULONG VmxOnAllowed;      // IA32_FEATURE_CONTROL[2]（SMX 外允许 VMXON）
    ULONG EptSupported;      // IA32_VMX_PROCBASED_CTLS2[1]
    ULONG NptSupported;      // CPUID.8000000Ah:EDX[0]
    ULONG MaxLeaf;
    ULONG MaxExtLeaf;
    ULONG MaxPhysAddrBits;
    ULONG VmFuncSupported;   // 保留：后续 VMX VM-Func 探测
    ULONG Stage;             // 2 = 能力矩阵与启动规划（只读）
    ULONG Reserved1;
    ULONG Reserved2;
} QW_HVM_CAPS;

// 阶段二详细能力矩阵：全部使用 ULONGLONG，24 x 8 = 192 字节，无结构体填充。
typedef struct _QW_HVM_DETAILS {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG VmxBasic;
    ULONGLONG VmxPinBased;
    ULONGLONG VmxProcBased;
    ULONGLONG VmxExitCtls;
    ULONGLONG VmxEntryCtls;
    ULONGLONG VmxMisc;
    ULONGLONG VmxCr0Fixed0;
    ULONGLONG VmxCr0Fixed1;
    ULONGLONG VmxCr4Fixed0;
    ULONGLONG VmxCr4Fixed1;
    ULONGLONG VmxProcBasedCtls2;
    ULONGLONG VmxEptVpidCap;
    ULONGLONG VmxVmFunc;
    ULONGLONG VmxVmcsRevision;
    ULONGLONG VmxVmcsSize;
    ULONGLONG SvmFeatureEdx;
    ULONGLONG SvmAsidCount;
    ULONGLONG Flags;
    ULONGLONG Reserved[4];
} QW_HVM_DETAILS;

// 阶段三启动规划结构：25 x 8 = 200 字节，全部 ULONGLONG，无结构体填充。
typedef struct _QW_HVM_PLAN {
    ULONGLONG Version;              // 0x00030000
    ULONGLONG Stage;                // 3
    ULONGLONG VmxReady;             // 硬件/固件/EPT 前置条件满足
    ULONGLONG VmxFeatureControl;    // IA32_FEATURE_CONTROL
    ULONGLONG VmxOnRegionBytes;     // 4096
    ULONGLONG VmxOnRegionPa;        // VMXON 区域物理地址（未执行 VMXON）
    ULONGLONG VmcsRegionBytes;      // 4096
    ULONGLONG VmcsRegionPa;         // VMCS 区域物理地址（未执行 VMPTRLD）
    ULONGLONG VmcsRevision;
    ULONGLONG PinBasedCtls;         // 按 allowed-0/allowed-1 修正后的计划值
    ULONGLONG ProcBasedCtls;
    ULONGLONG ExitCtls;
    ULONGLONG EntryCtls;
    ULONGLONG SecondaryProcCtls;
    ULONGLONG HostCr0;
    ULONGLONG HostCr4;
    ULONGLONG GuestCr0;
    ULONGLONG GuestCr4;
    ULONGLONG EptPml4Pa;
    ULONGLONG Eptp;                 // 未写入 VMCS，仅规划
    ULONGLONG EptIdentityMapBytes;  // 4GB
    ULONGLONG EptPageCount;         // 6 页（PML4+PDPT+4×PD）
    ULONGLONG SvmReady;             // AMD SVM/NPT 规划就绪
    ULONGLONG SvmVmcbBytes;         // 4096
    ULONGLONG Flags;
} QW_HVM_PLAN;

// 阶段六 VMX/VMCS 操作自检结果：30 x 8 = 240 字节。
typedef struct _QW_HVM_SELFTEST {
    ULONGLONG Version;              // 0x00060000
    ULONGLONG Stage;                // 6
    ULONGLONG Attempted;
    ULONGLONG Success;
    ULONGLONG LastStep;             // 0=未开始,1=CR4.VMXE,2=VMXON,3=VMCLEAR,4=VMPTRLD,5=批量VMWRITE,6=批量VMREAD校验,7=完成
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmWriteRc;
    ULONGLONG VmReadRc;
    ULONGLONG VmInstructionError;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG ReadBackValue;
    ULONGLONG VmcsRegionPa;
    ULONGLONG Flags;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Eptp;
    ULONGLONG VmentryFields;
    ULONGLONG GuestRip;
    ULONGLONG HostRip;
    ULONGLONG GuestRsp;
    ULONGLONG HostRsp;
    ULONGLONG GuestCr3;
    ULONGLONG HostCr3;
    ULONGLONG GuestEfer;
    ULONGLONG HostEfer;
    ULONGLONG VmentryPrepared;
} QW_HVM_SELFTEST;

#define QW_HVM_ST_F_VMXON_OK        (1ULL << 0)
#define QW_HVM_ST_F_VMCLEAR_OK      (1ULL << 1)
#define QW_HVM_ST_F_VMPTRLD_OK      (1ULL << 2)
#define QW_HVM_ST_F_VMWRITE_OK      (1ULL << 3)
#define QW_HVM_ST_F_VMREAD_OK       (1ULL << 4)
#define QW_HVM_ST_F_READBACK_MATCH  (1ULL << 5)
#define QW_HVM_ST_F_VMXOFF_DONE     (1ULL << 6)
#define QW_HVM_ST_F_CR4_RESTORED    (1ULL << 7)
#define QW_HVM_ST_F_NOT_READY       (1ULL << 8)
#define QW_HVM_ST_F_VMXE_ALREADY_SET (1ULL << 9)
#define QW_HVM_ST_F_VMCS_WRITE_OK   (1ULL << 10)
#define QW_HVM_ST_F_VMCS_VERIFY_OK  (1ULL << 11)
#define QW_HVM_ST_F_FIELD_MISMATCH  (1ULL << 12)
#define QW_HVM_ST_F_FULLSTATE_WRITE_OK (1ULL << 13)
#define QW_HVM_ST_F_FULLSTATE_VERIFY_OK (1ULL << 14)

// 阶段七受控 VMLAUNCH 结果：26 x 8 = 208 字节。
typedef struct _QW_HVM_LAUNCH {
    ULONGLONG Version;              // 0x00070000
    ULONGLONG Stage;                // 7
    ULONGLONG Attempted;
    ULONGLONG Launched;             // VMLAUNCH 成功进入客户机并产生 VM-exit
    ULONGLONG Success;              // 进入客户机 + VMCALL 退出 + 清理成功
    ULONGLONG LastStep;             // 1=状态捕获,2=VMXON,3=VMCLEAR/VMPTRLD,4=VMCS写入校验,5=VMLAUNCH,6=VM-exit,7=清理完成
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;           // VMLAUNCH 返回失败时的 CF/ZF 返回值
    ULONGLONG VmInstructionError;
    ULONGLONG VmExitReason;
    ULONGLONG VmExitQualification;
    ULONGLONG VmExitIntrInfo;
    ULONGLONG GuestRipAtExit;
    ULONGLONG GuestRspAtExit;
    ULONGLONG GuestCr0;
    ULONGLONG GuestCr4;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG ExitCount;
    ULONGLONG Flags;
    ULONGLONG Reserved;
} QW_HVM_LAUNCH;

#define QW_HVM_LN_F_LAUNCHED         (1ULL << 0)
#define QW_HVM_LN_F_EXIT_VMCALL      (1ULL << 1)
#define QW_HVM_LN_F_VMXOFF_DONE      (1ULL << 2)
#define QW_HVM_LN_F_CR4_RESTORED     (1ULL << 3)
#define QW_HVM_LN_F_NOT_READY        (1ULL << 4)
#define QW_HVM_LN_F_VMXE_ALREADY_SET (1ULL << 5)
#define QW_HVM_LN_F_THREAD_FAILED    (1ULL << 6)
#define QW_HVM_LN_F_CLEANUP_OK       (1ULL << 7)
#define QW_HVM_LN_F_EXCEPTION_EXIT   (1ULL << 8)
#define QW_HVM_LN_F_FAIL_VMLAUNCH    (1ULL << 9)
#define QW_HVM_LN_F_TIMEOUT          (1ULL << 10)
#define QW_HVM_LN_F_ENTRY_FAILURE    (1ULL << 11)
#define QW_HVM_LN_F_EPT_VIOLATION    (1ULL << 12)
#define QW_HVM_LN_F_VMCS_FAULT       (1ULL << 13)

// 阶段八受控 VM-exit 分发结果：32 x 8 = 256 字节。
typedef struct _QW_HVM_DISPATCH {
    ULONGLONG Version;              // 0x00080000
    ULONGLONG Stage;                // 8
    ULONGLONG Attempted;
    ULONGLONG Launched;             // 已成功进入客户机
    ULONGLONG Success;              // 进入客户机 + CPUID 退出分发 + VMRESUME + VMCALL 退出 + 清理成功
    ULONGLONG LastStep;             // 1=状态捕获,2=VMXON,3=VMCLEAR/VMPTRLD,4=VMCS写入校验,5=VMLAUNCH,6=CPUID退出并VMRESUME,7=VMCALL退出,8=清理完成
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;           // VMLAUNCH 返回失败时的 CF/ZF 返回值
    ULONGLONG VmResumeRc;           // VMRESUME 返回失败时的 RFLAGS（CF/ZF）
    ULONGLONG VmInstructionError;
    ULONGLONG ExitCount;            // 实际收到的 VM-exit 总数
    ULONGLONG ExitsHandled;         // 已由分发表处理的退出数（CPUID 已推进并恢复、VMCALL 已结束会话）
    ULONGLONG FirstExitReason;
    ULONGLONG LastExitReason;
    ULONGLONG ReasonBitmap;         // bit(reason)，记录本次会话出现过的退出原因
    ULONGLONG LastQualification;
    ULONGLONG LastIntrInfo;
    ULONGLONG LastGuestRip;
    ULONGLONG LastGuestRsp;
    ULONGLONG GuestCr0;
    ULONGLONG GuestCr4;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Flags;
    ULONGLONG Reserved[3];
} QW_HVM_DISPATCH;

// 阶段八 flags 位定义：与阶段七共用清理位（2/3/7），便于共享清理函数。
#define QW_HVM_DP_F_LAUNCHED         (1ULL << 0)
#define QW_HVM_DP_F_EXIT_CPUID       (1ULL << 1)
#define QW_HVM_DP_F_VMXOFF_DONE      (1ULL << 2)
#define QW_HVM_DP_F_CR4_RESTORED     (1ULL << 3)
#define QW_HVM_DP_F_NOT_READY        (1ULL << 4)
#define QW_HVM_DP_F_VMXE_ALREADY_SET (1ULL << 5)
#define QW_HVM_DP_F_THREAD_FAILED    (1ULL << 6)
#define QW_HVM_DP_F_CLEANUP_OK       (1ULL << 7)
#define QW_HVM_DP_F_EXIT_VMCALL      (1ULL << 8)
#define QW_HVM_DP_F_EXCEPTION_EXIT   (1ULL << 9)
#define QW_HVM_DP_F_FAIL_VMLAUNCH    (1ULL << 10)
#define QW_HVM_DP_F_FAIL_VMRESUME    (1ULL << 11)
#define QW_HVM_DP_F_TIMEOUT          (1ULL << 12)
#define QW_HVM_DP_F_ENTRY_FAILURE    (1ULL << 13)
#define QW_HVM_DP_F_EPT_VIOLATION    (1ULL << 14)
#define QW_HVM_DP_F_VMCS_FAULT       (1ULL << 15)
#define QW_HVM_DP_F_UNEXPECTED_EXIT  (1ULL << 16)

// 阶段九持久 VMX 根模式循环分发结果：40 x 8 = 320 字节。
typedef struct _QW_HVM_PERSIST {
    ULONGLONG Version;              // 0x00090000
    ULONGLONG Stage;                // 9
    ULONGLONG Attempted;
    ULONGLONG Launched;             // 已成功进入客户机并收到首次 VM-exit
    ULONGLONG Running;              // 专用线程处于客户机/退出分发循环中
    ULONGLONG Success;              // 达到目标轮次、多原因退出全部分发且清理成功
    ULONGLONG StopRequested;        // 外部 STOP IOCTL 或自动达到轮次上限
    ULONGLONG StopReason;           // 0=无,1=用户请求,2=达到轮次上限
    ULONGLONG Iterations;           // 已完成的 CPUID+VMCALL+HLT 轮次
    ULONGLONG TargetIterations;     // 默认 64
    ULONGLONG CpuidExits;
    ULONGLONG VmcallExits;
    ULONGLONG HltExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG FirstExitReason;
    ULONGLONG LastExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG LastQualification;
    ULONGLONG LastIntrInfo;
    ULONGLONG LastGuestRip;
    ULONGLONG LastGuestRsp;
    ULONGLONG GuestCr0;
    ULONGLONG GuestCr4;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;             // 1=状态捕获,2=VMXON,3=VMCLEAR/VMPTRLD,4=VMCS写入校验,5=VMLAUNCH,6=持久分发循环,8=停止清理完成
    ULONGLONG Flags;
    ULONGLONG Reserved;
} QW_HVM_PERSIST;

// 阶段九 flags 位定义：与阶段七/八共用清理位（2/3/7）。
#define QW_HVM_PS_F_LAUNCHED         (1ULL << 0)
#define QW_HVM_PS_F_EXIT_CPUID       (1ULL << 1)
#define QW_HVM_PS_F_VMXOFF_DONE      (1ULL << 2)
#define QW_HVM_PS_F_CR4_RESTORED     (1ULL << 3)
#define QW_HVM_PS_F_NOT_READY        (1ULL << 4)
#define QW_HVM_PS_F_VMXE_ALREADY_SET (1ULL << 5)
#define QW_HVM_PS_F_THREAD_FAILED    (1ULL << 6)
#define QW_HVM_PS_F_CLEANUP_OK       (1ULL << 7)
#define QW_HVM_PS_F_EXIT_VMCALL      (1ULL << 8)
#define QW_HVM_PS_F_EXCEPTION_EXIT   (1ULL << 9)
#define QW_HVM_PS_F_FAIL_VMLAUNCH    (1ULL << 10)
#define QW_HVM_PS_F_FAIL_VMRESUME    (1ULL << 11)
#define QW_HVM_PS_F_TIMEOUT          (1ULL << 12)
#define QW_HVM_PS_F_ENTRY_FAILURE    (1ULL << 13)
#define QW_HVM_PS_F_EPT_VIOLATION    (1ULL << 14)
#define QW_HVM_PS_F_VMCS_FAULT       (1ULL << 15)
#define QW_HVM_PS_F_UNEXPECTED_EXIT  (1ULL << 16)
#define QW_HVM_PS_F_EXIT_HLT         (1ULL << 17)
#define QW_HVM_PS_F_HLT_UNAVAILABLE  (1ULL << 18)
#define QW_HVM_PS_F_PERSISTENT_LOOP  (1ULL << 19)
#define QW_HVM_PS_F_AUTO_STOPPED     (1ULL << 20)
#define QW_HVM_PS_F_USER_STOPPED     (1ULL << 21)

// 阶段十保护策略与 CPUID 仿真持久分发结果：48 x 8 = 384 字节。
typedef struct _QW_HVM_PROTECT {
    ULONGLONG Version;              // 0x000A0000
    ULONGLONG Stage;                // 10
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;           // 0=无,1=用户请求,2=达到轮次上限
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;     // 默认 16
    ULONGLONG CpuidExits;
    ULONGLONG VmcallExits;
    ULONGLONG HltExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Leaf1Hits;
    ULONGLONG VendorLeaves;
    ULONGLONG InterfaceLeaves;
    ULONGLONG BlockedLeaves;
    ULONGLONG PassthroughLeaves;
    ULONGLONG HypervisorBitSeen;
    ULONGLONG GprChecks;
    ULONGLONG GprMismatches;
    ULONGLONG FirstExitReason;
    ULONGLONG LastExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG LastGuestRip;
    ULONGLONG LastGuestRsp;
    ULONGLONG LastQualification;
    ULONGLONG LastIntrInfo;
    ULONGLONG GuestCr0;
    ULONGLONG GuestCr4;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved;
} QW_HVM_PROTECT;

// 阶段十一 EPT 写保护守卫结果：54 x 8 = 432 字节，全部 ULONGLONG。
typedef struct _QW_HVM_GUARD {
    ULONGLONG Version;              // 0x000B0000
    ULONGLONG Stage;                // 11
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;           // 0 未停止，1 用户停止，2 完成轮次
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG EptViolations;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG GuardPageGpa;         // 被保护页 GPA（客户机数据页物理地址）
    ULONGLONG GuardBase2M;          // 所在 2MB 基址
    ULONGLONG GuardPdIndex;         // 所在 PD 表项索引
    ULONGLONG GuardPteIndex;        // 拆分后 PT 表项索引
    ULONGLONG EptPdeBefore;         // 拆分前 2MB EPT PDE
    ULONGLONG EptPdeAfter;          // 拆分后指向 4KB PT 的 EPT PDE
    ULONGLONG EptPteBefore;         // 目标页拆分前 PTE（无）
    ULONGLONG EptPteAfter;          // 目标页写保护 PTE（W=0）
    ULONGLONG EptPteReadBack;       // 写入后回读 PTE
    ULONGLONG GuardInitial;         // 启动前页面首 8 字节（哨兵）
    ULONGLONG GuardBeforeViolation; // 首次 EPT violation 时页面值
    ULONGLONG GuardFinal;           // 结束后页面值
    ULONGLONG GprChecks;
    ULONGLONG GprMismatches;
    ULONGLONG FirstExitReason;
    ULONGLONG LastExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG LastGuestRip;
    ULONGLONG LastQualification;
    ULONGLONG LastGuestLinear;
    ULONGLONG LastGuestPhys;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
    ULONGLONG Reserved3;
} QW_HVM_GUARD;

// 阶段十一 flags 位定义：复用清理位（2 VMXOFF_DONE / 3 CR4_RESTORED / 7 CLEANUP_OK）。
#define QW_HVM_GD_F_LAUNCHED                (1ULL << 0)
#define QW_HVM_GD_F_EXIT_EPT                (1ULL << 1)
#define QW_HVM_GD_F_VMXOFF_DONE             (1ULL << 2)
#define QW_HVM_GD_F_CR4_RESTORED            (1ULL << 3)
#define QW_HVM_GD_F_NOT_READY               (1ULL << 4)
#define QW_HVM_GD_F_VMXE_ALREADY_SET        (1ULL << 5)
#define QW_HVM_GD_F_THREAD_FAILED           (1ULL << 6)
#define QW_HVM_GD_F_CLEANUP_OK              (1ULL << 7)
#define QW_HVM_GD_F_EXIT_VMCALL             (1ULL << 8)
#define QW_HVM_GD_F_EXCEPTION_EXIT          (1ULL << 9)
#define QW_HVM_GD_F_FAIL_VMLAUNCH           (1ULL << 10)
#define QW_HVM_GD_F_FAIL_VMRESUME           (1ULL << 11)
#define QW_HVM_GD_F_TIMEOUT                 (1ULL << 12)
#define QW_HVM_GD_F_ENTRY_FAILURE           (1ULL << 13)
#define QW_HVM_GD_F_UNEXPECTED_EXIT         (1ULL << 14)
#define QW_HVM_GD_F_VMCS_FAULT              (1ULL << 15)
#define QW_HVM_GD_F_EPT_SPLIT_OK            (1ULL << 16)
#define QW_HVM_GD_F_INVEPT_DONE             (1ULL << 17)
#define QW_HVM_GD_F_INVEPT_UNAVAILABLE      (1ULL << 18)
#define QW_HVM_GD_F_WRITE_BLOCKED           (1ULL << 19)
#define QW_HVM_GD_F_GUARD_INTACT            (1ULL << 20)
#define QW_HVM_GD_F_GPR_PRESERVED           (1ULL << 21)
#define QW_HVM_GD_F_GPR_MISMATCH            (1ULL << 22)
#define QW_HVM_GD_F_GUARD_CORRUPT           (1ULL << 23)
#define QW_HVM_GD_F_POLICY_ACTIVE           (1ULL << 24)
#define QW_HVM_GD_F_PERSISTENT_LOOP         (1ULL << 25)
#define QW_HVM_GD_F_AUTO_STOPPED            (1ULL << 26)
#define QW_HVM_GD_F_USER_STOPPED            (1ULL << 27)
#define QW_HVM_GD_F_EPT_RESTORED            (1ULL << 28)
#define QW_HVM_GD_F_EPT_RESTORE_FAILED      (1ULL << 29)
#define QW_HVM_GD_F_EPT_SPLIT_FAILED        (1ULL << 30)

// 阶段十二 MSR 位图拦截结果：54 x 8 = 432 字节，全部 ULONGLONG。
typedef struct _QW_HVM_MSR {
    ULONGLONG Version;              // 0x000C0000
    ULONGLONG Stage;                // 12
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;           // 0 未停止，1 用户停止，2 完成轮次
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG MsrReadExits;
    ULONGLONG MsrWriteExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG MsrBitmapPa;          // MSR 位图物理地址
    ULONGLONG MsrIndex;             // 拦截的 MSR 索引 0x3A
    ULONGLONG ReadBitmapByte;       // 位图读区目标字节值
    ULONGLONG ReadBitmapMask;       // 位图读区目标位掩码
    ULONGLONG WriteBitmapByte;      // 位图写区目标字节值
    ULONGLONG WriteBitmapMask;      // 位图写区目标位掩码
    ULONGLONG FeatureControlBefore; // 宿主机 IA32_FEATURE_CONTROL（拦截前）
    ULONGLONG FeatureControlAfter;  // WRMSR 拦截后宿主机实际值
    ULONGLONG EmulatedValue;        // RDMSR 仿真返回值（隐藏 VMX 为 0）
    ULONGLONG ObservedRax;          // VMCALL 时客户机 RBX（RDMSR 返回低 32 位拷贝）
    ULONGLONG ObservedRdx;          // VMCALL 时客户机 RSI（RDMSR 返回高 32 位拷贝）
    ULONGLONG WriteAttemptEax;      // 被拦截 WRMSR 的 EAX
    ULONGLONG WriteAttemptEdx;      // 被拦截 WRMSR 的 EDX
    ULONGLONG GprChecks;
    ULONGLONG GprMismatches;
    ULONGLONG FirstExitReason;
    ULONGLONG LastExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG LastGuestRip;
    ULONGLONG LastQualification;
    ULONGLONG LastGuestLinear;
    ULONGLONG LastGuestPhys;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
} QW_HVM_MSR;

// 阶段十二 flags 位定义：复用清理位（2 VMXOFF_DONE / 3 CR4_RESTORED / 7 CLEANUP_OK）。
#define QW_HVM_MS_F_LAUNCHED                (1ULL << 0)
#define QW_HVM_MS_F_EXIT_MSR_READ           (1ULL << 1)
#define QW_HVM_MS_F_VMXOFF_DONE             (1ULL << 2)
#define QW_HVM_MS_F_CR4_RESTORED            (1ULL << 3)
#define QW_HVM_MS_F_NOT_READY               (1ULL << 4)
#define QW_HVM_MS_F_VMXE_ALREADY_SET        (1ULL << 5)
#define QW_HVM_MS_F_THREAD_FAILED           (1ULL << 6)
#define QW_HVM_MS_F_CLEANUP_OK              (1ULL << 7)
#define QW_HVM_MS_F_EXIT_MSR_WRITE          (1ULL << 8)
#define QW_HVM_MS_F_EXIT_VMCALL             (1ULL << 9)
#define QW_HVM_MS_F_EXCEPTION_EXIT          (1ULL << 10)
#define QW_HVM_MS_F_FAIL_VMLAUNCH           (1ULL << 11)
#define QW_HVM_MS_F_FAIL_VMRESUME           (1ULL << 12)
#define QW_HVM_MS_F_TIMEOUT                 (1ULL << 13)
#define QW_HVM_MS_F_ENTRY_FAILURE           (1ULL << 14)
#define QW_HVM_MS_F_UNEXPECTED_EXIT         (1ULL << 15)
#define QW_HVM_MS_F_VMCS_FAULT              (1ULL << 16)
#define QW_HVM_MS_F_BITMAP_READY            (1ULL << 17)
#define QW_HVM_MS_F_BITMAP_UNAVAILABLE      (1ULL << 18)
#define QW_HVM_MS_F_READ_INTERCEPTED        (1ULL << 19)
#define QW_HVM_MS_F_WRITE_INTERCEPTED       (1ULL << 20)
#define QW_HVM_MS_F_READ_EMULATED           (1ULL << 21)
#define QW_HVM_MS_F_WRITE_BLOCKED           (1ULL << 22)
#define QW_HVM_MS_F_MSR_UNCHANGED           (1ULL << 23)
#define QW_HVM_MS_F_GPR_PRESERVED           (1ULL << 24)
#define QW_HVM_MS_F_GPR_MISMATCH            (1ULL << 25)
#define QW_HVM_MS_F_POLICY_ACTIVE           (1ULL << 26)
#define QW_HVM_MS_F_PERSISTENT_LOOP         (1ULL << 27)
#define QW_HVM_MS_F_AUTO_STOPPED            (1ULL << 28)
#define QW_HVM_MS_F_USER_STOPPED            (1ULL << 29)
#define QW_HVM_MS_F_MSR_MISMATCH            (1ULL << 30)

// 阶段十三 I/O 端口位图拦截结果：54 x 8 = 432 字节，全部 ULONGLONG。
typedef struct _QW_HVM_IO {
    ULONGLONG Version;              // 0x000D0000
    ULONGLONG Stage;                // 13
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;           // 0 未停止，1 用户停止，2 完成轮次
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG IoReadExits;
    ULONGLONG IoWriteExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG IoBitmapAPa;          // IO_BITMAP_A 物理地址（端口 0x0000-0x7FFF）
    ULONGLONG IoBitmapBPa;          // IO_BITMAP_B 物理地址（端口 0x8000-0xFFFF）
    ULONGLONG IoPort;               // 被拦截端口 0x80
    ULONGLONG BitmapByte;           // 位图 A 字节索引 16
    ULONGLONG BitmapMask;           // 位图 A 位掩码 0x01
    ULONGLONG BitmapByteValue;      // 位图 A 目标字节回读值
    ULONGLONG ReadQualification;    // IN 退出资格（端口号低 16 位）
    ULONGLONG WriteQualification;   // OUT 退出资格（端口号低 16 位）
    ULONGLONG ReadRaxBefore;        // IN 前客户机 RAX
    ULONGLONG ReadRaxAfter;         // IN 仿真后客户机 RAX
    ULONGLONG EmulatedRead;         // IN 仿真返回值 0x5A
    ULONGLONG WriteAttemptRax;      // 被拦截 OUT 时客户机 RAX（低字节 0xA5）
    ULONGLONG ObservedRax;          // VMCALL 时客户机 RAX
    ULONGLONG ObservedRbx;          // VMCALL 时客户机 RBX（IN 仿真结果拷贝）
    ULONGLONG ObservedRdx;          // VMCALL 时客户机 RDX（端口 0x80）
    ULONGLONG WriteBlockedCount;    // 已跳过的 OUT 写次数
    ULONGLONG GprChecks;
    ULONGLONG GprMismatches;
    ULONGLONG FirstExitReason;
    ULONGLONG LastExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG LastGuestRip;
    ULONGLONG LastQualification;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
} QW_HVM_IO;

// 阶段十四 CR0/CR4 写保护拦截结果：54 x 8 = 432 字节，全部 ULONGLONG。
typedef struct _QW_HVM_CR {
    ULONGLONG Version;              // 0x000E0000
    ULONGLONG Stage;                // 14
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;           // 0 未停止，1 用户停止，2 完成轮次
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG Cr0Exits;
    ULONGLONG Cr4Exits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Cr0Mask;              // CR0 guest/host mask（WP 位）
    ULONGLONG Cr0Shadow;            // CR0 read shadow
    ULONGLONG Cr4Mask;              // CR4 guest/host mask（PGE 位）
    ULONGLONG Cr4Shadow;            // CR4 read shadow
    ULONGLONG GuestCr0Before;
    ULONGLONG GuestCr0After;
    ULONGLONG GuestCr4Before;
    ULONGLONG GuestCr4After;
    ULONGLONG Cr0AttemptValue;      // 被拦截的 CR0 清除 WP 目标值
    ULONGLONG Cr4AttemptValue;      // 被拦截的 CR4 清除 PGE 目标值
    ULONGLONG Cr0Readback;          // 客户机 CR0 回读值
    ULONGLONG Cr4Readback;          // 客户机 CR4 回读值
    ULONGLONG Cr0Qualification;     // CR0 写退出资格
    ULONGLONG Cr4Qualification;     // CR4 写退出资格
    ULONGLONG Cr0BlockedCount;
    ULONGLONG Cr4BlockedCount;
    ULONGLONG GprChecks;
    ULONGLONG GprMismatches;
    ULONGLONG FirstExitReason;
    ULONGLONG LastExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG LastGuestRip;
    ULONGLONG LastQualification;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
} QW_HVM_CR;

// 阶段十四 flags 位定义：复用清理位（2 VMXOFF_DONE / 3 CR4_RESTORED / 7 CLEANUP_OK）。
#define QW_HVM_CR_F_LAUNCHED                (1ULL << 0)
#define QW_HVM_CR_F_EXIT_CR0_WRITE          (1ULL << 1)
#define QW_HVM_CR_F_VMXOFF_DONE             (1ULL << 2)
#define QW_HVM_CR_F_CR4_RESTORED            (1ULL << 3)
#define QW_HVM_CR_F_NOT_READY               (1ULL << 4)
#define QW_HVM_CR_F_VMXE_ALREADY_SET        (1ULL << 5)
#define QW_HVM_CR_F_THREAD_FAILED           (1ULL << 6)
#define QW_HVM_CR_F_CLEANUP_OK              (1ULL << 7)
#define QW_HVM_CR_F_EXIT_CR4_WRITE          (1ULL << 8)
#define QW_HVM_CR_F_EXIT_VMCALL             (1ULL << 9)
#define QW_HVM_CR_F_EXCEPTION_EXIT          (1ULL << 10)
#define QW_HVM_CR_F_FAIL_VMLAUNCH           (1ULL << 11)
#define QW_HVM_CR_F_FAIL_VMRESUME           (1ULL << 12)
#define QW_HVM_CR_F_TIMEOUT                 (1ULL << 13)
#define QW_HVM_CR_F_ENTRY_FAILURE           (1ULL << 14)
#define QW_HVM_CR_F_UNEXPECTED_EXIT         (1ULL << 15)
#define QW_HVM_CR_F_VMCS_FAULT              (1ULL << 16)
#define QW_HVM_CR_F_MASK_READY              (1ULL << 17)
#define QW_HVM_CR_F_MASK_UNAVAILABLE        (1ULL << 18)
#define QW_HVM_CR_F_CR0_INTERCEPTED         (1ULL << 19)
#define QW_HVM_CR_F_CR4_INTERCEPTED         (1ULL << 20)
#define QW_HVM_CR_F_CR0_BLOCKED             (1ULL << 21)
#define QW_HVM_CR_F_CR4_BLOCKED             (1ULL << 22)
#define QW_HVM_CR_F_CR_UNCHANGED            (1ULL << 23)
#define QW_HVM_CR_F_GPR_PRESERVED           (1ULL << 24)
#define QW_HVM_CR_F_GPR_MISMATCH            (1ULL << 25)
#define QW_HVM_CR_F_POLICY_ACTIVE           (1ULL << 26)
#define QW_HVM_CR_F_PERSISTENT_LOOP         (1ULL << 27)
#define QW_HVM_CR_F_AUTO_STOPPED            (1ULL << 28)
#define QW_HVM_CR_F_USER_STOPPED            (1ULL << 29)
#define QW_HVM_CR_F_CR_MISMATCH             (1ULL << 30)
#define QW_HVM_CR_F_QUAL_MATCH              (1ULL << 31)

// 阶段十五 异常位图 #UD 拦截结果：51 x 8 = 408 字节，全部 ULONGLONG。
typedef struct _QW_HVM_EX {
    ULONGLONG Version;              // 0x000F0000
    ULONGLONG Stage;                // 15
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;           // 0 未停止，1 用户停止，2 完成轮次
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG ExceptionExits;
    ULONGLONG Ud2FirstExits;
    ULONGLONG Ud2SecondExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG GprChecks;
    ULONGLONG GprMismatches;
    ULONGLONG ExceptionBitmap;      // 配置值（仅 #UD bit6）
    ULONGLONG BitmapReadback;       // 回读值
    ULONGLONG DefaultBitmap;        // QwBuildVmcsFields 默认值（全 1）
    ULONGLONG Ud2FirstQualification;
    ULONGLONG Ud2SecondQualification;
    ULONGLONG Ud2FirstIntrInfo;
    ULONGLONG Ud2SecondIntrInfo;
    ULONGLONG Ud2FirstVector;
    ULONGLONG Ud2SecondVector;
    ULONGLONG LastQualification;
    ULONGLONG LastGuestRip;
    ULONGLONG Ud2FirstRip;
    ULONGLONG Ud2SecondRip;
    ULONGLONG VmcallRip;
    ULONGLONG FirstExitReason;
    ULONGLONG LastExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
} QW_HVM_EX;

// 阶段十五 flags 位定义：复用清理位（2 VMXOFF_DONE / 3 CR4_RESTORED / 7 CLEANUP_OK）。
#define QW_HVM_EX_F_LAUNCHED                (1ULL << 0)
#define QW_HVM_EX_F_EXIT_UD2_FIRST          (1ULL << 1)
#define QW_HVM_EX_F_VMXOFF_DONE             (1ULL << 2)
#define QW_HVM_EX_F_CR4_RESTORED            (1ULL << 3)
#define QW_HVM_EX_F_NOT_READY               (1ULL << 4)
#define QW_HVM_EX_F_VMXE_ALREADY_SET        (1ULL << 5)
#define QW_HVM_EX_F_THREAD_FAILED           (1ULL << 6)
#define QW_HVM_EX_F_CLEANUP_OK              (1ULL << 7)
#define QW_HVM_EX_F_EXIT_UD2_SECOND         (1ULL << 8)
#define QW_HVM_EX_F_EXIT_VMCALL             (1ULL << 9)
#define QW_HVM_EX_F_UNEXPECTED_EXCEPTION    (1ULL << 10)
#define QW_HVM_EX_F_FAIL_VMLAUNCH           (1ULL << 11)
#define QW_HVM_EX_F_FAIL_VMRESUME           (1ULL << 12)
#define QW_HVM_EX_F_TIMEOUT                 (1ULL << 13)
#define QW_HVM_EX_F_ENTRY_FAILURE           (1ULL << 14)
#define QW_HVM_EX_F_UNEXPECTED_EXIT         (1ULL << 15)
#define QW_HVM_EX_F_VMCS_FAULT              (1ULL << 16)
#define QW_HVM_EX_F_BITMAP_READY            (1ULL << 17)
#define QW_HVM_EX_F_BITMAP_MISMATCH         (1ULL << 18)
#define QW_HVM_EX_F_UD2_FIRST_INTERCEPTED   (1ULL << 19)
#define QW_HVM_EX_F_UD2_SECOND_INTERCEPTED  (1ULL << 20)
#define QW_HVM_EX_F_VECTOR_MATCH            (1ULL << 21)
#define QW_HVM_EX_F_INTR_INFO_MATCH         (1ULL << 22)
#define QW_HVM_EX_F_GPR_PRESERVED           (1ULL << 23)
#define QW_HVM_EX_F_GPR_MISMATCH            (1ULL << 24)
#define QW_HVM_EX_F_POLICY_ACTIVE           (1ULL << 25)
#define QW_HVM_EX_F_PERSISTENT_LOOP         (1ULL << 26)
#define QW_HVM_EX_F_AUTO_STOPPED            (1ULL << 27)
#define QW_HVM_EX_F_USER_STOPPED            (1ULL << 28)
#define QW_HVM_EX_F_EXCEPTION_MISMATCH      (1ULL << 29)
#define QW_HVM_EX_F_RIP_MATCH               (1ULL << 30)
#define QW_HVM_EX_F_BITMAP_ACTIVE           (1ULL << 31)

// 阶段十六 VM-entry 事件注入结果：54 x 8 = 432 字节，全部 ULONGLONG。
typedef struct _QW_HVM_INJ {
    ULONGLONG Version;              // 0x00100000
    ULONGLONG Stage;                // 16
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;           // 0 未停止，1 用户停止，2 完成轮次
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG VmcallExits;
    ULONGLONG HandlerDeliveries;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG EventInjections;
    ULONGLONG HandlerCounter;       // 客户机处理桩写内存计数
    ULONGLONG HandlerExpected;      // 本次退出期望计数
    ULONGLONG HandlerLastRsp;
    ULONGLONG HandlerReturnRip;
    ULONGLONG HandlerReturnCs;
    ULONGLONG HandlerVmcallRip;
    ULONGLONG ExceptionBitmap;
    ULONGLONG EventVector;
    ULONGLONG EventType;
    ULONGLONG EventIntrInfo;
    ULONGLONG EventIntrInfoReadback;
    ULONGLONG IdtBase;
    ULONGLONG IdtBaseReadback;
    ULONGLONG IdtLimit;
    ULONGLONG IdtLimitReadback;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG HandlerEntryRip;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_INJ;

// 阶段十六 flags 位定义：复用清理位（2 VMXOFF_DONE / 3 CR4_RESTORED / 7 CLEANUP_OK）。
#define QW_HVM_INJ_F_LAUNCHED                  (1ULL << 0)
#define QW_HVM_INJ_F_EXIT_VMCALL_HANDLER       (1ULL << 1)
#define QW_HVM_INJ_F_VMXOFF_DONE               (1ULL << 2)
#define QW_HVM_INJ_F_CR4_RESTORED              (1ULL << 3)
#define QW_HVM_INJ_F_NOT_READY                 (1ULL << 4)
#define QW_HVM_INJ_F_VMXE_ALREADY_SET          (1ULL << 5)
#define QW_HVM_INJ_F_THREAD_FAILED             (1ULL << 6)
#define QW_HVM_INJ_F_CLEANUP_OK                (1ULL << 7)
#define QW_HVM_INJ_F_EVENT_CONFIGURED          (1ULL << 8)
#define QW_HVM_INJ_F_EVENT_INJECTED            (1ULL << 9)
#define QW_HVM_INJ_F_IDT_CONFIGURED            (1ULL << 10)
#define QW_HVM_INJ_F_HANDLER_MATCH             (1ULL << 11)
#define QW_HVM_INJ_F_HANDLER_COUNTER_MATCH     (1ULL << 12)
#define QW_HVM_INJ_F_HANDLER_RETURN_RIP_MATCH  (1ULL << 13)
#define QW_HVM_INJ_F_HANDLER_RETURN_CS_MATCH   (1ULL << 14)
#define QW_HVM_INJ_F_COUNTER_MISMATCH          (1ULL << 15)
#define QW_HVM_INJ_F_FRAME_MISMATCH            (1ULL << 16)
#define QW_HVM_INJ_F_FAIL_VMLAUNCH             (1ULL << 17)
#define QW_HVM_INJ_F_FAIL_VMRESUME             (1ULL << 18)
#define QW_HVM_INJ_F_TIMEOUT                   (1ULL << 19)
#define QW_HVM_INJ_F_ENTRY_FAILURE             (1ULL << 20)
#define QW_HVM_INJ_F_UNEXPECTED_EXIT           (1ULL << 21)
#define QW_HVM_INJ_F_VMCS_FAULT                (1ULL << 22)
#define QW_HVM_INJ_F_IDT_MISMATCH              (1ULL << 23)
#define QW_HVM_INJ_F_EVENT_INFO_MISMATCH       (1ULL << 24)
#define QW_HVM_INJ_F_RSP_MISMATCH              (1ULL << 25)
#define QW_HVM_INJ_F_POLICY_ACTIVE             (1ULL << 26)
#define QW_HVM_INJ_F_PERSISTENT_LOOP           (1ULL << 27)
#define QW_HVM_INJ_F_AUTO_STOPPED              (1ULL << 28)
#define QW_HVM_INJ_F_USER_STOPPED              (1ULL << 29)
#define QW_HVM_INJ_F_RETURN_FRAME_READY        (1ULL << 30)
#define QW_HVM_INJ_F_EVENT_VECTOR_MATCH        (1ULL << 31)


// 阶段十八 PAUSE 退出拦截自检结果：50 x 8 = 400 字节，全部 ULONGLONG。
typedef struct _QW_HVM_PAUSE {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG PauseExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlPause;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG FirstPauseRip;
    ULONGLONG LastPauseRip;
    ULONGLONG ExpectedPauseRip;
    ULONGLONG Pause1Rip;
    ULONGLONG Pause2Rip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_PAUSE;

#define QW_HVM_PAUSE_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_PAUSE_F_EXIT_PAUSE          (1ULL << 1)
#define QW_HVM_PAUSE_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_PAUSE_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_PAUSE_F_NOT_READY           (1ULL << 4)
#define QW_HVM_PAUSE_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_PAUSE_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_PAUSE_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_PAUSE_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_PAUSE_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_PAUSE_F_UNSUPPORTED         (1ULL << 10)
#define QW_HVM_PAUSE_F_FAIL_VMLAUNCH       (1ULL << 11)
#define QW_HVM_PAUSE_F_FAIL_VMRESUME       (1ULL << 12)
#define QW_HVM_PAUSE_F_TIMEOUT             (1ULL << 13)
#define QW_HVM_PAUSE_F_ENTRY_FAILURE       (1ULL << 14)
#define QW_HVM_PAUSE_F_UNEXPECTED_EXIT     (1ULL << 15)
#define QW_HVM_PAUSE_F_VMCS_FAULT          (1ULL << 16)
#define QW_HVM_PAUSE_F_CONTROL_MISMATCH    (1ULL << 17)
#define QW_HVM_PAUSE_F_RIP_MISMATCH        (1ULL << 18)
#define QW_HVM_PAUSE_F_POLICY_ACTIVE       (1ULL << 19)
#define QW_HVM_PAUSE_F_PERSISTENT_LOOP     (1ULL << 20)
#define QW_HVM_PAUSE_F_AUTO_STOPPED        (1ULL << 21)
#define QW_HVM_PAUSE_F_USER_STOPPED        (1ULL << 22)
#define QW_HVM_PAUSE_F_VMCALL_RIP_MATCH    (1ULL << 23)
#define QW_HVM_PAUSE_F_ROUND_COMPLETE      (1ULL << 24)
#define QW_HVM_PAUSE_F_PAUSE_COUNT_MATCH   (1ULL << 25)
#define QW_HVM_PAUSE_F_STEP_MATCH          (1ULL << 26)
#define QW_HVM_PAUSE_F_CONTROL_PATH_OK     (1ULL << 27)
#define QW_HVM_PAUSE_F_PAUSE1_RIP_MATCH    (1ULL << 28)
#define QW_HVM_PAUSE_F_PAUSE2_RIP_MATCH    (1ULL << 29)
#define QW_HVM_PAUSE_F_FINAL_ROUND_MATCH   (1ULL << 30)

// 阶段十九 MWAIT 退出拦截自检结果：50 x 8 = 400 字节，全部 ULONGLONG。
typedef struct _QW_HVM_MWAIT {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG MwaitExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlMwait;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG FirstMwaitRip;
    ULONGLONG LastMwaitRip;
    ULONGLONG ExpectedMwaitRip;
    ULONGLONG Mwait1Rip;
    ULONGLONG Mwait2Rip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_MWAIT;

#define QW_HVM_MWAIT_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_MWAIT_F_EXIT_MWAIT          (1ULL << 1)
#define QW_HVM_MWAIT_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_MWAIT_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_MWAIT_F_NOT_READY           (1ULL << 4)
#define QW_HVM_MWAIT_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_MWAIT_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_MWAIT_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_MWAIT_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_MWAIT_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_MWAIT_F_UNSUPPORTED         (1ULL << 10)
#define QW_HVM_MWAIT_F_FAIL_VMLAUNCH       (1ULL << 11)
#define QW_HVM_MWAIT_F_FAIL_VMRESUME       (1ULL << 12)
#define QW_HVM_MWAIT_F_TIMEOUT             (1ULL << 13)
#define QW_HVM_MWAIT_F_ENTRY_FAILURE       (1ULL << 14)
#define QW_HVM_MWAIT_F_UNEXPECTED_EXIT     (1ULL << 15)
#define QW_HVM_MWAIT_F_VMCS_FAULT          (1ULL << 16)
#define QW_HVM_MWAIT_F_CONTROL_MISMATCH    (1ULL << 17)
#define QW_HVM_MWAIT_F_RIP_MISMATCH        (1ULL << 18)
#define QW_HVM_MWAIT_F_POLICY_ACTIVE       (1ULL << 19)
#define QW_HVM_MWAIT_F_PERSISTENT_LOOP     (1ULL << 20)
#define QW_HVM_MWAIT_F_AUTO_STOPPED        (1ULL << 21)
#define QW_HVM_MWAIT_F_USER_STOPPED        (1ULL << 22)
#define QW_HVM_MWAIT_F_VMCALL_RIP_MATCH    (1ULL << 23)
#define QW_HVM_MWAIT_F_ROUND_COMPLETE      (1ULL << 24)
#define QW_HVM_MWAIT_F_MWAIT_COUNT_MATCH   (1ULL << 25)
#define QW_HVM_MWAIT_F_STEP_MATCH          (1ULL << 26)
#define QW_HVM_MWAIT_F_CONTROL_PATH_OK     (1ULL << 27)
#define QW_HVM_MWAIT_F_MWAIT1_RIP_MATCH    (1ULL << 28)
#define QW_HVM_MWAIT_F_MWAIT2_RIP_MATCH    (1ULL << 29)
#define QW_HVM_MWAIT_F_FINAL_ROUND_MATCH   (1ULL << 30)

// 阶段二十 HLT 退出拦截自检结果：50 x 8 = 400 字节，全部 ULONGLONG。
typedef struct _QW_HVM_HLT {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG HltExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlHlt;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG FirstHltRip;
    ULONGLONG LastHltRip;
    ULONGLONG ExpectedHltRip;
    ULONGLONG Hlt1Rip;
    ULONGLONG Hlt2Rip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_HLT;

#define QW_HVM_HLT_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_HLT_F_EXIT_HLT          (1ULL << 1)
#define QW_HVM_HLT_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_HLT_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_HLT_F_NOT_READY           (1ULL << 4)
#define QW_HVM_HLT_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_HLT_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_HLT_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_HLT_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_HLT_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_HLT_F_UNSUPPORTED         (1ULL << 10)
#define QW_HVM_HLT_F_FAIL_VMLAUNCH       (1ULL << 11)
#define QW_HVM_HLT_F_FAIL_VMRESUME       (1ULL << 12)
#define QW_HVM_HLT_F_TIMEOUT             (1ULL << 13)
#define QW_HVM_HLT_F_ENTRY_FAILURE       (1ULL << 14)
#define QW_HVM_HLT_F_UNEXPECTED_EXIT     (1ULL << 15)
#define QW_HVM_HLT_F_VMCS_FAULT          (1ULL << 16)
#define QW_HVM_HLT_F_CONTROL_MISMATCH    (1ULL << 17)
#define QW_HVM_HLT_F_RIP_MISMATCH        (1ULL << 18)
#define QW_HVM_HLT_F_POLICY_ACTIVE       (1ULL << 19)
#define QW_HVM_HLT_F_PERSISTENT_LOOP     (1ULL << 20)
#define QW_HVM_HLT_F_AUTO_STOPPED        (1ULL << 21)
#define QW_HVM_HLT_F_USER_STOPPED        (1ULL << 22)
#define QW_HVM_HLT_F_VMCALL_RIP_MATCH    (1ULL << 23)
#define QW_HVM_HLT_F_ROUND_COMPLETE      (1ULL << 24)
#define QW_HVM_HLT_F_HLT_COUNT_MATCH   (1ULL << 25)
#define QW_HVM_HLT_F_STEP_MATCH          (1ULL << 26)
#define QW_HVM_HLT_F_CONTROL_PATH_OK     (1ULL << 27)
#define QW_HVM_HLT_F_HLT1_RIP_MATCH    (1ULL << 28)
#define QW_HVM_HLT_F_HLT2_RIP_MATCH    (1ULL << 29)
#define QW_HVM_HLT_F_FINAL_ROUND_MATCH   (1ULL << 30)

// 阶段二十九 RDPMC 退出拦截自检结果：50 x 8 = 400 字节，全部 ULONGLONG。
typedef struct _QW_HVM_RDPMC {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG RdpmcExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlRdpmc;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG FirstRdpmcRip;
    ULONGLONG LastRdpmcRip;
    ULONGLONG ExpectedRdpmcRip;
    ULONGLONG Rdpmc1Rip;
    ULONGLONG Rdpmc2Rip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_RDPMC;

#define QW_HVM_RDPMC_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_RDPMC_F_EXIT_RDPMC          (1ULL << 1)
#define QW_HVM_RDPMC_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_RDPMC_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_RDPMC_F_NOT_READY           (1ULL << 4)
#define QW_HVM_RDPMC_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_RDPMC_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_RDPMC_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_RDPMC_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_RDPMC_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_RDPMC_F_UNSUPPORTED         (1ULL << 10)
#define QW_HVM_RDPMC_F_FAIL_VMLAUNCH       (1ULL << 11)
#define QW_HVM_RDPMC_F_FAIL_VMRESUME       (1ULL << 12)
#define QW_HVM_RDPMC_F_TIMEOUT             (1ULL << 13)
#define QW_HVM_RDPMC_F_ENTRY_FAILURE       (1ULL << 14)
#define QW_HVM_RDPMC_F_UNEXPECTED_EXIT     (1ULL << 15)
#define QW_HVM_RDPMC_F_VMCS_FAULT          (1ULL << 16)
#define QW_HVM_RDPMC_F_CONTROL_MISMATCH    (1ULL << 17)
#define QW_HVM_RDPMC_F_RIP_MISMATCH        (1ULL << 18)
#define QW_HVM_RDPMC_F_POLICY_ACTIVE       (1ULL << 19)
#define QW_HVM_RDPMC_F_PERSISTENT_LOOP     (1ULL << 20)
#define QW_HVM_RDPMC_F_AUTO_STOPPED        (1ULL << 21)
#define QW_HVM_RDPMC_F_USER_STOPPED        (1ULL << 22)
#define QW_HVM_RDPMC_F_VMCALL_RIP_MATCH    (1ULL << 23)
#define QW_HVM_RDPMC_F_ROUND_COMPLETE      (1ULL << 24)
#define QW_HVM_RDPMC_F_RDPMC_COUNT_MATCH   (1ULL << 25)
#define QW_HVM_RDPMC_F_STEP_MATCH          (1ULL << 26)
#define QW_HVM_RDPMC_F_CONTROL_PATH_OK     (1ULL << 27)
#define QW_HVM_RDPMC_F_RDPMC1_RIP_MATCH    (1ULL << 28)
#define QW_HVM_RDPMC_F_RDPMC2_RIP_MATCH    (1ULL << 29)
#define QW_HVM_RDPMC_F_FINAL_ROUND_MATCH   (1ULL << 30)

// 阶段三十 MONITOR 退出拦截自检结果：50 x 8 = 400 字节，全部 ULONGLONG。
typedef struct _QW_HVM_MONITOR {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG MonitorExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlMonitor;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG FirstMonitorRip;
    ULONGLONG LastMonitorRip;
    ULONGLONG ExpectedMonitorRip;
    ULONGLONG Monitor1Rip;
    ULONGLONG Monitor2Rip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_MONITOR;

#define QW_HVM_MONITOR_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_MONITOR_F_EXIT_MONITOR          (1ULL << 1)
#define QW_HVM_MONITOR_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_MONITOR_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_MONITOR_F_NOT_READY           (1ULL << 4)
#define QW_HVM_MONITOR_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_MONITOR_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_MONITOR_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_MONITOR_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_MONITOR_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_MONITOR_F_UNSUPPORTED         (1ULL << 10)
#define QW_HVM_MONITOR_F_FAIL_VMLAUNCH       (1ULL << 11)
#define QW_HVM_MONITOR_F_FAIL_VMRESUME       (1ULL << 12)
#define QW_HVM_MONITOR_F_TIMEOUT             (1ULL << 13)
#define QW_HVM_MONITOR_F_ENTRY_FAILURE       (1ULL << 14)
#define QW_HVM_MONITOR_F_UNEXPECTED_EXIT     (1ULL << 15)
#define QW_HVM_MONITOR_F_VMCS_FAULT          (1ULL << 16)
#define QW_HVM_MONITOR_F_CONTROL_MISMATCH    (1ULL << 17)
#define QW_HVM_MONITOR_F_RIP_MISMATCH        (1ULL << 18)
#define QW_HVM_MONITOR_F_POLICY_ACTIVE       (1ULL << 19)
#define QW_HVM_MONITOR_F_PERSISTENT_LOOP     (1ULL << 20)
#define QW_HVM_MONITOR_F_AUTO_STOPPED        (1ULL << 21)
#define QW_HVM_MONITOR_F_USER_STOPPED        (1ULL << 22)
#define QW_HVM_MONITOR_F_VMCALL_RIP_MATCH    (1ULL << 23)
#define QW_HVM_MONITOR_F_ROUND_COMPLETE      (1ULL << 24)
#define QW_HVM_MONITOR_F_MONITOR_COUNT_MATCH   (1ULL << 25)
#define QW_HVM_MONITOR_F_STEP_MATCH          (1ULL << 26)
#define QW_HVM_MONITOR_F_CONTROL_PATH_OK     (1ULL << 27)
#define QW_HVM_MONITOR_F_MONITOR1_RIP_MATCH    (1ULL << 28)
#define QW_HVM_MONITOR_F_MONITOR2_RIP_MATCH    (1ULL << 29)
#define QW_HVM_MONITOR_F_FINAL_ROUND_MATCH   (1ULL << 30)

// 阶段三十一 INVLPG 退出拦截自检结果：50 x 8 = 400 字节，全部 ULONGLONG。
typedef struct _QW_HVM_INVLPG {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG InvlpgExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlInvlpg;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG FirstInvlpgRip;
    ULONGLONG LastInvlpgRip;
    ULONGLONG ExpectedInvlpgRip;
    ULONGLONG Invlpg1Rip;
    ULONGLONG Invlpg2Rip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_INVLPG;

#define QW_HVM_INVLPG_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_INVLPG_F_EXIT_INVLPG          (1ULL << 1)
#define QW_HVM_INVLPG_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_INVLPG_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_INVLPG_F_NOT_READY           (1ULL << 4)
#define QW_HVM_INVLPG_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_INVLPG_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_INVLPG_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_INVLPG_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_INVLPG_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_INVLPG_F_UNSUPPORTED         (1ULL << 10)
#define QW_HVM_INVLPG_F_FAIL_VMLAUNCH       (1ULL << 11)
#define QW_HVM_INVLPG_F_FAIL_VMRESUME       (1ULL << 12)
#define QW_HVM_INVLPG_F_TIMEOUT             (1ULL << 13)
#define QW_HVM_INVLPG_F_ENTRY_FAILURE       (1ULL << 14)
#define QW_HVM_INVLPG_F_UNEXPECTED_EXIT     (1ULL << 15)
#define QW_HVM_INVLPG_F_VMCS_FAULT          (1ULL << 16)
#define QW_HVM_INVLPG_F_CONTROL_MISMATCH    (1ULL << 17)
#define QW_HVM_INVLPG_F_RIP_MISMATCH        (1ULL << 18)
#define QW_HVM_INVLPG_F_POLICY_ACTIVE       (1ULL << 19)
#define QW_HVM_INVLPG_F_PERSISTENT_LOOP     (1ULL << 20)
#define QW_HVM_INVLPG_F_AUTO_STOPPED        (1ULL << 21)
#define QW_HVM_INVLPG_F_USER_STOPPED        (1ULL << 22)
#define QW_HVM_INVLPG_F_VMCALL_RIP_MATCH    (1ULL << 23)
#define QW_HVM_INVLPG_F_ROUND_COMPLETE      (1ULL << 24)
#define QW_HVM_INVLPG_F_INVLPG_COUNT_MATCH   (1ULL << 25)
#define QW_HVM_INVLPG_F_STEP_MATCH          (1ULL << 26)
#define QW_HVM_INVLPG_F_CONTROL_PATH_OK     (1ULL << 27)
#define QW_HVM_INVLPG_F_INVLPG1_RIP_MATCH    (1ULL << 28)
#define QW_HVM_INVLPG_F_INVLPG2_RIP_MATCH    (1ULL << 29)
#define QW_HVM_INVLPG_F_FINAL_ROUND_MATCH   (1ULL << 30)

// 阶段二十一 RDTSC 退出拦截与仿真自检结果：54 x 8 = 432 字节，全部 ULONGLONG。
typedef struct _QW_HVM_RDTSC {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG RdtscExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlRdtsc;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG RdtscRip;
    ULONGLONG ExpectedRdtscRip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG InitialRax;
    ULONGLONG InitialRdx;
    ULONGLONG EmulatedRax;
    ULONGLONG EmulatedRdx;
    ULONGLONG ObservedRax;
    ULONGLONG ObservedRdx;
    ULONGLONG GprChecks;
    ULONGLONG GprMismatches;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_RDTSC;

#define QW_HVM_RDTSC_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_RDTSC_F_EXIT_RDTSC         (1ULL << 1)
#define QW_HVM_RDTSC_F_VMXOFF_DONE        (1ULL << 2)
#define QW_HVM_RDTSC_F_CR4_RESTORED       (1ULL << 3)
#define QW_HVM_RDTSC_F_NOT_READY          (1ULL << 4)
#define QW_HVM_RDTSC_F_VMXE_ALREADY_SET   (1ULL << 5)
#define QW_HVM_RDTSC_F_THREAD_FAILED      (1ULL << 6)
#define QW_HVM_RDTSC_F_CLEANUP_OK         (1ULL << 7)
#define QW_HVM_RDTSC_F_CONTROL_CONFIGURED (1ULL << 8)
#define QW_HVM_RDTSC_F_EXIT_VMCALL        (1ULL << 9)
#define QW_HVM_RDTSC_F_UNSUPPORTED        (1ULL << 10)
#define QW_HVM_RDTSC_F_FAIL_VMLAUNCH      (1ULL << 11)
#define QW_HVM_RDTSC_F_FAIL_VMRESUME      (1ULL << 12)
#define QW_HVM_RDTSC_F_TIMEOUT            (1ULL << 13)
#define QW_HVM_RDTSC_F_ENTRY_FAILURE      (1ULL << 14)
#define QW_HVM_RDTSC_F_UNEXPECTED_EXIT    (1ULL << 15)
#define QW_HVM_RDTSC_F_VMCS_FAULT         (1ULL << 16)
#define QW_HVM_RDTSC_F_CONTROL_MISMATCH   (1ULL << 17)
#define QW_HVM_RDTSC_F_RIP_MISMATCH       (1ULL << 18)
#define QW_HVM_RDTSC_F_POLICY_ACTIVE      (1ULL << 19)
#define QW_HVM_RDTSC_F_PERSISTENT_LOOP    (1ULL << 20)
#define QW_HVM_RDTSC_F_AUTO_STOPPED       (1ULL << 21)
#define QW_HVM_RDTSC_F_USER_STOPPED       (1ULL << 22)
#define QW_HVM_RDTSC_F_VMCALL_RIP_MATCH   (1ULL << 23)
#define QW_HVM_RDTSC_F_ROUND_COMPLETE     (1ULL << 24)
#define QW_HVM_RDTSC_F_RDTSC_COUNT_MATCH  (1ULL << 25)
#define QW_HVM_RDTSC_F_STEP_MATCH         (1ULL << 26)
#define QW_HVM_RDTSC_F_CONTROL_PATH_OK    (1ULL << 27)
#define QW_HVM_RDTSC_F_RDTSC_RIP_MATCH    (1ULL << 28)
#define QW_HVM_RDTSC_F_EMULATED_RAX_MATCH (1ULL << 29)
#define QW_HVM_RDTSC_F_EMULATED_RDX_MATCH (1ULL << 30)
#define QW_HVM_RDTSC_F_GPR_PRESERVED      (1ULL << 31)
#define QW_HVM_RDTSC_F_GPR_MISMATCH       (1ULL << 32)
#define QW_HVM_RDTSC_F_FINAL_ROUND_MATCH  (1ULL << 33)

// 阶段二十二 VMX 抢占定时器退出拦截自检结果：48 x 8 = 384 字节，全部 ULONGLONG。
typedef struct _QW_HVM_TIMER {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG TimerExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG ControlBase;
    ULONGLONG ControlTimer;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG TimerValueInitial;
    ULONGLONG TimerValueReadback;
    ULONGLONG TimerValueAfterExit;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG LoopRip;
    ULONGLONG ObservedGuestRip;
    ULONGLONG RipMismatches;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_TIMER;

#define QW_HVM_TIMER_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_TIMER_F_EXIT_TIMER          (1ULL << 1)
#define QW_HVM_TIMER_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_TIMER_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_TIMER_F_NOT_READY           (1ULL << 4)
#define QW_HVM_TIMER_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_TIMER_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_TIMER_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_TIMER_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_TIMER_F_UNSUPPORTED         (1ULL << 9)
#define QW_HVM_TIMER_F_FAIL_VMLAUNCH       (1ULL << 10)
#define QW_HVM_TIMER_F_FAIL_VMRESUME       (1ULL << 11)
#define QW_HVM_TIMER_F_TIMEOUT             (1ULL << 12)
#define QW_HVM_TIMER_F_ENTRY_FAILURE       (1ULL << 13)
#define QW_HVM_TIMER_F_UNEXPECTED_EXIT     (1ULL << 14)
#define QW_HVM_TIMER_F_VMCS_FAULT          (1ULL << 15)
#define QW_HVM_TIMER_F_CONTROL_MISMATCH    (1ULL << 16)
#define QW_HVM_TIMER_F_RIP_MISMATCH        (1ULL << 17)
#define QW_HVM_TIMER_F_POLICY_ACTIVE       (1ULL << 18)
#define QW_HVM_TIMER_F_PERSISTENT_LOOP     (1ULL << 19)
#define QW_HVM_TIMER_F_AUTO_STOPPED        (1ULL << 20)
#define QW_HVM_TIMER_F_USER_STOPPED        (1ULL << 21)
#define QW_HVM_TIMER_F_TIMER_REARMED       (1ULL << 22)
#define QW_HVM_TIMER_F_EXIT_COUNT_MATCH    (1ULL << 23)
#define QW_HVM_TIMER_F_CONTROL_PATH_OK     (1ULL << 24)
#define QW_HVM_TIMER_F_TIMER_FIELD_MATCH   (1ULL << 25)
#define QW_HVM_TIMER_F_TIMER_COUNT_MATCH   (1ULL << 26)
#define QW_HVM_TIMER_F_REARM_MATCH         (1ULL << 27)
#define QW_HVM_TIMER_F_FINAL_ROUND_MATCH   (1ULL << 28)

// 阶段二十三 WBINVD 退出拦截自检结果：50 x 8 = 400 字节，全部 ULONGLONG。
typedef struct _QW_HVM_WBINVD {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG WbinvdExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlWbinvd;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG FirstWbinvdRip;
    ULONGLONG LastWbinvdRip;
    ULONGLONG ExpectedWbinvdRip;
    ULONGLONG Wbinvd1Rip;
    ULONGLONG Wbinvd2Rip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_WBINVD;

#define QW_HVM_WBINVD_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_WBINVD_F_EXIT_WBINVD          (1ULL << 1)
#define QW_HVM_WBINVD_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_WBINVD_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_WBINVD_F_NOT_READY           (1ULL << 4)
#define QW_HVM_WBINVD_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_WBINVD_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_WBINVD_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_WBINVD_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_WBINVD_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_WBINVD_F_UNSUPPORTED         (1ULL << 10)
#define QW_HVM_WBINVD_F_FAIL_VMLAUNCH       (1ULL << 11)
#define QW_HVM_WBINVD_F_FAIL_VMRESUME       (1ULL << 12)
#define QW_HVM_WBINVD_F_TIMEOUT             (1ULL << 13)
#define QW_HVM_WBINVD_F_ENTRY_FAILURE       (1ULL << 14)
#define QW_HVM_WBINVD_F_UNEXPECTED_EXIT     (1ULL << 15)
#define QW_HVM_WBINVD_F_VMCS_FAULT          (1ULL << 16)
#define QW_HVM_WBINVD_F_CONTROL_MISMATCH    (1ULL << 17)
#define QW_HVM_WBINVD_F_RIP_MISMATCH        (1ULL << 18)
#define QW_HVM_WBINVD_F_POLICY_ACTIVE       (1ULL << 19)
#define QW_HVM_WBINVD_F_PERSISTENT_LOOP     (1ULL << 20)
#define QW_HVM_WBINVD_F_AUTO_STOPPED        (1ULL << 21)
#define QW_HVM_WBINVD_F_USER_STOPPED        (1ULL << 22)
#define QW_HVM_WBINVD_F_VMCALL_RIP_MATCH    (1ULL << 23)
#define QW_HVM_WBINVD_F_ROUND_COMPLETE      (1ULL << 24)
#define QW_HVM_WBINVD_F_WBINVD_COUNT_MATCH   (1ULL << 25)
#define QW_HVM_WBINVD_F_STEP_MATCH          (1ULL << 26)
#define QW_HVM_WBINVD_F_CONTROL_PATH_OK     (1ULL << 27)
#define QW_HVM_WBINVD_F_WBINVD1_RIP_MATCH    (1ULL << 28)
#define QW_HVM_WBINVD_F_WBINVD2_RIP_MATCH    (1ULL << 29)
#define QW_HVM_WBINVD_F_FINAL_ROUND_MATCH   (1ULL << 30)
// 阶段二十四 XSETBV 退出拦截自检结果：50 x 8 = 400 字节，全部 ULONGLONG。
typedef struct _QW_HVM_XSETBV {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG XsetbvExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlXsetbv;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG FirstXsetbvRip;
    ULONGLONG LastXsetbvRip;
    ULONGLONG ExpectedXsetbvRip;
    ULONGLONG Xsetbv1Rip;
    ULONGLONG Xsetbv2Rip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_XSETBV;

#define QW_HVM_XSETBV_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_XSETBV_F_EXIT_XSETBV          (1ULL << 1)
#define QW_HVM_XSETBV_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_XSETBV_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_XSETBV_F_NOT_READY           (1ULL << 4)
#define QW_HVM_XSETBV_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_XSETBV_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_XSETBV_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_XSETBV_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_XSETBV_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_XSETBV_F_UNSUPPORTED         (1ULL << 10)
#define QW_HVM_XSETBV_F_FAIL_VMLAUNCH       (1ULL << 11)
#define QW_HVM_XSETBV_F_FAIL_VMRESUME       (1ULL << 12)
#define QW_HVM_XSETBV_F_TIMEOUT             (1ULL << 13)
#define QW_HVM_XSETBV_F_ENTRY_FAILURE       (1ULL << 14)
#define QW_HVM_XSETBV_F_UNEXPECTED_EXIT     (1ULL << 15)
#define QW_HVM_XSETBV_F_VMCS_FAULT          (1ULL << 16)
#define QW_HVM_XSETBV_F_CONTROL_MISMATCH    (1ULL << 17)
#define QW_HVM_XSETBV_F_RIP_MISMATCH        (1ULL << 18)
#define QW_HVM_XSETBV_F_POLICY_ACTIVE       (1ULL << 19)
#define QW_HVM_XSETBV_F_PERSISTENT_LOOP     (1ULL << 20)
#define QW_HVM_XSETBV_F_AUTO_STOPPED        (1ULL << 21)
#define QW_HVM_XSETBV_F_USER_STOPPED        (1ULL << 22)
#define QW_HVM_XSETBV_F_VMCALL_RIP_MATCH    (1ULL << 23)
#define QW_HVM_XSETBV_F_ROUND_COMPLETE      (1ULL << 24)
#define QW_HVM_XSETBV_F_XSETBV_COUNT_MATCH   (1ULL << 25)
#define QW_HVM_XSETBV_F_STEP_MATCH          (1ULL << 26)
#define QW_HVM_XSETBV_F_CONTROL_PATH_OK     (1ULL << 27)
#define QW_HVM_XSETBV_F_XSETBV1_RIP_MATCH    (1ULL << 28)
#define QW_HVM_XSETBV_F_XSETBV2_RIP_MATCH    (1ULL << 29)
#define QW_HVM_XSETBV_F_FINAL_ROUND_MATCH   (1ULL << 30)

// 阶段二十五 RDSEED 退出拦截自检结果：50 x 8 = 400 字节，全部 ULONGLONG。
typedef struct _QW_HVM_RDSEED {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG RdseedExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlRdseed;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG FirstRdseedRip;
    ULONGLONG LastRdseedRip;
    ULONGLONG ExpectedRdseedRip;
    ULONGLONG Rdseed1Rip;
    ULONGLONG Rdseed2Rip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_RDSEED;

#define QW_HVM_RDSEED_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_RDSEED_F_EXIT_RDSEED          (1ULL << 1)
#define QW_HVM_RDSEED_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_RDSEED_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_RDSEED_F_NOT_READY           (1ULL << 4)
#define QW_HVM_RDSEED_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_RDSEED_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_RDSEED_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_RDSEED_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_RDSEED_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_RDSEED_F_UNSUPPORTED         (1ULL << 10)
#define QW_HVM_RDSEED_F_FAIL_VMLAUNCH       (1ULL << 11)
#define QW_HVM_RDSEED_F_FAIL_VMRESUME       (1ULL << 12)
#define QW_HVM_RDSEED_F_TIMEOUT             (1ULL << 13)
#define QW_HVM_RDSEED_F_ENTRY_FAILURE       (1ULL << 14)
#define QW_HVM_RDSEED_F_UNEXPECTED_EXIT     (1ULL << 15)
#define QW_HVM_RDSEED_F_VMCS_FAULT          (1ULL << 16)
#define QW_HVM_RDSEED_F_CONTROL_MISMATCH    (1ULL << 17)
#define QW_HVM_RDSEED_F_RIP_MISMATCH        (1ULL << 18)
#define QW_HVM_RDSEED_F_POLICY_ACTIVE       (1ULL << 19)
#define QW_HVM_RDSEED_F_PERSISTENT_LOOP     (1ULL << 20)
#define QW_HVM_RDSEED_F_AUTO_STOPPED        (1ULL << 21)
#define QW_HVM_RDSEED_F_USER_STOPPED        (1ULL << 22)
#define QW_HVM_RDSEED_F_VMCALL_RIP_MATCH    (1ULL << 23)
#define QW_HVM_RDSEED_F_ROUND_COMPLETE      (1ULL << 24)
#define QW_HVM_RDSEED_F_RDSEED_COUNT_MATCH   (1ULL << 25)
#define QW_HVM_RDSEED_F_STEP_MATCH          (1ULL << 26)
#define QW_HVM_RDSEED_F_CONTROL_PATH_OK     (1ULL << 27)
#define QW_HVM_RDSEED_F_RDSEED1_RIP_MATCH    (1ULL << 28)
#define QW_HVM_RDSEED_F_RDSEED2_RIP_MATCH    (1ULL << 29)
#define QW_HVM_RDSEED_F_FINAL_ROUND_MATCH   (1ULL << 30)

// 阶段二十六 RDRAND 退出拦截自检结果：50 x 8 = 400 字节，全部 ULONGLONG。
typedef struct _QW_HVM_RDRAND {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG RdrandExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlRdrand;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG FirstRdrandRip;
    ULONGLONG LastRdrandRip;
    ULONGLONG ExpectedRdrandRip;
    ULONGLONG Rdrand1Rip;
    ULONGLONG Rdrand2Rip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_RDRAND;

#define QW_HVM_RDRAND_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_RDRAND_F_EXIT_RDRAND          (1ULL << 1)
#define QW_HVM_RDRAND_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_RDRAND_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_RDRAND_F_NOT_READY           (1ULL << 4)
#define QW_HVM_RDRAND_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_RDRAND_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_RDRAND_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_RDRAND_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_RDRAND_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_RDRAND_F_UNSUPPORTED         (1ULL << 10)
#define QW_HVM_RDRAND_F_FAIL_VMLAUNCH       (1ULL << 11)
#define QW_HVM_RDRAND_F_FAIL_VMRESUME       (1ULL << 12)
#define QW_HVM_RDRAND_F_TIMEOUT             (1ULL << 13)
#define QW_HVM_RDRAND_F_ENTRY_FAILURE       (1ULL << 14)
#define QW_HVM_RDRAND_F_UNEXPECTED_EXIT     (1ULL << 15)
#define QW_HVM_RDRAND_F_VMCS_FAULT          (1ULL << 16)
#define QW_HVM_RDRAND_F_CONTROL_MISMATCH    (1ULL << 17)
#define QW_HVM_RDRAND_F_RIP_MISMATCH        (1ULL << 18)
#define QW_HVM_RDRAND_F_POLICY_ACTIVE       (1ULL << 19)
#define QW_HVM_RDRAND_F_PERSISTENT_LOOP     (1ULL << 20)
#define QW_HVM_RDRAND_F_AUTO_STOPPED        (1ULL << 21)
#define QW_HVM_RDRAND_F_USER_STOPPED        (1ULL << 22)
#define QW_HVM_RDRAND_F_VMCALL_RIP_MATCH    (1ULL << 23)
#define QW_HVM_RDRAND_F_ROUND_COMPLETE      (1ULL << 24)
#define QW_HVM_RDRAND_F_RDRAND_COUNT_MATCH   (1ULL << 25)
#define QW_HVM_RDRAND_F_STEP_MATCH          (1ULL << 26)
#define QW_HVM_RDRAND_F_CONTROL_PATH_OK     (1ULL << 27)
#define QW_HVM_RDRAND_F_RDRAND1_RIP_MATCH    (1ULL << 28)
#define QW_HVM_RDRAND_F_RDRAND2_RIP_MATCH    (1ULL << 29)
#define QW_HVM_RDRAND_F_FINAL_ROUND_MATCH   (1ULL << 30)

// 阶段二十七 RDTSCP 退出拦截自检结果：50 x 8 = 400 字节，全部 ULONGLONG。
typedef struct _QW_HVM_RDTSCP {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG RdtscpExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlRdtscp;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG FirstRdtscpRip;
    ULONGLONG LastRdtscpRip;
    ULONGLONG ExpectedRdtscpRip;
    ULONGLONG Rdtscp1Rip;
    ULONGLONG Rdtscp2Rip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_RDTSCP;

#define QW_HVM_RDTSCP_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_RDTSCP_F_EXIT_RDTSCP          (1ULL << 1)
#define QW_HVM_RDTSCP_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_RDTSCP_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_RDTSCP_F_NOT_READY           (1ULL << 4)
#define QW_HVM_RDTSCP_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_RDTSCP_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_RDTSCP_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_RDTSCP_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_RDTSCP_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_RDTSCP_F_UNSUPPORTED         (1ULL << 10)
#define QW_HVM_RDTSCP_F_FAIL_VMLAUNCH       (1ULL << 11)
#define QW_HVM_RDTSCP_F_FAIL_VMRESUME       (1ULL << 12)
#define QW_HVM_RDTSCP_F_TIMEOUT             (1ULL << 13)
#define QW_HVM_RDTSCP_F_ENTRY_FAILURE       (1ULL << 14)
#define QW_HVM_RDTSCP_F_UNEXPECTED_EXIT     (1ULL << 15)
#define QW_HVM_RDTSCP_F_VMCS_FAULT          (1ULL << 16)
#define QW_HVM_RDTSCP_F_CONTROL_MISMATCH    (1ULL << 17)
#define QW_HVM_RDTSCP_F_RIP_MISMATCH        (1ULL << 18)
#define QW_HVM_RDTSCP_F_POLICY_ACTIVE       (1ULL << 19)
#define QW_HVM_RDTSCP_F_PERSISTENT_LOOP     (1ULL << 20)
#define QW_HVM_RDTSCP_F_AUTO_STOPPED        (1ULL << 21)
#define QW_HVM_RDTSCP_F_USER_STOPPED        (1ULL << 22)
#define QW_HVM_RDTSCP_F_VMCALL_RIP_MATCH    (1ULL << 23)
#define QW_HVM_RDTSCP_F_ROUND_COMPLETE      (1ULL << 24)
#define QW_HVM_RDTSCP_F_RDTSCP_COUNT_MATCH   (1ULL << 25)
#define QW_HVM_RDTSCP_F_STEP_MATCH          (1ULL << 26)
#define QW_HVM_RDTSCP_F_CONTROL_PATH_OK     (1ULL << 27)
#define QW_HVM_RDTSCP_F_RDTSCP1_RIP_MATCH    (1ULL << 28)
#define QW_HVM_RDTSCP_F_RDTSCP2_RIP_MATCH    (1ULL << 29)
#define QW_HVM_RDTSCP_F_FINAL_ROUND_MATCH   (1ULL << 30)

// 阶段二十八 INVPCID 退出拦截自检结果：50 x 8 = 400 字节，全部 ULONGLONG。
typedef struct _QW_HVM_INVPCID {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG InvpcidExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlInvpcid;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG FirstInvpcidRip;
    ULONGLONG LastInvpcidRip;
    ULONGLONG ExpectedInvpcidRip;
    ULONGLONG Invpcid1Rip;
    ULONGLONG Invpcid2Rip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_INVPCID;

#define QW_HVM_INVPCID_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_INVPCID_F_EXIT_INVPCID          (1ULL << 1)
#define QW_HVM_INVPCID_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_INVPCID_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_INVPCID_F_NOT_READY           (1ULL << 4)
#define QW_HVM_INVPCID_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_INVPCID_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_INVPCID_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_INVPCID_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_INVPCID_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_INVPCID_F_UNSUPPORTED         (1ULL << 10)
#define QW_HVM_INVPCID_F_FAIL_VMLAUNCH       (1ULL << 11)
#define QW_HVM_INVPCID_F_FAIL_VMRESUME       (1ULL << 12)
#define QW_HVM_INVPCID_F_TIMEOUT             (1ULL << 13)
#define QW_HVM_INVPCID_F_ENTRY_FAILURE       (1ULL << 14)
#define QW_HVM_INVPCID_F_UNEXPECTED_EXIT     (1ULL << 15)
#define QW_HVM_INVPCID_F_VMCS_FAULT          (1ULL << 16)
#define QW_HVM_INVPCID_F_CONTROL_MISMATCH    (1ULL << 17)
#define QW_HVM_INVPCID_F_RIP_MISMATCH        (1ULL << 18)
#define QW_HVM_INVPCID_F_POLICY_ACTIVE       (1ULL << 19)
#define QW_HVM_INVPCID_F_PERSISTENT_LOOP     (1ULL << 20)
#define QW_HVM_INVPCID_F_AUTO_STOPPED        (1ULL << 21)
#define QW_HVM_INVPCID_F_USER_STOPPED        (1ULL << 22)
#define QW_HVM_INVPCID_F_VMCALL_RIP_MATCH    (1ULL << 23)
#define QW_HVM_INVPCID_F_ROUND_COMPLETE      (1ULL << 24)
#define QW_HVM_INVPCID_F_INVPCID_COUNT_MATCH   (1ULL << 25)
#define QW_HVM_INVPCID_F_STEP_MATCH          (1ULL << 26)
#define QW_HVM_INVPCID_F_CONTROL_PATH_OK     (1ULL << 27)
#define QW_HVM_INVPCID_F_INVPCID1_RIP_MATCH    (1ULL << 28)
#define QW_HVM_INVPCID_F_INVPCID2_RIP_MATCH    (1ULL << 29)
#define QW_HVM_INVPCID_F_FINAL_ROUND_MATCH   (1ULL << 30)

// 阶段三十二 SGDT 退出拦截自检结果：50 x 8 = 400 字节，全部 ULONGLONG。
typedef struct _QW_HVM_SGDT {
    ULONGLONG Version;
    ULONGLONG Stage;
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG SgdtExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG StepInRound;
    ULONGLONG ControlBase;
    ULONGLONG ControlSgdt;
    ULONGLONG ControlReadback;
    ULONGLONG PostExitControl;
    ULONGLONG PostExitReadback;
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG FirstSgdtRip;
    ULONGLONG LastSgdtRip;
    ULONGLONG ExpectedSgdtRip;
    ULONGLONG Sgdt1Rip;
    ULONGLONG Sgdt2Rip;
    ULONGLONG VmcallRip;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
    ULONGLONG Reserved2;
} QW_HVM_SGDT;

#define QW_HVM_SGDT_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_SGDT_F_EXIT_SGDT          (1ULL << 1)
#define QW_HVM_SGDT_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_SGDT_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_SGDT_F_NOT_READY           (1ULL << 4)
#define QW_HVM_SGDT_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_SGDT_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_SGDT_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_SGDT_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_SGDT_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_SGDT_F_UNSUPPORTED         (1ULL << 10)
#define QW_HVM_SGDT_F_FAIL_VMLAUNCH       (1ULL << 11)
#define QW_HVM_SGDT_F_FAIL_VMRESUME       (1ULL << 12)
#define QW_HVM_SGDT_F_TIMEOUT             (1ULL << 13)
#define QW_HVM_SGDT_F_ENTRY_FAILURE       (1ULL << 14)
#define QW_HVM_SGDT_F_UNEXPECTED_EXIT     (1ULL << 15)
#define QW_HVM_SGDT_F_VMCS_FAULT          (1ULL << 16)
#define QW_HVM_SGDT_F_CONTROL_MISMATCH    (1ULL << 17)
#define QW_HVM_SGDT_F_RIP_MISMATCH        (1ULL << 18)
#define QW_HVM_SGDT_F_POLICY_ACTIVE       (1ULL << 19)
#define QW_HVM_SGDT_F_PERSISTENT_LOOP     (1ULL << 20)
#define QW_HVM_SGDT_F_AUTO_STOPPED        (1ULL << 21)
#define QW_HVM_SGDT_F_USER_STOPPED        (1ULL << 22)
#define QW_HVM_SGDT_F_VMCALL_RIP_MATCH    (1ULL << 23)
#define QW_HVM_SGDT_F_ROUND_COMPLETE      (1ULL << 24)
#define QW_HVM_SGDT_F_SGDT_COUNT_MATCH   (1ULL << 25)
#define QW_HVM_SGDT_F_STEP_MATCH          (1ULL << 26)
#define QW_HVM_SGDT_F_CONTROL_PATH_OK     (1ULL << 27)
#define QW_HVM_SGDT_F_SGDT1_RIP_MATCH    (1ULL << 28)
#define QW_HVM_SGDT_F_SGDT2_RIP_MATCH    (1ULL << 29)
#define QW_HVM_SGDT_F_FINAL_ROUND_MATCH   (1ULL << 30)

// 阶段十七监控陷阱标志（MTF）单步执行结果：58 x 8 = 464 字节，全部 ULONGLONG。
typedef struct _QW_HVM_MTF {
    ULONGLONG Version;              // 0x00110000
    ULONGLONG Stage;                // 17
    ULONGLONG Attempted;
    ULONGLONG Launched;
    ULONGLONG Running;
    ULONGLONG Success;
    ULONGLONG StopRequested;
    ULONGLONG StopReason;           // 0 未停止，1 用户停止，2 完成轮次
    ULONGLONG Iterations;
    ULONGLONG TargetIterations;
    ULONGLONG MtfExits;
    ULONGLONG VmcallExits;
    ULONGLONG ExitCount;
    ULONGLONG ExitsHandled;
    ULONGLONG Entries;
    ULONGLONG ControlSets;
    ULONGLONG ControlClears;
    ULONGLONG ControlBase;          // 原始主控（未置 MTF）
    ULONGLONG ControlMtf;           // 主控 | MTF bit27
    ULONGLONG ControlReadback;      // 初始启用 MTF 后回读
    ULONGLONG PostExitControl;      // 首次退出后读取的主控
    ULONGLONG PostExitReadback;     // 清除 MTF 后回读
    ULONGLONG LastExitReason;
    ULONGLONG FirstExitReason;
    ULONGLONG ReasonBitmap;
    ULONGLONG StepInRound;          // 本轮已完成的 MTF 单步数 0..4
    ULONGLONG FirstMtfRip;
    ULONGLONG LastMtfRip;
    ULONGLONG ExpectedMtfRip;
    ULONGLONG RipAfterNop1;
    ULONGLONG RipAfterInc;
    ULONGLONG RipAfterNop2;
    ULONGLONG RipAfterNop3;
    ULONGLONG VmcallRip;
    ULONGLONG CounterLast;
    ULONGLONG CounterExpected;
    ULONGLONG CounterChecks;
    ULONGLONG CounterMismatches;
    ULONGLONG RipMismatches;
    ULONGLONG GuestRipSet;
    ULONGLONG GuestRspSet;
    ULONGLONG VmxOnRc;
    ULONGLONG VmClearRc;
    ULONGLONG VmPtrLdRc;
    ULONGLONG VmLaunchRc;
    ULONGLONG VmResumeRc;
    ULONGLONG VmInstructionError;
    ULONGLONG FieldsWritten;
    ULONGLONG FieldsVerified;
    ULONGLONG FailedField;
    ULONGLONG Cr4Before;
    ULONGLONG Cr4After;
    ULONGLONG StartTick;
    ULONGLONG EndTick;
    ULONGLONG LastStep;
    ULONGLONG Flags;
    ULONGLONG Reserved0;
    ULONGLONG Reserved1;
} QW_HVM_MTF;

// 阶段十七 flags 位定义：复用清理位（2 VMXOFF_DONE / 3 CR4_RESTORED / 7 CLEANUP_OK）。
#define QW_HVM_MTF_F_LAUNCHED            (1ULL << 0)
#define QW_HVM_MTF_F_EXIT_MTF            (1ULL << 1)
#define QW_HVM_MTF_F_VMXOFF_DONE         (1ULL << 2)
#define QW_HVM_MTF_F_CR4_RESTORED        (1ULL << 3)
#define QW_HVM_MTF_F_NOT_READY           (1ULL << 4)
#define QW_HVM_MTF_F_VMXE_ALREADY_SET    (1ULL << 5)
#define QW_HVM_MTF_F_THREAD_FAILED       (1ULL << 6)
#define QW_HVM_MTF_F_CLEANUP_OK          (1ULL << 7)
#define QW_HVM_MTF_F_CONTROL_CONFIGURED  (1ULL << 8)
#define QW_HVM_MTF_F_EXIT_VMCALL         (1ULL << 9)
#define QW_HVM_MTF_F_CONTROL_CLEARED     (1ULL << 10)
#define QW_HVM_MTF_F_CONTROL_REENABLED   (1ULL << 11)
#define QW_HVM_MTF_F_UNSUPPORTED         (1ULL << 12)
#define QW_HVM_MTF_F_FAIL_VMLAUNCH       (1ULL << 13)
#define QW_HVM_MTF_F_FAIL_VMRESUME       (1ULL << 14)
#define QW_HVM_MTF_F_TIMEOUT             (1ULL << 15)
#define QW_HVM_MTF_F_ENTRY_FAILURE       (1ULL << 16)
#define QW_HVM_MTF_F_UNEXPECTED_EXIT     (1ULL << 17)
#define QW_HVM_MTF_F_VMCS_FAULT          (1ULL << 18)
#define QW_HVM_MTF_F_CONTROL_MISMATCH    (1ULL << 19)
#define QW_HVM_MTF_F_RIP_MISMATCH        (1ULL << 20)
#define QW_HVM_MTF_F_COUNTER_MISMATCH    (1ULL << 21)
#define QW_HVM_MTF_F_POLICY_ACTIVE       (1ULL << 22)
#define QW_HVM_MTF_F_PERSISTENT_LOOP     (1ULL << 23)
#define QW_HVM_MTF_F_AUTO_STOPPED        (1ULL << 24)
#define QW_HVM_MTF_F_USER_STOPPED        (1ULL << 25)
#define QW_HVM_MTF_F_VMCALL_RIP_MATCH    (1ULL << 26)
#define QW_HVM_MTF_F_ROUND_COMPLETE      (1ULL << 27)
#define QW_HVM_MTF_F_MTF_COUNT_MATCH     (1ULL << 28)
#define QW_HVM_MTF_F_STEP_MATCH          (1ULL << 29)
#define QW_HVM_MTF_F_FINAL_COUNTER_MATCH (1ULL << 30)
#define QW_HVM_MTF_F_CONTROL_PATH_OK     (1ULL << 31)

// 阶段十三 flags 位定义：复用清理位（2 VMXOFF_DONE / 3 CR4_RESTORED / 7 CLEANUP_OK）。
#define QW_HVM_IO_F_LAUNCHED                (1ULL << 0)
#define QW_HVM_IO_F_EXIT_IO_READ            (1ULL << 1)
#define QW_HVM_IO_F_VMXOFF_DONE             (1ULL << 2)
#define QW_HVM_IO_F_CR4_RESTORED            (1ULL << 3)
#define QW_HVM_IO_F_NOT_READY               (1ULL << 4)
#define QW_HVM_IO_F_VMXE_ALREADY_SET        (1ULL << 5)
#define QW_HVM_IO_F_THREAD_FAILED           (1ULL << 6)
#define QW_HVM_IO_F_CLEANUP_OK              (1ULL << 7)
#define QW_HVM_IO_F_EXIT_IO_WRITE           (1ULL << 8)
#define QW_HVM_IO_F_EXIT_VMCALL             (1ULL << 9)
#define QW_HVM_IO_F_EXCEPTION_EXIT          (1ULL << 10)
#define QW_HVM_IO_F_FAIL_VMLAUNCH           (1ULL << 11)
#define QW_HVM_IO_F_FAIL_VMRESUME           (1ULL << 12)
#define QW_HVM_IO_F_TIMEOUT                 (1ULL << 13)
#define QW_HVM_IO_F_ENTRY_FAILURE           (1ULL << 14)
#define QW_HVM_IO_F_UNEXPECTED_EXIT         (1ULL << 15)
#define QW_HVM_IO_F_VMCS_FAULT              (1ULL << 16)
#define QW_HVM_IO_F_BITMAP_READY            (1ULL << 17)
#define QW_HVM_IO_F_BITMAP_UNAVAILABLE      (1ULL << 18)
#define QW_HVM_IO_F_READ_INTERCEPTED        (1ULL << 19)
#define QW_HVM_IO_F_WRITE_INTERCEPTED       (1ULL << 20)
#define QW_HVM_IO_F_READ_EMULATED           (1ULL << 21)
#define QW_HVM_IO_F_WRITE_BLOCKED           (1ULL << 22)
#define QW_HVM_IO_F_PORT_MATCH              (1ULL << 23)
#define QW_HVM_IO_F_GPR_PRESERVED           (1ULL << 24)
#define QW_HVM_IO_F_GPR_MISMATCH            (1ULL << 25)
#define QW_HVM_IO_F_POLICY_ACTIVE           (1ULL << 26)
#define QW_HVM_IO_F_PERSISTENT_LOOP         (1ULL << 27)
#define QW_HVM_IO_F_AUTO_STOPPED            (1ULL << 28)
#define QW_HVM_IO_F_USER_STOPPED            (1ULL << 29)
#define QW_HVM_IO_F_IO_MISMATCH             (1ULL << 30)
#define QW_HVM_IO_F_WRITE_SKIPPED           (1ULL << 31)

// 阶段十 flags 位定义：与阶段七/八/九共用清理位（2/3/7）。
#define QW_HVM_PR_F_LAUNCHED                (1ULL << 0)
#define QW_HVM_PR_F_EXIT_CPUID              (1ULL << 1)
#define QW_HVM_PR_F_VMXOFF_DONE             (1ULL << 2)
#define QW_HVM_PR_F_CR4_RESTORED            (1ULL << 3)
#define QW_HVM_PR_F_NOT_READY               (1ULL << 4)
#define QW_HVM_PR_F_VMXE_ALREADY_SET        (1ULL << 5)
#define QW_HVM_PR_F_THREAD_FAILED           (1ULL << 6)
#define QW_HVM_PR_F_CLEANUP_OK              (1ULL << 7)
#define QW_HVM_PR_F_EXIT_VMCALL             (1ULL << 8)
#define QW_HVM_PR_F_EXCEPTION_EXIT          (1ULL << 9)
#define QW_HVM_PR_F_FAIL_VMLAUNCH           (1ULL << 10)
#define QW_HVM_PR_F_FAIL_VMRESUME           (1ULL << 11)
#define QW_HVM_PR_F_TIMEOUT                 (1ULL << 12)
#define QW_HVM_PR_F_ENTRY_FAILURE           (1ULL << 13)
#define QW_HVM_PR_F_EPT_VIOLATION           (1ULL << 14)
#define QW_HVM_PR_F_VMCS_FAULT              (1ULL << 15)
#define QW_HVM_PR_F_UNEXPECTED_EXIT         (1ULL << 16)
#define QW_HVM_PR_F_EXIT_HLT                (1ULL << 17)
#define QW_HVM_PR_F_HLT_UNAVAILABLE         (1ULL << 18)
#define QW_HVM_PR_F_PERSISTENT_LOOP         (1ULL << 19)
#define QW_HVM_PR_F_AUTO_STOPPED            (1ULL << 20)
#define QW_HVM_PR_F_USER_STOPPED            (1ULL << 21)
#define QW_HVM_PR_F_CPUID_EMULATED          (1ULL << 22)
#define QW_HVM_PR_F_HYPERVISOR_HIDDEN       (1ULL << 23)
#define QW_HVM_PR_F_HYPERVISOR_LEAF_BLOCKED (1ULL << 24)
#define QW_HVM_PR_F_GPR_PRESERVED           (1ULL << 25)
#define QW_HVM_PR_F_GPR_MISMATCH            (1ULL << 26)
#define QW_HVM_PR_F_POLICY_ACTIVE           (1ULL << 27)

// 阶段十客户机 GPR 保存区槽位（位于 g_exec_stubs 页内 0x200，由退出桩/恢复桩读写）。
#define QW_HVM_GS_RAX 0UL
#define QW_HVM_GS_RBX 1UL
#define QW_HVM_GS_RCX 2UL
#define QW_HVM_GS_RDX 3UL
#define QW_HVM_GS_RSI 4UL
#define QW_HVM_GS_RDI 5UL
#define QW_HVM_GS_RBP 6UL
#define QW_HVM_GS_R8  7UL
#define QW_HVM_GS_R9  8UL
#define QW_HVM_GS_R10 9UL
#define QW_HVM_GS_R11 10UL
#define QW_HVM_GS_R12 11UL
#define QW_HVM_GS_R13 12UL
#define QW_HVM_GS_R14 13UL
#define QW_HVM_GS_R15 14UL

// Flags 位定义（与 Rust 侧一致）。
#define QW_HVM_F_VMX_MSR_VALID           (1ULL << 0)
#define QW_HVM_F_VMCS_SIZE_VALID         (1ULL << 1)
#define QW_HVM_F_UNRESTRICTED_GUEST      (1ULL << 2)
#define QW_HVM_F_VPID_ALLOWED            (1ULL << 3)
#define QW_HVM_F_EPT_ALLOWED             (1ULL << 4)
#define QW_HVM_F_EPT_PAGE_WALK_4         (1ULL << 5)
#define QW_HVM_F_EPT_2MB                 (1ULL << 6)
#define QW_HVM_F_EPT_1GB                 (1ULL << 7)
#define QW_HVM_F_EPT_INVEPT              (1ULL << 8)
#define QW_HVM_F_EPT_INVVPID             (1ULL << 9)
#define QW_HVM_F_SVM_NPT                 (1ULL << 10)
#define QW_HVM_F_SVM_NRIPS               (1ULL << 11)
#define QW_HVM_F_SVM_VGIF                (1ULL << 12)
#define QW_HVM_F_SVM_AVIC                (1ULL << 13)
#define QW_HVM_F_SVM_FLUSH_BY_ASID       (1ULL << 14)
#define QW_HVM_F_SVM_DECODE_ASSISTS      (1ULL << 15)
#define QW_HVM_F_EPT_WB_ALLOWED          (1ULL << 16)

#define QW_HVM_PLAN_F_VMX_READY          (1ULL << 0)
#define QW_HVM_PLAN_F_VMXON_ALLOCATED    (1ULL << 1)
#define QW_HVM_PLAN_F_VMCS_ALLOCATED     (1ULL << 2)
#define QW_HVM_PLAN_F_EPT_ALLOCATED      (1ULL << 3)
#define QW_HVM_PLAN_F_EPT_IDENTITY_4G    (1ULL << 4)
#define QW_HVM_PLAN_F_UNRESTRICTED_PLAN  (1ULL << 5)
#define QW_HVM_PLAN_F_VPID_PLAN          (1ULL << 6)
#define QW_HVM_PLAN_F_ROOT_NOT_ENTERED   (1ULL << 7)
#define QW_HVM_PLAN_F_SVM_READY          (1ULL << 8)
#define QW_HVM_PLAN_F_EPT_WB_PLAN        (1ULL << 9)
#define QW_HVM_PLAN_F_IA32E_GUEST_PLAN   (1ULL << 10)
#define QW_HVM_PLAN_F_EXEC_STUB_ALLOC    (1ULL << 11)
#define QW_HVM_PLAN_F_GUEST_STACK_ALLOC  (1ULL << 12)
#define QW_HVM_PLAN_F_HOST_STACK_ALLOC   (1ULL << 13)
#define QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC  (1ULL << 14)
#define QW_HVM_PLAN_F_HLT_EXIT_PLAN      (1ULL << 15)
#define QW_HVM_PLAN_F_MSR_BITMAP_ALLOC   (1ULL << 16)
#define QW_HVM_PLAN_F_IO_BITMAP_ALLOC    (1ULL << 17)

#define QW_HVM_IOCTL_GET_CAPS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x850, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_GET_DETAILS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x851, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_GET_PLAN    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x852, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_GET_SELFTEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x853, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_SELFTEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x854, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_LAUNCH   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x855, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_LAUNCH   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x856, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_DISPATCH CTL_CODE(FILE_DEVICE_UNKNOWN, 0x857, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_DISPATCH CTL_CODE(FILE_DEVICE_UNKNOWN, 0x858, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_PERSIST  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x859, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_PERSIST  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x85A, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_PERSIST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x85B, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_PROTECT  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x85C, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_PROTECT  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x85D, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_PROTECT CTL_CODE(FILE_DEVICE_UNKNOWN, 0x85E, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_GUARD    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x85F, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_GUARD    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x860, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_GUARD   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x861, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_MSR      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x862, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_MSR      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x863, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_MSR     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x864, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_IO       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x865, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_IO       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x866, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_IO      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x867, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_CR       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x868, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_CR       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x869, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_CR      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x86A, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_EX       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x86B, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_EX       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x86C, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_EX      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x86D, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_INJ      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x86E, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_INJ      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x86F, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_INJ     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x870, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_MTF      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x871, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_MTF      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x872, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_MTF     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x873, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_PAUSE     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x874, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_PAUSE     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x875, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_PAUSE    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x876, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_MWAIT    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x877, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_MWAIT    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x878, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_MWAIT   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x879, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_HLT     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87A, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_HLT     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87B, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_HLT    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87C, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_RDTSC   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87D, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_RDTSC   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87E, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_RDTSC  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87F, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_TIMER   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x880, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_TIMER   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x881, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_TIMER  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x882, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_WBINVD  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x883, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_WBINVD  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x884, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_WBINVD CTL_CODE(FILE_DEVICE_UNKNOWN, 0x885, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_XSETBV  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x886, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_XSETBV  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x887, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_XSETBV CTL_CODE(FILE_DEVICE_UNKNOWN, 0x888, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_RDSEED  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x889, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_RDSEED  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x88A, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_RDSEED CTL_CODE(FILE_DEVICE_UNKNOWN, 0x88B, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_RDRAND  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x88C, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_RDRAND  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x88D, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_RDRAND CTL_CODE(FILE_DEVICE_UNKNOWN, 0x88E, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_RDTSCP  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x88F, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_RDTSCP  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x890, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_RDTSCP CTL_CODE(FILE_DEVICE_UNKNOWN, 0x891, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_INVPCID  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x892, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_INVPCID  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x893, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_INVPCID CTL_CODE(FILE_DEVICE_UNKNOWN, 0x894, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_RDPMC   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x895, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_RDPMC   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x896, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_RDPMC  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x897, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_MONITOR   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x898, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_MONITOR   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x899, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_MONITOR  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x89A, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_INVLPG   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x89B, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_INVLPG   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x89C, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_INVLPG  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x89D, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_GET_SGDT     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x89E, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_SGDT     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x89F, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_HVM_IOCTL_STOP_SGDT    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x8A0, METHOD_BUFFERED, FILE_WRITE_DATA)

static PDEVICE_OBJECT g_device;
static QW_HVM_CAPS g_caps;
static QW_HVM_DETAILS g_details;
static QW_HVM_PLAN g_plan;
static QW_HVM_SELFTEST g_selftest;
static LONG g_selftest_busy;
static PVOID g_vmxon;
static PVOID g_vmcs;
static PVOID g_ept;
static PVOID g_msr_bitmap;
static ULONGLONG g_msr_bitmap_pa;
static PVOID g_io_bitmap;
static ULONGLONG g_io_bitmap_a_pa;
static ULONGLONG g_io_bitmap_b_pa;
static PVOID g_exec_stubs;
static PVOID g_guest_stack;
static PVOID g_guest_block;
static PVOID g_host_stack;
static QW_HVM_LAUNCH g_launch;
static QW_HVM_DISPATCH g_dispatch;
static QW_HVM_PERSIST g_persist;
static QW_HVM_PROTECT g_protect;
static QW_HVM_GUARD g_guard;
static QW_HVM_MSR g_msr;
static QW_HVM_IO g_io;
static QW_HVM_CR g_cr;
static QW_HVM_EX g_ex;
static QW_HVM_INJ g_inj;
static QW_HVM_MTF g_mtf;
static QW_HVM_PAUSE g_pause;
static QW_HVM_MWAIT g_mwait;
static QW_HVM_HLT g_hlt;
static QW_HVM_RDPMC g_rdpmc;
static QW_HVM_MONITOR g_monitor;
static QW_HVM_INVLPG g_invlpg;
static QW_HVM_RDTSC g_rdtsc;
static QW_HVM_TIMER g_timer;
static QW_HVM_WBINVD g_wbinvd;
static QW_HVM_XSETBV g_xsetbv;
static QW_HVM_RDSEED g_rdseed;
static QW_HVM_RDRAND g_rdrand;
static QW_HVM_RDTSCP g_rdtscp;
static QW_HVM_INVPCID g_invpcid;
static QW_HVM_SGDT g_sgdt;
typedef struct _QW_INVEPT_DESCRIPTOR {
    ULONGLONG Eptp;
    ULONGLONG Reserved;
} QW_INVEPT_DESCRIPTOR;
__declspec(align(16)) static QW_INVEPT_DESCRIPTOR g_invept_desc;
static PULONGLONG g_guest_save;
static ULONGLONG g_vmx_cr4_before;
static KIRQL g_vmx_old_irql;
static ULONGLONG g_vmx_vmcs_pa;
static BOOLEAN g_vmx_vmxon_active;
static BOOLEAN g_vmx_vmptrld_active;

#define QW_HVM_POOL_TAG 'VHQW'
#define QW_HVM_STUB_GUEST_VMCALL 0x00
#define QW_HVM_STUB_STR_AX       0x10
#define QW_HVM_STUB_CS_AX        0x20
#define QW_HVM_STUB_SS_AX        0x28
#define QW_HVM_STUB_DS_AX        0x30
#define QW_HVM_STUB_ES_AX        0x38
#define QW_HVM_STUB_FS_AX        0x40
#define QW_HVM_STUB_GS_AX        0x48
#define QW_HVM_STUB_SGDT         0x50
#define QW_HVM_STUB_SIDT         0x60
#define QW_HVM_STUB_HOST_EXIT    0x80
#define QW_HVM_STUB_HOST_EXIT_DP 0xA0
#define QW_HVM_STUB_VMRESUME     0xC0
#define QW_HVM_STUB_HOST_EXIT_PS 0xE0
#define QW_HVM_STUB_VMRESUME_FULL 0x100
#define QW_HVM_STUB_HOST_EXIT_PR 0x180
#define QW_HVM_STUB_INVEPT       0x300
#define QW_HVM_HANDLER_PTR_OFF   0x1F0
#define QW_HVM_SAVE_AREA_OFF     0x200

// 阶段六：VMLAUNCH 前捕获的客户机/宿主机状态快照。
typedef struct _QW_HVM_VMENTRY_STATE {
    ULONGLONG HostCr0;
    ULONGLONG HostCr3;
    ULONGLONG HostCr4;
    ULONGLONG GuestCr0;
    ULONGLONG GuestCr3;
    ULONGLONG GuestCr4;
    ULONGLONG HostEfer;
    ULONGLONG GuestEfer;
    ULONGLONG HostPat;
    ULONGLONG GuestPat;
    ULONGLONG HostFsBase;
    ULONGLONG HostGsBase;
    ULONGLONG HostGdtrBase;
    ULONGLONG HostGdtrLimit;
    ULONGLONG HostIdtrBase;
    ULONGLONG HostIdtrLimit;
    ULONGLONG HostTrSelector;
    ULONGLONG HostTrBase;
    ULONGLONG HostTrLimit;
    ULONGLONG HostTrAr;
    ULONGLONG GuestTrSelector;
    ULONGLONG GuestTrBase;
    ULONGLONG GuestTrLimit;
    ULONGLONG GuestTrAr;
    ULONGLONG HostSysenterCs;
    ULONGLONG HostSysenterEsp;
    ULONGLONG HostSysenterEip;
    ULONGLONG GuestSysenterCs;
    ULONGLONG GuestSysenterEsp;
    ULONGLONG GuestSysenterEip;
    ULONGLONG GuestRsp;
    ULONGLONG GuestRip;
    ULONGLONG HostRsp;
    ULONGLONG HostRip;
    ULONG HostEsSel;
    ULONG HostCsSel;
    ULONG HostSsSel;
    ULONG HostDsSel;
    ULONG HostFsSel;
    ULONG HostGsSel;
    ULONG HostSsAr;
} QW_HVM_VMENTRY_STATE;
static QW_HVM_VMENTRY_STATE g_vmentry;

static VOID QwHvmExitHandler(VOID);
static VOID QwDispatchExitHandler(VOID);
static VOID QwPersistExitHandler(VOID);
static VOID QwProtectExitHandler(VOID);
static VOID QwGuardExitHandler(VOID);
static VOID QwMsrExitHandler(VOID);
static VOID QwIoExitHandler(VOID);
static VOID QwCrExitHandler(VOID);
static VOID QwExExitHandler(VOID);
static VOID QwInjExitHandler(VOID);
static VOID QwMtfExitHandler(VOID);
static VOID QwVmentryThread(PVOID StartContext);
static VOID QwDispatchThread(PVOID StartContext);
static VOID QwPersistThread(PVOID StartContext);
static VOID QwProtectThread(PVOID StartContext);
static VOID QwGuardThread(PVOID StartContext);
static VOID QwMsrThread(PVOID StartContext);
static VOID QwIoThread(PVOID StartContext);
static VOID QwCrThread(PVOID StartContext);
static VOID QwExThread(PVOID StartContext);
static VOID QwInjThread(PVOID StartContext);
static VOID QwMtfThread(PVOID StartContext);
static VOID QwPauseExitHandler(VOID);
static VOID QwPauseThread(PVOID StartContext);
static VOID QwMwaitExitHandler(VOID);
static VOID QwMwaitThread(PVOID StartContext);
static VOID QwHltExitHandler(VOID);
static VOID QwHltThread(PVOID StartContext);
static VOID QwRdtscExitHandler(VOID);
static VOID QwRdtscThread(PVOID StartContext);
static VOID QwTimerExitHandler(VOID);
static VOID QwTimerThread(PVOID StartContext);
static VOID QwWbinvdExitHandler(VOID);
static VOID QwWbinvdThread(PVOID StartContext);
static VOID QwXsetbvExitHandler(VOID);
static VOID QwXsetbvThread(PVOID StartContext);
static VOID QwRdseedExitHandler(VOID);
static VOID QwRdseedThread(PVOID StartContext);
static VOID QwVmxCleanup(VOID);

static VOID QwCollectCaps(VOID)
{
    int regs[4];
    ULONG leaf1_ecx;
    ULONG ext1_ecx;
    char vendor[13];
    ULONGLONG feature_control;
    ULONGLONG proc_ctl2;

    RtlZeroMemory(&g_caps, sizeof(g_caps));
    RtlZeroMemory(&g_details, sizeof(g_details));
    g_caps.Version = QW_HVM_VERSION;
    g_caps.Stage = QW_HVM_STAGE_SGDT;
    g_details.Version = QW_HVM_DETAILS_VER;
    g_details.Stage = QW_HVM_STAGE_CAPS;

    __cpuid(regs, 0);
    g_caps.MaxLeaf = (ULONG)regs[0];
    RtlCopyMemory(vendor + 0, &regs[1], 4);
    RtlCopyMemory(vendor + 4, &regs[3], 4);
    RtlCopyMemory(vendor + 8, &regs[2], 4);
    vendor[12] = '\0';
    if (RtlCompareMemory(vendor, "GenuineIntel", 12) == 12) {
        g_caps.Vendor = 1;
    } else if (RtlCompareMemory(vendor, "AuthenticAMD", 12) == 12) {
        g_caps.Vendor = 2;
    }

    __cpuid(regs, 1);
    leaf1_ecx = (ULONG)regs[2];
    g_caps.HypervisorPresent = (leaf1_ecx >> 31) & 1UL;
    g_caps.VmxSupported = (leaf1_ecx >> 5) & 1UL;

    __cpuid(regs, 0x80000000);
    g_caps.MaxExtLeaf = (ULONG)regs[0];
    if (g_caps.MaxExtLeaf >= 0x80000001UL) {
        __cpuid(regs, 0x80000001);
        ext1_ecx = (ULONG)regs[2];
        g_caps.SvmSupported = (ext1_ecx >> 2) & 1UL;
    }
    if (g_caps.MaxExtLeaf >= 0x80000008UL) {
        __cpuid(regs, 0x80000008);
        g_caps.MaxPhysAddrBits = (ULONG)regs[0] & 0xFFUL;
    }

    // Intel VMX：仅在 CPUID 明确报告 VMX 时读取 VMX 相关 MSR。
    if (g_caps.Vendor == 1 && g_caps.VmxSupported) {
        feature_control = __readmsr(0x3A); // IA32_FEATURE_CONTROL
        g_caps.VmxLocked = (ULONG)(feature_control & 1ULL);
        g_caps.VmxOnAllowed = (ULONG)((feature_control >> 2) & 1ULL);

        // Intel SDM：0x48B = IA32_VMX_PROCBASED_CTLS2，0x48C = IA32_VMX_EPT_VPID_CAP。
        g_details.VmxBasic = __readmsr(0x480);
        g_details.VmxPinBased = __readmsr(0x481);
        g_details.VmxProcBased = __readmsr(0x482);
        g_details.VmxExitCtls = __readmsr(0x483);
        g_details.VmxEntryCtls = __readmsr(0x484);
        g_details.VmxMisc = __readmsr(0x485);
        g_details.VmxCr0Fixed0 = __readmsr(0x486);
        g_details.VmxCr0Fixed1 = __readmsr(0x487);
        g_details.VmxCr4Fixed0 = __readmsr(0x488);
        g_details.VmxCr4Fixed1 = __readmsr(0x489);
        proc_ctl2 = __readmsr(0x48B);
        g_details.VmxProcBasedCtls2 = proc_ctl2;
        g_details.VmxEptVpidCap = __readmsr(0x48C);
        g_details.VmxVmFunc = 0;

        g_details.VmxVmcsRevision = g_details.VmxBasic & 0x7FFFFFFFULL;
        g_details.VmxVmcsSize = (g_details.VmxBasic >> 32) & 0x1FFFULL;
        g_details.Flags |= QW_HVM_F_VMX_MSR_VALID;
        if (g_details.VmxVmcsSize > 0) {
            g_details.Flags |= QW_HVM_F_VMCS_SIZE_VALID;
        }
        // IA32_VMX_PROCBASED_CTLS2 的 allowed-1 位在 63:32：bit33=EPT、
        // bit37=VPID、bit39=无限制客户机；低 32 位是 allowed-0，不能用来判断支持。
        g_caps.EptSupported = (ULONG)((proc_ctl2 >> 33) & 1ULL);
        if (g_caps.EptSupported) {
            g_details.Flags |= QW_HVM_F_EPT_ALLOWED;
        }
        if ((proc_ctl2 >> 37) & 1ULL) {
            g_details.Flags |= QW_HVM_F_VPID_ALLOWED;
        }
        if ((proc_ctl2 >> 39) & 1ULL) {
            g_details.Flags |= QW_HVM_F_UNRESTRICTED_GUEST;
        }
        // IA32_VMX_EPT_VPID_CAP（Linux vmx.h）：bit6=4 级页表、bit14=WB、
        // bit16=2MB 页、bit17=1GB 页、bit20=INVEPT、bit32=INVVPID。
        if ((g_details.VmxEptVpidCap >> 6) & 1ULL) {
            g_details.Flags |= QW_HVM_F_EPT_PAGE_WALK_4;
        }
        if ((g_details.VmxEptVpidCap >> 14) & 1ULL) {
            g_details.Flags |= QW_HVM_F_EPT_WB_ALLOWED;
        }
        if ((g_details.VmxEptVpidCap >> 16) & 1ULL) {
            g_details.Flags |= QW_HVM_F_EPT_2MB;
        }
        if ((g_details.VmxEptVpidCap >> 17) & 1ULL) {
            g_details.Flags |= QW_HVM_F_EPT_1GB;
        }
        if ((g_details.VmxEptVpidCap >> 20) & 1ULL) {
            g_details.Flags |= QW_HVM_F_EPT_INVEPT;
        }
        if ((g_details.VmxEptVpidCap >> 32) & 1ULL) {
            g_details.Flags |= QW_HVM_F_EPT_INVVPID;
        }
        g_caps.VmFuncSupported = 0;
    }

    // AMD SVM：仅检查 CPUID 特征位，不写 VM_CR / EFER。
    if (g_caps.Vendor == 2 && g_caps.SvmSupported && g_caps.MaxExtLeaf >= 0x8000000AUL) {
        __cpuid(regs, 0x8000000A);
        g_caps.NptSupported = (ULONG)((regs[3] >> 0) & 1);
        g_details.SvmAsidCount = (ULONGLONG)(ULONG)regs[1];
        g_details.SvmFeatureEdx = (ULONGLONG)(ULONG)regs[3];
        if ((regs[3] >> 0) & 1) g_details.Flags |= QW_HVM_F_SVM_NPT;
        if ((regs[3] >> 3) & 1) g_details.Flags |= QW_HVM_F_SVM_NRIPS;
        if ((regs[3] >> 6) & 1) g_details.Flags |= QW_HVM_F_SVM_FLUSH_BY_ASID;
        if ((regs[3] >> 7) & 1) g_details.Flags |= QW_HVM_F_SVM_DECODE_ASSISTS;
        if ((regs[3] >> 13) & 1) g_details.Flags |= QW_HVM_F_SVM_AVIC;
        if ((regs[3] >> 16) & 1) g_details.Flags |= QW_HVM_F_SVM_VGIF;
    }
}

// 按 Intel SDM：capability MSR 低 32 位为 allowed-0（bit=1 表示控制位必须为 1），
// 高 32 位为 allowed-1（bit=0 表示控制位必须为 0）。
static ULONGLONG QwAdjustControls(ULONGLONG desired, ULONGLONG cap)
{
    return (desired | (cap & 0xFFFFFFFFULL)) & ((cap >> 32) & 0xFFFFFFFFULL);
}

static ULONGLONG QwPhysMask(VOID)
{
    ULONG bits = g_caps.MaxPhysAddrBits;
    if (bits < 12 || bits > 52) {
        bits = 52;
    }
    return ((1ULL << bits) - 1ULL) & ~0xFFFULL;
}

static PVOID QwAllocContiguous(ULONG bytes)
{
    PHYSICAL_ADDRESS highest;
    highest.QuadPart = (LONGLONG)-1;
    return MmAllocateContiguousMemory((SIZE_T)bytes, highest);
}

typedef unsigned short (*QW_READ_SEG_FN)(VOID);
typedef VOID (*QW_READ_DT_FN)(PVOID);

static ULONG QwCallReadSeg(ULONG offset)
{
    QW_READ_SEG_FN fn = (QW_READ_SEG_FN)((PUCHAR)g_exec_stubs + offset);
    return (ULONG)fn();
}

static VOID QwReadDescriptorTable(ULONG offset, ULONGLONG *base, ULONGLONG *limit)
{
    UCHAR buf[16];
    QW_READ_DT_FN fn = (QW_READ_DT_FN)((PUCHAR)g_exec_stubs + offset);
    RtlZeroMemory(buf, sizeof(buf));
    fn(buf);
    *limit = (ULONGLONG)buf[0] | ((ULONGLONG)buf[1] << 8);
    RtlCopyMemory(base, buf + 2, sizeof(*base));
}

static BOOLEAN QwReadGdtDescriptor(ULONGLONG gdt_base, ULONGLONG gdt_limit, ULONG selector,
                                   ULONGLONG *base, ULONGLONG *limit, ULONGLONG *ar)
{
    UCHAR buf[16];
    ULONG offset;
    ULONGLONG b;
    ULONG l;
    ULONG a;

    if ((selector & 4UL) != 0 || gdt_base == 0) {
        return FALSE;
    }
    offset = selector & ~7UL;
    if ((ULONGLONG)offset + 15ULL > gdt_limit) {
        return FALSE;
    }
    RtlZeroMemory(buf, sizeof(buf));
    RtlCopyMemory(buf, (PVOID)(ULONG_PTR)(gdt_base + (ULONGLONG)offset), sizeof(buf));
    l = (ULONG)buf[0] | ((ULONG)buf[1] << 8) | (((ULONG)buf[6] & 0x0FUL) << 16);
    b = (ULONGLONG)buf[2] | ((ULONGLONG)buf[3] << 8) | ((ULONGLONG)buf[4] << 16) |
        ((ULONGLONG)buf[7] << 24) |
        (((ULONGLONG)buf[8] | ((ULONGLONG)buf[9] << 8) |
          ((ULONGLONG)buf[10] << 16) | ((ULONGLONG)buf[11] << 24)) << 32);
    a = (ULONG)buf[5] | (((ULONG)buf[6] & 0xF0UL) << 8);
    if ((a & 0x80UL) == 0) {
        return FALSE;
    }
    *limit = (ULONGLONG)l;
    *base = b;
    *ar = (ULONGLONG)a;
    return TRUE;
}

static VOID QwAllocExecBuffers(VOID)
{
    static const UCHAR guest_stub[] = {0x0F, 0x01, 0xC1, 0xF4, 0xEB, 0xFE}; // vmcall; hlt; jmp $
    static const UCHAR str_ax[] = {0x0F, 0x00, 0xC8, 0xC3};
    static const UCHAR cs_ax[] = {0x8C, 0xC8, 0xC3};
    static const UCHAR ss_ax[] = {0x8C, 0xD0, 0xC3};
    static const UCHAR ds_ax[] = {0x8C, 0xD8, 0xC3};
    static const UCHAR es_ax[] = {0x8C, 0xC0, 0xC3};
    static const UCHAR fs_ax[] = {0x8C, 0xE0, 0xC3};
    static const UCHAR gs_ax[] = {0x8C, 0xE8, 0xC3};
    static const UCHAR sgdt_rcx[] = {0x0F, 0x01, 0x01, 0xC3}; // sgdt [rcx]; ret
    static const UCHAR sidt_rcx[] = {0x0F, 0x01, 0x09, 0xC3}; // sidt [rcx]; ret
    static const UCHAR host_exit_prefix[] = {
        0x48, 0x83, 0xE4, 0xF0,             // and rsp, -16
        0x48, 0x83, 0xEC, 0x20,             // sub rsp, 0x20 (shadow space)
        0x48, 0xB8                          // mov rax, imm64
    };
    static const UCHAR host_exit_suffix[] = {0xFF, 0xD0, 0xCC}; // call rax; int3
    static const UCHAR vmresume_helper[] = {
        0x0F, 0x01, 0xC3,             // vmresume（成功进入客户机；失败置 CF/ZF 后继续）
        0x9C,                         // pushfq
        0x58,                         // pop rax
        0xC3                          // ret
    };
    // 阶段十：保存/恢复全部 15 个客户机 GPR 的完整恢复桩（成功不返回，失败恢复宿主
    // callee-saved 寄存器并在 RAX 返回 RFLAGS；RIP 相对寻址到本页 0x200 保存区）。
    static const UCHAR vmresume_full[] = {
        0x53,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57,
        0x4C,0x8D,0x1D,0xED,0x00,0x00,0x00,
        0x49,0x8B,0x5B,0x08,0x49,0x8B,0x6B,0x30,0x49,0x8B,0x73,0x20,
        0x49,0x8B,0x7B,0x28,0x4D,0x8B,0x63,0x58,0x4D,0x8B,0x6B,0x60,
        0x4D,0x8B,0x73,0x68,0x4D,0x8B,0x7B,0x70,0x4D,0x8B,0x43,0x38,
        0x4D,0x8B,0x4B,0x40,0x4D,0x8B,0x53,0x48,0x49,0x8B,0x4B,0x10,
        0x49,0x8B,0x53,0x18,0x49,0x8B,0x03,0x4D,0x8B,0x5B,0x50,
        0x0F,0x01,0xC3,0x41,0x5F,0x41,0x5E,0x41,0x5D,0x41,0x5C,0x5F,0x5E,0x5D,0x5B,
        0x9C,0x58,0xC3
    };
    // 阶段十：进入退出桩后先把 15 个客户机 GPR 落盘到 0x200 保存区，再对齐宿主栈
    // 调用 C 处理函数；handler_ptr 位于 0x1F0，由初始化写入 QwProtectExitHandler。
    static const UCHAR invept_stub[] = {
        0x48,0xC7,0xC0,0x01,0x00,0x00,0x00, // mov rax, 1 (single-context)
        0x66,0x48,0x0F,0x38,0x80,0x01,       // invept rax, [rcx]
        0xC3                                 // ret
    };
    static const UCHAR protect_exit[] = {
        0x50,0x48,0x8D,0x05,0x78,0x00,0x00,0x00,0x8F,0x00,
        0x48,0x89,0x58,0x08,0x48,0x89,0x48,0x10,0x48,0x89,0x50,0x18,
        0x48,0x89,0x70,0x20,0x48,0x89,0x78,0x28,0x48,0x89,0x68,0x30,
        0x4C,0x89,0x40,0x38,0x4C,0x89,0x48,0x40,0x4C,0x89,0x50,0x48,
        0x4C,0x89,0x58,0x50,0x4C,0x89,0x60,0x58,0x4C,0x89,0x68,0x60,
        0x4C,0x89,0x70,0x68,0x4C,0x89,0x78,0x70,
        0x48,0x83,0xE4,0xF0,0x48,0x83,0xEC,0x20,0xFF,0x15,0x20,0x00,0x00,0x00,0xCC
    };
    ULONGLONG handler;
    ULONGLONG handler2;
    ULONGLONG handler3;
    PUCHAR p;

    if (g_exec_stubs == NULL) {
        g_exec_stubs = ExAllocatePoolWithTag(NonPagedPool, PAGE_SIZE, QW_HVM_POOL_TAG);
    }
    if (g_exec_stubs && (g_plan.Flags & QW_HVM_PLAN_F_EXEC_STUB_ALLOC) == 0) {
        p = (PUCHAR)g_exec_stubs;
        RtlZeroMemory(p, PAGE_SIZE);
        RtlCopyMemory(p + QW_HVM_STUB_GUEST_VMCALL, guest_stub, sizeof(guest_stub));
        RtlCopyMemory(p + QW_HVM_STUB_STR_AX, str_ax, sizeof(str_ax));
        RtlCopyMemory(p + QW_HVM_STUB_CS_AX, cs_ax, sizeof(cs_ax));
        RtlCopyMemory(p + QW_HVM_STUB_SS_AX, ss_ax, sizeof(ss_ax));
        RtlCopyMemory(p + QW_HVM_STUB_DS_AX, ds_ax, sizeof(ds_ax));
        RtlCopyMemory(p + QW_HVM_STUB_ES_AX, es_ax, sizeof(es_ax));
        RtlCopyMemory(p + QW_HVM_STUB_FS_AX, fs_ax, sizeof(fs_ax));
        RtlCopyMemory(p + QW_HVM_STUB_GS_AX, gs_ax, sizeof(gs_ax));
        RtlCopyMemory(p + QW_HVM_STUB_SGDT, sgdt_rcx, sizeof(sgdt_rcx));
        RtlCopyMemory(p + QW_HVM_STUB_SIDT, sidt_rcx, sizeof(sidt_rcx));
        // 真实 VM-exit 入口桩：对齐宿主机专用栈 -> 预留 shadow space -> call C 处理函数。
        p = (PUCHAR)g_exec_stubs + QW_HVM_STUB_HOST_EXIT;
        RtlCopyMemory(p, host_exit_prefix, sizeof(host_exit_prefix));
        handler = (ULONGLONG)(ULONG_PTR)&QwHvmExitHandler;
        RtlCopyMemory(p + sizeof(host_exit_prefix), &handler, sizeof(handler));
        RtlCopyMemory(p + sizeof(host_exit_prefix) + sizeof(handler),
                      host_exit_suffix, sizeof(host_exit_suffix));
        // 阶段八 VM-exit 分发桩。
        p = (PUCHAR)g_exec_stubs + QW_HVM_STUB_HOST_EXIT_DP;
        RtlCopyMemory(p, host_exit_prefix, sizeof(host_exit_prefix));
        handler2 = (ULONGLONG)(ULONG_PTR)&QwDispatchExitHandler;
        RtlCopyMemory(p + sizeof(host_exit_prefix), &handler2, sizeof(handler2));
        RtlCopyMemory(p + sizeof(host_exit_prefix) + sizeof(handler2),
                      host_exit_suffix, sizeof(host_exit_suffix));
        // 阶段九持久根模式退出分发桩。
        p = (PUCHAR)g_exec_stubs + QW_HVM_STUB_HOST_EXIT_PS;
        RtlCopyMemory(p, host_exit_prefix, sizeof(host_exit_prefix));
        handler3 = (ULONGLONG)(ULONG_PTR)&QwPersistExitHandler;
        RtlCopyMemory(p + sizeof(host_exit_prefix), &handler3, sizeof(handler3));
        RtlCopyMemory(p + sizeof(host_exit_prefix) + sizeof(handler3),
                      host_exit_suffix, sizeof(host_exit_suffix));
        // VMRESUME 失败返回 RFLAGS 的薄封装（成功时不返回）。
        RtlCopyMemory((PUCHAR)g_exec_stubs + QW_HVM_STUB_VMRESUME,
                      vmresume_helper, sizeof(vmresume_helper));
        // 阶段十完整 GPR 恢复桩与带 GPR 保存的退出桩。
        RtlCopyMemory((PUCHAR)g_exec_stubs + QW_HVM_STUB_VMRESUME_FULL,
                      vmresume_full, sizeof(vmresume_full));
        RtlCopyMemory((PUCHAR)g_exec_stubs + QW_HVM_STUB_HOST_EXIT_PR,
                      protect_exit, sizeof(protect_exit));
        RtlCopyMemory((PUCHAR)g_exec_stubs + QW_HVM_STUB_INVEPT,
                      invept_stub, sizeof(invept_stub));
        *(PULONGLONG)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
        g_plan.Flags |= QW_HVM_PLAN_F_EXEC_STUB_ALLOC;
    }
    if (g_exec_stubs) {
        g_guest_save = (PULONGLONG)((PUCHAR)g_exec_stubs + QW_HVM_SAVE_AREA_OFF);
    }
    if (g_guest_stack == NULL) {
        g_guest_stack = ExAllocatePoolWithTag(NonPagedPool, 0x4000, QW_HVM_POOL_TAG);
        if (g_guest_stack) {
            RtlZeroMemory(g_guest_stack, 0x4000);
            g_plan.Flags |= QW_HVM_PLAN_F_GUEST_STACK_ALLOC;
        }
    }
    if (g_host_stack == NULL) {
        g_host_stack = ExAllocatePoolWithTag(NonPagedPool, 0x4000, QW_HVM_POOL_TAG);
        if (g_host_stack) {
            RtlZeroMemory(g_host_stack, 0x4000);
            g_plan.Flags |= QW_HVM_PLAN_F_HOST_STACK_ALLOC;
        }
    }
    // 阶段七客户机内存：8 个连续物理页（<4GB）：PML4/PDPT/PD/PT + 代码页 + 栈页 + 数据页 + 留空。
    // guest 页表把 0x400000/0x401000/0x402000 映射到块内物理页，EPT 4GB 恒等映射可直接访问。
    if (g_guest_block == NULL) {
        PHYSICAL_ADDRESS low;
        PHYSICAL_ADDRESS high;
        PHYSICAL_ADDRESS boundary;
        low.QuadPart = 0;
        high.QuadPart = 0xFFFF0000LL;
        boundary.QuadPart = 0;
        g_guest_block = MmAllocateContiguousMemorySpecifyCache(
            8ULL * PAGE_SIZE, low, high, boundary, MmCached);
        if (g_guest_block) {
            PHYSICAL_ADDRESS base_pa;
            PULONGLONG pml4;
            PULONGLONG pdpt;
            PULONGLONG pd;
            PULONGLONG pt;
            PUCHAR code_page;
            RtlZeroMemory(g_guest_block, 8ULL * PAGE_SIZE);
            base_pa = MmGetPhysicalAddress(g_guest_block);
            if ((base_pa.QuadPart & 0xFFFULL) == 0 &&
                base_pa.QuadPart != 0 &&
                base_pa.QuadPart + 8ULL * PAGE_SIZE <= 0x100000000ULL) {
                pml4 = (PULONGLONG)g_guest_block;
                pdpt = pml4 + 512;
                pd = pml4 + 1024;
                pt = pml4 + 1536;
                code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
                pml4[0] = (base_pa.QuadPart + 1ULL * PAGE_SIZE) | 0x3ULL;
                pdpt[0] = (base_pa.QuadPart + 2ULL * PAGE_SIZE) | 0x3ULL;
                // GVA 0x400000 的 PD 索引为 0x400000 >> 21 = 2，不能写到 pd[0]。
                pd[2] = (base_pa.QuadPart + 3ULL * PAGE_SIZE) | 0x3ULL;
                pt[0] = (base_pa.QuadPart + 4ULL * PAGE_SIZE) | 0x3ULL;
                pt[1] = (base_pa.QuadPart + 5ULL * PAGE_SIZE) | 0x3ULL;
                pt[2] = (base_pa.QuadPart + 6ULL * PAGE_SIZE) | 0x3ULL;
                RtlCopyMemory(code_page, guest_stub, sizeof(guest_stub));
                g_plan.Flags |= QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
            } else {
                MmFreeContiguousMemory(g_guest_block);
                g_guest_block = NULL;
            }
        }
    }
}

static BOOLEAN QwCaptureVmentryState(VOID)
{
    ULONGLONG gdtr_base;
    ULONGLONG gdtr_limit;
    ULONGLONG idtr_base;
    ULONGLONG idtr_limit;
    ULONG tr_sel;
    PHYSICAL_ADDRESS base_pa;

    if (!g_exec_stubs || !g_guest_stack || !g_host_stack || !g_guest_block) {
        return FALSE;
    }
    RtlZeroMemory(&g_vmentry, sizeof(g_vmentry));

    g_vmentry.HostCr3 = (ULONGLONG)__readcr3();
    g_vmentry.HostCr0 = ((ULONGLONG)__readcr0() | g_details.VmxCr0Fixed0) & g_details.VmxCr0Fixed1;
    g_vmentry.HostCr4 = (((ULONGLONG)__readcr4() | (1ULL << 13) | g_details.VmxCr4Fixed0) &
                         g_details.VmxCr4Fixed1);
    g_vmentry.GuestCr0 = g_plan.GuestCr0;
    g_vmentry.GuestCr4 = (g_plan.GuestCr4 | (1ULL << 5)) & g_details.VmxCr4Fixed1;
    g_vmentry.GuestCr4 &= ~((1ULL << 17) | (1ULL << 13) | (1ULL << 12) |
                            (1ULL << 18) | (1ULL << 22) | (1ULL << 23) | (1ULL << 24)); // 清 PCID/VMXE/LA57/OSXSAVE/PKE/CET/PKS
    if ((g_vmentry.GuestCr4 & (1ULL << 5)) == 0) {
        return FALSE; // 64 位分页客户机需要 CR4.PAE
    }
    base_pa = MmGetPhysicalAddress(g_guest_block);
    if ((base_pa.QuadPart & 0xFFFULL) != 0 || base_pa.QuadPart == 0 ||
        base_pa.QuadPart + 8ULL * PAGE_SIZE > 0x100000000ULL) {
        return FALSE;
    }
    g_vmentry.GuestCr3 = (ULONGLONG)base_pa.QuadPart; // 客户机自有 4 级页表 PML4 物理地址

    g_vmentry.HostEfer = __readmsr(0xC0000080);
    g_vmentry.GuestEfer = g_vmentry.HostEfer | (1ULL << 8) | (1ULL << 10); // LME + LMA
    g_vmentry.HostPat = __readmsr(0x277);
    g_vmentry.GuestPat = g_vmentry.HostPat;
    g_vmentry.HostFsBase = __readmsr(0xC0000100);
    g_vmentry.HostGsBase = __readmsr(0xC0000101);

    QwReadDescriptorTable(QW_HVM_STUB_SGDT, &gdtr_base, &gdtr_limit);
    QwReadDescriptorTable(QW_HVM_STUB_SIDT, &idtr_base, &idtr_limit);
    g_vmentry.HostGdtrBase = gdtr_base;
    g_vmentry.HostGdtrLimit = gdtr_limit;
    g_vmentry.HostIdtrBase = idtr_base;
    g_vmentry.HostIdtrLimit = idtr_limit;

    g_vmentry.HostEsSel = QwCallReadSeg(QW_HVM_STUB_ES_AX);
    g_vmentry.HostCsSel = QwCallReadSeg(QW_HVM_STUB_CS_AX);
    g_vmentry.HostSsSel = QwCallReadSeg(QW_HVM_STUB_SS_AX);
    g_vmentry.HostDsSel = QwCallReadSeg(QW_HVM_STUB_DS_AX);
    g_vmentry.HostFsSel = QwCallReadSeg(QW_HVM_STUB_FS_AX);
    g_vmentry.HostGsSel = QwCallReadSeg(QW_HVM_STUB_GS_AX);
    g_vmentry.HostTrSelector = QwCallReadSeg(QW_HVM_STUB_STR_AX);
    tr_sel = (ULONG)g_vmentry.HostTrSelector;
    if (!QwReadGdtDescriptor(gdtr_base, gdtr_limit, tr_sel,
                             &g_vmentry.HostTrBase, &g_vmentry.HostTrLimit, &g_vmentry.HostTrAr)) {
        return FALSE;
    }
    g_vmentry.GuestTrSelector = g_vmentry.HostTrSelector;
    g_vmentry.GuestTrBase = g_vmentry.HostTrBase;
    g_vmentry.GuestTrLimit = g_vmentry.HostTrLimit;
    g_vmentry.GuestTrAr = g_vmentry.HostTrAr;

    g_vmentry.HostSysenterCs = __readmsr(0x174);
    g_vmentry.HostSysenterEsp = __readmsr(0x175);
    g_vmentry.HostSysenterEip = __readmsr(0x176);
    g_vmentry.GuestSysenterCs = g_vmentry.HostSysenterCs;
    g_vmentry.GuestSysenterEsp = g_vmentry.HostSysenterEsp;
    g_vmentry.GuestSysenterEip = g_vmentry.HostSysenterEip;

    g_vmentry.GuestRsp = 0x401F00ULL; // 客户机页表映射的栈页顶（GVA 0x401000 + 0xF00）
    g_vmentry.GuestRip = 0x400000ULL; // 客户机页表映射的代码页（GVA 0x400000）
    g_vmentry.HostRsp = (ULONGLONG)(ULONG_PTR)g_host_stack + 0x3F00ULL;
    g_vmentry.HostRip = (ULONGLONG)(ULONG_PTR)g_exec_stubs + QW_HVM_STUB_HOST_EXIT;
    g_vmentry.HostSsAr = 0xC093ULL;
    return TRUE;
}

static VOID QwFreeRegions(VOID)
{
    if (g_guest_block) {
        MmFreeContiguousMemory(g_guest_block);
        g_guest_block = NULL;
    }
    if (g_host_stack) {
        ExFreePoolWithTag(g_host_stack, QW_HVM_POOL_TAG);
        g_host_stack = NULL;
    }
    if (g_guest_stack) {
        ExFreePoolWithTag(g_guest_stack, QW_HVM_POOL_TAG);
        g_guest_stack = NULL;
    }
    if (g_exec_stubs) {
        ExFreePoolWithTag(g_exec_stubs, QW_HVM_POOL_TAG);
        g_exec_stubs = NULL;
    }
    if (g_msr_bitmap) {
        MmFreeContiguousMemory(g_msr_bitmap);
        g_msr_bitmap = NULL;
        g_msr_bitmap_pa = 0;
    }
    if (g_io_bitmap) {
        MmFreeContiguousMemory(g_io_bitmap);
        g_io_bitmap = NULL;
        g_io_bitmap_a_pa = 0;
        g_io_bitmap_b_pa = 0;
    }
    if (g_ept) {
        MmFreeContiguousMemory(g_ept);
        g_ept = NULL;
    }
    if (g_vmcs) {
        MmFreeContiguousMemory(g_vmcs);
        g_vmcs = NULL;
    }
    if (g_vmxon) {
        MmFreeContiguousMemory(g_vmxon);
        g_vmxon = NULL;
    }
}

static VOID QwBuildPlan(VOID)
{
    PHYSICAL_ADDRESS pa;
    ULONGLONG feature_control;
    ULONGLONG proc2_allowed1;
    ULONGLONG raw_cr0;
    ULONGLONG raw_cr4;
    ULONGLONG ept_cap;
    ULONGLONG phys_mask;
    ULONGLONG desired_sec;
    PULONGLONG pml4;
    PULONGLONG pdpt;
    PULONGLONG pd;
    ULONGLONG gpa;
    ULONG i;
    ULONG j;

    RtlZeroMemory(&g_plan, sizeof(g_plan));
    g_plan.Version = QW_HVM_PLAN_VER;
    g_plan.Stage = QW_HVM_STAGE_PLAN;
    g_plan.VmxOnRegionBytes = PAGE_SIZE;
    g_plan.VmcsRegionBytes = PAGE_SIZE;
    g_plan.SvmVmcbBytes = PAGE_SIZE;
    g_plan.VmcsRevision = g_details.VmxVmcsRevision;
    // 始终如实标记：本阶段只预构建，不执行 VMXON/VMRUN，也不进入根模式。
    g_plan.Flags = QW_HVM_PLAN_F_ROOT_NOT_ENTERED;

    if (g_caps.Vendor == 2 && g_caps.SvmSupported && g_caps.NptSupported) {
        g_plan.SvmReady = 1;
        g_plan.Flags |= QW_HVM_PLAN_F_SVM_READY;
    }

    if (!(g_caps.Vendor == 1 && g_caps.VmxSupported)) {
        return;
    }

    feature_control = __readmsr(0x3A);
    g_plan.VmxFeatureControl = feature_control;
    raw_cr0 = (ULONGLONG)__readcr0();
    raw_cr4 = (ULONGLONG)__readcr4();
    // 进入 VMX 操作要求 CR0.PE/NE/PG 为 1；这里只规划，不写 CR0。
    g_plan.HostCr0 = (raw_cr0 | g_details.VmxCr0Fixed0 | (1ULL << 0) | (1ULL << 5) | (1ULL << 31))
        & g_details.VmxCr0Fixed1;
    g_plan.HostCr4 = ((raw_cr4 | g_details.VmxCr4Fixed0) & g_details.VmxCr4Fixed1) | (1ULL << 13);
    // 规划进入 64 位分页客户机的 CR0（PE/NE/PG），不改动当前 CR0。
    g_plan.GuestCr0 = (g_plan.HostCr0 | g_details.VmxCr0Fixed0 | (1ULL << 0) | (1ULL << 5) | (1ULL << 31))
        & g_details.VmxCr0Fixed1;
    // 客户机 CR4 不置 VMXE，只保留固定位允许的位。
    g_plan.GuestCr4 = (((raw_cr4 & ~(1ULL << 13)) | g_details.VmxCr4Fixed0) & g_details.VmxCr4Fixed1);

    proc2_allowed1 = (g_details.VmxProcBasedCtls2 >> 32) & 0xFFFFFFFFULL;
    // 需要：FEATURE_CONTROL 已锁定且允许 VMXON、VMCS 大小有效、
    // 主控允许激活二级控制、二级控制允许 EPT。
    if ((feature_control & 1ULL) == 0 || (feature_control & 4ULL) == 0 ||
        g_details.VmxVmcsSize == 0 ||
        ((g_details.VmxProcBased >> 32) & 0x80000000ULL) == 0 ||
        (proc2_allowed1 & (1ULL << 1)) == 0 ||
        (g_details.VmxCr4Fixed1 & (1ULL << 13)) == 0) {
        return;
    }
    g_plan.VmxReady = 1;
    g_plan.Flags |= QW_HVM_PLAN_F_VMX_READY;

    desired_sec = (1ULL << 1); // enable EPT
    if (proc2_allowed1 & (1ULL << 5)) {
        desired_sec |= (1ULL << 5); // enable VPID
        g_plan.Flags |= QW_HVM_PLAN_F_VPID_PLAN;
    }
    if (proc2_allowed1 & (1ULL << 7)) {
        desired_sec |= (1ULL << 7); // unrestricted guest
        g_plan.Flags |= QW_HVM_PLAN_F_UNRESTRICTED_PLAN;
    }
    g_plan.PinBasedCtls = QwAdjustControls(0, g_details.VmxPinBased);
    // 主控：启用二级控制；阶段九追加 HLT exiting（bit7），客户机 HLT 会触发 VM-exit；
    // 阶段十二在 CPU 允许时启用 MSR 位图（bit28），默认位图全零不拦截，由 MSR 自检按需置位；
    // 阶段十三在 CPU 允许时启用 I/O 位图（bit24），默认位图全零不拦截，由 IO 自检按需置位。
    {
        ULONGLONG desired_proc = (1ULL << 31) | (1ULL << 7);
        if (((g_details.VmxProcBased >> 32) & (1ULL << 28)) != 0) {
            desired_proc |= (1ULL << 28);
        }
        if (((g_details.VmxProcBased >> 32) & (1ULL << 24)) != 0) {
            desired_proc |= (1ULL << 24);
        }
        g_plan.ProcBasedCtls = QwAdjustControls(desired_proc, g_details.VmxProcBased);
    }
    if (g_plan.ProcBasedCtls & (1ULL << 7)) {
        g_plan.Flags |= QW_HVM_PLAN_F_HLT_EXIT_PLAN;
    }
    g_plan.ExitCtls = QwAdjustControls(1ULL << 9, g_details.VmxExitCtls);
    g_plan.EntryCtls = QwAdjustControls(1ULL << 9, g_details.VmxEntryCtls);
    if (g_plan.EntryCtls & (1ULL << 9)) {
        g_plan.Flags |= QW_HVM_PLAN_F_IA32E_GUEST_PLAN;
    }
    g_plan.SecondaryProcCtls = QwAdjustControls(desired_sec, g_details.VmxProcBasedCtls2);

    if (g_vmxon == NULL) {
        g_vmxon = QwAllocContiguous(PAGE_SIZE);
        if (g_vmxon) {
            RtlZeroMemory(g_vmxon, PAGE_SIZE);
            *(volatile ULONG *)g_vmxon = (ULONG)g_details.VmxVmcsRevision;
            pa = MmGetPhysicalAddress(g_vmxon);
            g_plan.VmxOnRegionPa = (ULONGLONG)pa.QuadPart;
            g_plan.Flags |= QW_HVM_PLAN_F_VMXON_ALLOCATED;
        }
    }
    if (g_vmcs == NULL) {
        g_vmcs = QwAllocContiguous(PAGE_SIZE);
        if (g_vmcs) {
            RtlZeroMemory(g_vmcs, PAGE_SIZE);
            *(volatile ULONG *)g_vmcs = (ULONG)g_details.VmxVmcsRevision;
            pa = MmGetPhysicalAddress(g_vmcs);
            g_plan.VmcsRegionPa = (ULONGLONG)pa.QuadPart;
            g_plan.Flags |= QW_HVM_PLAN_F_VMCS_ALLOCATED;
        }
    }

    // 构建 4GB 2MB 大页 EPT 恒等映射（PML4 1 页 + PDPT 1 页 + PD 4 页），
    // 另预留第 7 页给阶段十一把目标 2MB 项拆分成 512 个 4KB PTE。
    ept_cap = g_details.VmxEptVpidCap;
    if (g_vmxon && g_vmcs && g_ept == NULL &&
        (ept_cap & (1ULL << 6)) && (ept_cap & (1ULL << 14)) && (ept_cap & (1ULL << 16))) {
        g_ept = QwAllocContiguous(7 * PAGE_SIZE);
        if (g_ept) {
            RtlZeroMemory(g_ept, 7 * PAGE_SIZE);
            phys_mask = QwPhysMask();
            pml4 = (PULONGLONG)g_ept;
            pdpt = pml4 + 512;
            pa = MmGetPhysicalAddress(pdpt);
            pml4[0] = ((ULONGLONG)pa.QuadPart & phys_mask) | 0x7ULL;
            for (i = 0; i < 4; i++) {
                pd = pml4 + 1024 + i * 512;
                pa = MmGetPhysicalAddress(pd);
                pdpt[i] = ((ULONGLONG)pa.QuadPart & phys_mask) | 0x7ULL;
                for (j = 0; j < 512; j++) {
                    gpa = ((ULONGLONG)i * 512ULL + (ULONGLONG)j) * 0x200000ULL;
                    pd[j] = (gpa & phys_mask) | 0x7ULL | (6ULL << 3) | (1ULL << 7);
                }
            }
            pa = MmGetPhysicalAddress(pml4);
            g_plan.EptPml4Pa = (ULONGLONG)pa.QuadPart;
            g_plan.Eptp = (g_plan.EptPml4Pa & phys_mask) | 0x1EULL;
            g_plan.EptIdentityMapBytes = 4ULL * 1024ULL * 1024ULL * 1024ULL;
            g_plan.EptPageCount = 7;
            g_plan.Flags |= QW_HVM_PLAN_F_EPT_ALLOCATED |
                            QW_HVM_PLAN_F_EPT_IDENTITY_4G |
                            QW_HVM_PLAN_F_EPT_WB_PLAN;
        }
    }
    if (g_msr_bitmap == NULL && g_vmxon && g_vmcs &&
        (g_plan.ProcBasedCtls & (1ULL << 28)) != 0) {
        g_msr_bitmap = QwAllocContiguous(PAGE_SIZE);
        if (g_msr_bitmap) {
            RtlZeroMemory(g_msr_bitmap, PAGE_SIZE);
            pa = MmGetPhysicalAddress(g_msr_bitmap);
            g_msr_bitmap_pa = (ULONGLONG)pa.QuadPart;
            g_plan.Flags |= QW_HVM_PLAN_F_MSR_BITMAP_ALLOC;
        }
    }
    if (g_io_bitmap == NULL && g_vmxon && g_vmcs &&
        (g_plan.ProcBasedCtls & (1ULL << 24)) != 0) {
        g_io_bitmap = QwAllocContiguous(2 * PAGE_SIZE);
        if (g_io_bitmap) {
            RtlZeroMemory(g_io_bitmap, 2 * PAGE_SIZE);
            pa = MmGetPhysicalAddress(g_io_bitmap);
            g_io_bitmap_a_pa = (ULONGLONG)pa.QuadPart;
            g_io_bitmap_b_pa = g_io_bitmap_a_pa + PAGE_SIZE;
            g_plan.Flags |= QW_HVM_PLAN_F_IO_BITMAP_ALLOC;
        }
    }
    QwAllocExecBuffers();
}

static VOID QwAddVmxField(ULONGLONG *fields, ULONGLONG *values, ULONG *count,
                          ULONGLONG field, ULONGLONG value)
{
    if (*count < 128) {
        fields[*count] = field;
        values[*count] = value;
        (*count)++;
    }
}

static VOID QwBuildVmcsFields(ULONGLONG *fields, ULONGLONG *values, ULONG *count)
{
    *count = 0;
// ---- VM-execution controls / VMCS 管理字段 ----
if (g_plan.SecondaryProcCtls & (1ULL << 5)) {
    QwAddVmxField(fields, values, count, 0x0000ULL, 1); // VPID（启用 VPID 时不能为 0）
}
QwAddVmxField(fields, values, count, 0x4000ULL, g_plan.PinBasedCtls);
QwAddVmxField(fields, values, count, 0x4002ULL, g_plan.ProcBasedCtls);
QwAddVmxField(fields, values, count, 0x4004ULL, 0xFFFFFFFFULL); // 异常全拦截，便于诊断
QwAddVmxField(fields, values, count, 0x4006ULL, 0);
QwAddVmxField(fields, values, count, 0x4008ULL, 0);
QwAddVmxField(fields, values, count, 0x400AULL, 0);
QwAddVmxField(fields, values, count, 0x400CULL, g_plan.ExitCtls);
QwAddVmxField(fields, values, count, 0x400EULL, 0);
QwAddVmxField(fields, values, count, 0x4010ULL, 0);
QwAddVmxField(fields, values, count, 0x4012ULL, g_plan.EntryCtls);
QwAddVmxField(fields, values, count, 0x4014ULL, 0);
QwAddVmxField(fields, values, count, 0x4016ULL, 0);
QwAddVmxField(fields, values, count, 0x4018ULL, 0);
QwAddVmxField(fields, values, count, 0x401AULL, 0);
QwAddVmxField(fields, values, count, 0x401CULL, 0);
QwAddVmxField(fields, values, count, 0x401EULL, g_plan.SecondaryProcCtls);
QwAddVmxField(fields, values, count, 0x201AULL, g_plan.Eptp);
QwAddVmxField(fields, values, count, 0x2800ULL, 0xFFFFFFFFFFFFFFFFULL); // VMCS link pointer
QwAddVmxField(fields, values, count, 0x2004ULL,
                 (g_plan.Flags & QW_HVM_PLAN_F_MSR_BITMAP_ALLOC) ? g_msr_bitmap_pa : 0); // 阶段十二 MSR 位图
QwAddVmxField(fields, values, count, 0x2000ULL,
                 (g_plan.Flags & QW_HVM_PLAN_F_IO_BITMAP_ALLOC) ? g_io_bitmap_a_pa : 0); // 阶段十三 IO 位图 A
QwAddVmxField(fields, values, count, 0x2002ULL,
                 (g_plan.Flags & QW_HVM_PLAN_F_IO_BITMAP_ALLOC) ? g_io_bitmap_b_pa : 0); // 阶段十三 IO 位图 B
QwAddVmxField(fields, values, count, 0x6000ULL, 0); // CR0 guest/host mask
QwAddVmxField(fields, values, count, 0x6002ULL, 0); // CR4 guest/host mask
QwAddVmxField(fields, values, count, 0x6004ULL, 0); // CR0 read shadow
QwAddVmxField(fields, values, count, 0x6006ULL, 0); // CR4 read shadow
QwAddVmxField(fields, values, count, 0x2006ULL, 0);
QwAddVmxField(fields, values, count, 0x2008ULL, 0);
QwAddVmxField(fields, values, count, 0x200AULL, 0);

// ---- 64 位客户机状态 ----
QwAddVmxField(fields, values, count, 0x6800ULL, g_vmentry.GuestCr0);
QwAddVmxField(fields, values, count, 0x6802ULL, g_vmentry.GuestCr3);
QwAddVmxField(fields, values, count, 0x6804ULL, g_vmentry.GuestCr4);
QwAddVmxField(fields, values, count, 0x6806ULL, 0); // ES base
QwAddVmxField(fields, values, count, 0x6808ULL, 0); // CS base
QwAddVmxField(fields, values, count, 0x680AULL, 0); // SS base
QwAddVmxField(fields, values, count, 0x680CULL, 0); // DS base
QwAddVmxField(fields, values, count, 0x680EULL, 0); // FS base
QwAddVmxField(fields, values, count, 0x6810ULL, 0); // GS base
QwAddVmxField(fields, values, count, 0x6812ULL, 0); // LDTR base
QwAddVmxField(fields, values, count, 0x6814ULL, g_vmentry.GuestTrBase);
QwAddVmxField(fields, values, count, 0x6816ULL, g_vmentry.HostGdtrBase);
QwAddVmxField(fields, values, count, 0x6818ULL, g_vmentry.HostIdtrBase);
QwAddVmxField(fields, values, count, 0x681AULL, 0x400ULL); // DR7 固定保留位
QwAddVmxField(fields, values, count, 0x681CULL, g_vmentry.GuestRsp);
QwAddVmxField(fields, values, count, 0x681EULL, g_vmentry.GuestRip);
QwAddVmxField(fields, values, count, 0x6820ULL, 0x2ULL); // RFLAGS bit1=1
QwAddVmxField(fields, values, count, 0x6822ULL, 0);
QwAddVmxField(fields, values, count, 0x6824ULL, g_vmentry.GuestSysenterEsp);
QwAddVmxField(fields, values, count, 0x6826ULL, g_vmentry.GuestSysenterEip);
QwAddVmxField(fields, values, count, 0x682AULL, g_vmentry.GuestSysenterCs);

QwAddVmxField(fields, values, count, 0x4800ULL, 0xFFFFFFFFULL);
QwAddVmxField(fields, values, count, 0x4802ULL, 0xFFFFFFFFULL);
QwAddVmxField(fields, values, count, 0x4804ULL, 0xFFFFFFFFULL);
QwAddVmxField(fields, values, count, 0x4806ULL, 0xFFFFFFFFULL);
QwAddVmxField(fields, values, count, 0x4808ULL, 0xFFFFFFFFULL);
QwAddVmxField(fields, values, count, 0x480AULL, 0xFFFFFFFFULL);
QwAddVmxField(fields, values, count, 0x480CULL, 0xFFFFULL);
QwAddVmxField(fields, values, count, 0x480EULL, g_vmentry.GuestTrLimit);
QwAddVmxField(fields, values, count, 0x4810ULL, g_vmentry.HostGdtrLimit);
QwAddVmxField(fields, values, count, 0x4812ULL, g_vmentry.HostIdtrLimit);

QwAddVmxField(fields, values, count, 0x4814ULL, 0xC093ULL); // ES
QwAddVmxField(fields, values, count, 0x4816ULL, 0xA09BULL); // CS: L=1, G=1
QwAddVmxField(fields, values, count, 0x4818ULL, 0xC093ULL); // SS
QwAddVmxField(fields, values, count, 0x481AULL, 0xC093ULL); // DS
QwAddVmxField(fields, values, count, 0x481CULL, 0xC093ULL); // FS
QwAddVmxField(fields, values, count, 0x481EULL, 0xC093ULL); // GS
QwAddVmxField(fields, values, count, 0x4820ULL, 0x10000ULL); // LDTR unusable
QwAddVmxField(fields, values, count, 0x4822ULL, g_vmentry.GuestTrAr);
QwAddVmxField(fields, values, count, 0x4824ULL, 0); // interruptibility
QwAddVmxField(fields, values, count, 0x4826ULL, 0); // activity state active

QwAddVmxField(fields, values, count, 0x0800ULL, 0x18ULL);
QwAddVmxField(fields, values, count, 0x0802ULL, 0x10ULL);
QwAddVmxField(fields, values, count, 0x0804ULL, 0x18ULL);
QwAddVmxField(fields, values, count, 0x0806ULL, 0x18ULL);
QwAddVmxField(fields, values, count, 0x0808ULL, 0x18ULL);
QwAddVmxField(fields, values, count, 0x080AULL, 0x18ULL);
QwAddVmxField(fields, values, count, 0x080CULL, 0); // LDTR selector
QwAddVmxField(fields, values, count, 0x080EULL, g_vmentry.GuestTrSelector);

QwAddVmxField(fields, values, count, 0x2806ULL, g_vmentry.GuestEfer);
QwAddVmxField(fields, values, count, 0x2804ULL, g_vmentry.GuestPat);
QwAddVmxField(fields, values, count, 0x2802ULL, 0); // DEBUGCTL

// ---- 宿主机状态（VM-exit 恢复目标；阶段六尚未挂接真实退出处理） ----
QwAddVmxField(fields, values, count, 0x6C00ULL, g_vmentry.HostCr0);
QwAddVmxField(fields, values, count, 0x6C02ULL, g_vmentry.HostCr3);
QwAddVmxField(fields, values, count, 0x6C04ULL, g_vmentry.HostCr4);
QwAddVmxField(fields, values, count, 0x6C06ULL, g_vmentry.HostFsBase);
QwAddVmxField(fields, values, count, 0x6C08ULL, g_vmentry.HostGsBase);
QwAddVmxField(fields, values, count, 0x6C0AULL, g_vmentry.HostTrBase);
QwAddVmxField(fields, values, count, 0x6C0CULL, g_vmentry.HostGdtrBase);
QwAddVmxField(fields, values, count, 0x6C0EULL, g_vmentry.HostIdtrBase);
QwAddVmxField(fields, values, count, 0x6C10ULL, g_vmentry.HostSysenterEsp);
QwAddVmxField(fields, values, count, 0x6C12ULL, g_vmentry.HostSysenterEip);
QwAddVmxField(fields, values, count, 0x4C00ULL, g_vmentry.HostSysenterCs);
QwAddVmxField(fields, values, count, 0x6C14ULL, g_vmentry.HostRsp);
QwAddVmxField(fields, values, count, 0x6C16ULL, g_vmentry.HostRip);
QwAddVmxField(fields, values, count, 0x2C00ULL, g_vmentry.HostPat);
QwAddVmxField(fields, values, count, 0x2C02ULL, g_vmentry.HostEfer);
QwAddVmxField(fields, values, count, 0x0C00ULL, g_vmentry.HostEsSel);
QwAddVmxField(fields, values, count, 0x0C02ULL, g_vmentry.HostCsSel);
QwAddVmxField(fields, values, count, 0x0C04ULL, g_vmentry.HostSsSel);
QwAddVmxField(fields, values, count, 0x0C06ULL, g_vmentry.HostDsSel);
QwAddVmxField(fields, values, count, 0x0C08ULL, g_vmentry.HostFsSel);
QwAddVmxField(fields, values, count, 0x0C0AULL, g_vmentry.HostGsSel);
QwAddVmxField(fields, values, count, 0x0C0CULL, g_vmentry.HostTrSelector);

}

// 阶段六：管理员显式触发的单核 VMX/VMCS 全量状态预置自检。只初始化并回读
// 控制字段、64 位客户机状态与宿主机状态，为后续 VMLAUNCH 做准备；本阶段仍
// 不执行 VMLAUNCH、不进入客户机，清理路径恢复 CR4 并 VMXOFF。
static VOID QwRunSelfTest(VOID)
{
    KIRQL old_irql;
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    unsigned char rc;
    size_t rb;
    size_t err;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    ULONG count;
    ULONG i;
    ULONGLONG required;

    RtlZeroMemory(&g_selftest, sizeof(g_selftest));
    g_selftest.Version = QW_HVM_SELFTEST_VER;
    g_selftest.Stage = QW_HVM_STAGE_FULLSTATE;
    g_selftest.VmcsRegionPa = g_plan.VmcsRegionPa;
    g_selftest.Eptp = g_plan.Eptp;

    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required) {
        g_selftest.Flags |= QW_HVM_ST_F_NOT_READY;
        return;
    }
    if (!QwCaptureVmentryState()) {
        g_selftest.Flags |= QW_HVM_ST_F_NOT_READY;
        return;
    }
    g_selftest.GuestRip = g_vmentry.GuestRip;
    g_selftest.HostRip = g_vmentry.HostRip;
    g_selftest.GuestRsp = g_vmentry.GuestRsp;
    g_selftest.HostRsp = g_vmentry.HostRsp;
    g_selftest.GuestCr3 = g_vmentry.GuestCr3;
    g_selftest.HostCr3 = g_vmentry.HostCr3;
    g_selftest.GuestEfer = g_vmentry.GuestEfer;
    g_selftest.HostEfer = g_vmentry.HostEfer;

    cr4_before = (ULONGLONG)__readcr4();
    g_selftest.Cr4Before = cr4_before;
    g_selftest.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        // 已有 VMX 操作在执行，避免干扰现有 hypervisor/嵌套环境。
        g_selftest.Flags |= QW_HVM_ST_F_VMXE_ALREADY_SET;
        return;
    }

    g_selftest.Attempted = 1;
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    old_irql = PASSIVE_LEVEL;

    KeRaiseIrql(HIGH_LEVEL, &old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_selftest.LastStep = 1;
    rc = __vmx_on(&vmxon_pa);
    g_selftest.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup;
    }
    g_selftest.Flags |= QW_HVM_ST_F_VMXON_OK;

    g_selftest.LastStep = 2;
    rc = __vmx_vmclear(&vmcs_pa);
    g_selftest.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup;
    }
    g_selftest.Flags |= QW_HVM_ST_F_VMCLEAR_OK;

    g_selftest.LastStep = 3;
    rc = __vmx_vmptrld(&vmcs_pa);
    g_selftest.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup;
    }
    g_selftest.Flags |= QW_HVM_ST_F_VMPTRLD_OK;

    QwBuildVmcsFields(fields, values, &count);
    g_selftest.VmentryFields = (ULONGLONG)count;

    g_selftest.LastStep = 4;
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_selftest.VmWriteRc = (ULONGLONG)rc;
            g_selftest.FailedField = fields[i];
            goto read_error;
        }
        g_selftest.FieldsWritten++;
    }
    g_selftest.Flags |= QW_HVM_ST_F_VMWRITE_OK | QW_HVM_ST_F_VMCS_WRITE_OK |
                        QW_HVM_ST_F_FULLSTATE_WRITE_OK;

    g_selftest.LastStep = 5;
    rb = 0;
    for (i = 0; i < count; i++) {
        rb = 0;
        rc = __vmx_vmread((size_t)fields[i], &rb);
        if (rc != 0) {
            g_selftest.VmReadRc = (ULONGLONG)rc;
            g_selftest.FailedField = fields[i];
            goto read_error;
        }
        if ((ULONGLONG)rb != values[i]) {
            g_selftest.FailedField = fields[i];
            g_selftest.ReadBackValue = (ULONGLONG)rb;
            g_selftest.Flags |= QW_HVM_ST_F_FIELD_MISMATCH;
            goto read_error;
        }
        g_selftest.FieldsVerified++;
    }
    g_selftest.Flags |= QW_HVM_ST_F_VMREAD_OK |
                        QW_HVM_ST_F_READBACK_MATCH |
                        QW_HVM_ST_F_VMCS_VERIFY_OK |
                        QW_HVM_ST_F_FULLSTATE_VERIFY_OK;
    g_selftest.ReadBackValue = (ULONGLONG)rb;
    g_selftest.VmentryPrepared = 1;
    g_selftest.Success = 1;
    g_selftest.LastStep = 6;
    goto cleanup;

read_error:
    if (g_selftest.Flags & QW_HVM_ST_F_VMPTRLD_OK) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_selftest.VmInstructionError = (ULONGLONG)err;
        }
    }

cleanup:
    if (g_selftest.Flags & QW_HVM_ST_F_VMPTRLD_OK) {
        __vmx_vmclear(&vmcs_pa);
    }
    if (g_selftest.Flags & QW_HVM_ST_F_VMXON_OK) {
        __vmx_off();
        g_selftest.Flags |= QW_HVM_ST_F_VMXOFF_DONE;
    }
    __writecr4(cr4_before);
    g_selftest.Cr4After = (ULONGLONG)__readcr4();
    if (g_selftest.Cr4After == cr4_before) {
        g_selftest.Flags |= QW_HVM_ST_F_CR4_RESTORED;
    }
    KeLowerIrql(old_irql);
    if (g_selftest.Success) {
        g_selftest.LastStep = 7;
    }
}


static VOID QwVmxCleanupCore(PULONGLONG Flags, PULONGLONG Cr4After)
{
    if (g_vmx_vmptrld_active) {
        __vmx_vmclear(&g_vmx_vmcs_pa);
        g_vmx_vmptrld_active = FALSE;
    }
    if (g_vmx_vmxon_active) {
        __vmx_off();
        *Flags |= QW_HVM_LN_F_VMXOFF_DONE;
        g_vmx_vmxon_active = FALSE;
    }
    __writecr4(g_vmx_cr4_before);
    *Cr4After = (ULONGLONG)__readcr4();
    if (*Cr4After == g_vmx_cr4_before) {
        *Flags |= QW_HVM_LN_F_CR4_RESTORED;
    }
    KeLowerIrql(g_vmx_old_irql);
    if ((*Flags & (QW_HVM_LN_F_VMXOFF_DONE | QW_HVM_LN_F_CR4_RESTORED)) ==
        (QW_HVM_LN_F_VMXOFF_DONE | QW_HVM_LN_F_CR4_RESTORED)) {
        *Flags |= QW_HVM_LN_F_CLEANUP_OK;
    }
}

static VOID QwVmxCleanup(VOID)
{
    QwVmxCleanupCore(&g_launch.Flags, &g_launch.Cr4After);
}

// 真实 VM-exit 处理入口：由可执行桩在专用宿主机栈上调用；读取退出原因后
// 立即清理 VMX 状态并终止宿主系统线程。
static VOID QwHvmExitHandler(VOID)
{
    size_t v;

    g_launch.LastStep = 6;
    g_launch.Launched = 1;
    g_launch.ExitCount++;
    g_launch.Flags |= QW_HVM_LN_F_LAUNCHED;

    v = 0;
    if (__vmx_vmread((size_t)0x4402, &v) == 0) {
        ULONGLONG reason = (ULONGLONG)v;
        g_launch.VmExitReason = reason & 0xFFFFULL;
        if (reason & 0x80000000ULL) {
            g_launch.Flags |= QW_HVM_LN_F_ENTRY_FAILURE;
        }
        if ((reason & 0xFFFFULL) == 18) {
            g_launch.Flags |= QW_HVM_LN_F_EXIT_VMCALL;
        } else if ((reason & 0xFFFFULL) == 0) {
            g_launch.Flags |= QW_HVM_LN_F_EXCEPTION_EXIT;
        } else if ((reason & 0xFFFFULL) == 48) {
            g_launch.Flags |= QW_HVM_LN_F_EPT_VIOLATION;
        }
    }
    v = 0;
    if (__vmx_vmread((size_t)0x6400, &v) == 0) g_launch.VmExitQualification = (ULONGLONG)v;
    v = 0;
    if (__vmx_vmread((size_t)0x4404, &v) == 0) g_launch.VmExitIntrInfo = (ULONGLONG)v;
    v = 0;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) g_launch.GuestRipAtExit = (ULONGLONG)v;
    v = 0;
    if (__vmx_vmread((size_t)0x681C, &v) == 0) g_launch.GuestRspAtExit = (ULONGLONG)v;
    v = 0;
    if (__vmx_vmread((size_t)0x6800, &v) == 0) g_launch.GuestCr0 = (ULONGLONG)v;
    v = 0;
    if (__vmx_vmread((size_t)0x6804, &v) == 0) g_launch.GuestCr4 = (ULONGLONG)v;

    QwVmxCleanup();
    if ((g_launch.Flags & (QW_HVM_LN_F_LAUNCHED | QW_HVM_LN_F_EXIT_VMCALL | QW_HVM_LN_F_CLEANUP_OK)) ==
        (QW_HVM_LN_F_LAUNCHED | QW_HVM_LN_F_EXIT_VMCALL | QW_HVM_LN_F_CLEANUP_OK)) {
        g_launch.Success = 1;
    }
    g_launch.LastStep = 7;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwVmentryThread(PVOID StartContext)
{
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    ULONG count;
    ULONG i;
    ULONGLONG required;
    size_t err;

    UNREFERENCED_PARAMETER(StartContext);
    g_launch.Attempted = 1;
    g_launch.LastStep = 1;
    g_launch.FieldsWritten = 0;
    g_launch.FieldsVerified = 0;

    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required) {
        g_launch.Flags |= QW_HVM_LN_F_NOT_READY;
        goto done;
    }
    if (!QwCaptureVmentryState()) {
        g_launch.Flags |= QW_HVM_LN_F_NOT_READY;
        goto done;
    }
    g_launch.GuestCr0 = g_vmentry.GuestCr0;
    g_launch.GuestCr4 = g_vmentry.GuestCr4;

    cr4_before = (ULONGLONG)__readcr4();
    g_launch.Cr4Before = cr4_before;
    g_launch.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_launch.Flags |= QW_HVM_LN_F_VMXE_ALREADY_SET;
        goto done;
    }

    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;

    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_launch.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_launch.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;

    g_launch.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_launch.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_launch.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_launch.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_launch.FailedField = fields[i];
            g_launch.Flags |= QW_HVM_LN_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_launch.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rb = 0;
        rc = __vmx_vmread((size_t)fields[i], &rb);
        if (rc != 0 || (ULONGLONG)rb != values[i]) {
            g_launch.FailedField = fields[i];
            g_launch.Flags |= QW_HVM_LN_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_launch.FieldsVerified++;
    }

    g_launch.LastStep = 5;
    rc = __vmx_vmlaunch();
    // VMLAUNCH 失败时返回并置 CF/ZF；成功时控制流已由 VM-exit 桩接管。
    g_launch.VmLaunchRc = (ULONGLONG)rc;
    g_launch.Flags |= QW_HVM_LN_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_launch.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwVmxCleanup();
done:
    g_launch.LastStep = 7;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

// 阶段八：调用可执行页里的 VMRESUME 薄封装；成功时控制流直接进入客户机不返回，
// 失败时返回 RFLAGS（CF/ZF 标记 VM-entry 失败），由调用方记录并清理。
typedef unsigned long long (*QW_VMRESUME_FN)(VOID);
static ULONGLONG QwCallVmResume(VOID)
{
    QW_VMRESUME_FN fn = (QW_VMRESUME_FN)((PUCHAR)g_exec_stubs + QW_HVM_STUB_VMRESUME);
    return (ULONGLONG)fn();
}

// 阶段八真实 VM-exit 分发处理函数：由独立宿主桩调用。CPUID 退出时推进客户机
// RIP 后 VMRESUME 回到客户机；VMCALL 退出时结束会话并清理 VMX 状态。
static VOID QwDispatchExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG qual = 0;
    ULONGLONG intr = 0;
    ULONGLONG grip = 0;
    ULONGLONG grsp = 0;
    ULONGLONG newrip = 0;
    ULONGLONG rflags = 0;
    ULONGLONG failure_mask;

    failure_mask = QW_HVM_DP_F_ENTRY_FAILURE | QW_HVM_DP_F_EXCEPTION_EXIT |
                   QW_HVM_DP_F_EPT_VIOLATION | QW_HVM_DP_F_VMCS_FAULT |
                   QW_HVM_DP_F_FAIL_VMRESUME | QW_HVM_DP_F_UNEXPECTED_EXIT;

    g_dispatch.Launched = 1;
    g_dispatch.Flags |= QW_HVM_DP_F_LAUNCHED;
    g_dispatch.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x6400, &v) == 0) qual = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x4404, &v) == 0) intr = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x681C, &v) == 0) grsp = (ULONGLONG)v;
    g_dispatch.LastExitReason = reason;
    if (g_dispatch.ExitCount == 1) g_dispatch.FirstExitReason = reason;
    if (reason < 64) g_dispatch.ReasonBitmap |= (1ULL << reason);
    g_dispatch.LastQualification = qual;
    g_dispatch.LastIntrInfo = intr;
    g_dispatch.LastGuestRip = grip;
    g_dispatch.LastGuestRsp = grsp;
    g_dispatch.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_dispatch.Flags |= QW_HVM_DP_F_ENTRY_FAILURE;
        goto fail;
    }

    if (reason == 10) { // CPUID：推进 2 字节后 VMRESUME 回客户机
        g_dispatch.Flags |= QW_HVM_DP_F_EXIT_CPUID;
        if (grip != 0x400005ULL) {
            g_dispatch.Flags |= QW_HVM_DP_F_UNEXPECTED_EXIT;
            goto fail;
        }
        newrip = grip + 2ULL;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)newrip) != 0) {
            g_dispatch.Flags |= QW_HVM_DP_F_VMCS_FAULT;
            goto fail;
        }
        g_dispatch.ExitsHandled++;
        g_dispatch.LastStep = 6;
        rflags = QwCallVmResume();
        // VMRESUME 成功时不会返回；能走到这里说明 VM-entry 失败。
        g_dispatch.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_dispatch.VmInstructionError = (ULONGLONG)err;
        }
        g_dispatch.Flags |= QW_HVM_DP_F_FAIL_VMRESUME;
        goto fail;
    }

    if (reason == 18) { // VMCALL：结束本次受控会话
        if (grip != 0x400007ULL) {
            g_dispatch.Flags |= QW_HVM_DP_F_UNEXPECTED_EXIT;
            goto fail;
        }
        g_dispatch.Flags |= QW_HVM_DP_F_EXIT_VMCALL;
        g_dispatch.ExitsHandled++;
        g_dispatch.LastStep = 7;
        QwVmxCleanupCore(&g_dispatch.Flags, &g_dispatch.Cr4After);
        if (g_dispatch.ExitCount == 2 && g_dispatch.ExitsHandled == 2 &&
            (g_dispatch.Flags & (QW_HVM_DP_F_LAUNCHED | QW_HVM_DP_F_EXIT_CPUID |
                                 QW_HVM_DP_F_EXIT_VMCALL | QW_HVM_DP_F_CLEANUP_OK)) ==
                (QW_HVM_DP_F_LAUNCHED | QW_HVM_DP_F_EXIT_CPUID |
                 QW_HVM_DP_F_EXIT_VMCALL | QW_HVM_DP_F_CLEANUP_OK) &&
            (g_dispatch.Flags & failure_mask) == 0) {
            g_dispatch.Success = 1;
        }
        g_dispatch.LastStep = 8;
        InterlockedExchange(&g_selftest_busy, 0);
        PsTerminateSystemThread(STATUS_SUCCESS);
        return;
    }

    if (reason == 0) {
        g_dispatch.Flags |= QW_HVM_DP_F_EXCEPTION_EXIT;
    } else if (reason == 48) {
        g_dispatch.Flags |= QW_HVM_DP_F_EPT_VIOLATION;
    } else {
        g_dispatch.Flags |= QW_HVM_DP_F_UNEXPECTED_EXIT;
    }

fail:
    QwVmxCleanupCore(&g_dispatch.Flags, &g_dispatch.Cr4After);
    g_dispatch.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwDispatchThread(PVOID StartContext)
{
    static const UCHAR guest_code[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,   // mov eax, 1
        0x0F, 0xA2,                     // cpuid（触发 VM-exit）
        0x0F, 0x01, 0xC1,               // vmcall（结束会话的 VM-exit）
        0xF4,                           // hlt
        0xEB, 0xFE                      // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    ULONG count;
    ULONG i;
    ULONGLONG required;
    size_t err;
    PUCHAR code_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_dispatch.Attempted = 1;
    g_dispatch.LastStep = 1;
    g_dispatch.FieldsWritten = 0;
    g_dispatch.FieldsVerified = 0;

    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required) {
        g_dispatch.Flags |= QW_HVM_DP_F_NOT_READY;
        goto done;
    }
    if (!QwCaptureVmentryState()) {
        g_dispatch.Flags |= QW_HVM_DP_F_NOT_READY;
        goto done;
    }
    // 阶段八退出桩指向分发处理函数（与阶段七独立）。
    g_vmentry.HostRip = (ULONGLONG)(ULONG_PTR)g_exec_stubs + QW_HVM_STUB_HOST_EXIT_DP;
    g_dispatch.GuestCr0 = g_vmentry.GuestCr0;
    g_dispatch.GuestCr4 = g_vmentry.GuestCr4;

    // 重写客户机代码页：mov eax,1; cpuid; vmcall; hlt; jmp $
    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlCopyMemory(code_page, guest_code, sizeof(guest_code));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_dispatch.Cr4Before = cr4_before;
    g_dispatch.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_dispatch.Flags |= QW_HVM_DP_F_VMXE_ALREADY_SET;
        goto done;
    }

    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;

    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_dispatch.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_dispatch.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;

    g_dispatch.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_dispatch.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_dispatch.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_dispatch.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_dispatch.FailedField = fields[i];
            g_dispatch.Flags |= QW_HVM_DP_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_dispatch.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rb = 0;
        rc = __vmx_vmread((size_t)fields[i], &rb);
        if (rc != 0 || (ULONGLONG)rb != values[i]) {
            g_dispatch.FailedField = fields[i];
            g_dispatch.Flags |= QW_HVM_DP_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_dispatch.FieldsVerified++;
    }

    g_dispatch.LastStep = 5;
    rc = __vmx_vmlaunch();
    // VMLAUNCH 成功时不会返回；随后首次 VM-exit 由分发退出桩接管。
    g_dispatch.VmLaunchRc = (ULONGLONG)rc;
    g_dispatch.Flags |= QW_HVM_DP_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_dispatch.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwVmxCleanupCore(&g_dispatch.Flags, &g_dispatch.Cr4After);
done:
    g_dispatch.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}


// 阶段九：按退出原因分发的持久根模式处理函数表。每个处理函数校验客户机 RIP，
// 推进到下一条指令并累计对应计数；返回 FALSE 表示会话应停止并清理（达到轮次
// 上限、外部 STOP 或失败标志已置位）。
typedef BOOLEAN (*QW_HVM_PERSIST_EXIT_FN)(ULONGLONG Grip);

typedef struct _QW_HVM_PERSIST_EXIT_DESC {
    ULONGLONG Reason;
    QW_HVM_PERSIST_EXIT_FN Handler;
} QW_HVM_PERSIST_EXIT_DESC;

static BOOLEAN QwPersistExitCpuid(ULONGLONG grip)
{
    g_persist.Flags |= QW_HVM_PS_F_EXIT_CPUID;
    if (grip != 0x400005ULL) {
        g_persist.Flags |= QW_HVM_PS_F_UNEXPECTED_EXIT;
        return FALSE;
    }
    if (__vmx_vmwrite((size_t)0x681E, (size_t)(grip + 2ULL)) != 0) {
        g_persist.Flags |= QW_HVM_PS_F_VMCS_FAULT;
        return FALSE;
    }
    g_persist.CpuidExits++;
    g_persist.ExitsHandled++;
    return TRUE;
}

static BOOLEAN QwPersistExitVmcall(ULONGLONG grip)
{
    g_persist.Flags |= QW_HVM_PS_F_EXIT_VMCALL;
    if (grip != 0x400007ULL) {
        g_persist.Flags |= QW_HVM_PS_F_UNEXPECTED_EXIT;
        return FALSE;
    }
    g_persist.VmcallExits++;
    g_persist.ExitsHandled++;
    g_persist.Iterations++;
    if (*(volatile ULONGLONG *)&g_persist.StopRequested != 0) {
        if (g_persist.StopReason == 1) {
            g_persist.Flags |= QW_HVM_PS_F_USER_STOPPED;
        }
        return FALSE;
    }
    if (g_persist.Iterations >= g_persist.TargetIterations) {
        g_persist.StopReason = 2;
        g_persist.Flags |= QW_HVM_PS_F_AUTO_STOPPED | QW_HVM_PS_F_PERSISTENT_LOOP;
        KeMemoryBarrier();
        *(volatile ULONGLONG *)&g_persist.StopRequested = 1;
        return FALSE;
    }
    if (__vmx_vmwrite((size_t)0x681E, (size_t)(grip + 3ULL)) != 0) {
        g_persist.Flags |= QW_HVM_PS_F_VMCS_FAULT;
        return FALSE;
    }
    return TRUE;
}

static BOOLEAN QwPersistExitHlt(ULONGLONG grip)
{
    g_persist.Flags |= QW_HVM_PS_F_EXIT_HLT;
    if (grip != 0x40000AULL) {
        g_persist.Flags |= QW_HVM_PS_F_UNEXPECTED_EXIT;
        return FALSE;
    }
    if (__vmx_vmwrite((size_t)0x681E, (size_t)(grip + 1ULL)) != 0) {
        g_persist.Flags |= QW_HVM_PS_F_VMCS_FAULT;
        return FALSE;
    }
    g_persist.HltExits++;
    g_persist.ExitsHandled++;
    return TRUE;
}

static QW_HVM_PERSIST_EXIT_DESC g_persist_exit_table[] = {
    {10ULL, QwPersistExitCpuid},
    {18ULL, QwPersistExitVmcall},
    {12ULL, QwPersistExitHlt}
};

// 阶段九真实 VM-exit 分发处理函数：多轮退出均经本函数按原因查询分发表，
// 正常退出推进 RIP 后经 VMRESUME 返回客户机，直到轮次上限或 STOP 清理退出。
static VOID QwPersistExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG qual = 0;
    ULONGLONG intr = 0;
    ULONGLONG grip = 0;
    ULONGLONG grsp = 0;
    ULONGLONG rflags = 0;
    ULONGLONG failure_mask;
    ULONGLONG need_mask;
    ULONG i;
    ULONG table_count;
    BOOLEAN handled;
    BOOLEAN hlt_available;

    failure_mask = QW_HVM_PS_F_ENTRY_FAILURE | QW_HVM_PS_F_EXCEPTION_EXIT |
                   QW_HVM_PS_F_EPT_VIOLATION | QW_HVM_PS_F_VMCS_FAULT |
                   QW_HVM_PS_F_FAIL_VMRESUME | QW_HVM_PS_F_UNEXPECTED_EXIT;

    g_persist.Launched = 1;
    g_persist.Flags |= QW_HVM_PS_F_LAUNCHED;
    g_persist.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x6400, &v) == 0) qual = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x4404, &v) == 0) intr = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x681C, &v) == 0) grsp = (ULONGLONG)v;
    g_persist.LastExitReason = reason;
    if (g_persist.ExitCount == 1) g_persist.FirstExitReason = reason;
    if (reason < 64) g_persist.ReasonBitmap |= (1ULL << reason);
    g_persist.LastQualification = qual;
    g_persist.LastIntrInfo = intr;
    g_persist.LastGuestRip = grip;
    g_persist.LastGuestRsp = grsp;
    g_persist.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_persist.Flags |= QW_HVM_PS_F_ENTRY_FAILURE;
        goto cleanup;
    }

    handled = FALSE;
    table_count = (ULONG)(sizeof(g_persist_exit_table) / sizeof(g_persist_exit_table[0]));
    for (i = 0; i < table_count; i++) {
        if (g_persist_exit_table[i].Reason == reason) {
            handled = TRUE;
            if (g_persist_exit_table[i].Handler(grip)) {
                g_persist.LastStep = 6;
                rflags = QwCallVmResume();
                // VMRESUME 成功时不会返回；能走到这里说明 VM-entry 失败。
                g_persist.VmResumeRc = rflags;
                err = 0;
                if (__vmx_vmread((size_t)0x4400, &err) == 0) {
                    g_persist.VmInstructionError = (ULONGLONG)err;
                }
                g_persist.Flags |= QW_HVM_PS_F_FAIL_VMRESUME;
            }
            break;
        }
    }
    if (!handled) {
        if (reason == 0) {
            g_persist.Flags |= QW_HVM_PS_F_EXCEPTION_EXIT;
        } else if (reason == 48) {
            g_persist.Flags |= QW_HVM_PS_F_EPT_VIOLATION;
        } else {
            g_persist.Flags |= QW_HVM_PS_F_UNEXPECTED_EXIT;
        }
    }

cleanup:
    QwVmxCleanupCore(&g_persist.Flags, &g_persist.Cr4After);
    g_persist.Running = 0;
    g_persist.EndTick = __rdtsc();
    hlt_available = (g_persist.Flags & QW_HVM_PS_F_HLT_UNAVAILABLE) == 0;
    need_mask = QW_HVM_PS_F_LAUNCHED | QW_HVM_PS_F_EXIT_CPUID |
                QW_HVM_PS_F_EXIT_VMCALL | QW_HVM_PS_F_CLEANUP_OK |
                QW_HVM_PS_F_PERSISTENT_LOOP;
    if (hlt_available) need_mask |= QW_HVM_PS_F_EXIT_HLT;
    if ((g_persist.Flags & need_mask) == need_mask &&
        (g_persist.Flags & failure_mask) == 0 &&
        g_persist.TargetIterations > 0 &&
        g_persist.Iterations == g_persist.TargetIterations &&
        g_persist.CpuidExits == g_persist.Iterations &&
        g_persist.VmcallExits == g_persist.Iterations &&
        (hlt_available ? (g_persist.HltExits == g_persist.Iterations - 1)
                       : (g_persist.HltExits == 0)) &&
        g_persist.ExitsHandled == g_persist.ExitCount &&
        g_persist.ExitCount == g_persist.Iterations * 2ULL + g_persist.HltExits) {
        g_persist.Success = 1;
    }
    g_persist.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwPersistThread(PVOID StartContext)
{
    static const UCHAR guest_code_hlt[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,   // mov eax, 1
        0x0F, 0xA2,                     // cpuid（退出 10，RIP 0x400005）
        0x0F, 0x01, 0xC1,               // vmcall（退出 18，RIP 0x400007，每轮计数）
        0xF4,                           // hlt（退出 12，RIP 0x40000A）
        0xEB, 0xF3                      // jmp 0x400000（下一轮）
    };
    static const UCHAR guest_code_no_hlt[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,   // mov eax, 1
        0x0F, 0xA2,                     // cpuid
        0x0F, 0x01, 0xC1,               // vmcall
        0xEB, 0xF4                      // jmp 0x400000
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    ULONG count;
    ULONG i;
    ULONGLONG required;
    size_t err;
    PUCHAR code_page;
    BOOLEAN hlt_available;

    UNREFERENCED_PARAMETER(StartContext);
    g_persist.Attempted = 1;
    g_persist.StartTick = __rdtsc();
    g_persist.LastStep = 1;
    g_persist.FieldsWritten = 0;
    g_persist.FieldsVerified = 0;
    if (g_persist.TargetIterations == 0) {
        g_persist.TargetIterations = QW_HVM_PERSIST_DEFAULT_ITERS;
    }

    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required) {
        g_persist.Flags |= QW_HVM_PS_F_NOT_READY;
        goto done;
    }
    if (!QwCaptureVmentryState()) {
        g_persist.Flags |= QW_HVM_PS_F_NOT_READY;
        goto done;
    }
    g_vmentry.HostRip = (ULONGLONG)(ULONG_PTR)g_exec_stubs + QW_HVM_STUB_HOST_EXIT_PS;
    g_persist.GuestCr0 = g_vmentry.GuestCr0;
    g_persist.GuestCr4 = g_vmentry.GuestCr4;

    // 客户机代码页：CPUID + VMCALL + HLT + 跳回开头，由分发表循环 VMRESUME。
    hlt_available = (g_plan.Flags & QW_HVM_PLAN_F_HLT_EXIT_PLAN) != 0;
    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    if (hlt_available) {
        RtlCopyMemory(code_page, guest_code_hlt, sizeof(guest_code_hlt));
    } else {
        RtlCopyMemory(code_page, guest_code_no_hlt, sizeof(guest_code_no_hlt));
        g_persist.Flags |= QW_HVM_PS_F_HLT_UNAVAILABLE;
    }
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_persist.Cr4Before = cr4_before;
    g_persist.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_persist.Flags |= QW_HVM_PS_F_VMXE_ALREADY_SET;
        goto done;
    }

    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;

    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_persist.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_persist.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;

    g_persist.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_persist.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_persist.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_persist.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_persist.FailedField = fields[i];
            g_persist.Flags |= QW_HVM_PS_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_persist.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rb = 0;
        rc = __vmx_vmread((size_t)fields[i], &rb);
        if (rc != 0 || (ULONGLONG)rb != values[i]) {
            g_persist.FailedField = fields[i];
            g_persist.Flags |= QW_HVM_PS_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_persist.FieldsVerified++;
    }

    g_persist.LastStep = 5;
    *(volatile ULONGLONG *)&g_persist.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    // VMLAUNCH 成功时不会返回；随后每次 VM-exit 都由持久分发桩接管。
    g_persist.VmLaunchRc = (ULONGLONG)rc;
    g_persist.Flags |= QW_HVM_PS_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_persist.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwVmxCleanupCore(&g_persist.Flags, &g_persist.Cr4After);
    g_persist.Running = 0;
done:
    g_persist.EndTick = __rdtsc();
    g_persist.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}


// ================= 阶段十：保护策略与 CPUID 仿真持久分发 =================
// 客户机每轮先装载 10 个不会在 CPUID 中被修改的 GPR 模式，再依次执行 5 条 CPUID
// （leaf 0 / 1 / 0x40000000 / 0x40000099 阻断探针 / 0x40000001）并 VMCALL、HLT、跳回。
// 退出桩先保存全部 15 个 GPR，处理函数仿真 CPUID 后通过完整恢复桩载入 GPR 并 VMRESUME。
static BOOLEAN QwProtectCpuidSite(ULONGLONG grip, ULONG *leaf, ULONGLONG *nextrip)
{
    static const ULONGLONG sites[5] = {
        0x400073ULL, 0x40007AULL, 0x400081ULL, 0x400088ULL, 0x40008FULL
    };
    static const ULONG leaves[5] = {
        0UL, 1UL, 0x40000000UL, 0x40000099UL, 0x40000001UL
    };
    ULONG i;
    for (i = 0; i < 5; i++) {
        if (grip == sites[i] || grip == sites[i] + 2ULL) {
            *leaf = leaves[i];
            *nextrip = sites[i] + 2ULL;
            return TRUE;
        }
    }
    return FALSE;
}

static VOID QwProtectEmulateCpuid(ULONG leaf, ULONG subleaf, ULONG out[4])
{
    int regs[4];
    if (leaf >= 0x40000000UL && leaf <= 0x4FFFFFFFUL) {
        if (leaf == 0x40000000UL) {
            out[0] = 0x40000001UL;
            out[1] = 0x75475751UL; // "QWGu"
            out[2] = 0x48647261UL; // "ardH"
            out[3] = 0x20204D56UL; // "VM  "
            g_protect.VendorLeaves++;
        } else if (leaf == 0x40000001UL) {
            out[0] = 0x000A0001UL;
            out[1] = 0x000A0002UL;
            out[2] = 0x000A0003UL;
            out[3] = 0x000A0004UL;
            g_protect.InterfaceLeaves++;
        } else {
            out[0] = 0UL;
            out[1] = 0UL;
            out[2] = 0UL;
            out[3] = 0UL;
            g_protect.BlockedLeaves++;
            g_protect.Flags |= QW_HVM_PR_F_HYPERVISOR_LEAF_BLOCKED;
        }
        return;
    }
    regs[0] = 0; regs[1] = 0; regs[2] = 0; regs[3] = 0;
    __cpuidex(regs, (int)leaf, (int)subleaf);
    if (leaf == 1UL) {
        if (((ULONG)regs[2] & 0x80000000UL) != 0) {
            g_protect.HypervisorBitSeen++;
        }
        regs[2] &= (int)0x7FFFFFFF;
        out[0] = (ULONG)regs[0];
        out[1] = (ULONG)regs[1];
        out[2] = (ULONG)regs[2];
        out[3] = (ULONG)regs[3];
        if ((out[2] & 0x80000000UL) == 0) {
            g_protect.Leaf1Hits++;
            g_protect.Flags |= QW_HVM_PR_F_HYPERVISOR_HIDDEN;
        }
    } else {
        out[0] = (ULONG)regs[0];
        out[1] = (ULONG)regs[1];
        out[2] = (ULONG)regs[2];
        out[3] = (ULONG)regs[3];
        g_protect.PassthroughLeaves++;
    }
}

typedef unsigned long long (*QW_VMRESUME_FULL_FN)(VOID);
static ULONGLONG QwCallVmResumeFull(VOID)
{
    QW_VMRESUME_FULL_FN fn =
        (QW_VMRESUME_FULL_FN)((PUCHAR)g_exec_stubs + QW_HVM_STUB_VMRESUME_FULL);
    return (ULONGLONG)fn();
}

static VOID QwProtectExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG qual = 0;
    ULONGLONG intr = 0;
    ULONGLONG grip = 0;
    ULONGLONG grsp = 0;
    ULONGLONG rflags = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG failure_mask;
    ULONGLONG need_mask;
    ULONG leaf = 0;
    ULONG subleaf;
    ULONG out[4];
    BOOLEAN keep_going = FALSE;
    BOOLEAN hlt_available;

    failure_mask = QW_HVM_PR_F_ENTRY_FAILURE | QW_HVM_PR_F_EXCEPTION_EXIT |
                   QW_HVM_PR_F_EPT_VIOLATION | QW_HVM_PR_F_VMCS_FAULT |
                   QW_HVM_PR_F_FAIL_VMRESUME | QW_HVM_PR_F_UNEXPECTED_EXIT |
                   QW_HVM_PR_F_GPR_MISMATCH;

    g_protect.Launched = 1;
    g_protect.Flags |= QW_HVM_PR_F_LAUNCHED;
    g_protect.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x6400, &v) == 0) qual = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x4404, &v) == 0) intr = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x681C, &v) == 0) grsp = (ULONGLONG)v;
    g_protect.LastExitReason = reason;
    if (g_protect.ExitCount == 1) g_protect.FirstExitReason = reason;
    if (reason < 64) g_protect.ReasonBitmap |= (1ULL << reason);
    g_protect.LastQualification = qual;
    g_protect.LastIntrInfo = intr;
    g_protect.LastGuestRip = grip;
    g_protect.LastGuestRsp = grsp;
    g_protect.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_protect.Flags |= QW_HVM_PR_F_ENTRY_FAILURE;
        goto cleanup;
    }

    if (reason == 10ULL) {
        g_protect.Flags |= QW_HVM_PR_F_EXIT_CPUID;
        if (!QwProtectCpuidSite(grip, &leaf, &nextrip) ||
            (ULONG)g_guest_save[QW_HVM_GS_RAX] != leaf) {
            g_protect.Flags |= QW_HVM_PR_F_UNEXPECTED_EXIT;
            goto cleanup;
        }
        subleaf = (ULONG)g_guest_save[QW_HVM_GS_RCX];
        QwProtectEmulateCpuid(leaf, subleaf, out);
        g_guest_save[QW_HVM_GS_RAX] = (ULONGLONG)out[0];
        g_guest_save[QW_HVM_GS_RBX] = (ULONGLONG)out[1];
        g_guest_save[QW_HVM_GS_RCX] = (ULONGLONG)out[2];
        g_guest_save[QW_HVM_GS_RDX] = (ULONGLONG)out[3];
        g_protect.CpuidExits++;
        g_protect.ExitsHandled++;
        g_protect.Flags |= QW_HVM_PR_F_CPUID_EMULATED | QW_HVM_PR_F_POLICY_ACTIVE;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_protect.Flags |= QW_HVM_PR_F_VMCS_FAULT;
            goto cleanup;
        }
        keep_going = TRUE;
    } else if (reason == 18ULL) {
        g_protect.Flags |= QW_HVM_PR_F_EXIT_VMCALL;
        if (grip == 0x400091ULL || grip == 0x400094ULL) {
            nextrip = 0x400094ULL;
        } else {
            g_protect.Flags |= QW_HVM_PR_F_UNEXPECTED_EXIT;
            goto cleanup;
        }
        if (g_guest_save[QW_HVM_GS_RAX] != 0x000A0001ULL ||
            g_guest_save[QW_HVM_GS_RBX] != 0x000A0002ULL ||
            g_guest_save[QW_HVM_GS_RCX] != 0x000A0003ULL ||
            g_guest_save[QW_HVM_GS_RDX] != 0x000A0004ULL ||
            g_guest_save[QW_HVM_GS_RSI] != 0x1111111111111111ULL ||
            g_guest_save[QW_HVM_GS_RDI] != 0x2222222222222222ULL ||
            g_guest_save[QW_HVM_GS_RBP] != 0x3333333333333333ULL ||
            g_guest_save[QW_HVM_GS_R8]  != 0x4444444444444444ULL ||
            g_guest_save[QW_HVM_GS_R9]  != 0x5555555555555555ULL ||
            g_guest_save[QW_HVM_GS_R10] != 0x6666666666666666ULL ||
            g_guest_save[QW_HVM_GS_R11] != 0x7777777777777777ULL ||
            g_guest_save[QW_HVM_GS_R12] != 0x8888888888888888ULL ||
            g_guest_save[QW_HVM_GS_R13] != 0x9999999999999999ULL ||
            g_guest_save[QW_HVM_GS_R14] != 0xAAAAAAAAAAAAAAAAULL ||
            g_guest_save[QW_HVM_GS_R15] != 0xBBBBBBBBBBBBBBBBULL) {
            g_protect.GprMismatches++;
            g_protect.Flags |= QW_HVM_PR_F_GPR_MISMATCH;
            goto cleanup;
        }
        g_protect.GprChecks++;
        g_protect.Flags |= QW_HVM_PR_F_GPR_PRESERVED;
        g_protect.VmcallExits++;
        g_protect.ExitsHandled++;
        g_protect.Iterations++;
        if (*(volatile ULONGLONG *)&g_protect.StopRequested != 0) {
            if (g_protect.StopReason == 1) {
                g_protect.Flags |= QW_HVM_PR_F_USER_STOPPED;
            }
            goto cleanup;
        }
        if (g_protect.Iterations >= g_protect.TargetIterations) {
            g_protect.StopReason = 2;
            g_protect.Flags |= QW_HVM_PR_F_AUTO_STOPPED | QW_HVM_PR_F_PERSISTENT_LOOP;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_protect.StopRequested = 1;
            goto cleanup;
        }
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_protect.Flags |= QW_HVM_PR_F_VMCS_FAULT;
            goto cleanup;
        }
        keep_going = TRUE;
    } else if (reason == 12ULL) {
        g_protect.Flags |= QW_HVM_PR_F_EXIT_HLT;
        if (grip != 0x400094ULL && grip != 0x400095ULL) {
            g_protect.Flags |= QW_HVM_PR_F_UNEXPECTED_EXIT;
            goto cleanup;
        }
        if (__vmx_vmwrite((size_t)0x681E, (size_t)0x400095ULL) != 0) {
            g_protect.Flags |= QW_HVM_PR_F_VMCS_FAULT;
            goto cleanup;
        }
        g_protect.HltExits++;
        g_protect.ExitsHandled++;
        keep_going = TRUE;
    } else if (reason == 0ULL) {
        g_protect.Flags |= QW_HVM_PR_F_EXCEPTION_EXIT;
    } else if (reason == 48ULL) {
        g_protect.Flags |= QW_HVM_PR_F_EPT_VIOLATION;
    } else {
        g_protect.Flags |= QW_HVM_PR_F_UNEXPECTED_EXIT;
    }

    if (keep_going) {
        g_protect.LastStep = 6;
        rflags = QwCallVmResumeFull();
        // 成功时不会返回；能走到这里说明 VM-entry 失败。
        g_protect.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_protect.VmInstructionError = (ULONGLONG)err;
        }
        g_protect.Flags |= QW_HVM_PR_F_FAIL_VMRESUME;
    }

cleanup:
    QwVmxCleanupCore(&g_protect.Flags, &g_protect.Cr4After);
    g_protect.Running = 0;
    g_protect.EndTick = __rdtsc();
    hlt_available = (g_protect.Flags & QW_HVM_PR_F_HLT_UNAVAILABLE) == 0;
    need_mask = QW_HVM_PR_F_LAUNCHED | QW_HVM_PR_F_EXIT_CPUID |
                QW_HVM_PR_F_EXIT_VMCALL | QW_HVM_PR_F_CLEANUP_OK |
                QW_HVM_PR_F_PERSISTENT_LOOP | QW_HVM_PR_F_CPUID_EMULATED |
                QW_HVM_PR_F_HYPERVISOR_HIDDEN | QW_HVM_PR_F_GPR_PRESERVED |
                QW_HVM_PR_F_POLICY_ACTIVE;
    if (hlt_available) need_mask |= QW_HVM_PR_F_EXIT_HLT;
    if ((g_protect.Flags & need_mask) == need_mask &&
        (g_protect.Flags & failure_mask) == 0 &&
        g_protect.TargetIterations > 0 &&
        g_protect.Iterations == g_protect.TargetIterations &&
        g_protect.CpuidExits == g_protect.TargetIterations * 5ULL &&
        g_protect.VmcallExits == g_protect.TargetIterations &&
        (hlt_available ? (g_protect.HltExits == g_protect.TargetIterations - 1ULL)
                       : (g_protect.HltExits == 0)) &&
        g_protect.Leaf1Hits == g_protect.TargetIterations &&
        g_protect.VendorLeaves == g_protect.TargetIterations &&
        g_protect.InterfaceLeaves == g_protect.TargetIterations &&
        g_protect.BlockedLeaves == g_protect.TargetIterations &&
        g_protect.PassthroughLeaves == g_protect.TargetIterations &&
        g_protect.GprChecks == g_protect.TargetIterations &&
        g_protect.GprMismatches == 0 &&
        g_protect.ExitsHandled == g_protect.ExitCount &&
        g_protect.ExitCount == (hlt_available ?
            g_protect.TargetIterations * 7ULL - 1ULL :
            g_protect.TargetIterations * 6ULL)) {
        g_protect.Success = 1;
    }
    g_protect.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwProtectThread(PVOID StartContext)
{
    static const UCHAR protect_guest[] = {
        0x48,0xBE,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,
        0x48,0xBF,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,
        0x48,0xBD,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,
        0x49,0xB8,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,
        0x49,0xB9,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,
        0x49,0xBA,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
        0x49,0xBB,0x77,0x77,0x77,0x77,0x77,0x77,0x77,0x77,
        0x49,0xBC,0x88,0x88,0x88,0x88,0x88,0x88,0x88,0x88,
        0x49,0xBD,0x99,0x99,0x99,0x99,0x99,0x99,0x99,0x99,
        0x49,0xBE,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,
        0x49,0xBF,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,
        0xB8,0x00,0x00,0x00,0x00,0x0F,0xA2,             // CPUID leaf 0 @0x73
        0xB8,0x01,0x00,0x00,0x00,0x0F,0xA2,             // CPUID leaf 1 @0x7A
        0xB8,0x00,0x00,0x00,0x40,0x0F,0xA2,             // leaf 0x40000000 @0x81
        0xB8,0x99,0x00,0x00,0x40,0x0F,0xA2,             // leaf 0x40000099 @0x88
        0xB8,0x01,0x00,0x00,0x40,0x0F,0xA2,             // leaf 0x40000001 @0x8F
        0x0F,0x01,0xC1,                                 // vmcall @0x91
        0xF4,                                           // hlt @0x94
        0xE9,0x66,0xFF,0xFF,0xFF                        // jmp 0x400000
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    ULONG count;
    ULONG i;
    ULONGLONG required;
    size_t err;
    PUCHAR code_page;
    BOOLEAN hlt_available;

    UNREFERENCED_PARAMETER(StartContext);
    g_protect.Attempted = 1;
    g_protect.StartTick = __rdtsc();
    g_protect.LastStep = 1;
    g_protect.FieldsWritten = 0;
    g_protect.FieldsVerified = 0;
    g_protect.Flags |= QW_HVM_PR_F_POLICY_ACTIVE;
    if (g_protect.TargetIterations == 0) {
        g_protect.TargetIterations = QW_HVM_PROTECT_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }

    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_protect.Flags |= QW_HVM_PR_F_NOT_READY;
        goto done;
    }
    if (!QwCaptureVmentryState()) {
        g_protect.Flags |= QW_HVM_PR_F_NOT_READY;
        goto done;
    }
    g_vmentry.HostRip = (ULONGLONG)(ULONG_PTR)g_exec_stubs + QW_HVM_STUB_HOST_EXIT_PR;
    g_protect.GuestCr0 = g_vmentry.GuestCr0;
    g_protect.GuestCr4 = g_vmentry.GuestCr4;

    hlt_available = (g_plan.Flags & QW_HVM_PLAN_F_HLT_EXIT_PLAN) != 0;
    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlCopyMemory(code_page, protect_guest, sizeof(protect_guest));
    if (!hlt_available) {
        code_page[0x94] = 0x90; // 无 HLT exiting 时把 HLT 替换为 NOP，避免客户机停机
        g_protect.Flags |= QW_HVM_PR_F_HLT_UNAVAILABLE;
    }
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_protect.Cr4Before = cr4_before;
    g_protect.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_protect.Flags |= QW_HVM_PR_F_VMXE_ALREADY_SET;
        goto done;
    }

    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;

    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_protect.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_protect.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;

    g_protect.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_protect.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_protect.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_protect.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_protect.FailedField = fields[i];
            g_protect.Flags |= QW_HVM_PR_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_protect.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rb = 0;
        rc = __vmx_vmread((size_t)fields[i], &rb);
        if (rc != 0 || (ULONGLONG)rb != values[i]) {
            g_protect.FailedField = fields[i];
            g_protect.Flags |= QW_HVM_PR_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_protect.FieldsVerified++;
    }

    g_protect.LastStep = 5;
    *(volatile ULONGLONG *)&g_protect.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_protect.VmLaunchRc = (ULONGLONG)rc;
    g_protect.Flags |= QW_HVM_PR_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_protect.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwVmxCleanupCore(&g_protect.Flags, &g_protect.Cr4After);
    g_protect.Running = 0;
done:
    g_protect.EndTick = __rdtsc();
    g_protect.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}


// ================= 阶段十一：EPT 写保护守卫与拆分大页自检 =================
// 把客户机数据页（GVA 0x402000）所在 2MB EPT 大页项拆成 4KB 页表并清除目标 PTE
// 的 W 位，INVEPT 刷新后由客户机尝试写入触发 EPT violation；处理函数只接受写访问
// 且地址匹配的违规，跳过 3 字节写指令，VMCALL 时校验全部 GPR 与页面哨兵未变，
// 多轮后将 EPT PDE 恢复为大页项并再次 INVEPT，再清理 VMX 状态。
typedef VOID (*QW_INVEPT_FN)(PVOID Descriptor);
static VOID QwInveptSingle(ULONGLONG eptp)
{
    QW_INVEPT_FN fn = (QW_INVEPT_FN)((PUCHAR)g_exec_stubs + QW_HVM_STUB_INVEPT);
    g_invept_desc.Eptp = eptp;
    g_invept_desc.Reserved = 0;
    KeMemoryBarrier();
    fn(&g_invept_desc);
    KeMemoryBarrier();
}

static VOID QwGuardComplete(VOID)
{
    PULONGLONG pd;
    PHYSICAL_ADDRESS base_pa;
    ULONG pd_index;
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    if ((g_guard.Flags & QW_HVM_GD_F_EPT_SPLIT_OK) != 0 &&
        (g_guard.Flags & QW_HVM_GD_F_EPT_RESTORED) == 0 &&
        g_ept && g_guest_block) {
        base_pa = MmGetPhysicalAddress(g_guest_block);
        pd_index = (ULONG)(((ULONGLONG)base_pa.QuadPart >> 21) & 0x1FFULL);
        pd = (PULONGLONG)g_ept + 1024 + (ULONG)((ULONGLONG)base_pa.QuadPart >> 30) * 512;
        pd[pd_index] = g_guard.EptPdeBefore;
        KeMemoryBarrier();
        QwInveptSingle(g_plan.Eptp);
        if (pd[pd_index] == g_guard.EptPdeBefore) {
            g_guard.Flags |= QW_HVM_GD_F_EPT_RESTORED;
        } else {
            g_guard.Flags |= QW_HVM_GD_F_EPT_RESTORE_FAILED;
        }
    }
    QwVmxCleanupCore(&g_guard.Flags, &g_guard.Cr4After);
    g_guard.Running = 0;
    g_guard.EndTick = __rdtsc();
    if (g_guest_block) {
        g_guard.GuardFinal = *(volatile ULONGLONG *)((PUCHAR)g_guest_block + 6ULL * PAGE_SIZE);
        if (g_guard.GuardFinal == QW_HVM_GUARD_SENTINEL &&
            g_guard.GuardBeforeViolation == QW_HVM_GUARD_SENTINEL) {
            g_guard.Flags |= QW_HVM_GD_F_GUARD_INTACT;
        } else {
            g_guard.Flags |= QW_HVM_GD_F_GUARD_CORRUPT;
        }
    }
    failure_mask = QW_HVM_GD_F_EXCEPTION_EXIT | QW_HVM_GD_F_FAIL_VMLAUNCH |
                   QW_HVM_GD_F_FAIL_VMRESUME | QW_HVM_GD_F_ENTRY_FAILURE |
                   QW_HVM_GD_F_UNEXPECTED_EXIT | QW_HVM_GD_F_VMCS_FAULT |
                   QW_HVM_GD_F_INVEPT_UNAVAILABLE | QW_HVM_GD_F_GPR_MISMATCH |
                   QW_HVM_GD_F_GUARD_CORRUPT | QW_HVM_GD_F_EPT_SPLIT_FAILED |
                   QW_HVM_GD_F_EPT_RESTORE_FAILED;
    need_mask = QW_HVM_GD_F_LAUNCHED | QW_HVM_GD_F_EXIT_EPT |
                QW_HVM_GD_F_WRITE_BLOCKED | QW_HVM_GD_F_EXIT_VMCALL |
                QW_HVM_GD_F_CLEANUP_OK | QW_HVM_GD_F_EPT_SPLIT_OK |
                QW_HVM_GD_F_INVEPT_DONE | QW_HVM_GD_F_GUARD_INTACT |
                QW_HVM_GD_F_GPR_PRESERVED | QW_HVM_GD_F_POLICY_ACTIVE |
                QW_HVM_GD_F_PERSISTENT_LOOP | QW_HVM_GD_F_AUTO_STOPPED |
                QW_HVM_GD_F_EPT_RESTORED;
    if ((g_guard.Flags & need_mask) == need_mask &&
        (g_guard.Flags & failure_mask) == 0 &&
        g_guard.TargetIterations > 0 &&
        g_guard.Iterations == g_guard.TargetIterations &&
        g_guard.EptViolations == g_guard.TargetIterations &&
        g_guard.VmcallExits == g_guard.TargetIterations &&
        g_guard.ExitCount == g_guard.TargetIterations * 2ULL &&
        g_guard.ExitsHandled == g_guard.ExitCount &&
        g_guard.GprChecks == g_guard.TargetIterations &&
        g_guard.GprMismatches == 0 &&
        g_guard.GuardInitial == QW_HVM_GUARD_SENTINEL &&
        g_guard.GuardFinal == QW_HVM_GUARD_SENTINEL &&
        g_guard.EptPteAfter ==
            ((g_guard.GuardPageGpa & QwPhysMask()) | 0x35ULL) &&
        (g_guard.EptPteAfter & 2ULL) == 0 &&
        g_guard.EptPteReadBack == g_guard.EptPteAfter &&
        g_guard.EptPdeAfter != 0 &&
        g_guard.EptPdeAfter != g_guard.EptPdeBefore) {
        g_guard.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_guard.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwGuardExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG qual = 0;
    ULONGLONG grip = 0;
    ULONGLONG gpa = 0;
    ULONGLONG gva = 0;
    ULONGLONG rflags = 0;
    ULONGLONG failure_mask;
    PUCHAR guard_page;
    BOOLEAN keep_going = FALSE;

    failure_mask = QW_HVM_GD_F_EXCEPTION_EXIT | QW_HVM_GD_F_FAIL_VMRESUME |
                   QW_HVM_GD_F_ENTRY_FAILURE | QW_HVM_GD_F_UNEXPECTED_EXIT |
                   QW_HVM_GD_F_VMCS_FAULT | QW_HVM_GD_F_GPR_MISMATCH |
                   QW_HVM_GD_F_GUARD_CORRUPT;
    guard_page = g_guest_block ? ((PUCHAR)g_guest_block + 6ULL * PAGE_SIZE) : NULL;
    g_guard.Launched = 1;
    g_guard.Flags |= QW_HVM_GD_F_LAUNCHED;
    g_guard.ExitCount++;
    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x6400, &v) == 0) qual = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x640A, &v) == 0) gva = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x2400, &v) == 0) gpa = (ULONGLONG)v;
    g_guard.LastExitReason = reason;
    if (g_guard.ExitCount == 1) g_guard.FirstExitReason = reason;
    if (reason < 64) g_guard.ReasonBitmap |= (1ULL << reason);
    g_guard.LastGuestRip = grip;
    g_guard.LastQualification = qual;
    g_guard.LastGuestLinear = gva;
    g_guard.LastGuestPhys = gpa;
    g_guard.LastStep = 6;
    if ((raw_reason & 0x80000000ULL) != 0) {
        g_guard.Flags |= QW_HVM_GD_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason == 48ULL) {
        g_guard.Flags |= QW_HVM_GD_F_EXIT_EPT;
        if (!guard_page ||
            (qual & 0x2ULL) == 0 ||
            (qual & 0x80ULL) == 0 ||
            (qual & 0x100ULL) == 0 ||
            grip != QW_HVM_GUARD_FAULT_RIP ||
            gva != QW_HVM_GUARD_GVA ||
            gpa != g_guard.GuardPageGpa) {
            g_guard.Flags |= QW_HVM_GD_F_UNEXPECTED_EXIT;
            goto done;
        }
        if (g_guard.EptViolations == 0) {
            g_guard.GuardBeforeViolation = *(volatile ULONGLONG *)guard_page;
            if (g_guard.GuardBeforeViolation != QW_HVM_GUARD_SENTINEL) {
                g_guard.Flags |= QW_HVM_GD_F_GUARD_CORRUPT;
                goto done;
            }
        }
        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_GUARD_FAULT_NEXT) != 0) {
            g_guard.Flags |= QW_HVM_GD_F_VMCS_FAULT;
            goto done;
        }
        g_guard.EptViolations++;
        g_guard.ExitsHandled++;
        g_guard.Flags |= QW_HVM_GD_F_WRITE_BLOCKED | QW_HVM_GD_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else if (reason == 18ULL) {
        g_guard.Flags |= QW_HVM_GD_F_EXIT_VMCALL;
        if (grip != QW_HVM_GUARD_VMCALL_RIP && grip != QW_HVM_GUARD_VMCALL_NEXT) {
            g_guard.Flags |= QW_HVM_GD_F_UNEXPECTED_EXIT;
            goto done;
        }
        if (g_guest_save[QW_HVM_GS_RAX] != QW_HVM_GUARD_SENTINEL ||
            g_guest_save[QW_HVM_GS_RBX] != QW_HVM_GUARD_SENTINEL ||
            g_guest_save[QW_HVM_GS_RCX] != QW_HVM_GUARD_GVA ||
            g_guest_save[QW_HVM_GS_RDX] != 0xCAFEBABE12345678ULL ||
            g_guest_save[QW_HVM_GS_RSI] != QW_HVM_GUARD_SENTINEL ||
            g_guest_save[QW_HVM_GS_RDI] != 0x7777777777777777ULL ||
            g_guest_save[QW_HVM_GS_RBP] != 0x8888888888888888ULL ||
            g_guest_save[QW_HVM_GS_R8]  != 0x9999999999999999ULL ||
            g_guest_save[QW_HVM_GS_R9]  != 0xAAAAAAAAAAAAAAAAULL ||
            g_guest_save[QW_HVM_GS_R10] != 0xBBBBBBBBBBBBBBBBULL ||
            g_guest_save[QW_HVM_GS_R11] != 0xCCCCCCCCCCCCCCCCULL ||
            g_guest_save[QW_HVM_GS_R12] != 0xDDDDDDDDDDDDDDDDULL ||
            g_guest_save[QW_HVM_GS_R13] != 0xEEEEEEEEEEEEEEEEULL ||
            g_guest_save[QW_HVM_GS_R14] != 0x1111222233334444ULL ||
            g_guest_save[QW_HVM_GS_R15] != 0x5555666677778888ULL) {
            g_guard.GprMismatches++;
            g_guard.Flags |= QW_HVM_GD_F_GPR_MISMATCH;
            goto done;
        }
        g_guard.GprChecks++;
        g_guard.Flags |= QW_HVM_GD_F_GPR_PRESERVED;
        g_guard.VmcallExits++;
        g_guard.ExitsHandled++;
        g_guard.Iterations++;
        if (*(volatile ULONGLONG *)&g_guard.StopRequested != 0) {
            if (g_guard.StopReason == 1) {
                g_guard.Flags |= QW_HVM_GD_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_guard.Iterations >= g_guard.TargetIterations) {
            g_guard.StopReason = 2;
            g_guard.Flags |= QW_HVM_GD_F_AUTO_STOPPED | QW_HVM_GD_F_PERSISTENT_LOOP;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_guard.StopRequested = 1;
            goto done;
        }
        if (__vmx_vmwrite((size_t)0x681E, (size_t)0x400000ULL) != 0) {
            g_guard.Flags |= QW_HVM_GD_F_VMCS_FAULT;
            goto done;
        }
        keep_going = TRUE;
    } else {
        g_guard.Flags |= QW_HVM_GD_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (keep_going) {
        g_guard.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_guard.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_guard.VmInstructionError = (ULONGLONG)err;
        }
        g_guard.Flags |= QW_HVM_GD_F_FAIL_VMRESUME;
    }
done:
    QwGuardComplete();
}

static VOID QwGuardThread(PVOID StartContext)
{
    static const UCHAR guard_guest[] = {
        0x48,0xB8,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,
        0x48,0xB9,0x00,0x20,0x40,0x00,0x00,0x00,0x00,0x00,
        0x48,0x8B,0x19,
        0x48,0xBA,0x78,0x56,0x34,0x12,0xBE,0xBA,0xFE,0xCA,
        0x48,0x89,0x11,
        0x48,0x8B,0x31,
        0x48,0xBF,0x77,0x77,0x77,0x77,0x77,0x77,0x77,0x77,
        0x48,0xBD,0x88,0x88,0x88,0x88,0x88,0x88,0x88,0x88,
        0x49,0xB8,0x99,0x99,0x99,0x99,0x99,0x99,0x99,0x99,
        0x49,0xB9,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,
        0x49,0xBA,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,
        0x49,0xBB,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,
        0x49,0xBC,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,
        0x49,0xBD,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,
        0x49,0xBE,0x44,0x44,0x33,0x33,0x22,0x22,0x11,0x11,
        0x49,0xBF,0x88,0x88,0x77,0x77,0x66,0x66,0x55,0x55,
        0x0F,0x01,0xC1,
        0xF4,
        0xE9,0x6C,0xFF,0xFF,0xFF
    };
    PHYSICAL_ADDRESS base_pa;
    ULONGLONG base2m;
    ULONGLONG guard_pa;
    ULONGLONG pt_pa;
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONG pdpt_index;
    ULONG pd_index;
    ULONG pte_index;
    ULONG count;
    ULONG i;
    ULONG k;
    ULONGLONG required;
    ULONGLONG phys_mask;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t err;
    PUCHAR code_page;
    PUCHAR data_page;
    PULONGLONG pml4;
    PULONGLONG pd;
    PULONGLONG pt;

    UNREFERENCED_PARAMETER(StartContext);
    g_guard.Attempted = 1;
    g_guard.StartTick = __rdtsc();
    g_guard.LastStep = 1;
    g_guard.FieldsWritten = 0;
    g_guard.FieldsVerified = 0;
    g_guard.Flags |= QW_HVM_GD_F_POLICY_ACTIVE;
    if (g_guard.TargetIterations == 0) {
        g_guard.TargetIterations = QW_HVM_GUARD_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required ||
        !g_guest_save || !g_ept || !g_guest_block) {
        g_guard.Flags |= QW_HVM_GD_F_NOT_READY;
        goto early_done;
    }
    if ((g_details.Flags & QW_HVM_F_EPT_INVEPT) == 0) {
        g_guard.Flags |= QW_HVM_GD_F_INVEPT_UNAVAILABLE;
        goto early_done;
    }
    if (!QwCaptureVmentryState()) {
        g_guard.Flags |= QW_HVM_GD_F_NOT_READY;
        goto early_done;
    }
    g_vmentry.HostRip = (ULONGLONG)(ULONG_PTR)g_exec_stubs + QW_HVM_STUB_HOST_EXIT_PR;
    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlCopyMemory(code_page, guard_guest, sizeof(guard_guest));
    RtlZeroMemory(data_page, PAGE_SIZE);
    *(volatile ULONGLONG *)data_page = QW_HVM_GUARD_SENTINEL;
    g_guard.GuardInitial = *(volatile ULONGLONG *)data_page;
    KeMemoryBarrier();

    base_pa = MmGetPhysicalAddress(g_guest_block);
    guard_pa = (ULONGLONG)base_pa.QuadPart + 6ULL * PAGE_SIZE;
    base2m = guard_pa & ~0x1FFFFFULL;
    pdpt_index = (ULONG)(guard_pa >> 30);
    pd_index = (ULONG)((guard_pa >> 21) & 0x1FFULL);
    pte_index = (ULONG)((guard_pa >> 12) & 0x1FFULL);
    g_guard.GuardPageGpa = guard_pa;
    g_guard.GuardBase2M = base2m;
    g_guard.GuardPdIndex = (ULONGLONG)pd_index;
    g_guard.GuardPteIndex = (ULONGLONG)pte_index;
    phys_mask = QwPhysMask();
    pml4 = (PULONGLONG)g_ept;
    pd = pml4 + 1024 + (ULONGLONG)pdpt_index * 512ULL;
    pt = pml4 + 6ULL * 512ULL;
    g_guard.EptPdeBefore = pd[pd_index];
    if ((pd[pd_index] & 0x81ULL) != 0x81ULL) {
        g_guard.Flags |= QW_HVM_GD_F_EPT_SPLIT_FAILED;
        goto early_done;
    }

    cr4_before = (ULONGLONG)__readcr4();
    g_guard.Cr4Before = cr4_before;
    g_guard.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_guard.Flags |= QW_HVM_GD_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_guard.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_guard.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_guard.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_guard.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_guard.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_guard.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_guard.FailedField = fields[i];
            g_guard.Flags |= QW_HVM_GD_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_guard.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rb = 0;
        rc = __vmx_vmread((size_t)fields[i], &rb);
        if (rc != 0 || (ULONGLONG)rb != values[i]) {
            g_guard.FailedField = fields[i];
            g_guard.Flags |= QW_HVM_GD_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_guard.FieldsVerified++;
    }

    // 拆分目标 2MB EPT 大页项：先填充 512 个 4KB PTE，再把目标页 W 位清零。
    g_guard.LastStep = 5;
    RtlZeroMemory(pt, PAGE_SIZE);
    for (k = 0; k < 512UL; k++) {
        pt[k] = ((base2m + (ULONGLONG)k * PAGE_SIZE) & phys_mask) | 0x37ULL;
    }
    g_guard.EptPteBefore = pt[pte_index];
    pt[pte_index] = (guard_pa & phys_mask) | 0x35ULL;
    g_guard.EptPteAfter = pt[pte_index];
    pt_pa = (ULONGLONG)MmGetPhysicalAddress(pt).QuadPart;
    g_guard.EptPdeAfter = (pt_pa & phys_mask) | 0x7ULL;
    KeMemoryBarrier();
    pd[pd_index] = g_guard.EptPdeAfter;
    g_guard.Flags |= QW_HVM_GD_F_EPT_SPLIT_OK;
    KeMemoryBarrier();
    QwInveptSingle(g_plan.Eptp);
    g_guard.EptPteReadBack = pt[pte_index];
    if (g_guard.EptPteReadBack != g_guard.EptPteAfter ||
        pd[pd_index] != g_guard.EptPdeAfter) {
        g_guard.Flags |= QW_HVM_GD_F_EPT_SPLIT_FAILED;
        goto cleanup_fail;
    }
    g_guard.Flags |= QW_HVM_GD_F_INVEPT_DONE;
    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwGuardExitHandler;
    KeMemoryBarrier();

    g_guard.LastStep = 6;
    *(volatile ULONGLONG *)&g_guard.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_guard.VmLaunchRc = (ULONGLONG)rc;
    g_guard.Flags |= QW_HVM_GD_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_guard.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwGuardComplete();

early_done:
    g_guard.EndTick = __rdtsc();
    g_guard.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwMsrComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_msr.Flags, &g_msr.Cr4After);
    g_msr.Running = 0;
    g_msr.EndTick = __rdtsc();
    if (g_msr_bitmap) {
        if ((g_msr.Flags & QW_HVM_MS_F_BITMAP_READY) != 0) {
            ((volatile UCHAR *)g_msr_bitmap)[QW_HVM_MSR_READ_BYTE] &= (UCHAR)~QW_HVM_MSR_READ_MASK;
            ((volatile UCHAR *)g_msr_bitmap)[QW_HVM_MSR_WRITE_BYTE] &= (UCHAR)~QW_HVM_MSR_WRITE_MASK;
            KeMemoryBarrier();
        }
    }
    g_msr.FeatureControlAfter = __readmsr(QW_HVM_MSR_INDEX);
    if (g_msr.FeatureControlAfter == g_msr.FeatureControlBefore) {
        g_msr.Flags |= QW_HVM_MS_F_MSR_UNCHANGED;
    }
    failure_mask = QW_HVM_MS_F_EXCEPTION_EXIT | QW_HVM_MS_F_FAIL_VMLAUNCH |
                   QW_HVM_MS_F_FAIL_VMRESUME | QW_HVM_MS_F_ENTRY_FAILURE |
                   QW_HVM_MS_F_UNEXPECTED_EXIT | QW_HVM_MS_F_VMCS_FAULT |
                   QW_HVM_MS_F_BITMAP_UNAVAILABLE | QW_HVM_MS_F_GPR_MISMATCH |
                   QW_HVM_MS_F_MSR_MISMATCH;
    need_mask = QW_HVM_MS_F_LAUNCHED | QW_HVM_MS_F_EXIT_MSR_READ |
                QW_HVM_MS_F_EXIT_MSR_WRITE | QW_HVM_MS_F_EXIT_VMCALL |
                QW_HVM_MS_F_CLEANUP_OK | QW_HVM_MS_F_BITMAP_READY |
                QW_HVM_MS_F_READ_INTERCEPTED | QW_HVM_MS_F_WRITE_INTERCEPTED |
                QW_HVM_MS_F_READ_EMULATED | QW_HVM_MS_F_WRITE_BLOCKED |
                QW_HVM_MS_F_MSR_UNCHANGED | QW_HVM_MS_F_GPR_PRESERVED |
                QW_HVM_MS_F_POLICY_ACTIVE | QW_HVM_MS_F_PERSISTENT_LOOP |
                QW_HVM_MS_F_AUTO_STOPPED;
    if ((g_msr.Flags & need_mask) == need_mask &&
        (g_msr.Flags & failure_mask) == 0 &&
        g_msr.TargetIterations > 0 &&
        g_msr.Iterations == g_msr.TargetIterations &&
        g_msr.MsrReadExits == g_msr.TargetIterations &&
        g_msr.MsrWriteExits == g_msr.TargetIterations &&
        g_msr.VmcallExits == g_msr.TargetIterations &&
        g_msr.ExitCount == g_msr.TargetIterations * 3ULL &&
        g_msr.ExitsHandled == g_msr.ExitCount &&
        g_msr.GprChecks == g_msr.TargetIterations &&
        g_msr.GprMismatches == 0 &&
        g_msr.FeatureControlBefore == g_msr.FeatureControlAfter &&
        g_msr.EmulatedValue == QW_HVM_MSR_HIDE_VALUE &&
        g_msr.ObservedRax == (g_msr.EmulatedValue & 0xFFFFFFFFULL) &&
        g_msr.ObservedRdx == (g_msr.EmulatedValue >> 32) &&
        (g_msr.ReadBitmapByte & QW_HVM_MSR_READ_MASK) != 0 &&
        (g_msr.WriteBitmapByte & QW_HVM_MSR_WRITE_MASK) != 0 &&
        g_msr.WriteAttemptEax == QW_HVM_MSR_WRITE_EAX &&
        g_msr.WriteAttemptEdx == QW_HVM_MSR_WRITE_EDX) {
        g_msr.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_msr.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwMsrExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG qual = 0;
    ULONGLONG grip = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    ULONGLONG actual;
    PUCHAR bm;
    BOOLEAN keep_going = FALSE;

    g_msr.Launched = 1;
    g_msr.Flags |= QW_HVM_MS_F_LAUNCHED;
    g_msr.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x6400, &v) == 0) qual = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_msr.LastExitReason = reason;
    if (g_msr.ExitCount == 1) g_msr.FirstExitReason = reason;
    if (reason < 64) g_msr.ReasonBitmap |= (1ULL << reason);
    g_msr.LastGuestRip = grip;
    g_msr.LastQualification = qual;
    g_msr.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_msr.Flags |= QW_HVM_MS_F_ENTRY_FAILURE;
        goto done;
    }
    bm = g_msr_bitmap ? (PUCHAR)g_msr_bitmap : NULL;

    if (reason == 31ULL) {
        g_msr.Flags |= QW_HVM_MS_F_EXIT_MSR_READ;
        if (grip != QW_HVM_MSR_RDMSR_RIP && grip != QW_HVM_MSR_RDMSR_NEXT) {
            g_msr.Flags |= QW_HVM_MS_F_UNEXPECTED_EXIT;
            goto done;
        }
        if (!bm ||
            g_guest_save[QW_HVM_GS_RCX] != QW_HVM_MSR_INDEX ||
            g_guest_save[QW_HVM_GS_RAX] != 0 ||
            g_guest_save[QW_HVM_GS_RDX] != 0) {
            g_msr.Flags |= QW_HVM_MS_F_MSR_MISMATCH;
            goto done;
        }
        nextrip = (grip == QW_HVM_MSR_RDMSR_RIP) ? QW_HVM_MSR_RDMSR_NEXT : grip;
        g_msr.ReadBitmapByte = bm[QW_HVM_MSR_READ_BYTE];
        g_msr.ReadBitmapMask = QW_HVM_MSR_READ_MASK;
        if ((g_msr.ReadBitmapByte & QW_HVM_MSR_READ_MASK) == 0) {
            g_msr.Flags |= QW_HVM_MS_F_BITMAP_UNAVAILABLE;
            goto done;
        }
        g_msr.EmulatedValue = QW_HVM_MSR_HIDE_VALUE;
        g_guest_save[QW_HVM_GS_RAX] = g_msr.EmulatedValue & 0xFFFFFFFFULL;
        g_guest_save[QW_HVM_GS_RDX] = g_msr.EmulatedValue >> 32;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_msr.Flags |= QW_HVM_MS_F_VMCS_FAULT;
            goto done;
        }
        g_msr.MsrReadExits++;
        g_msr.ExitsHandled++;
        g_msr.Flags |= QW_HVM_MS_F_READ_INTERCEPTED |
                       QW_HVM_MS_F_READ_EMULATED |
                       QW_HVM_MS_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else if (reason == 32ULL) {
        g_msr.Flags |= QW_HVM_MS_F_EXIT_MSR_WRITE;
        if (grip != QW_HVM_MSR_WRMSR_RIP && grip != QW_HVM_MSR_WRMSR_NEXT) {
            g_msr.Flags |= QW_HVM_MS_F_UNEXPECTED_EXIT;
            goto done;
        }
        if (!bm ||
            g_guest_save[QW_HVM_GS_RCX] != QW_HVM_MSR_INDEX ||
            g_guest_save[QW_HVM_GS_RAX] != QW_HVM_MSR_WRITE_EAX ||
            g_guest_save[QW_HVM_GS_RDX] != QW_HVM_MSR_WRITE_EDX ||
            g_guest_save[QW_HVM_GS_RBX] != (g_msr.EmulatedValue & 0xFFFFFFFFULL) ||
            g_guest_save[QW_HVM_GS_RSI] != (g_msr.EmulatedValue >> 32)) {
            g_msr.Flags |= QW_HVM_MS_F_MSR_MISMATCH;
            goto done;
        }
        nextrip = (grip == QW_HVM_MSR_WRMSR_RIP) ? QW_HVM_MSR_WRMSR_NEXT : grip;
        g_msr.WriteBitmapByte = bm[QW_HVM_MSR_WRITE_BYTE];
        g_msr.WriteBitmapMask = QW_HVM_MSR_WRITE_MASK;
        if ((g_msr.WriteBitmapByte & QW_HVM_MSR_WRITE_MASK) == 0) {
            g_msr.Flags |= QW_HVM_MS_F_BITMAP_UNAVAILABLE;
            goto done;
        }
        g_msr.WriteAttemptEax = g_guest_save[QW_HVM_GS_RAX] & 0xFFFFFFFFULL;
        g_msr.WriteAttemptEdx = g_guest_save[QW_HVM_GS_RDX] & 0xFFFFFFFFULL;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_msr.Flags |= QW_HVM_MS_F_VMCS_FAULT;
            goto done;
        }
        g_msr.MsrWriteExits++;
        g_msr.ExitsHandled++;
        g_msr.Flags |= QW_HVM_MS_F_WRITE_INTERCEPTED |
                       QW_HVM_MS_F_WRITE_BLOCKED |
                       QW_HVM_MS_F_POLICY_ACTIVE;
        actual = __readmsr(QW_HVM_MSR_INDEX);
        g_msr.FeatureControlAfter = actual;
        if (actual == g_msr.FeatureControlBefore) {
            g_msr.Flags |= QW_HVM_MS_F_MSR_UNCHANGED;
        } else {
            g_msr.Flags |= QW_HVM_MS_F_MSR_MISMATCH;
        }
        keep_going = TRUE;
    } else if (reason == 18ULL) {
        g_msr.Flags |= QW_HVM_MS_F_EXIT_VMCALL;
        if (grip != QW_HVM_MSR_VMCALL_RIP && grip != QW_HVM_MSR_VMCALL_NEXT) {
            g_msr.Flags |= QW_HVM_MS_F_UNEXPECTED_EXIT;
            goto done;
        }
        if (g_guest_save[QW_HVM_GS_RAX] != QW_HVM_MSR_WRITE_EAX ||
            g_guest_save[QW_HVM_GS_RDX] != QW_HVM_MSR_WRITE_EDX ||
            g_guest_save[QW_HVM_GS_RBX] != (g_msr.EmulatedValue & 0xFFFFFFFFULL) ||
            g_guest_save[QW_HVM_GS_RSI] != (g_msr.EmulatedValue >> 32) ||
            g_guest_save[QW_HVM_GS_RCX] != QW_HVM_MSR_INDEX ||
            g_guest_save[QW_HVM_GS_RDI] != 0x7777777777777777ULL ||
            g_guest_save[QW_HVM_GS_RBP] != 0x8888888888888888ULL ||
            g_guest_save[QW_HVM_GS_R8]  != 0x9999999999999999ULL ||
            g_guest_save[QW_HVM_GS_R9]  != 0xAAAAAAAAAAAAAAAAULL ||
            g_guest_save[QW_HVM_GS_R10] != 0xBBBBBBBBBBBBBBBBULL ||
            g_guest_save[QW_HVM_GS_R11] != 0xCCCCCCCCCCCCCCCCULL ||
            g_guest_save[QW_HVM_GS_R12] != 0xDDDDDDDDDDDDDDDDULL ||
            g_guest_save[QW_HVM_GS_R13] != 0xEEEEEEEEEEEEEEEEULL ||
            g_guest_save[QW_HVM_GS_R14] != 0x1111222233334444ULL ||
            g_guest_save[QW_HVM_GS_R15] != 0x5555666677778888ULL) {
            g_msr.GprMismatches++;
            g_msr.Flags |= QW_HVM_MS_F_GPR_MISMATCH;
            goto done;
        }
        g_msr.ObservedRax = g_guest_save[QW_HVM_GS_RBX];
        g_msr.ObservedRdx = g_guest_save[QW_HVM_GS_RSI];
        g_msr.GprChecks++;
        g_msr.Flags |= QW_HVM_MS_F_GPR_PRESERVED;
        g_msr.VmcallExits++;
        g_msr.ExitsHandled++;
        g_msr.Iterations++;
        if (*(volatile ULONGLONG *)&g_msr.StopRequested != 0) {
            if (g_msr.StopReason == 1) {
                g_msr.Flags |= QW_HVM_MS_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_msr.Iterations >= g_msr.TargetIterations) {
            g_msr.StopReason = 2;
            g_msr.Flags |= QW_HVM_MS_F_AUTO_STOPPED | QW_HVM_MS_F_PERSISTENT_LOOP;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_msr.StopRequested = 1;
            goto done;
        }
        if (__vmx_vmwrite((size_t)0x681E, (size_t)0x400000ULL) != 0) {
            g_msr.Flags |= QW_HVM_MS_F_VMCS_FAULT;
            goto done;
        }
        keep_going = TRUE;
    } else if (reason == 0ULL) {
        g_msr.Flags |= QW_HVM_MS_F_EXCEPTION_EXIT;
        goto done;
    } else {
        g_msr.Flags |= QW_HVM_MS_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (keep_going) {
        g_msr.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_msr.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_msr.VmInstructionError = (ULONGLONG)err;
        }
        g_msr.Flags |= QW_HVM_MS_F_FAIL_VMRESUME;
    }
done:
    QwMsrComplete();
}

static VOID QwMsrThread(PVOID StartContext)
{
    static const UCHAR msr_guest[] = {
        0x48,0xB8,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x48,0xB9,0x3A,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x31,0xD2,0x31,0xC0,0x0F,0x32,0x48,0x89,0xC3,0x48,0x89,0xD6,
        0xB8,0xEF,0xBE,0xAD,0xDE,0xBA,0x78,0x56,0x34,0x12,0x0F,0x30,0x48,0xBF,0x77,0x77,
        0x77,0x77,0x77,0x77,0x77,0x77,0x48,0xBD,0x88,0x88,0x88,0x88,0x88,0x88,0x88,0x88,
        0x49,0xB8,0x99,0x99,0x99,0x99,0x99,0x99,0x99,0x99,0x49,0xB9,0xAA,0xAA,0xAA,0xAA,
        0xAA,0xAA,0xAA,0xAA,0x49,0xBA,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0x49,0xBB,
        0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0x49,0xBC,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,
        0xDD,0xDD,0x49,0xBD,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0x49,0xBE,0x44,0x44,
        0x33,0x33,0x22,0x22,0x11,0x11,0x49,0xBF,0x88,0x88,0x77,0x77,0x66,0x66,0x55,0x55,
        0x0F,0x01,0xC1,0xF4,0xE9,0x67,0xFF,0xFF,0xFF
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t err;
    PUCHAR code_page;
    PUCHAR bm;

    UNREFERENCED_PARAMETER(StartContext);
    g_msr.Attempted = 1;
    g_msr.StartTick = __rdtsc();
    g_msr.LastStep = 1;
    g_msr.FieldsWritten = 0;
    g_msr.FieldsVerified = 0;
    g_msr.Flags |= QW_HVM_MS_F_POLICY_ACTIVE;
    if (g_msr.TargetIterations == 0) {
        g_msr.TargetIterations = QW_HVM_MSR_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC |
               QW_HVM_PLAN_F_MSR_BITMAP_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required ||
        !g_guest_save || !g_msr_bitmap || !g_msr_bitmap_pa) {
        g_msr.Flags |= QW_HVM_MS_F_NOT_READY;
        goto early_done;
    }
    if ((g_plan.ProcBasedCtls & (1ULL << 28)) == 0) {
        g_msr.Flags |= QW_HVM_MS_F_BITMAP_UNAVAILABLE;
        goto early_done;
    }
    if (!QwCaptureVmentryState()) {
        g_msr.Flags |= QW_HVM_MS_F_NOT_READY;
        goto early_done;
    }
    g_vmentry.HostRip = (ULONGLONG)(ULONG_PTR)g_exec_stubs + QW_HVM_STUB_HOST_EXIT_PR;
    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlCopyMemory(code_page, msr_guest, sizeof(msr_guest));
    KeMemoryBarrier();

    g_msr.MsrBitmapPa = g_msr_bitmap_pa;
    g_msr.MsrIndex = QW_HVM_MSR_INDEX;
    g_msr.EmulatedValue = QW_HVM_MSR_HIDE_VALUE;
    g_msr.FeatureControlBefore = __readmsr(QW_HVM_MSR_INDEX);

    cr4_before = (ULONGLONG)__readcr4();
    g_msr.Cr4Before = cr4_before;
    g_msr.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_msr.Flags |= QW_HVM_MS_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_msr.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_msr.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_msr.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_msr.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_msr.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_msr.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_msr.FailedField = fields[i];
            g_msr.Flags |= QW_HVM_MS_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_msr.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rb = 0;
        rc = __vmx_vmread((size_t)fields[i], &rb);
        if (rc != 0 || (ULONGLONG)rb != values[i]) {
            g_msr.FailedField = fields[i];
            g_msr.Flags |= QW_HVM_MS_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_msr.FieldsVerified++;
    }

    // 置位 0x3A 读写拦截位：读区字节 7、写区字节 2048+7，掩码 bit2。
    g_msr.LastStep = 5;
    RtlZeroMemory(g_msr_bitmap, PAGE_SIZE);
    bm = (PUCHAR)g_msr_bitmap;
    bm[QW_HVM_MSR_READ_BYTE] = (UCHAR)QW_HVM_MSR_READ_MASK;
    bm[QW_HVM_MSR_WRITE_BYTE] = (UCHAR)QW_HVM_MSR_WRITE_MASK;
    KeMemoryBarrier();
    g_msr.ReadBitmapByte = bm[QW_HVM_MSR_READ_BYTE];
    g_msr.ReadBitmapMask = QW_HVM_MSR_READ_MASK;
    g_msr.WriteBitmapByte = bm[QW_HVM_MSR_WRITE_BYTE];
    g_msr.WriteBitmapMask = QW_HVM_MSR_WRITE_MASK;
    if (g_msr.ReadBitmapByte != QW_HVM_MSR_READ_MASK ||
        g_msr.WriteBitmapByte != QW_HVM_MSR_WRITE_MASK) {
        g_msr.Flags |= QW_HVM_MS_F_BITMAP_UNAVAILABLE;
        goto cleanup_fail;
    }
    g_msr.Flags |= QW_HVM_MS_F_BITMAP_READY;
    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwMsrExitHandler;
    KeMemoryBarrier();

    g_msr.LastStep = 6;
    *(volatile ULONGLONG *)&g_msr.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_msr.VmLaunchRc = (ULONGLONG)rc;
    g_msr.Flags |= QW_HVM_MS_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_msr.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwMsrComplete();

early_done:
    g_msr.EndTick = __rdtsc();
    g_msr.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwIoComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_io.Flags, &g_io.Cr4After);
    g_io.Running = 0;
    g_io.EndTick = __rdtsc();
    if (g_io_bitmap) {
        if ((g_io.Flags & QW_HVM_IO_F_BITMAP_READY) != 0) {
            ((volatile UCHAR *)g_io_bitmap)[QW_HVM_IO_BITMAP_BYTE] &= (UCHAR)~QW_HVM_IO_BITMAP_MASK;
            KeMemoryBarrier();
        }
    }
    failure_mask = QW_HVM_IO_F_EXCEPTION_EXIT | QW_HVM_IO_F_FAIL_VMLAUNCH |
                   QW_HVM_IO_F_FAIL_VMRESUME | QW_HVM_IO_F_ENTRY_FAILURE |
                   QW_HVM_IO_F_UNEXPECTED_EXIT | QW_HVM_IO_F_VMCS_FAULT |
                   QW_HVM_IO_F_BITMAP_UNAVAILABLE | QW_HVM_IO_F_GPR_MISMATCH |
                   QW_HVM_IO_F_IO_MISMATCH;
    need_mask = QW_HVM_IO_F_LAUNCHED | QW_HVM_IO_F_EXIT_IO_READ |
                QW_HVM_IO_F_EXIT_IO_WRITE | QW_HVM_IO_F_EXIT_VMCALL |
                QW_HVM_IO_F_CLEANUP_OK | QW_HVM_IO_F_BITMAP_READY |
                QW_HVM_IO_F_READ_INTERCEPTED | QW_HVM_IO_F_WRITE_INTERCEPTED |
                QW_HVM_IO_F_READ_EMULATED | QW_HVM_IO_F_WRITE_BLOCKED |
                QW_HVM_IO_F_PORT_MATCH | QW_HVM_IO_F_GPR_PRESERVED |
                QW_HVM_IO_F_POLICY_ACTIVE | QW_HVM_IO_F_PERSISTENT_LOOP |
                QW_HVM_IO_F_AUTO_STOPPED | QW_HVM_IO_F_WRITE_SKIPPED;
    if ((g_io.Flags & need_mask) == need_mask &&
        (g_io.Flags & failure_mask) == 0 &&
        g_io.TargetIterations > 0 &&
        g_io.Iterations == g_io.TargetIterations &&
        g_io.IoReadExits == g_io.TargetIterations &&
        g_io.IoWriteExits == g_io.TargetIterations &&
        g_io.VmcallExits == g_io.TargetIterations &&
        g_io.ExitCount == g_io.TargetIterations * 3ULL &&
        g_io.ExitsHandled == g_io.ExitCount &&
        g_io.WriteBlockedCount == g_io.TargetIterations &&
        g_io.GprChecks == g_io.TargetIterations &&
        g_io.GprMismatches == 0 &&
        g_io.IoPort == QW_HVM_IO_PORT &&
        g_io.BitmapByte == QW_HVM_IO_BITMAP_BYTE &&
        g_io.BitmapMask == QW_HVM_IO_BITMAP_MASK &&
        (g_io.BitmapByteValue & QW_HVM_IO_BITMAP_MASK) != 0 &&
        (g_io.ReadQualification & 0xFFFFULL) == QW_HVM_IO_PORT &&
        (g_io.WriteQualification & 0xFFFFULL) == QW_HVM_IO_PORT &&
        g_io.ReadRaxBefore == QW_HVM_IO_RAX_INITIAL &&
        g_io.ReadRaxAfter == QW_HVM_IO_RAX_READ &&
        g_io.EmulatedRead == QW_HVM_IO_READ_VALUE &&
        g_io.WriteAttemptRax == QW_HVM_IO_RAX_WRITE &&
        g_io.ObservedRax == QW_HVM_IO_RAX_WRITE &&
        g_io.ObservedRbx == QW_HVM_IO_RAX_READ &&
        g_io.ObservedRdx == QW_HVM_IO_PORT) {
        g_io.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_io.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwIoExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG qual = 0;
    ULONGLONG grip = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    ULONGLONG port;
    PUCHAR bma;
    BOOLEAN keep_going = FALSE;

    g_io.Launched = 1;
    g_io.Flags |= QW_HVM_IO_F_LAUNCHED;
    g_io.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x6400, &v) == 0) qual = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_io.LastExitReason = reason;
    if (g_io.ExitCount == 1) g_io.FirstExitReason = reason;
    if (reason < 64) g_io.ReasonBitmap |= (1ULL << reason);
    g_io.LastGuestRip = grip;
    g_io.LastQualification = qual;
    g_io.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_io.Flags |= QW_HVM_IO_F_ENTRY_FAILURE;
        goto done;
    }
    bma = g_io_bitmap ? (PUCHAR)g_io_bitmap : NULL;

    if (reason == 30ULL) {
        port = qual & 0xFFFFULL;
        if (port != QW_HVM_IO_PORT) {
            g_io.Flags |= QW_HVM_IO_F_IO_MISMATCH;
            goto done;
        }
        if (!bma) {
            g_io.Flags |= QW_HVM_IO_F_BITMAP_UNAVAILABLE;
            goto done;
        }
        g_io.BitmapByteValue = bma[QW_HVM_IO_BITMAP_BYTE];
        if ((g_io.BitmapByteValue & QW_HVM_IO_BITMAP_MASK) == 0) {
            g_io.Flags |= QW_HVM_IO_F_BITMAP_UNAVAILABLE;
            goto done;
        }
        if (grip == QW_HVM_IO_IN_RIP || grip == QW_HVM_IO_IN_NEXT) {
            g_io.Flags |= QW_HVM_IO_F_EXIT_IO_READ;
            if (g_guest_save[QW_HVM_GS_RAX] != QW_HVM_IO_RAX_INITIAL ||
                g_guest_save[QW_HVM_GS_RDX] != QW_HVM_IO_PORT) {
                g_io.Flags |= QW_HVM_IO_F_IO_MISMATCH;
                goto done;
            }
            nextrip = (grip == QW_HVM_IO_IN_RIP) ? QW_HVM_IO_IN_NEXT : grip;
            g_io.ReadQualification = qual;
            g_io.ReadRaxBefore = g_guest_save[QW_HVM_GS_RAX];
            g_io.EmulatedRead = QW_HVM_IO_READ_VALUE;
            g_guest_save[QW_HVM_GS_RAX] =
                (g_io.ReadRaxBefore & QW_HVM_IO_RAX_MASK) | g_io.EmulatedRead;
            g_io.ReadRaxAfter = g_guest_save[QW_HVM_GS_RAX];
            if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
                g_io.Flags |= QW_HVM_IO_F_VMCS_FAULT;
                goto done;
            }
            g_io.IoReadExits++;
            g_io.ExitsHandled++;
            g_io.Flags |= QW_HVM_IO_F_READ_INTERCEPTED |
                          QW_HVM_IO_F_READ_EMULATED |
                          QW_HVM_IO_F_PORT_MATCH |
                          QW_HVM_IO_F_POLICY_ACTIVE;
            keep_going = TRUE;
        } else if (grip == QW_HVM_IO_OUT_RIP || grip == QW_HVM_IO_OUT_NEXT) {
            g_io.Flags |= QW_HVM_IO_F_EXIT_IO_WRITE;
            if (g_guest_save[QW_HVM_GS_RAX] != QW_HVM_IO_RAX_WRITE ||
                g_guest_save[QW_HVM_GS_RBX] != QW_HVM_IO_RAX_READ ||
                g_guest_save[QW_HVM_GS_RDX] != QW_HVM_IO_PORT) {
                g_io.Flags |= QW_HVM_IO_F_IO_MISMATCH;
                goto done;
            }
            nextrip = (grip == QW_HVM_IO_OUT_RIP) ? QW_HVM_IO_OUT_NEXT : grip;
            g_io.WriteQualification = qual;
            g_io.WriteAttemptRax = g_guest_save[QW_HVM_GS_RAX];
            if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
                g_io.Flags |= QW_HVM_IO_F_VMCS_FAULT;
                goto done;
            }
            g_io.WriteBlockedCount++;
            g_io.IoWriteExits++;
            g_io.ExitsHandled++;
            g_io.Flags |= QW_HVM_IO_F_WRITE_INTERCEPTED |
                          QW_HVM_IO_F_WRITE_BLOCKED |
                          QW_HVM_IO_F_WRITE_SKIPPED |
                          QW_HVM_IO_F_PORT_MATCH |
                          QW_HVM_IO_F_POLICY_ACTIVE;
            keep_going = TRUE;
        } else {
            g_io.Flags |= QW_HVM_IO_F_UNEXPECTED_EXIT;
            goto done;
        }
    } else if (reason == 18ULL) {
        g_io.Flags |= QW_HVM_IO_F_EXIT_VMCALL;
        if (grip != QW_HVM_IO_VMCALL_RIP && grip != QW_HVM_IO_VMCALL_NEXT) {
            g_io.Flags |= QW_HVM_IO_F_UNEXPECTED_EXIT;
            goto done;
        }
        if (g_guest_save[QW_HVM_GS_RAX] != QW_HVM_IO_RAX_WRITE ||
            g_guest_save[QW_HVM_GS_RBX] != QW_HVM_IO_RAX_READ ||
            g_guest_save[QW_HVM_GS_RCX] != 0xCCCCCCCCCCCCCCCCULL ||
            g_guest_save[QW_HVM_GS_RDX] != QW_HVM_IO_PORT ||
            g_guest_save[QW_HVM_GS_RSI] != 0x6666666666666666ULL ||
            g_guest_save[QW_HVM_GS_RDI] != 0x7777777777777777ULL ||
            g_guest_save[QW_HVM_GS_RBP] != 0x8888888888888888ULL ||
            g_guest_save[QW_HVM_GS_R8]  != 0x9999999999999999ULL ||
            g_guest_save[QW_HVM_GS_R9]  != 0xAAAAAAAAAAAAAAAAULL ||
            g_guest_save[QW_HVM_GS_R10] != 0xBBBBBBBBBBBBBBBBULL ||
            g_guest_save[QW_HVM_GS_R11] != 0xCCCCCCCCCCCCCCCCULL ||
            g_guest_save[QW_HVM_GS_R12] != 0xDDDDDDDDDDDDDDDDULL ||
            g_guest_save[QW_HVM_GS_R13] != 0xEEEEEEEEEEEEEEEEULL ||
            g_guest_save[QW_HVM_GS_R14] != 0x1111222233334444ULL ||
            g_guest_save[QW_HVM_GS_R15] != 0x5555666677778888ULL) {
            g_io.GprMismatches++;
            g_io.Flags |= QW_HVM_IO_F_GPR_MISMATCH;
            goto done;
        }
        g_io.ObservedRax = g_guest_save[QW_HVM_GS_RAX];
        g_io.ObservedRbx = g_guest_save[QW_HVM_GS_RBX];
        g_io.ObservedRdx = g_guest_save[QW_HVM_GS_RDX];
        g_io.GprChecks++;
        g_io.Flags |= QW_HVM_IO_F_GPR_PRESERVED;
        g_io.VmcallExits++;
        g_io.ExitsHandled++;
        g_io.Iterations++;
        if (*(volatile ULONGLONG *)&g_io.StopRequested != 0) {
            if (g_io.StopReason == 1) {
                g_io.Flags |= QW_HVM_IO_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_io.Iterations >= g_io.TargetIterations) {
            g_io.StopReason = 2;
            g_io.Flags |= QW_HVM_IO_F_AUTO_STOPPED | QW_HVM_IO_F_PERSISTENT_LOOP;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_io.StopRequested = 1;
            goto done;
        }
        if (__vmx_vmwrite((size_t)0x681E, (size_t)0x400000ULL) != 0) {
            g_io.Flags |= QW_HVM_IO_F_VMCS_FAULT;
            goto done;
        }
        keep_going = TRUE;
    } else if (reason == 0ULL) {
        g_io.Flags |= QW_HVM_IO_F_EXCEPTION_EXIT;
        goto done;
    } else {
        g_io.Flags |= QW_HVM_IO_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (keep_going) {
        g_io.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_io.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_io.VmInstructionError = (ULONGLONG)err;
        }
        g_io.Flags |= QW_HVM_IO_F_FAIL_VMRESUME;
    }
done:
    QwIoComplete();
}

static VOID QwIoThread(PVOID StartContext)
{
    static const UCHAR io_guest[] = {
        0x48,0xB8,0x00,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0xBA,0x80,0x00,0x00,0x00,0xEC,
        0x48,0x89,0xC3,0xB0,0xA5,0xEE,0x48,0xB9,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,
        0x48,0xBE,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x48,0xBF,0x77,0x77,0x77,0x77,
        0x77,0x77,0x77,0x77,0x48,0xBD,0x88,0x88,0x88,0x88,0x88,0x88,0x88,0x88,0x49,0xB8,
        0x99,0x99,0x99,0x99,0x99,0x99,0x99,0x99,0x49,0xB9,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,
        0xAA,0xAA,0x49,0xBA,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0x49,0xBB,0xCC,0xCC,
        0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0x49,0xBC,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,
        0x49,0xBD,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0x49,0xBE,0x44,0x44,0x33,0x33,
        0x22,0x22,0x11,0x11,0x49,0xBF,0x88,0x88,0x77,0x77,0x66,0x66,0x55,0x55,0x0F,0x01,
        0xC1,0xF4,0xE9,0x69,0xFF,0xFF,0xFF
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t err;
    PUCHAR code_page;
    PUCHAR bma;

    UNREFERENCED_PARAMETER(StartContext);
    g_io.Attempted = 1;
    g_io.StartTick = __rdtsc();
    g_io.LastStep = 1;
    g_io.FieldsWritten = 0;
    g_io.FieldsVerified = 0;
    g_io.Flags |= QW_HVM_IO_F_POLICY_ACTIVE;
    if (g_io.TargetIterations == 0) {
        g_io.TargetIterations = QW_HVM_IO_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC |
               QW_HVM_PLAN_F_IO_BITMAP_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required ||
        !g_guest_save || !g_io_bitmap || !g_io_bitmap_a_pa || !g_io_bitmap_b_pa) {
        g_io.Flags |= QW_HVM_IO_F_NOT_READY;
        goto early_done;
    }
    if ((g_plan.ProcBasedCtls & (1ULL << 24)) == 0) {
        g_io.Flags |= QW_HVM_IO_F_BITMAP_UNAVAILABLE;
        goto early_done;
    }
    if (!QwCaptureVmentryState()) {
        g_io.Flags |= QW_HVM_IO_F_NOT_READY;
        goto early_done;
    }
    g_vmentry.HostRip = (ULONGLONG)(ULONG_PTR)g_exec_stubs + QW_HVM_STUB_HOST_EXIT_PR;
    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlCopyMemory(code_page, io_guest, sizeof(io_guest));
    KeMemoryBarrier();

    g_io.IoBitmapAPa = g_io_bitmap_a_pa;
    g_io.IoBitmapBPa = g_io_bitmap_b_pa;
    g_io.IoPort = QW_HVM_IO_PORT;
    g_io.BitmapByte = QW_HVM_IO_BITMAP_BYTE;
    g_io.BitmapMask = QW_HVM_IO_BITMAP_MASK;
    g_io.EmulatedRead = QW_HVM_IO_READ_VALUE;

    cr4_before = (ULONGLONG)__readcr4();
    g_io.Cr4Before = cr4_before;
    g_io.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_io.Flags |= QW_HVM_IO_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_io.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_io.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_io.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_io.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_io.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_io.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_io.FailedField = fields[i];
            g_io.Flags |= QW_HVM_IO_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_io.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rb = 0;
        rc = __vmx_vmread((size_t)fields[i], &rb);
        if (rc != 0 || (ULONGLONG)rb != values[i]) {
            g_io.FailedField = fields[i];
            g_io.Flags |= QW_HVM_IO_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_io.FieldsVerified++;
    }

    // 置位端口 0x80 的 I/O 位图 A 位：字节 16，掩码 bit0。
    g_io.LastStep = 5;
    RtlZeroMemory(g_io_bitmap, 2 * PAGE_SIZE);
    bma = (PUCHAR)g_io_bitmap;
    bma[QW_HVM_IO_BITMAP_BYTE] = (UCHAR)QW_HVM_IO_BITMAP_MASK;
    KeMemoryBarrier();
    g_io.BitmapByteValue = bma[QW_HVM_IO_BITMAP_BYTE];
    if ((g_io.BitmapByteValue & QW_HVM_IO_BITMAP_MASK) == 0) {
        g_io.Flags |= QW_HVM_IO_F_BITMAP_UNAVAILABLE;
        goto cleanup_fail;
    }
    g_io.Flags |= QW_HVM_IO_F_BITMAP_READY;
    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwIoExitHandler;
    KeMemoryBarrier();

    g_io.LastStep = 6;
    *(volatile ULONGLONG *)&g_io.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_io.VmLaunchRc = (ULONGLONG)rc;
    g_io.Flags |= QW_HVM_IO_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_io.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwIoComplete();

early_done:
    g_io.EndTick = __rdtsc();
    g_io.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static BOOLEAN QwCrCommonMarkersOk(VOID)
{
    if (!g_guest_save) {
        return FALSE;
    }
    return g_guest_save[QW_HVM_GS_RCX] == QW_HVM_CR_RCX_FINAL &&
           g_guest_save[QW_HVM_GS_RBP] == QW_HVM_CR_RBP_FINAL &&
           g_guest_save[QW_HVM_GS_R8]  == QW_HVM_CR_R8_FINAL &&
           g_guest_save[QW_HVM_GS_R9]  == QW_HVM_CR_R9_FINAL &&
           g_guest_save[QW_HVM_GS_R10] == QW_HVM_CR_R10_FINAL &&
           g_guest_save[QW_HVM_GS_R11] == QW_HVM_CR_R11_FINAL &&
           g_guest_save[QW_HVM_GS_R12] == QW_HVM_CR_R12_FINAL &&
           g_guest_save[QW_HVM_GS_R13] == QW_HVM_CR_R13_FINAL &&
           g_guest_save[QW_HVM_GS_R14] == QW_HVM_CR_R14_FINAL &&
           g_guest_save[QW_HVM_GS_R15] == QW_HVM_CR_R15_FINAL;
}

static VOID QwCrComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_cr.Flags, &g_cr.Cr4After);
    g_cr.Running = 0;
    g_cr.EndTick = __rdtsc();
    failure_mask = QW_HVM_CR_F_EXCEPTION_EXIT | QW_HVM_CR_F_FAIL_VMLAUNCH |
                   QW_HVM_CR_F_FAIL_VMRESUME | QW_HVM_CR_F_ENTRY_FAILURE |
                   QW_HVM_CR_F_UNEXPECTED_EXIT | QW_HVM_CR_F_VMCS_FAULT |
                   QW_HVM_CR_F_MASK_UNAVAILABLE | QW_HVM_CR_F_GPR_MISMATCH |
                   QW_HVM_CR_F_CR_MISMATCH;
    need_mask = QW_HVM_CR_F_LAUNCHED | QW_HVM_CR_F_EXIT_CR0_WRITE |
                QW_HVM_CR_F_EXIT_CR4_WRITE | QW_HVM_CR_F_EXIT_VMCALL |
                QW_HVM_CR_F_CLEANUP_OK | QW_HVM_CR_F_MASK_READY |
                QW_HVM_CR_F_CR0_INTERCEPTED | QW_HVM_CR_F_CR4_INTERCEPTED |
                QW_HVM_CR_F_CR0_BLOCKED | QW_HVM_CR_F_CR4_BLOCKED |
                QW_HVM_CR_F_CR_UNCHANGED | QW_HVM_CR_F_GPR_PRESERVED |
                QW_HVM_CR_F_POLICY_ACTIVE | QW_HVM_CR_F_PERSISTENT_LOOP |
                QW_HVM_CR_F_AUTO_STOPPED | QW_HVM_CR_F_QUAL_MATCH;
    if ((g_cr.Flags & need_mask) == need_mask &&
        (g_cr.Flags & failure_mask) == 0 &&
        g_cr.TargetIterations > 0 &&
        g_cr.Iterations == g_cr.TargetIterations &&
        g_cr.Cr0Exits == g_cr.TargetIterations &&
        g_cr.Cr4Exits == g_cr.TargetIterations &&
        g_cr.VmcallExits == g_cr.TargetIterations &&
        g_cr.ExitCount == g_cr.TargetIterations * 3ULL &&
        g_cr.ExitsHandled == g_cr.ExitCount &&
        g_cr.Cr0BlockedCount == g_cr.TargetIterations &&
        g_cr.Cr4BlockedCount == g_cr.TargetIterations &&
        g_cr.GprChecks == g_cr.TargetIterations &&
        g_cr.GprMismatches == 0 &&
        g_cr.Cr0Mask == QW_HVM_CR0_MASK &&
        g_cr.Cr4Mask == QW_HVM_CR4_MASK &&
        (g_cr.Cr0Shadow & QW_HVM_CR0_MASK) != 0 &&
        (g_cr.Cr4Shadow & QW_HVM_CR4_MASK) != 0 &&
        g_cr.GuestCr0Before == g_cr.GuestCr0After &&
        g_cr.GuestCr4Before == g_cr.GuestCr4After &&
        g_cr.Cr0AttemptValue == (g_cr.GuestCr0Before & ~QW_HVM_CR0_MASK) &&
        g_cr.Cr4AttemptValue == (g_cr.GuestCr4Before & ~QW_HVM_CR4_MASK) &&
        g_cr.Cr0Readback == g_cr.GuestCr0Before &&
        g_cr.Cr4Readback == g_cr.GuestCr4Before &&
        (g_cr.Cr0Qualification & 0xF3FULL) == 0 &&
        (g_cr.Cr4Qualification & 0xF3FULL) == 0x004ULL &&
        g_cr.FirstExitReason == 28ULL &&
        g_cr.LastExitReason == 18ULL &&
        (g_cr.ReasonBitmap & ((1ULL << 28) | (1ULL << 18))) ==
            ((1ULL << 28) | (1ULL << 18))) {
        g_cr.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_cr.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwCrExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG qual = 0;
    ULONGLONG grip = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    ULONGLONG cr_val = 0;
    BOOLEAN keep_going = FALSE;

    g_cr.Launched = 1;
    g_cr.Flags |= QW_HVM_CR_F_LAUNCHED;
    g_cr.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x6400, &v) == 0) qual = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_cr.LastExitReason = reason;
    if (g_cr.ExitCount == 1) g_cr.FirstExitReason = reason;
    if (reason < 64) g_cr.ReasonBitmap |= (1ULL << reason);
    g_cr.LastGuestRip = grip;
    g_cr.LastQualification = qual;
    g_cr.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_cr.Flags |= QW_HVM_CR_F_ENTRY_FAILURE;
        goto done;
    }

    if (reason == 28ULL) {
        if (grip == QW_HVM_CR0_RIP || grip == QW_HVM_CR0_NEXT) {
            g_cr.Flags |= QW_HVM_CR_F_EXIT_CR0_WRITE;
            if ((qual & 0xF3FULL) != 0x000ULL || !g_guest_save) {
                g_cr.Flags |= QW_HVM_CR_F_CR_MISMATCH;
                goto done;
            }
            if (g_guest_save[QW_HVM_GS_RAX] != (g_cr.GuestCr0Before & ~QW_HVM_CR0_MASK) ||
                g_guest_save[QW_HVM_GS_RBX] != g_cr.GuestCr0Before ||
                !QwCrCommonMarkersOk()) {
                g_cr.Flags |= QW_HVM_CR_F_CR_MISMATCH;
                goto done;
            }
            cr_val = 0;
            if (__vmx_vmread((size_t)0x6800, &v) == 0) cr_val = (ULONGLONG)v;
            if (cr_val != g_cr.GuestCr0Before || (cr_val & QW_HVM_CR0_MASK) == 0) {
                g_cr.Flags |= QW_HVM_CR_F_CR_MISMATCH;
                goto done;
            }
            nextrip = (grip == QW_HVM_CR0_RIP) ? QW_HVM_CR0_NEXT : grip;
            if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
                g_cr.Flags |= QW_HVM_CR_F_VMCS_FAULT;
                goto done;
            }
            g_cr.Cr0Qualification = qual;
            g_cr.Cr0AttemptValue = g_guest_save[QW_HVM_GS_RAX];
            g_cr.Cr0BlockedCount++;
            g_cr.Cr0Exits++;
            g_cr.ExitsHandled++;
            g_cr.Flags |= QW_HVM_CR_F_CR0_INTERCEPTED |
                          QW_HVM_CR_F_CR0_BLOCKED |
                          QW_HVM_CR_F_QUAL_MATCH |
                          QW_HVM_CR_F_POLICY_ACTIVE;
            keep_going = TRUE;
        } else if (grip == QW_HVM_CR4_RIP || grip == QW_HVM_CR4_NEXT) {
            g_cr.Flags |= QW_HVM_CR_F_EXIT_CR4_WRITE;
            if ((qual & 0xF3FULL) != 0x004ULL || !g_guest_save) {
                g_cr.Flags |= QW_HVM_CR_F_CR_MISMATCH;
                goto done;
            }
            if (g_guest_save[QW_HVM_GS_RAX] != (g_cr.GuestCr4Before & ~QW_HVM_CR4_MASK) ||
                g_guest_save[QW_HVM_GS_RSI] != g_cr.GuestCr0Before ||
                !QwCrCommonMarkersOk()) {
                g_cr.Flags |= QW_HVM_CR_F_CR_MISMATCH;
                goto done;
            }
            cr_val = 0;
            if (__vmx_vmread((size_t)0x6804, &v) == 0) cr_val = (ULONGLONG)v;
            if (cr_val != g_cr.GuestCr4Before || (cr_val & QW_HVM_CR4_MASK) == 0) {
                g_cr.Flags |= QW_HVM_CR_F_CR_MISMATCH;
                goto done;
            }
            nextrip = (grip == QW_HVM_CR4_RIP) ? QW_HVM_CR4_NEXT : grip;
            if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
                g_cr.Flags |= QW_HVM_CR_F_VMCS_FAULT;
                goto done;
            }
            g_cr.Cr0Readback = g_guest_save[QW_HVM_GS_RSI];
            g_cr.Cr4Qualification = qual;
            g_cr.Cr4AttemptValue = g_guest_save[QW_HVM_GS_RAX];
            g_cr.Cr4BlockedCount++;
            g_cr.Cr4Exits++;
            g_cr.ExitsHandled++;
            g_cr.Flags |= QW_HVM_CR_F_CR4_INTERCEPTED |
                          QW_HVM_CR_F_CR4_BLOCKED |
                          QW_HVM_CR_F_QUAL_MATCH |
                          QW_HVM_CR_F_POLICY_ACTIVE;
            keep_going = TRUE;
        } else {
            g_cr.Flags |= QW_HVM_CR_F_UNEXPECTED_EXIT;
            goto done;
        }
    } else if (reason == 18ULL) {
        g_cr.Flags |= QW_HVM_CR_F_EXIT_VMCALL;
        if (grip != QW_HVM_CR_VMCALL_RIP && grip != QW_HVM_CR_VMCALL_NEXT) {
            g_cr.Flags |= QW_HVM_CR_F_UNEXPECTED_EXIT;
            goto done;
        }
        cr_val = 0;
        if (__vmx_vmread((size_t)0x6800, &v) == 0) cr_val = (ULONGLONG)v;
        g_cr.GuestCr0After = cr_val;
        cr_val = 0;
        if (__vmx_vmread((size_t)0x6804, &v) == 0) cr_val = (ULONGLONG)v;
        g_cr.GuestCr4After = cr_val;
        if (g_cr.GuestCr0After != g_cr.GuestCr0Before ||
            g_cr.GuestCr4After != g_cr.GuestCr4Before) {
            g_cr.Flags |= QW_HVM_CR_F_CR_MISMATCH;
            goto done;
        }
        if (!g_guest_save ||
            g_guest_save[QW_HVM_GS_RAX] != QW_HVM_CR_RAX_FINAL ||
            g_guest_save[QW_HVM_GS_RBX] != QW_HVM_CR_RBX_FINAL ||
            g_guest_save[QW_HVM_GS_RCX] != QW_HVM_CR_RCX_FINAL ||
            g_guest_save[QW_HVM_GS_RDX] != QW_HVM_CR_RDX_FINAL ||
            g_guest_save[QW_HVM_GS_RSI] != g_cr.GuestCr0Before ||
            g_guest_save[QW_HVM_GS_RDI] != g_cr.GuestCr4Before ||
            g_guest_save[QW_HVM_GS_RBP] != QW_HVM_CR_RBP_FINAL ||
            g_guest_save[QW_HVM_GS_R8]  != QW_HVM_CR_R8_FINAL ||
            g_guest_save[QW_HVM_GS_R9]  != QW_HVM_CR_R9_FINAL ||
            g_guest_save[QW_HVM_GS_R10] != QW_HVM_CR_R10_FINAL ||
            g_guest_save[QW_HVM_GS_R11] != QW_HVM_CR_R11_FINAL ||
            g_guest_save[QW_HVM_GS_R12] != QW_HVM_CR_R12_FINAL ||
            g_guest_save[QW_HVM_GS_R13] != QW_HVM_CR_R13_FINAL ||
            g_guest_save[QW_HVM_GS_R14] != QW_HVM_CR_R14_FINAL ||
            g_guest_save[QW_HVM_GS_R15] != QW_HVM_CR_R15_FINAL) {
            g_cr.GprMismatches++;
            g_cr.Flags |= QW_HVM_CR_F_GPR_MISMATCH;
            goto done;
        }
        g_cr.Cr0Readback = g_guest_save[QW_HVM_GS_RSI];
        g_cr.Cr4Readback = g_guest_save[QW_HVM_GS_RDI];
        g_cr.GprChecks++;
        g_cr.Flags |= QW_HVM_CR_F_GPR_PRESERVED | QW_HVM_CR_F_CR_UNCHANGED;
        g_cr.VmcallExits++;
        g_cr.ExitsHandled++;
        g_cr.Iterations++;
        if (*(volatile ULONGLONG *)&g_cr.StopRequested != 0) {
            if (g_cr.StopReason == 1) {
                g_cr.Flags |= QW_HVM_CR_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_cr.Iterations >= g_cr.TargetIterations) {
            g_cr.StopReason = 2;
            g_cr.Flags |= QW_HVM_CR_F_AUTO_STOPPED | QW_HVM_CR_F_PERSISTENT_LOOP;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_cr.StopRequested = 1;
            goto done;
        }
        if (__vmx_vmwrite((size_t)0x681E, (size_t)0x400000ULL) != 0) {
            g_cr.Flags |= QW_HVM_CR_F_VMCS_FAULT;
            goto done;
        }
        keep_going = TRUE;
    } else if (reason == 0ULL) {
        g_cr.Flags |= QW_HVM_CR_F_EXCEPTION_EXIT;
        goto done;
    } else {
        g_cr.Flags |= QW_HVM_CR_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (keep_going) {
        g_cr.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_cr.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_cr.VmInstructionError = (ULONGLONG)err;
        }
        g_cr.Flags |= QW_HVM_CR_F_FAIL_VMRESUME;
    }
done:
    QwCrComplete();
}

static VOID QwCrThread(PVOID StartContext)
{
    static const UCHAR cr_guest[] = {
        0x48,0xB9,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0x48,0xBD,0x88,0x88,0x88,0x88,
        0x88,0x88,0x88,0x88,0x49,0xB8,0x99,0x99,0x99,0x99,0x99,0x99,0x99,0x99,0x49,0xB9,
        0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0x49,0xBA,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,
        0xBB,0xBB,0x49,0xBB,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0x49,0xBC,0xDD,0xDD,
        0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0x49,0xBD,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,
        0x49,0xBE,0x44,0x44,0x33,0x33,0x22,0x22,0x11,0x11,0x49,0xBF,0x88,0x88,0x77,0x77,
        0x66,0x66,0x55,0x55,0x0F,0x20,0xC0,0x48,0x89,0xC3,0x48,0x0F,0xBA,0xF0,0x10,0x0F,
        0x22,0xC0,0x0F,0x20,0xC6,0x0F,0x20,0xE0,0x48,0x0F,0xBA,0xF0,0x07,0x0F,0x22,0xE0,
        0x0F,0x20,0xE7,0x48,0xB8,0xC0,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x48,0xBB,0x51,
        0x51,0x51,0x51,0x51,0x51,0x51,0x51,0x48,0xB9,0x22,0x22,0x22,0x22,0x22,0x22,0x22,
        0x22,0x48,0xBA,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x0F,0x01,0xC1,0xEB,0xFE
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_cr.Attempted = 1;
    g_cr.StartTick = __rdtsc();
    g_cr.LastStep = 1;
    g_cr.FieldsWritten = 0;
    g_cr.FieldsVerified = 0;
    g_cr.Flags |= QW_HVM_CR_F_POLICY_ACTIVE;
    if (g_cr.TargetIterations == 0) {
        g_cr.TargetIterations = QW_HVM_CR_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_cr.Flags |= QW_HVM_CR_F_NOT_READY;
        goto early_done;
    }
    if ((g_details.VmxCr0Fixed1 & QW_HVM_CR0_MASK) == 0 ||
        (g_details.VmxCr4Fixed1 & QW_HVM_CR4_MASK) == 0) {
        g_cr.Flags |= QW_HVM_CR_F_MASK_UNAVAILABLE;
        goto early_done;
    }
    if (!QwCaptureVmentryState()) {
        g_cr.Flags |= QW_HVM_CR_F_NOT_READY;
        goto early_done;
    }
    // 客户机 CR0.WP 与 CR4.PGE 置 1 并交由 guest/host mask 保护；
    // read shadow 与访客初值一致，客户机读回看到受保护位仍为 1。
    g_vmentry.GuestCr0 |= QW_HVM_CR0_MASK;
    g_vmentry.GuestCr4 |= QW_HVM_CR4_MASK;
    g_cr.GuestCr0Before = g_vmentry.GuestCr0;
    g_cr.GuestCr0After = g_vmentry.GuestCr0;
    g_cr.GuestCr4Before = g_vmentry.GuestCr4;
    g_cr.GuestCr4After = g_vmentry.GuestCr4;
    g_vmentry.HostRip = (ULONGLONG)(ULONG_PTR)g_exec_stubs + QW_HVM_STUB_HOST_EXIT_PR;
    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlCopyMemory(code_page, cr_guest, sizeof(cr_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_cr.Cr4Before = cr4_before;
    g_cr.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_cr.Flags |= QW_HVM_CR_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_cr.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_cr.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_cr.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_cr.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_cr.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_cr.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_cr.FailedField = fields[i];
            g_cr.Flags |= QW_HVM_CR_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_cr.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_cr.FailedField = fields[i];
            g_cr.Flags |= QW_HVM_CR_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_cr.FieldsVerified++;
    }

    // 阶段十四：配置 CR0/CR4 guest/host mask 与 read shadow 并逐项回读。
    g_cr.LastStep = 5;
    g_cr.Cr0Mask = QW_HVM_CR0_MASK;
    g_cr.Cr0Shadow = g_vmentry.GuestCr0;
    g_cr.Cr4Mask = QW_HVM_CR4_MASK;
    g_cr.Cr4Shadow = g_vmentry.GuestCr4;
    fields[0] = 0x6000ULL; values[0] = g_cr.Cr0Mask;
    fields[1] = 0x6004ULL; values[1] = g_cr.Cr0Shadow;
    fields[2] = 0x6002ULL; values[2] = g_cr.Cr4Mask;
    fields[3] = 0x6006ULL; values[3] = g_cr.Cr4Shadow;
    for (i = 0; i < 4; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_cr.FailedField = fields[i];
            g_cr.Flags |= QW_HVM_CR_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_cr.FieldsWritten++;
    }
    for (i = 0; i < 4; i++) {
        rb = 0;
        rc = __vmx_vmread((size_t)fields[i], &rb);
        if (rc != 0 || (ULONGLONG)rb != values[i]) {
            g_cr.FailedField = fields[i];
            g_cr.Flags |= QW_HVM_CR_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_cr.FieldsVerified++;
    }
    g_cr.Flags |= QW_HVM_CR_F_MASK_READY;
    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwCrExitHandler;
    KeMemoryBarrier();

    g_cr.LastStep = 6;
    *(volatile ULONGLONG *)&g_cr.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_cr.VmLaunchRc = (ULONGLONG)rc;
    g_cr.Flags |= QW_HVM_CR_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_cr.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwCrComplete();

early_done:
    g_cr.EndTick = __rdtsc();
    g_cr.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static BOOLEAN QwExMarkersOk(ULONGLONG rax_expected)
{
    if (!g_guest_save) {
        return FALSE;
    }
    return g_guest_save[QW_HVM_GS_RAX] == rax_expected &&
           g_guest_save[QW_HVM_GS_RBX] == QW_HVM_EX_RBX_FINAL &&
           g_guest_save[QW_HVM_GS_RCX] == QW_HVM_EX_RCX_FINAL &&
           g_guest_save[QW_HVM_GS_RDX] == QW_HVM_EX_RDX_FINAL &&
           g_guest_save[QW_HVM_GS_RSI] == QW_HVM_EX_RSI_FINAL &&
           g_guest_save[QW_HVM_GS_RDI] == QW_HVM_EX_RDI_FINAL &&
           g_guest_save[QW_HVM_GS_RBP] == QW_HVM_EX_RBP_FINAL &&
           g_guest_save[QW_HVM_GS_R8]  == QW_HVM_EX_R8_FINAL &&
           g_guest_save[QW_HVM_GS_R9]  == QW_HVM_EX_R9_FINAL &&
           g_guest_save[QW_HVM_GS_R10] == QW_HVM_EX_R10_FINAL &&
           g_guest_save[QW_HVM_GS_R11] == QW_HVM_EX_R11_FINAL &&
           g_guest_save[QW_HVM_GS_R12] == QW_HVM_EX_R12_FINAL &&
           g_guest_save[QW_HVM_GS_R13] == QW_HVM_EX_R13_FINAL &&
           g_guest_save[QW_HVM_GS_R14] == QW_HVM_EX_R14_FINAL &&
           g_guest_save[QW_HVM_GS_R15] == QW_HVM_EX_R15_FINAL;
}

static VOID QwExComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_ex.Flags, &g_ex.Cr4After);
    g_ex.Running = 0;
    g_ex.EndTick = __rdtsc();
    failure_mask = QW_HVM_EX_F_UNEXPECTED_EXCEPTION | QW_HVM_EX_F_FAIL_VMLAUNCH |
                   QW_HVM_EX_F_FAIL_VMRESUME | QW_HVM_EX_F_ENTRY_FAILURE |
                   QW_HVM_EX_F_UNEXPECTED_EXIT | QW_HVM_EX_F_VMCS_FAULT |
                   QW_HVM_EX_F_BITMAP_MISMATCH | QW_HVM_EX_F_GPR_MISMATCH |
                   QW_HVM_EX_F_EXCEPTION_MISMATCH;
    need_mask = QW_HVM_EX_F_LAUNCHED | QW_HVM_EX_F_EXIT_UD2_FIRST |
                QW_HVM_EX_F_EXIT_UD2_SECOND | QW_HVM_EX_F_EXIT_VMCALL |
                QW_HVM_EX_F_CLEANUP_OK | QW_HVM_EX_F_BITMAP_READY |
                QW_HVM_EX_F_UD2_FIRST_INTERCEPTED | QW_HVM_EX_F_UD2_SECOND_INTERCEPTED |
                QW_HVM_EX_F_VECTOR_MATCH | QW_HVM_EX_F_INTR_INFO_MATCH |
                QW_HVM_EX_F_GPR_PRESERVED | QW_HVM_EX_F_POLICY_ACTIVE |
                QW_HVM_EX_F_PERSISTENT_LOOP | QW_HVM_EX_F_AUTO_STOPPED |
                QW_HVM_EX_F_RIP_MATCH | QW_HVM_EX_F_BITMAP_ACTIVE;
    if ((g_ex.Flags & need_mask) == need_mask &&
        (g_ex.Flags & failure_mask) == 0 &&
        g_ex.TargetIterations > 0 &&
        g_ex.Iterations == g_ex.TargetIterations &&
        g_ex.ExceptionExits == g_ex.TargetIterations * 2ULL &&
        g_ex.Ud2FirstExits == g_ex.TargetIterations &&
        g_ex.Ud2SecondExits == g_ex.TargetIterations &&
        g_ex.VmcallExits == g_ex.TargetIterations &&
        g_ex.ExitCount == g_ex.TargetIterations * 3ULL &&
        g_ex.ExitsHandled == g_ex.ExitCount &&
        g_ex.GprChecks == g_ex.TargetIterations * 3ULL &&
        g_ex.GprMismatches == 0 &&
        g_ex.ExceptionBitmap == QW_HVM_EX_BITMAP &&
        g_ex.BitmapReadback == QW_HVM_EX_BITMAP &&
        g_ex.DefaultBitmap == QW_HVM_EX_BITMAP_DEFAULT &&
        g_ex.Ud2FirstVector == QW_HVM_EX_VECTOR &&
        g_ex.Ud2SecondVector == QW_HVM_EX_VECTOR &&
        g_ex.Ud2FirstIntrInfo == QW_HVM_EX_INTR_EXPECTED &&
        g_ex.Ud2SecondIntrInfo == QW_HVM_EX_INTR_EXPECTED &&
        (g_ex.Ud2FirstRip == QW_HVM_EX_UD2_FIRST_RIP ||
         g_ex.Ud2FirstRip == QW_HVM_EX_UD2_FIRST_NEXT) &&
        (g_ex.Ud2SecondRip == QW_HVM_EX_UD2_SECOND_RIP ||
         g_ex.Ud2SecondRip == QW_HVM_EX_UD2_SECOND_NEXT) &&
        g_ex.FirstExitReason == 0ULL &&
        g_ex.LastExitReason == 18ULL &&
        (g_ex.ReasonBitmap & ((1ULL << 0) | (1ULL << 18))) ==
            ((1ULL << 0) | (1ULL << 18))) {
        g_ex.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_ex.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwExExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG qual = 0;
    ULONGLONG grip = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    ULONGLONG intr = 0;
    ULONGLONG vector = 0;
    BOOLEAN keep_going = FALSE;

    g_ex.Launched = 1;
    g_ex.Flags |= QW_HVM_EX_F_LAUNCHED;
    g_ex.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x6400, &v) == 0) qual = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_ex.LastExitReason = reason;
    if (g_ex.ExitCount == 1) g_ex.FirstExitReason = reason;
    if (reason < 64) g_ex.ReasonBitmap |= (1ULL << reason);
    g_ex.LastGuestRip = grip;
    g_ex.LastQualification = qual;
    g_ex.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_ex.Flags |= QW_HVM_EX_F_ENTRY_FAILURE;
        goto done;
    }

    if (reason == 0ULL) {
        if (__vmx_vmread((size_t)0x4404, &v) != 0) {
            g_ex.Flags |= QW_HVM_EX_F_EXCEPTION_MISMATCH;
            goto done;
        }
        intr = (ULONGLONG)v;
        vector = intr & 0xFFULL;
        if ((intr & QW_HVM_EX_INTR_MASK) != QW_HVM_EX_INTR_EXPECTED) {
            g_ex.Flags |= QW_HVM_EX_F_EXCEPTION_MISMATCH |
                          QW_HVM_EX_F_UNEXPECTED_EXCEPTION;
            goto done;
        }
        g_ex.Flags |= QW_HVM_EX_F_VECTOR_MATCH | QW_HVM_EX_F_INTR_INFO_MATCH;
        if (grip == QW_HVM_EX_UD2_FIRST_RIP || grip == QW_HVM_EX_UD2_FIRST_NEXT) {
            g_ex.Ud2FirstQualification = qual;
            g_ex.Ud2FirstIntrInfo = intr;
            g_ex.Ud2FirstVector = vector;
            g_ex.Ud2FirstRip = grip;
            g_ex.GprChecks++;
            if (!QwExMarkersOk(QW_HVM_EX_RAX_INITIAL)) {
                g_ex.GprMismatches++;
                g_ex.Flags |= QW_HVM_EX_F_GPR_MISMATCH;
                goto done;
            }
            nextrip = (grip == QW_HVM_EX_UD2_FIRST_RIP) ? QW_HVM_EX_UD2_FIRST_NEXT : grip;
            if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
                g_ex.Flags |= QW_HVM_EX_F_VMCS_FAULT;
                goto done;
            }
            g_ex.Ud2FirstExits++;
            g_ex.ExceptionExits++;
            g_ex.ExitsHandled++;
            g_ex.Flags |= QW_HVM_EX_F_EXIT_UD2_FIRST |
                          QW_HVM_EX_F_UD2_FIRST_INTERCEPTED |
                          QW_HVM_EX_F_RIP_MATCH |
                          QW_HVM_EX_F_POLICY_ACTIVE;
            keep_going = TRUE;
        } else if (grip == QW_HVM_EX_UD2_SECOND_RIP || grip == QW_HVM_EX_UD2_SECOND_NEXT) {
            g_ex.Ud2SecondQualification = qual;
            g_ex.Ud2SecondIntrInfo = intr;
            g_ex.Ud2SecondVector = vector;
            g_ex.Ud2SecondRip = grip;
            g_ex.GprChecks++;
            if (!QwExMarkersOk(QW_HVM_EX_RAX_INITIAL)) {
                g_ex.GprMismatches++;
                g_ex.Flags |= QW_HVM_EX_F_GPR_MISMATCH;
                goto done;
            }
            nextrip = (grip == QW_HVM_EX_UD2_SECOND_RIP) ? QW_HVM_EX_UD2_SECOND_NEXT : grip;
            if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
                g_ex.Flags |= QW_HVM_EX_F_VMCS_FAULT;
                goto done;
            }
            g_ex.Ud2SecondExits++;
            g_ex.ExceptionExits++;
            g_ex.ExitsHandled++;
            g_ex.Flags |= QW_HVM_EX_F_EXIT_UD2_SECOND |
                          QW_HVM_EX_F_UD2_SECOND_INTERCEPTED |
                          QW_HVM_EX_F_RIP_MATCH |
                          QW_HVM_EX_F_POLICY_ACTIVE;
            keep_going = TRUE;
        } else {
            g_ex.Flags |= QW_HVM_EX_F_UNEXPECTED_EXCEPTION;
            goto done;
        }
    } else if (reason == 18ULL) {
        g_ex.Flags |= QW_HVM_EX_F_EXIT_VMCALL;
        if (grip != QW_HVM_EX_VMCALL_RIP && grip != QW_HVM_EX_VMCALL_NEXT) {
            g_ex.Flags |= QW_HVM_EX_F_UNEXPECTED_EXIT;
            goto done;
        }
        g_ex.VmcallRip = grip;
        g_ex.GprChecks++;
        if (!QwExMarkersOk(QW_HVM_EX_RAX_FINAL)) {
            g_ex.GprMismatches++;
            g_ex.Flags |= QW_HVM_EX_F_GPR_MISMATCH;
            goto done;
        }
        g_ex.Flags |= QW_HVM_EX_F_GPR_PRESERVED;
        g_ex.VmcallExits++;
        g_ex.ExitsHandled++;
        g_ex.Iterations++;
        if (*(volatile ULONGLONG *)&g_ex.StopRequested != 0) {
            if (g_ex.StopReason == 1) {
                g_ex.Flags |= QW_HVM_EX_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_ex.Iterations >= g_ex.TargetIterations) {
            g_ex.StopReason = 2;
            g_ex.Flags |= QW_HVM_EX_F_AUTO_STOPPED | QW_HVM_EX_F_PERSISTENT_LOOP;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_ex.StopRequested = 1;
            goto done;
        }
        if (__vmx_vmwrite((size_t)0x681E, (size_t)0x400000ULL) != 0) {
            g_ex.Flags |= QW_HVM_EX_F_VMCS_FAULT;
            goto done;
        }
        keep_going = TRUE;
    } else {
        g_ex.Flags |= QW_HVM_EX_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (keep_going) {
        g_ex.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_ex.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_ex.VmInstructionError = (ULONGLONG)err;
        }
        g_ex.Flags |= QW_HVM_EX_F_FAIL_VMRESUME;
    }
done:
    QwExComplete();
}

static VOID QwExThread(PVOID StartContext)
{
    static const UCHAR ex_guest[] = {
        0x48,0xB9,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0x48,0xBD,0x88,0x88,0x88,0x88,
        0x88,0x88,0x88,0x88,0x49,0xB8,0x99,0x99,0x99,0x99,0x99,0x99,0x99,0x99,0x49,0xB9,
        0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0x49,0xBA,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,
        0xBB,0xBB,0x49,0xBB,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0x49,0xBC,0xDD,0xDD,
        0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0x49,0xBD,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,
        0x49,0xBE,0x44,0x44,0x33,0x33,0x22,0x22,0x11,0x11,0x49,0xBF,0x88,0x88,0x77,0x77,
        0x66,0x66,0x55,0x55,0x48,0xB8,0x00,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x48,0xBB,
        0x51,0x51,0x51,0x51,0x51,0x51,0x51,0x51,0x48,0xB9,0x22,0x22,0x22,0x22,0x22,0x22,
        0x22,0x22,0x48,0xBA,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x48,0xBE,0x66,0x66,
        0x66,0x66,0x66,0x66,0x66,0x66,0x48,0xBF,0x77,0x77,0x77,0x77,0x77,0x77,0x77,0x77,
        0x0F,0x0B,0x90,0x0F,0x0B,0x48,0xB8,0xA0,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x0F,
        0x01,0xC1
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_ex.Attempted = 1;
    g_ex.StartTick = __rdtsc();
    g_ex.LastStep = 1;
    g_ex.FieldsWritten = 0;
    g_ex.FieldsVerified = 0;
    g_ex.Flags |= QW_HVM_EX_F_POLICY_ACTIVE;
    if (g_ex.TargetIterations == 0) {
        g_ex.TargetIterations = QW_HVM_EX_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_ex.Flags |= QW_HVM_EX_F_NOT_READY;
        goto early_done;
    }
    if (!QwCaptureVmentryState()) {
        g_ex.Flags |= QW_HVM_EX_F_NOT_READY;
        goto early_done;
    }
    g_ex.Ud2FirstRip = QW_HVM_EX_UD2_FIRST_RIP;
    g_ex.Ud2SecondRip = QW_HVM_EX_UD2_SECOND_RIP;
    g_ex.VmcallRip = QW_HVM_EX_VMCALL_RIP;
    g_vmentry.HostRip = (ULONGLONG)(ULONG_PTR)g_exec_stubs + QW_HVM_STUB_HOST_EXIT_PR;
    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlCopyMemory(code_page, ex_guest, sizeof(ex_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_ex.Cr4Before = cr4_before;
    g_ex.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_ex.Flags |= QW_HVM_EX_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_ex.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_ex.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_ex.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_ex.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_ex.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_ex.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_ex.FailedField = fields[i];
            g_ex.Flags |= QW_HVM_EX_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_ex.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_ex.FailedField = fields[i];
            g_ex.Flags |= QW_HVM_EX_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_ex.FieldsVerified++;
    }

    // 阶段十五：读取默认异常位图（QwBuildVmcsFields 写为全 1），再改写为仅拦截 #UD
    // （向量 6，bit6=0x40）并逐项回读校验。
    g_ex.LastStep = 5;
    rb = 0;
    rc = __vmx_vmread((size_t)0x4004, &rb);
    if (rc != 0 || (ULONGLONG)rb != QW_HVM_EX_BITMAP_DEFAULT) {
        g_ex.FailedField = 0x4004ULL;
        g_ex.Flags |= QW_HVM_EX_F_BITMAP_MISMATCH;
        goto cleanup_fail;
    }
    g_ex.DefaultBitmap = (ULONGLONG)rb;
    g_ex.ExceptionBitmap = QW_HVM_EX_BITMAP;
    rc = __vmx_vmwrite((size_t)0x4004, (size_t)g_ex.ExceptionBitmap);
    if (rc != 0) {
        g_ex.FailedField = 0x4004ULL;
        g_ex.Flags |= QW_HVM_EX_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_ex.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x4004, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_ex.ExceptionBitmap) {
        g_ex.FailedField = 0x4004ULL;
        g_ex.Flags |= QW_HVM_EX_F_BITMAP_MISMATCH;
        goto cleanup_fail;
    }
    g_ex.FieldsVerified++;
    g_ex.BitmapReadback = (ULONGLONG)rb;
    g_ex.Flags |= QW_HVM_EX_F_BITMAP_READY | QW_HVM_EX_F_BITMAP_ACTIVE;
    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwExExitHandler;
    KeMemoryBarrier();

    g_ex.LastStep = 6;
    *(volatile ULONGLONG *)&g_ex.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_ex.VmLaunchRc = (ULONGLONG)rc;
    g_ex.Flags |= QW_HVM_EX_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_ex.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwExComplete();

early_done:
    g_ex.EndTick = __rdtsc();
    g_ex.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwInjComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_inj.Flags, &g_inj.Cr4After);
    g_inj.Running = 0;
    g_inj.EndTick = __rdtsc();
    failure_mask = QW_HVM_INJ_F_COUNTER_MISMATCH | QW_HVM_INJ_F_FRAME_MISMATCH |
                   QW_HVM_INJ_F_FAIL_VMLAUNCH | QW_HVM_INJ_F_FAIL_VMRESUME |
                   QW_HVM_INJ_F_ENTRY_FAILURE | QW_HVM_INJ_F_UNEXPECTED_EXIT |
                   QW_HVM_INJ_F_VMCS_FAULT | QW_HVM_INJ_F_IDT_MISMATCH |
                   QW_HVM_INJ_F_EVENT_INFO_MISMATCH | QW_HVM_INJ_F_RSP_MISMATCH;
    need_mask = QW_HVM_INJ_F_LAUNCHED | QW_HVM_INJ_F_EXIT_VMCALL_HANDLER |
                QW_HVM_INJ_F_CLEANUP_OK | QW_HVM_INJ_F_EVENT_CONFIGURED |
                QW_HVM_INJ_F_EVENT_INJECTED | QW_HVM_INJ_F_IDT_CONFIGURED |
                QW_HVM_INJ_F_HANDLER_MATCH | QW_HVM_INJ_F_HANDLER_COUNTER_MATCH |
                QW_HVM_INJ_F_HANDLER_RETURN_RIP_MATCH |
                QW_HVM_INJ_F_HANDLER_RETURN_CS_MATCH |
                QW_HVM_INJ_F_POLICY_ACTIVE | QW_HVM_INJ_F_PERSISTENT_LOOP |
                QW_HVM_INJ_F_AUTO_STOPPED | QW_HVM_INJ_F_RETURN_FRAME_READY |
                QW_HVM_INJ_F_EVENT_VECTOR_MATCH;
    if ((g_inj.Flags & need_mask) == need_mask &&
        (g_inj.Flags & failure_mask) == 0 &&
        g_inj.TargetIterations > 0 &&
        g_inj.Iterations == g_inj.TargetIterations &&
        g_inj.VmcallExits == g_inj.TargetIterations &&
        g_inj.HandlerDeliveries == g_inj.TargetIterations &&
        g_inj.ExitCount == g_inj.TargetIterations &&
        g_inj.ExitsHandled == g_inj.ExitCount &&
        g_inj.EventInjections == g_inj.TargetIterations &&
        g_inj.HandlerCounter == g_inj.TargetIterations &&
        g_inj.HandlerExpected == g_inj.TargetIterations &&
        g_inj.HandlerReturnRip == QW_HVM_INJ_MAIN_RIP &&
        g_inj.HandlerReturnCs == QW_HVM_INJ_CS_SELECTOR &&
        g_inj.ExceptionBitmap == QW_HVM_INJ_BITMAP &&
        g_inj.EventVector == QW_HVM_INJ_VECTOR &&
        g_inj.EventType == QW_HVM_INJ_TYPE &&
        g_inj.EventIntrInfo == QW_HVM_INJ_INTR_INFO &&
        g_inj.EventIntrInfoReadback == QW_HVM_INJ_INTR_INFO &&
        g_inj.IdtBase == QW_HVM_INJ_IDT_BASE &&
        g_inj.IdtBaseReadback == QW_HVM_INJ_IDT_BASE &&
        g_inj.IdtLimit == QW_HVM_INJ_IDT_LIMIT &&
        g_inj.IdtLimitReadback == QW_HVM_INJ_IDT_LIMIT &&
        g_inj.GuestRipSet == QW_HVM_INJ_MAIN_RIP &&
        g_inj.GuestRspSet == QW_HVM_INJ_STACK_TOP &&
        g_inj.HandlerEntryRip == QW_HVM_INJ_HANDLER_ENTRY &&
        (g_inj.HandlerVmcallRip == QW_HVM_INJ_HANDLER_VMCALL ||
         g_inj.HandlerVmcallRip == QW_HVM_INJ_HANDLER_NEXT) &&
        g_inj.FirstExitReason == 18ULL &&
        g_inj.LastExitReason == 18ULL &&
        (g_inj.ReasonBitmap & (1ULL << 18)) != 0) {
        g_inj.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_inj.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwInjExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG qual = 0;
    ULONGLONG grip = 0;
    ULONGLONG rsp = 0;
    ULONGLONG counter = 0;
    ULONGLONG ret_rip = 0;
    ULONGLONG ret_cs = 0;
    ULONGLONG rflags = 0;
    PUCHAR stack_page;
    BOOLEAN keep_going = FALSE;

    g_inj.Launched = 1;
    g_inj.Flags |= QW_HVM_INJ_F_LAUNCHED;
    g_inj.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x6400, &v) == 0) qual = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    if (__vmx_vmread((size_t)0x681C, &v) == 0) rsp = (ULONGLONG)v;
    g_inj.LastExitReason = reason;
    if (g_inj.ExitCount == 1) g_inj.FirstExitReason = reason;
    if (reason < 64) g_inj.ReasonBitmap |= (1ULL << reason);
    g_inj.LastStep = 6;
    UNREFERENCED_PARAMETER(qual);

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_inj.Flags |= QW_HVM_INJ_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 18ULL) {
        g_inj.Flags |= QW_HVM_INJ_F_UNEXPECTED_EXIT;
        goto done;
    }
    if (grip != QW_HVM_INJ_HANDLER_VMCALL && grip != QW_HVM_INJ_HANDLER_NEXT) {
        g_inj.Flags |= QW_HVM_INJ_F_UNEXPECTED_EXIT;
        goto done;
    }
    g_inj.HandlerVmcallRip = grip;
    g_inj.Flags |= QW_HVM_INJ_F_EXIT_VMCALL_HANDLER | QW_HVM_INJ_F_HANDLER_MATCH;

    // 客户机处理桩在 VMCALL 前对 GVA 0x402800 执行 inc qword ptr，验证 #BP 确实被送到 IDT 处理桩。
    counter = *(volatile ULONGLONG *)((PUCHAR)g_guest_block + 6ULL * PAGE_SIZE + QW_HVM_INJ_COUNTER_OFF);
    g_inj.HandlerCounter = counter;
    g_inj.HandlerExpected = g_inj.Iterations + 1ULL;
    if (counter != g_inj.Iterations + 1ULL) {
        g_inj.Flags |= QW_HVM_INJ_F_COUNTER_MISMATCH;
        goto done;
    }
    g_inj.Flags |= QW_HVM_INJ_F_HANDLER_COUNTER_MATCH;
    g_inj.HandlerDeliveries++;
    g_inj.VmcallExits++;
    g_inj.ExitsHandled++;
    g_inj.Iterations++;

    // 中断门在 64 位模式下向客户机栈压入 SS/RSP/RFLAGS/CS/RIP；校验栈顶返回 RIP=0x400000、CS=0x10。
    g_inj.HandlerLastRsp = rsp;
    if (rsp < QW_HVM_INJ_STACK_BOTTOM || rsp > QW_HVM_INJ_STACK_TOP ||
        ((rsp - 0x401000ULL) & 7ULL) != 0) {
        g_inj.Flags |= QW_HVM_INJ_F_RSP_MISMATCH;
        goto done;
    }
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    ret_rip = *(volatile ULONGLONG *)(stack_page + (rsp - 0x401000ULL));
    ret_cs = *(volatile ULONGLONG *)(stack_page + (rsp - 0x401000ULL) + 8ULL) & 0xFFFFULL;
    g_inj.HandlerReturnRip = ret_rip;
    g_inj.HandlerReturnCs = ret_cs;
    g_inj.Flags |= QW_HVM_INJ_F_RETURN_FRAME_READY;
    if (ret_rip != QW_HVM_INJ_MAIN_RIP) {
        g_inj.Flags |= QW_HVM_INJ_F_FRAME_MISMATCH;
        goto done;
    }
    g_inj.Flags |= QW_HVM_INJ_F_HANDLER_RETURN_RIP_MATCH;
    if (ret_cs != QW_HVM_INJ_CS_SELECTOR) {
        g_inj.Flags |= QW_HVM_INJ_F_FRAME_MISMATCH;
        goto done;
    }
    g_inj.Flags |= QW_HVM_INJ_F_HANDLER_RETURN_CS_MATCH;

    if (*(volatile ULONGLONG *)&g_inj.StopRequested != 0) {
        if (g_inj.StopReason == 1) {
            g_inj.Flags |= QW_HVM_INJ_F_USER_STOPPED;
        }
        goto done;
    }
    if (g_inj.Iterations >= g_inj.TargetIterations) {
        g_inj.StopReason = 2;
        g_inj.Flags |= QW_HVM_INJ_F_AUTO_STOPPED | QW_HVM_INJ_F_PERSISTENT_LOOP;
        KeMemoryBarrier();
        *(volatile ULONGLONG *)&g_inj.StopRequested = 1;
        goto done;
    }

    // 下一轮：恢复 GuestRIP/RSP 并重新写入 VM-entry 中断信息字段（#BP，向量 3，硬件异常类型）。
    if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_INJ_MAIN_RIP) != 0 ||
        __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_INJ_STACK_TOP) != 0 ||
        __vmx_vmwrite((size_t)0x4016, (size_t)QW_HVM_INJ_INTR_INFO) != 0) {
        g_inj.Flags |= QW_HVM_INJ_F_VMCS_FAULT;
        goto done;
    }
    g_inj.EventInjections++;
    g_inj.Flags |= QW_HVM_INJ_F_EVENT_INJECTED;
    keep_going = TRUE;

    if (keep_going) {
        g_inj.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_inj.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_inj.VmInstructionError = (ULONGLONG)err;
        }
        g_inj.Flags |= QW_HVM_INJ_F_FAIL_VMRESUME;
    }
done:
    QwInjComplete();
}

static VOID QwInjThread(PVOID StartContext)
{
    static const UCHAR inj_main[] = {
        0x0F,0x01,0xC1,0xEB,0xFE                         // vmcall; jmp $
    };
    static const UCHAR inj_handler[] = {
        0x48,0xFF,0x04,0x25,0x00,0x28,0x40,0x00,        // inc qword ptr [0x402800]
        0x0F,0x01,0xC1                                   // vmcall @ 0x400208
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    ULONGLONG idt_desc[2];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR data_page;
    PUCHAR stack_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_inj.Attempted = 1;
    g_inj.StartTick = __rdtsc();
    g_inj.LastStep = 1;
    g_inj.FieldsWritten = 0;
    g_inj.FieldsVerified = 0;
    g_inj.Flags |= QW_HVM_INJ_F_POLICY_ACTIVE;
    if (g_inj.TargetIterations == 0) {
        g_inj.TargetIterations = QW_HVM_INJ_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_inj.Flags |= QW_HVM_INJ_F_NOT_READY;
        goto early_done;
    }
    if (!QwCaptureVmentryState()) {
        g_inj.Flags |= QW_HVM_INJ_F_NOT_READY;
        goto early_done;
    }
    g_inj.IdtBase = QW_HVM_INJ_IDT_BASE;
    g_inj.IdtLimit = QW_HVM_INJ_IDT_LIMIT;
    g_inj.ExceptionBitmap = QW_HVM_INJ_BITMAP;
    g_inj.EventVector = QW_HVM_INJ_VECTOR;
    g_inj.EventType = QW_HVM_INJ_TYPE;
    g_inj.EventIntrInfo = QW_HVM_INJ_INTR_INFO;
    g_inj.GuestRipSet = QW_HVM_INJ_MAIN_RIP;
    g_inj.GuestRspSet = QW_HVM_INJ_STACK_TOP;
    g_inj.HandlerEntryRip = QW_HVM_INJ_HANDLER_ENTRY;

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, inj_main, sizeof(inj_main));
    RtlCopyMemory(code_page + 0x200ULL, inj_handler, sizeof(inj_handler));
    // 客户机 64 位中断门：selector=0x10、type_attr=0x8E（64 位中断门，DPL0）、offset=0x400200。
    idt_desc[0] = (QW_HVM_INJ_HANDLER_ENTRY & 0xFFFFULL) |
                  ((QW_HVM_INJ_GATE_SELECTOR & 0xFFFFULL) << 16) |
                  ((QW_HVM_INJ_GATE_TYPE & 0xFFULL) << 40) |
                  (((QW_HVM_INJ_HANDLER_ENTRY >> 16) & 0xFFFFULL) << 48);
    idt_desc[1] = (QW_HVM_INJ_HANDLER_ENTRY >> 32) & 0xFFFFFFFFULL;
    RtlCopyMemory(data_page + QW_HVM_INJ_IDT_OFFSET, idt_desc, sizeof(idt_desc));
    g_inj.Flags |= QW_HVM_INJ_F_IDT_CONFIGURED;
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_inj.Cr4Before = cr4_before;
    g_inj.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_inj.Flags |= QW_HVM_INJ_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_inj.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_inj.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_inj.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_inj.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_inj.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_inj.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_inj.FailedField = fields[i];
            g_inj.Flags |= QW_HVM_INJ_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_inj.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_inj.FailedField = fields[i];
            g_inj.Flags |= QW_HVM_INJ_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_inj.FieldsVerified++;
    }

    // 阶段十六：改写异常位图仅拦截 #UD（bit6=0x40，确保注入的 #BP bit3=0 不被拦截），
    // 并把 Guest IDTR 指向客户机数据页 0x402000（limit 0xFFF），以及 GuestRIP/RSP 与事件注入字段。
    g_inj.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x4004, (size_t)g_inj.ExceptionBitmap);
    if (rc != 0) {
        g_inj.FailedField = 0x4004ULL;
        g_inj.Flags |= QW_HVM_INJ_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_inj.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x4004, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_inj.ExceptionBitmap) {
        g_inj.FailedField = 0x4004ULL;
        g_inj.Flags |= QW_HVM_INJ_F_EVENT_INFO_MISMATCH;
        goto cleanup_fail;
    }
    g_inj.FieldsVerified++;

    rc = __vmx_vmwrite((size_t)0x6818, (size_t)g_inj.IdtBase);
    if (rc != 0) {
        g_inj.FailedField = 0x6818ULL;
        g_inj.Flags |= QW_HVM_INJ_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_inj.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x6818, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_inj.IdtBase) {
        g_inj.FailedField = 0x6818ULL;
        g_inj.Flags |= QW_HVM_INJ_F_IDT_MISMATCH;
        goto cleanup_fail;
    }
    g_inj.IdtBaseReadback = (ULONGLONG)rb;
    g_inj.FieldsVerified++;

    rc = __vmx_vmwrite((size_t)0x4812, (size_t)g_inj.IdtLimit);
    if (rc != 0) {
        g_inj.FailedField = 0x4812ULL;
        g_inj.Flags |= QW_HVM_INJ_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_inj.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x4812, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_inj.IdtLimit) {
        g_inj.FailedField = 0x4812ULL;
        g_inj.Flags |= QW_HVM_INJ_F_IDT_MISMATCH;
        goto cleanup_fail;
    }
    g_inj.IdtLimitReadback = (ULONGLONG)rb;
    g_inj.FieldsVerified++;

    rc = __vmx_vmwrite((size_t)0x681E, (size_t)g_inj.GuestRipSet);
    if (rc != 0) {
        g_inj.FailedField = 0x681EULL;
        g_inj.Flags |= QW_HVM_INJ_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_inj.FieldsWritten++;
    rc = __vmx_vmwrite((size_t)0x681C, (size_t)g_inj.GuestRspSet);
    if (rc != 0) {
        g_inj.FailedField = 0x681CULL;
        g_inj.Flags |= QW_HVM_INJ_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_inj.FieldsWritten++;

    rc = __vmx_vmwrite((size_t)0x4016, (size_t)g_inj.EventIntrInfo);
    if (rc != 0) {
        g_inj.FailedField = 0x4016ULL;
        g_inj.Flags |= QW_HVM_INJ_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_inj.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x4016, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_inj.EventIntrInfo) {
        g_inj.FailedField = 0x4016ULL;
        g_inj.Flags |= QW_HVM_INJ_F_EVENT_INFO_MISMATCH;
        goto cleanup_fail;
    }
    g_inj.EventIntrInfoReadback = (ULONGLONG)rb;
    g_inj.FieldsVerified++;
    g_inj.Flags |= QW_HVM_INJ_F_EVENT_CONFIGURED | QW_HVM_INJ_F_EVENT_VECTOR_MATCH;
    g_inj.EventInjections = 1;
    g_inj.Flags |= QW_HVM_INJ_F_EVENT_INJECTED;
    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwInjExitHandler;
    KeMemoryBarrier();

    g_inj.LastStep = 6;
    *(volatile ULONGLONG *)&g_inj.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_inj.VmLaunchRc = (ULONGLONG)rc;
    g_inj.Flags |= QW_HVM_INJ_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_inj.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwInjComplete();

early_done:
    g_inj.EndTick = __rdtsc();
    g_inj.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}


static VOID QwPauseComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_pause.Flags, &g_pause.Cr4After);
    g_pause.Running = 0;
    g_pause.EndTick = __rdtsc();
    failure_mask = QW_HVM_PAUSE_F_UNSUPPORTED | QW_HVM_PAUSE_F_FAIL_VMLAUNCH |
                   QW_HVM_PAUSE_F_FAIL_VMRESUME | QW_HVM_PAUSE_F_TIMEOUT |
                   QW_HVM_PAUSE_F_ENTRY_FAILURE | QW_HVM_PAUSE_F_UNEXPECTED_EXIT |
                   QW_HVM_PAUSE_F_VMCS_FAULT | QW_HVM_PAUSE_F_CONTROL_MISMATCH |
                   QW_HVM_PAUSE_F_RIP_MISMATCH;
    need_mask = QW_HVM_PAUSE_F_LAUNCHED | QW_HVM_PAUSE_F_EXIT_PAUSE |
                QW_HVM_PAUSE_F_CLEANUP_OK | QW_HVM_PAUSE_F_CONTROL_CONFIGURED |
                QW_HVM_PAUSE_F_EXIT_VMCALL | QW_HVM_PAUSE_F_POLICY_ACTIVE |
                QW_HVM_PAUSE_F_PERSISTENT_LOOP | QW_HVM_PAUSE_F_AUTO_STOPPED |
                QW_HVM_PAUSE_F_VMCALL_RIP_MATCH | QW_HVM_PAUSE_F_ROUND_COMPLETE |
                QW_HVM_PAUSE_F_PAUSE_COUNT_MATCH | QW_HVM_PAUSE_F_STEP_MATCH |
                QW_HVM_PAUSE_F_CONTROL_PATH_OK | QW_HVM_PAUSE_F_PAUSE1_RIP_MATCH |
                QW_HVM_PAUSE_F_PAUSE2_RIP_MATCH | QW_HVM_PAUSE_F_FINAL_ROUND_MATCH;
    if ((g_pause.Flags & need_mask) == need_mask &&
        (g_pause.Flags & failure_mask) == 0 &&
        g_pause.TargetIterations > 0 &&
        g_pause.Iterations == g_pause.TargetIterations &&
        g_pause.PauseExits == g_pause.TargetIterations * QW_HVM_PAUSE_STEPS_PER_ROUND &&
        g_pause.VmcallExits == g_pause.TargetIterations &&
        g_pause.ExitCount == g_pause.PauseExits + g_pause.VmcallExits &&
        g_pause.ExitsHandled == g_pause.ExitCount &&
        g_pause.Entries == g_pause.TargetIterations * QW_HVM_PAUSE_ENTRIES_PER_ROUND &&
        (g_pause.ControlBase & QW_HVM_PAUSE_BIT) == 0 &&
        (g_pause.ControlPause & QW_HVM_PAUSE_BIT) != 0 &&
        g_pause.ControlPause == (g_pause.ControlBase | QW_HVM_PAUSE_BIT) &&
        g_pause.ControlReadback == g_pause.ControlPause &&
        (g_pause.PostExitControl & QW_HVM_PAUSE_BIT) != 0 &&
        (g_pause.PostExitReadback & QW_HVM_PAUSE_BIT) != 0 &&
        g_pause.StepInRound == 0 &&
        g_pause.FirstExitReason == 40ULL &&
        g_pause.LastExitReason == 18ULL &&
        (g_pause.ReasonBitmap & (1ULL << 40)) != 0 &&
        (g_pause.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_pause.GuestRipSet == QW_HVM_PAUSE_GUEST_RIP &&
        g_pause.GuestRspSet == QW_HVM_PAUSE_GUEST_RSP &&
        (g_pause.VmcallRip == QW_HVM_PAUSE_VMCALL_RIP ||
         g_pause.VmcallRip == QW_HVM_PAUSE_VMCALL_NEXT) &&
        (g_pause.Pause1Rip == QW_HVM_PAUSE1_RIP ||
         g_pause.Pause1Rip == QW_HVM_PAUSE1_NEXT) &&
        (g_pause.Pause2Rip == QW_HVM_PAUSE2_RIP ||
         g_pause.Pause2Rip == QW_HVM_PAUSE2_NEXT)) {
        g_pause.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_pause.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwPauseExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_pause.Launched = 1;
    g_pause.Flags |= QW_HVM_PAUSE_F_LAUNCHED;
    g_pause.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_pause.LastExitReason = reason;
    if (g_pause.ExitCount == 1) g_pause.FirstExitReason = reason;
    if (reason < 64) g_pause.ReasonBitmap |= (1ULL << reason);
    g_pause.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_pause.Flags |= QW_HVM_PAUSE_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 40ULL && reason != 18ULL) {
        g_pause.Flags |= QW_HVM_PAUSE_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x401E, &v) != 0) {
        g_pause.FailedField = 0x401EULL;
        g_pause.Flags |= QW_HVM_PAUSE_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_pause.PostExitControl = ctl;
    g_pause.PostExitReadback = ctl;
    if ((ctl & QW_HVM_PAUSE_BIT) == 0) {
        g_pause.FailedField = 0x401EULL;
        g_pause.Flags |= QW_HVM_PAUSE_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 40ULL) {
        g_pause.Flags |= QW_HVM_PAUSE_F_EXIT_PAUSE;
        g_pause.PauseExits++;
        g_pause.StepInRound++;
        if (g_pause.FirstPauseRip == 0) g_pause.FirstPauseRip = grip;
        g_pause.LastPauseRip = grip;
        if (g_pause.StepInRound == 1) {
            if (grip == QW_HVM_PAUSE1_RIP || grip == QW_HVM_PAUSE1_NEXT) {
                g_pause.Pause1Rip = grip;
                g_pause.Flags |= QW_HVM_PAUSE_F_PAUSE1_RIP_MATCH;
                nextrip = QW_HVM_PAUSE1_NEXT;
            } else {
                g_pause.Flags |= QW_HVM_PAUSE_F_RIP_MISMATCH;
                goto done;
            }
        } else if (g_pause.StepInRound == 2) {
            if (grip == QW_HVM_PAUSE2_RIP || grip == QW_HVM_PAUSE2_NEXT) {
                g_pause.Pause2Rip = grip;
                g_pause.Flags |= QW_HVM_PAUSE_F_PAUSE2_RIP_MATCH;
                nextrip = QW_HVM_PAUSE2_NEXT;
            } else {
                g_pause.Flags |= QW_HVM_PAUSE_F_RIP_MISMATCH;
                goto done;
            }
        } else {
            g_pause.Flags |= QW_HVM_PAUSE_F_RIP_MISMATCH;
            goto done;
        }
        g_pause.ExpectedPauseRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_pause.FailedField = 0x681EULL;
            g_pause.Flags |= QW_HVM_PAUSE_F_VMCS_FAULT;
            goto done;
        }
        g_pause.ExitsHandled++;
        g_pause.Entries++;
        g_pause.Flags |= QW_HVM_PAUSE_F_STEP_MATCH | QW_HVM_PAUSE_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_pause.Flags |= QW_HVM_PAUSE_F_EXIT_VMCALL;
        if (grip != QW_HVM_PAUSE_VMCALL_RIP && grip != QW_HVM_PAUSE_VMCALL_NEXT) {
            g_pause.Flags |= QW_HVM_PAUSE_F_RIP_MISMATCH;
            goto done;
        }
        g_pause.VmcallRip = grip;
        g_pause.Flags |= QW_HVM_PAUSE_F_VMCALL_RIP_MATCH;
        if (g_pause.StepInRound != QW_HVM_PAUSE_STEPS_PER_ROUND) {
            g_pause.Flags |= QW_HVM_PAUSE_F_RIP_MISMATCH;
            goto done;
        }
        g_pause.VmcallExits++;
        g_pause.ExitsHandled++;
        g_pause.Iterations++;
        g_pause.StepInRound = 0;
        g_pause.Flags |= QW_HVM_PAUSE_F_ROUND_COMPLETE | QW_HVM_PAUSE_F_PERSISTENT_LOOP;
        if (g_pause.PauseExits != g_pause.Iterations * QW_HVM_PAUSE_STEPS_PER_ROUND) {
            g_pause.Flags |= QW_HVM_PAUSE_F_RIP_MISMATCH;
            goto done;
        }
        g_pause.Flags |= QW_HVM_PAUSE_F_PAUSE_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_pause.StopRequested != 0) {
            if (g_pause.StopReason == 1) {
                g_pause.Flags |= QW_HVM_PAUSE_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_pause.Iterations >= g_pause.TargetIterations) {
            g_pause.StopReason = 2;
            g_pause.Flags |= QW_HVM_PAUSE_F_AUTO_STOPPED;
            if (g_pause.Iterations == g_pause.TargetIterations) {
                g_pause.Flags |= QW_HVM_PAUSE_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_pause.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_PAUSE_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_PAUSE_GUEST_RSP) != 0) {
            g_pause.FailedField = 0x681EULL;
            g_pause.Flags |= QW_HVM_PAUSE_F_VMCS_FAULT;
            goto done;
        }
        g_pause.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_pause.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_pause.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_pause.VmInstructionError = (ULONGLONG)err;
        }
        g_pause.Flags |= QW_HVM_PAUSE_F_FAIL_VMRESUME;
    }
done:
    QwPauseComplete();
}

static VOID QwPauseThread(PVOID StartContext)
{
    static const UCHAR pause_guest[] = {
        0xF3,0x90,                                       // pause @ 0x400000 -> 0x400002
        0xF3,0x90,                                       // pause @ 0x400002 -> 0x400004
        0x0F,0x01,0xC1,                                  // vmcall @ 0x400004 -> 0x400007
        0xEB,0xFE                                        // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_pause.Attempted = 1;
    g_pause.StartTick = __rdtsc();
    g_pause.LastStep = 1;
    g_pause.FieldsWritten = 0;
    g_pause.FieldsVerified = 0;
    g_pause.Flags |= QW_HVM_PAUSE_F_POLICY_ACTIVE;
    if (g_pause.TargetIterations == 0) {
        g_pause.TargetIterations = QW_HVM_PAUSE_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_pause.Flags |= QW_HVM_PAUSE_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBasedCtls2 >> 32) & QW_HVM_PAUSE_BIT) == 0) {
        g_pause.Flags |= QW_HVM_PAUSE_F_UNSUPPORTED;
        goto early_done;
    }
    g_pause.ControlBase = g_plan.SecondaryProcCtls & ~QW_HVM_PAUSE_BIT;
    g_pause.ControlPause = g_pause.ControlBase | QW_HVM_PAUSE_BIT;
    g_pause.GuestRipSet = QW_HVM_PAUSE_GUEST_RIP;
    g_pause.GuestRspSet = QW_HVM_PAUSE_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_pause.Flags |= QW_HVM_PAUSE_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, pause_guest, sizeof(pause_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_pause.Cr4Before = cr4_before;
    g_pause.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_pause.Flags |= QW_HVM_PAUSE_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_pause.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_pause.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_pause.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_pause.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_pause.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_pause.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_pause.FailedField = fields[i];
            g_pause.Flags |= QW_HVM_PAUSE_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_pause.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_pause.FailedField = fields[i];
            g_pause.Flags |= QW_HVM_PAUSE_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_pause.FieldsVerified++;
    }

    g_pause.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x401E, (size_t)g_pause.ControlPause);
    if (rc != 0) {
        g_pause.FailedField = 0x401EULL;
        g_pause.Flags |= QW_HVM_PAUSE_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_pause.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x401E, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_pause.ControlPause) {
        g_pause.FailedField = 0x401EULL;
        g_pause.Flags |= QW_HVM_PAUSE_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_pause.ControlReadback = (ULONGLONG)rb;
    g_pause.FieldsVerified++;
    g_pause.Entries = 1;
    g_pause.Flags |= QW_HVM_PAUSE_F_CONTROL_CONFIGURED | QW_HVM_PAUSE_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwPauseExitHandler;
    KeMemoryBarrier();

    g_pause.LastStep = 6;
    *(volatile ULONGLONG *)&g_pause.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_pause.VmLaunchRc = (ULONGLONG)rc;
    g_pause.Flags |= QW_HVM_PAUSE_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_pause.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwPauseComplete();

early_done:
    g_pause.EndTick = __rdtsc();
    g_pause.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwMwaitComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_mwait.Flags, &g_mwait.Cr4After);
    g_mwait.Running = 0;
    g_mwait.EndTick = __rdtsc();
    failure_mask = QW_HVM_MWAIT_F_UNSUPPORTED | QW_HVM_MWAIT_F_FAIL_VMLAUNCH |
                   QW_HVM_MWAIT_F_FAIL_VMRESUME | QW_HVM_MWAIT_F_TIMEOUT |
                   QW_HVM_MWAIT_F_ENTRY_FAILURE | QW_HVM_MWAIT_F_UNEXPECTED_EXIT |
                   QW_HVM_MWAIT_F_VMCS_FAULT | QW_HVM_MWAIT_F_CONTROL_MISMATCH |
                   QW_HVM_MWAIT_F_RIP_MISMATCH;
    need_mask = QW_HVM_MWAIT_F_LAUNCHED | QW_HVM_MWAIT_F_EXIT_MWAIT |
                QW_HVM_MWAIT_F_CLEANUP_OK | QW_HVM_MWAIT_F_CONTROL_CONFIGURED |
                QW_HVM_MWAIT_F_EXIT_VMCALL | QW_HVM_MWAIT_F_POLICY_ACTIVE |
                QW_HVM_MWAIT_F_PERSISTENT_LOOP | QW_HVM_MWAIT_F_AUTO_STOPPED |
                QW_HVM_MWAIT_F_VMCALL_RIP_MATCH | QW_HVM_MWAIT_F_ROUND_COMPLETE |
                QW_HVM_MWAIT_F_MWAIT_COUNT_MATCH | QW_HVM_MWAIT_F_STEP_MATCH |
                QW_HVM_MWAIT_F_CONTROL_PATH_OK | QW_HVM_MWAIT_F_MWAIT1_RIP_MATCH |
                QW_HVM_MWAIT_F_MWAIT2_RIP_MATCH | QW_HVM_MWAIT_F_FINAL_ROUND_MATCH;
    if ((g_mwait.Flags & need_mask) == need_mask &&
        (g_mwait.Flags & failure_mask) == 0 &&
        g_mwait.TargetIterations > 0 &&
        g_mwait.Iterations == g_mwait.TargetIterations &&
        g_mwait.MwaitExits == g_mwait.TargetIterations * QW_HVM_MWAIT_STEPS_PER_ROUND &&
        g_mwait.VmcallExits == g_mwait.TargetIterations &&
        g_mwait.ExitCount == g_mwait.MwaitExits + g_mwait.VmcallExits &&
        g_mwait.ExitsHandled == g_mwait.ExitCount &&
        g_mwait.Entries == g_mwait.TargetIterations * QW_HVM_MWAIT_ENTRIES_PER_ROUND &&
        (g_mwait.ControlBase & QW_HVM_MWAIT_BIT) == 0 &&
        (g_mwait.ControlMwait & QW_HVM_MWAIT_BIT) != 0 &&
        g_mwait.ControlMwait == (g_mwait.ControlBase | QW_HVM_MWAIT_BIT) &&
        g_mwait.ControlReadback == g_mwait.ControlMwait &&
        (g_mwait.PostExitControl & QW_HVM_MWAIT_BIT) != 0 &&
        (g_mwait.PostExitReadback & QW_HVM_MWAIT_BIT) != 0 &&
        g_mwait.StepInRound == 0 &&
        g_mwait.FirstExitReason == 36ULL &&
        g_mwait.LastExitReason == 18ULL &&
        (g_mwait.ReasonBitmap & (1ULL << 36)) != 0 &&
        (g_mwait.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_mwait.GuestRipSet == QW_HVM_MWAIT_GUEST_RIP &&
        g_mwait.GuestRspSet == QW_HVM_MWAIT_GUEST_RSP &&
        (g_mwait.VmcallRip == QW_HVM_MWAIT_VMCALL_RIP ||
         g_mwait.VmcallRip == QW_HVM_MWAIT_VMCALL_NEXT) &&
        (g_mwait.Mwait1Rip == QW_HVM_MWAIT1_RIP ||
         g_mwait.Mwait1Rip == QW_HVM_MWAIT1_NEXT) &&
        (g_mwait.Mwait2Rip == QW_HVM_MWAIT2_RIP ||
         g_mwait.Mwait2Rip == QW_HVM_MWAIT2_NEXT)) {
        g_mwait.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_mwait.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwMwaitExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_mwait.Launched = 1;
    g_mwait.Flags |= QW_HVM_MWAIT_F_LAUNCHED;
    g_mwait.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_mwait.LastExitReason = reason;
    if (g_mwait.ExitCount == 1) g_mwait.FirstExitReason = reason;
    if (reason < 64) g_mwait.ReasonBitmap |= (1ULL << reason);
    g_mwait.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_mwait.Flags |= QW_HVM_MWAIT_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 36ULL && reason != 18ULL) {
        g_mwait.Flags |= QW_HVM_MWAIT_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x4002, &v) != 0) {
        g_mwait.FailedField = 0x4002ULL;
        g_mwait.Flags |= QW_HVM_MWAIT_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_mwait.PostExitControl = ctl;
    g_mwait.PostExitReadback = ctl;
    if ((ctl & QW_HVM_MWAIT_BIT) == 0) {
        g_mwait.FailedField = 0x4002ULL;
        g_mwait.Flags |= QW_HVM_MWAIT_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 36ULL) {
        g_mwait.Flags |= QW_HVM_MWAIT_F_EXIT_MWAIT;
        g_mwait.MwaitExits++;
        g_mwait.StepInRound++;
        if (g_mwait.FirstMwaitRip == 0) g_mwait.FirstMwaitRip = grip;
        g_mwait.LastMwaitRip = grip;
        if (g_mwait.StepInRound == 1) {
            if (grip == QW_HVM_MWAIT1_RIP || grip == QW_HVM_MWAIT1_NEXT) {
                g_mwait.Mwait1Rip = grip;
                g_mwait.Flags |= QW_HVM_MWAIT_F_MWAIT1_RIP_MATCH;
                nextrip = QW_HVM_MWAIT1_NEXT;
            } else {
                g_mwait.Flags |= QW_HVM_MWAIT_F_RIP_MISMATCH;
                goto done;
            }
        } else if (g_mwait.StepInRound == 2) {
            if (grip == QW_HVM_MWAIT2_RIP || grip == QW_HVM_MWAIT2_NEXT) {
                g_mwait.Mwait2Rip = grip;
                g_mwait.Flags |= QW_HVM_MWAIT_F_MWAIT2_RIP_MATCH;
                nextrip = QW_HVM_MWAIT2_NEXT;
            } else {
                g_mwait.Flags |= QW_HVM_MWAIT_F_RIP_MISMATCH;
                goto done;
            }
        } else {
            g_mwait.Flags |= QW_HVM_MWAIT_F_RIP_MISMATCH;
            goto done;
        }
        g_mwait.ExpectedMwaitRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_mwait.FailedField = 0x681EULL;
            g_mwait.Flags |= QW_HVM_MWAIT_F_VMCS_FAULT;
            goto done;
        }
        g_mwait.ExitsHandled++;
        g_mwait.Entries++;
        g_mwait.Flags |= QW_HVM_MWAIT_F_STEP_MATCH | QW_HVM_MWAIT_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_mwait.Flags |= QW_HVM_MWAIT_F_EXIT_VMCALL;
        if (grip != QW_HVM_MWAIT_VMCALL_RIP && grip != QW_HVM_MWAIT_VMCALL_NEXT) {
            g_mwait.Flags |= QW_HVM_MWAIT_F_RIP_MISMATCH;
            goto done;
        }
        g_mwait.VmcallRip = grip;
        g_mwait.Flags |= QW_HVM_MWAIT_F_VMCALL_RIP_MATCH;
        if (g_mwait.StepInRound != QW_HVM_MWAIT_STEPS_PER_ROUND) {
            g_mwait.Flags |= QW_HVM_MWAIT_F_RIP_MISMATCH;
            goto done;
        }
        g_mwait.VmcallExits++;
        g_mwait.ExitsHandled++;
        g_mwait.Iterations++;
        g_mwait.StepInRound = 0;
        g_mwait.Flags |= QW_HVM_MWAIT_F_ROUND_COMPLETE | QW_HVM_MWAIT_F_PERSISTENT_LOOP;
        if (g_mwait.MwaitExits != g_mwait.Iterations * QW_HVM_MWAIT_STEPS_PER_ROUND) {
            g_mwait.Flags |= QW_HVM_MWAIT_F_RIP_MISMATCH;
            goto done;
        }
        g_mwait.Flags |= QW_HVM_MWAIT_F_MWAIT_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_mwait.StopRequested != 0) {
            if (g_mwait.StopReason == 1) {
                g_mwait.Flags |= QW_HVM_MWAIT_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_mwait.Iterations >= g_mwait.TargetIterations) {
            g_mwait.StopReason = 2;
            g_mwait.Flags |= QW_HVM_MWAIT_F_AUTO_STOPPED;
            if (g_mwait.Iterations == g_mwait.TargetIterations) {
                g_mwait.Flags |= QW_HVM_MWAIT_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_mwait.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_MWAIT_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_MWAIT_GUEST_RSP) != 0) {
            g_mwait.FailedField = 0x681EULL;
            g_mwait.Flags |= QW_HVM_MWAIT_F_VMCS_FAULT;
            goto done;
        }
        g_mwait.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_mwait.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_mwait.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_mwait.VmInstructionError = (ULONGLONG)err;
        }
        g_mwait.Flags |= QW_HVM_MWAIT_F_FAIL_VMRESUME;
    }
done:
    QwMwaitComplete();
}

static VOID QwMwaitThread(PVOID StartContext)
{
    static const UCHAR mwait_guest[] = {
        0x0F,0x01,0xC9,                                  // mwait @ 0x400000 -> 0x400003
        0x0F,0x01,0xC9,                                  // mwait @ 0x400003 -> 0x400006
        0x0F,0x01,0xC1,                                  // vmcall @ 0x400006 -> 0x400009
        0xEB,0xFE                                        // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_mwait.Attempted = 1;
    g_mwait.StartTick = __rdtsc();
    g_mwait.LastStep = 1;
    g_mwait.FieldsWritten = 0;
    g_mwait.FieldsVerified = 0;
    g_mwait.Flags |= QW_HVM_MWAIT_F_POLICY_ACTIVE;
    if (g_mwait.TargetIterations == 0) {
        g_mwait.TargetIterations = QW_HVM_MWAIT_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_mwait.Flags |= QW_HVM_MWAIT_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBased >> 32) & QW_HVM_MWAIT_BIT) == 0) {
        g_mwait.Flags |= QW_HVM_MWAIT_F_UNSUPPORTED;
        goto early_done;
    }
    g_mwait.ControlBase = g_plan.ProcBasedCtls & ~QW_HVM_MWAIT_BIT;
    g_mwait.ControlMwait = g_mwait.ControlBase | QW_HVM_MWAIT_BIT;
    g_mwait.GuestRipSet = QW_HVM_MWAIT_GUEST_RIP;
    g_mwait.GuestRspSet = QW_HVM_MWAIT_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_mwait.Flags |= QW_HVM_MWAIT_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, mwait_guest, sizeof(mwait_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_mwait.Cr4Before = cr4_before;
    g_mwait.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_mwait.Flags |= QW_HVM_MWAIT_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_mwait.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_mwait.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_mwait.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_mwait.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_mwait.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_mwait.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_mwait.FailedField = fields[i];
            g_mwait.Flags |= QW_HVM_MWAIT_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_mwait.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_mwait.FailedField = fields[i];
            g_mwait.Flags |= QW_HVM_MWAIT_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_mwait.FieldsVerified++;
    }

    g_mwait.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x4002, (size_t)g_mwait.ControlMwait);
    if (rc != 0) {
        g_mwait.FailedField = 0x4002ULL;
        g_mwait.Flags |= QW_HVM_MWAIT_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_mwait.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x4002, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_mwait.ControlMwait) {
        g_mwait.FailedField = 0x4002ULL;
        g_mwait.Flags |= QW_HVM_MWAIT_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_mwait.ControlReadback = (ULONGLONG)rb;
    g_mwait.FieldsVerified++;
    g_mwait.Entries = 1;
    g_mwait.Flags |= QW_HVM_MWAIT_F_CONTROL_CONFIGURED | QW_HVM_MWAIT_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwMwaitExitHandler;
    KeMemoryBarrier();

    g_mwait.LastStep = 6;
    *(volatile ULONGLONG *)&g_mwait.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_mwait.VmLaunchRc = (ULONGLONG)rc;
    g_mwait.Flags |= QW_HVM_MWAIT_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_mwait.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwMwaitComplete();

early_done:
    g_mwait.EndTick = __rdtsc();
    g_mwait.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwHltComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_hlt.Flags, &g_hlt.Cr4After);
    g_hlt.Running = 0;
    g_hlt.EndTick = __rdtsc();
    failure_mask = QW_HVM_HLT_F_UNSUPPORTED | QW_HVM_HLT_F_FAIL_VMLAUNCH |
                   QW_HVM_HLT_F_FAIL_VMRESUME | QW_HVM_HLT_F_TIMEOUT |
                   QW_HVM_HLT_F_ENTRY_FAILURE | QW_HVM_HLT_F_UNEXPECTED_EXIT |
                   QW_HVM_HLT_F_VMCS_FAULT | QW_HVM_HLT_F_CONTROL_MISMATCH |
                   QW_HVM_HLT_F_RIP_MISMATCH;
    need_mask = QW_HVM_HLT_F_LAUNCHED | QW_HVM_HLT_F_EXIT_HLT |
                QW_HVM_HLT_F_CLEANUP_OK | QW_HVM_HLT_F_CONTROL_CONFIGURED |
                QW_HVM_HLT_F_EXIT_VMCALL | QW_HVM_HLT_F_POLICY_ACTIVE |
                QW_HVM_HLT_F_PERSISTENT_LOOP | QW_HVM_HLT_F_AUTO_STOPPED |
                QW_HVM_HLT_F_VMCALL_RIP_MATCH | QW_HVM_HLT_F_ROUND_COMPLETE |
                QW_HVM_HLT_F_HLT_COUNT_MATCH | QW_HVM_HLT_F_STEP_MATCH |
                QW_HVM_HLT_F_CONTROL_PATH_OK | QW_HVM_HLT_F_HLT1_RIP_MATCH |
                QW_HVM_HLT_F_HLT2_RIP_MATCH | QW_HVM_HLT_F_FINAL_ROUND_MATCH;
    if ((g_hlt.Flags & need_mask) == need_mask &&
        (g_hlt.Flags & failure_mask) == 0 &&
        g_hlt.TargetIterations > 0 &&
        g_hlt.Iterations == g_hlt.TargetIterations &&
        g_hlt.HltExits == g_hlt.TargetIterations * QW_HVM_HLT_STEPS_PER_ROUND &&
        g_hlt.VmcallExits == g_hlt.TargetIterations &&
        g_hlt.ExitCount == g_hlt.HltExits + g_hlt.VmcallExits &&
        g_hlt.ExitsHandled == g_hlt.ExitCount &&
        g_hlt.Entries == g_hlt.TargetIterations * QW_HVM_HLT_ENTRIES_PER_ROUND &&
        (g_hlt.ControlBase & QW_HVM_HLT_BIT) == 0 &&
        (g_hlt.ControlHlt & QW_HVM_HLT_BIT) != 0 &&
        g_hlt.ControlHlt == (g_hlt.ControlBase | QW_HVM_HLT_BIT) &&
        g_hlt.ControlReadback == g_hlt.ControlHlt &&
        (g_hlt.PostExitControl & QW_HVM_HLT_BIT) != 0 &&
        (g_hlt.PostExitReadback & QW_HVM_HLT_BIT) != 0 &&
        g_hlt.StepInRound == 0 &&
        g_hlt.FirstExitReason == 12ULL &&
        g_hlt.LastExitReason == 18ULL &&
        (g_hlt.ReasonBitmap & (1ULL << 12)) != 0 &&
        (g_hlt.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_hlt.GuestRipSet == QW_HVM_HLT_GUEST_RIP &&
        g_hlt.GuestRspSet == QW_HVM_HLT_GUEST_RSP &&
        (g_hlt.VmcallRip == QW_HVM_HLT_VMCALL_RIP ||
         g_hlt.VmcallRip == QW_HVM_HLT_VMCALL_NEXT) &&
        (g_hlt.Hlt1Rip == QW_HVM_HLT1_RIP ||
         g_hlt.Hlt1Rip == QW_HVM_HLT1_NEXT) &&
        (g_hlt.Hlt2Rip == QW_HVM_HLT2_RIP ||
         g_hlt.Hlt2Rip == QW_HVM_HLT2_NEXT)) {
        g_hlt.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_hlt.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwHltExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_hlt.Launched = 1;
    g_hlt.Flags |= QW_HVM_HLT_F_LAUNCHED;
    g_hlt.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_hlt.LastExitReason = reason;
    if (g_hlt.ExitCount == 1) g_hlt.FirstExitReason = reason;
    if (reason < 64) g_hlt.ReasonBitmap |= (1ULL << reason);
    g_hlt.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_hlt.Flags |= QW_HVM_HLT_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 12ULL && reason != 18ULL) {
        g_hlt.Flags |= QW_HVM_HLT_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x4002, &v) != 0) {
        g_hlt.FailedField = 0x4002ULL;
        g_hlt.Flags |= QW_HVM_HLT_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_hlt.PostExitControl = ctl;
    g_hlt.PostExitReadback = ctl;
    if ((ctl & QW_HVM_HLT_BIT) == 0) {
        g_hlt.FailedField = 0x4002ULL;
        g_hlt.Flags |= QW_HVM_HLT_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 12ULL) {
        g_hlt.Flags |= QW_HVM_HLT_F_EXIT_HLT;
        g_hlt.HltExits++;
        g_hlt.StepInRound++;
        if (g_hlt.FirstHltRip == 0) g_hlt.FirstHltRip = grip;
        g_hlt.LastHltRip = grip;
        if (g_hlt.StepInRound == 1) {
            if (grip == QW_HVM_HLT1_RIP || grip == QW_HVM_HLT1_NEXT) {
                g_hlt.Hlt1Rip = grip;
                g_hlt.Flags |= QW_HVM_HLT_F_HLT1_RIP_MATCH;
                nextrip = QW_HVM_HLT1_NEXT;
            } else {
                g_hlt.Flags |= QW_HVM_HLT_F_RIP_MISMATCH;
                goto done;
            }
        } else if (g_hlt.StepInRound == 2) {
            if (grip == QW_HVM_HLT2_RIP || grip == QW_HVM_HLT2_NEXT) {
                g_hlt.Hlt2Rip = grip;
                g_hlt.Flags |= QW_HVM_HLT_F_HLT2_RIP_MATCH;
                nextrip = QW_HVM_HLT2_NEXT;
            } else {
                g_hlt.Flags |= QW_HVM_HLT_F_RIP_MISMATCH;
                goto done;
            }
        } else {
            g_hlt.Flags |= QW_HVM_HLT_F_RIP_MISMATCH;
            goto done;
        }
        g_hlt.ExpectedHltRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_hlt.FailedField = 0x681EULL;
            g_hlt.Flags |= QW_HVM_HLT_F_VMCS_FAULT;
            goto done;
        }
        g_hlt.ExitsHandled++;
        g_hlt.Entries++;
        g_hlt.Flags |= QW_HVM_HLT_F_STEP_MATCH | QW_HVM_HLT_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_hlt.Flags |= QW_HVM_HLT_F_EXIT_VMCALL;
        if (grip != QW_HVM_HLT_VMCALL_RIP && grip != QW_HVM_HLT_VMCALL_NEXT) {
            g_hlt.Flags |= QW_HVM_HLT_F_RIP_MISMATCH;
            goto done;
        }
        g_hlt.VmcallRip = grip;
        g_hlt.Flags |= QW_HVM_HLT_F_VMCALL_RIP_MATCH;
        if (g_hlt.StepInRound != QW_HVM_HLT_STEPS_PER_ROUND) {
            g_hlt.Flags |= QW_HVM_HLT_F_RIP_MISMATCH;
            goto done;
        }
        g_hlt.VmcallExits++;
        g_hlt.ExitsHandled++;
        g_hlt.Iterations++;
        g_hlt.StepInRound = 0;
        g_hlt.Flags |= QW_HVM_HLT_F_ROUND_COMPLETE | QW_HVM_HLT_F_PERSISTENT_LOOP;
        if (g_hlt.HltExits != g_hlt.Iterations * QW_HVM_HLT_STEPS_PER_ROUND) {
            g_hlt.Flags |= QW_HVM_HLT_F_RIP_MISMATCH;
            goto done;
        }
        g_hlt.Flags |= QW_HVM_HLT_F_HLT_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_hlt.StopRequested != 0) {
            if (g_hlt.StopReason == 1) {
                g_hlt.Flags |= QW_HVM_HLT_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_hlt.Iterations >= g_hlt.TargetIterations) {
            g_hlt.StopReason = 2;
            g_hlt.Flags |= QW_HVM_HLT_F_AUTO_STOPPED;
            if (g_hlt.Iterations == g_hlt.TargetIterations) {
                g_hlt.Flags |= QW_HVM_HLT_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_hlt.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_HLT_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_HLT_GUEST_RSP) != 0) {
            g_hlt.FailedField = 0x681EULL;
            g_hlt.Flags |= QW_HVM_HLT_F_VMCS_FAULT;
            goto done;
        }
        g_hlt.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_hlt.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_hlt.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_hlt.VmInstructionError = (ULONGLONG)err;
        }
        g_hlt.Flags |= QW_HVM_HLT_F_FAIL_VMRESUME;
    }
done:
    QwHltComplete();
}

static VOID QwHltThread(PVOID StartContext)
{
    static const UCHAR hlt_guest[] = {
        0xF4,                                             // hlt @ 0x400000 -> 0x400001
        0xF4,                                             // hlt @ 0x400001 -> 0x400002
        0x0F,0x01,0xC1,                                   // vmcall @ 0x400002 -> 0x400005
        0xEB,0xFE                                         // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_hlt.Attempted = 1;
    g_hlt.StartTick = __rdtsc();
    g_hlt.LastStep = 1;
    g_hlt.FieldsWritten = 0;
    g_hlt.FieldsVerified = 0;
    g_hlt.Flags |= QW_HVM_HLT_F_POLICY_ACTIVE;
    if (g_hlt.TargetIterations == 0) {
        g_hlt.TargetIterations = QW_HVM_HLT_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_hlt.Flags |= QW_HVM_HLT_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBased >> 32) & QW_HVM_HLT_BIT) == 0) {
        g_hlt.Flags |= QW_HVM_HLT_F_UNSUPPORTED;
        goto early_done;
    }
    g_hlt.ControlBase = g_plan.ProcBasedCtls & ~QW_HVM_HLT_BIT;
    g_hlt.ControlHlt = g_hlt.ControlBase | QW_HVM_HLT_BIT;
    g_hlt.GuestRipSet = QW_HVM_HLT_GUEST_RIP;
    g_hlt.GuestRspSet = QW_HVM_HLT_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_hlt.Flags |= QW_HVM_HLT_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, hlt_guest, sizeof(hlt_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_hlt.Cr4Before = cr4_before;
    g_hlt.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_hlt.Flags |= QW_HVM_HLT_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_hlt.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_hlt.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_hlt.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_hlt.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_hlt.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_hlt.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_hlt.FailedField = fields[i];
            g_hlt.Flags |= QW_HVM_HLT_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_hlt.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_hlt.FailedField = fields[i];
            g_hlt.Flags |= QW_HVM_HLT_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_hlt.FieldsVerified++;
    }

    g_hlt.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x4002, (size_t)g_hlt.ControlHlt);
    if (rc != 0) {
        g_hlt.FailedField = 0x4002ULL;
        g_hlt.Flags |= QW_HVM_HLT_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_hlt.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x4002, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_hlt.ControlHlt) {
        g_hlt.FailedField = 0x4002ULL;
        g_hlt.Flags |= QW_HVM_HLT_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_hlt.ControlReadback = (ULONGLONG)rb;
    g_hlt.FieldsVerified++;
    g_hlt.Entries = 1;
    g_hlt.Flags |= QW_HVM_HLT_F_CONTROL_CONFIGURED | QW_HVM_HLT_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwHltExitHandler;
    KeMemoryBarrier();

    g_hlt.LastStep = 6;
    *(volatile ULONGLONG *)&g_hlt.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_hlt.VmLaunchRc = (ULONGLONG)rc;
    g_hlt.Flags |= QW_HVM_HLT_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_hlt.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwHltComplete();

early_done:
    g_hlt.EndTick = __rdtsc();
    g_hlt.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwRdpmcComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_rdpmc.Flags, &g_rdpmc.Cr4After);
    g_rdpmc.Running = 0;
    g_rdpmc.EndTick = __rdtsc();
    failure_mask = QW_HVM_RDPMC_F_UNSUPPORTED | QW_HVM_RDPMC_F_FAIL_VMLAUNCH |
                   QW_HVM_RDPMC_F_FAIL_VMRESUME | QW_HVM_RDPMC_F_TIMEOUT |
                   QW_HVM_RDPMC_F_ENTRY_FAILURE | QW_HVM_RDPMC_F_UNEXPECTED_EXIT |
                   QW_HVM_RDPMC_F_VMCS_FAULT | QW_HVM_RDPMC_F_CONTROL_MISMATCH |
                   QW_HVM_RDPMC_F_RIP_MISMATCH;
    need_mask = QW_HVM_RDPMC_F_LAUNCHED | QW_HVM_RDPMC_F_EXIT_RDPMC |
                QW_HVM_RDPMC_F_CLEANUP_OK | QW_HVM_RDPMC_F_CONTROL_CONFIGURED |
                QW_HVM_RDPMC_F_EXIT_VMCALL | QW_HVM_RDPMC_F_POLICY_ACTIVE |
                QW_HVM_RDPMC_F_PERSISTENT_LOOP | QW_HVM_RDPMC_F_AUTO_STOPPED |
                QW_HVM_RDPMC_F_VMCALL_RIP_MATCH | QW_HVM_RDPMC_F_ROUND_COMPLETE |
                QW_HVM_RDPMC_F_RDPMC_COUNT_MATCH | QW_HVM_RDPMC_F_STEP_MATCH |
                QW_HVM_RDPMC_F_CONTROL_PATH_OK | QW_HVM_RDPMC_F_RDPMC1_RIP_MATCH |
                QW_HVM_RDPMC_F_RDPMC2_RIP_MATCH | QW_HVM_RDPMC_F_FINAL_ROUND_MATCH;
    if ((g_rdpmc.Flags & need_mask) == need_mask &&
        (g_rdpmc.Flags & failure_mask) == 0 &&
        g_rdpmc.TargetIterations > 0 &&
        g_rdpmc.Iterations == g_rdpmc.TargetIterations &&
        g_rdpmc.RdpmcExits == g_rdpmc.TargetIterations * QW_HVM_RDPMC_STEPS_PER_ROUND &&
        g_rdpmc.VmcallExits == g_rdpmc.TargetIterations &&
        g_rdpmc.ExitCount == g_rdpmc.RdpmcExits + g_rdpmc.VmcallExits &&
        g_rdpmc.ExitsHandled == g_rdpmc.ExitCount &&
        g_rdpmc.Entries == g_rdpmc.TargetIterations * QW_HVM_RDPMC_ENTRIES_PER_ROUND &&
        (g_rdpmc.ControlBase & QW_HVM_RDPMC_BIT) == 0 &&
        (g_rdpmc.ControlRdpmc & QW_HVM_RDPMC_BIT) != 0 &&
        g_rdpmc.ControlRdpmc == (g_rdpmc.ControlBase | QW_HVM_RDPMC_BIT) &&
        g_rdpmc.ControlReadback == g_rdpmc.ControlRdpmc &&
        (g_rdpmc.PostExitControl & QW_HVM_RDPMC_BIT) != 0 &&
        (g_rdpmc.PostExitReadback & QW_HVM_RDPMC_BIT) != 0 &&
        g_rdpmc.StepInRound == 0 &&
        g_rdpmc.FirstExitReason == 15ULL &&
        g_rdpmc.LastExitReason == 18ULL &&
        (g_rdpmc.ReasonBitmap & (1ULL << 15)) != 0 &&
        (g_rdpmc.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_rdpmc.GuestRipSet == QW_HVM_RDPMC_GUEST_RIP &&
        g_rdpmc.GuestRspSet == QW_HVM_RDPMC_GUEST_RSP &&
        (g_rdpmc.VmcallRip == QW_HVM_RDPMC_VMCALL_RIP ||
         g_rdpmc.VmcallRip == QW_HVM_RDPMC_VMCALL_NEXT) &&
        (g_rdpmc.Rdpmc1Rip == QW_HVM_RDPMC1_RIP ||
         g_rdpmc.Rdpmc1Rip == QW_HVM_RDPMC1_NEXT) &&
        (g_rdpmc.Rdpmc2Rip == QW_HVM_RDPMC2_RIP ||
         g_rdpmc.Rdpmc2Rip == QW_HVM_RDPMC2_NEXT)) {
        g_rdpmc.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_rdpmc.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwRdpmcExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_rdpmc.Launched = 1;
    g_rdpmc.Flags |= QW_HVM_RDPMC_F_LAUNCHED;
    g_rdpmc.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_rdpmc.LastExitReason = reason;
    if (g_rdpmc.ExitCount == 1) g_rdpmc.FirstExitReason = reason;
    if (reason < 64) g_rdpmc.ReasonBitmap |= (1ULL << reason);
    g_rdpmc.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 15ULL && reason != 18ULL) {
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x4002, &v) != 0) {
        g_rdpmc.FailedField = 0x4002ULL;
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_rdpmc.PostExitControl = ctl;
    g_rdpmc.PostExitReadback = ctl;
    if ((ctl & QW_HVM_RDPMC_BIT) == 0) {
        g_rdpmc.FailedField = 0x4002ULL;
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 15ULL) {
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_EXIT_RDPMC;
        g_rdpmc.RdpmcExits++;
        g_rdpmc.StepInRound++;
        if (g_rdpmc.FirstRdpmcRip == 0) g_rdpmc.FirstRdpmcRip = grip;
        g_rdpmc.LastRdpmcRip = grip;
        if (g_rdpmc.StepInRound == 1) {
            if (grip == QW_HVM_RDPMC1_RIP || grip == QW_HVM_RDPMC1_NEXT) {
                g_rdpmc.Rdpmc1Rip = grip;
                g_rdpmc.Flags |= QW_HVM_RDPMC_F_RDPMC1_RIP_MATCH;
                nextrip = QW_HVM_RDPMC1_NEXT;
            } else {
                g_rdpmc.Flags |= QW_HVM_RDPMC_F_RIP_MISMATCH;
                goto done;
            }
        } else if (g_rdpmc.StepInRound == 2) {
            if (grip == QW_HVM_RDPMC2_RIP || grip == QW_HVM_RDPMC2_NEXT) {
                g_rdpmc.Rdpmc2Rip = grip;
                g_rdpmc.Flags |= QW_HVM_RDPMC_F_RDPMC2_RIP_MATCH;
                nextrip = QW_HVM_RDPMC2_NEXT;
            } else {
                g_rdpmc.Flags |= QW_HVM_RDPMC_F_RIP_MISMATCH;
                goto done;
            }
        } else {
            g_rdpmc.Flags |= QW_HVM_RDPMC_F_RIP_MISMATCH;
            goto done;
        }
        g_rdpmc.ExpectedRdpmcRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_rdpmc.FailedField = 0x681EULL;
            g_rdpmc.Flags |= QW_HVM_RDPMC_F_VMCS_FAULT;
            goto done;
        }
        g_rdpmc.ExitsHandled++;
        g_rdpmc.Entries++;
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_STEP_MATCH | QW_HVM_RDPMC_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_EXIT_VMCALL;
        if (grip != QW_HVM_RDPMC_VMCALL_RIP && grip != QW_HVM_RDPMC_VMCALL_NEXT) {
            g_rdpmc.Flags |= QW_HVM_RDPMC_F_RIP_MISMATCH;
            goto done;
        }
        g_rdpmc.VmcallRip = grip;
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_VMCALL_RIP_MATCH;
        if (g_rdpmc.StepInRound != QW_HVM_RDPMC_STEPS_PER_ROUND) {
            g_rdpmc.Flags |= QW_HVM_RDPMC_F_RIP_MISMATCH;
            goto done;
        }
        g_rdpmc.VmcallExits++;
        g_rdpmc.ExitsHandled++;
        g_rdpmc.Iterations++;
        g_rdpmc.StepInRound = 0;
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_ROUND_COMPLETE | QW_HVM_RDPMC_F_PERSISTENT_LOOP;
        if (g_rdpmc.RdpmcExits != g_rdpmc.Iterations * QW_HVM_RDPMC_STEPS_PER_ROUND) {
            g_rdpmc.Flags |= QW_HVM_RDPMC_F_RIP_MISMATCH;
            goto done;
        }
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_RDPMC_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_rdpmc.StopRequested != 0) {
            if (g_rdpmc.StopReason == 1) {
                g_rdpmc.Flags |= QW_HVM_RDPMC_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_rdpmc.Iterations >= g_rdpmc.TargetIterations) {
            g_rdpmc.StopReason = 2;
            g_rdpmc.Flags |= QW_HVM_RDPMC_F_AUTO_STOPPED;
            if (g_rdpmc.Iterations == g_rdpmc.TargetIterations) {
                g_rdpmc.Flags |= QW_HVM_RDPMC_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_rdpmc.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_RDPMC_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_RDPMC_GUEST_RSP) != 0) {
            g_rdpmc.FailedField = 0x681EULL;
            g_rdpmc.Flags |= QW_HVM_RDPMC_F_VMCS_FAULT;
            goto done;
        }
        g_rdpmc.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_rdpmc.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_rdpmc.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_rdpmc.VmInstructionError = (ULONGLONG)err;
        }
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_FAIL_VMRESUME;
    }
done:
    QwRdpmcComplete();
}

static VOID QwRdpmcThread(PVOID StartContext)
{
    static const UCHAR rdpmc_guest[] = {
        0x0F,0x33,                                       // rdpmc @ 0x400000 -> 0x400002
        0x0F,0x33,                                       // rdpmc @ 0x400002 -> 0x400004
        0x0F,0x01,0xC1,                                  // vmcall @ 0x400004 -> 0x400007
        0xEB,0xFE                                        // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_rdpmc.Attempted = 1;
    g_rdpmc.StartTick = __rdtsc();
    g_rdpmc.LastStep = 1;
    g_rdpmc.FieldsWritten = 0;
    g_rdpmc.FieldsVerified = 0;
    g_rdpmc.Flags |= QW_HVM_RDPMC_F_POLICY_ACTIVE;
    if (g_rdpmc.TargetIterations == 0) {
        g_rdpmc.TargetIterations = QW_HVM_RDPMC_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBased >> 32) & QW_HVM_RDPMC_BIT) == 0) {
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_UNSUPPORTED;
        goto early_done;
    }
    g_rdpmc.ControlBase = g_plan.ProcBasedCtls & ~QW_HVM_RDPMC_BIT;
    g_rdpmc.ControlRdpmc = g_rdpmc.ControlBase | QW_HVM_RDPMC_BIT;
    g_rdpmc.GuestRipSet = QW_HVM_RDPMC_GUEST_RIP;
    g_rdpmc.GuestRspSet = QW_HVM_RDPMC_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, rdpmc_guest, sizeof(rdpmc_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_rdpmc.Cr4Before = cr4_before;
    g_rdpmc.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_rdpmc.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_rdpmc.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_rdpmc.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_rdpmc.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_rdpmc.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_rdpmc.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_rdpmc.FailedField = fields[i];
            g_rdpmc.Flags |= QW_HVM_RDPMC_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_rdpmc.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_rdpmc.FailedField = fields[i];
            g_rdpmc.Flags |= QW_HVM_RDPMC_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_rdpmc.FieldsVerified++;
    }

    g_rdpmc.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x4002, (size_t)g_rdpmc.ControlRdpmc);
    if (rc != 0) {
        g_rdpmc.FailedField = 0x4002ULL;
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_rdpmc.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x4002, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_rdpmc.ControlRdpmc) {
        g_rdpmc.FailedField = 0x4002ULL;
        g_rdpmc.Flags |= QW_HVM_RDPMC_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_rdpmc.ControlReadback = (ULONGLONG)rb;
    g_rdpmc.FieldsVerified++;
    g_rdpmc.Entries = 1;
    g_rdpmc.Flags |= QW_HVM_RDPMC_F_CONTROL_CONFIGURED | QW_HVM_RDPMC_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwRdpmcExitHandler;
    KeMemoryBarrier();

    g_rdpmc.LastStep = 6;
    *(volatile ULONGLONG *)&g_rdpmc.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_rdpmc.VmLaunchRc = (ULONGLONG)rc;
    g_rdpmc.Flags |= QW_HVM_RDPMC_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_rdpmc.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwRdpmcComplete();

early_done:
    g_rdpmc.EndTick = __rdtsc();
    g_rdpmc.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwMonitorComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_monitor.Flags, &g_monitor.Cr4After);
    g_monitor.Running = 0;
    g_monitor.EndTick = __rdtsc();
    failure_mask = QW_HVM_MONITOR_F_UNSUPPORTED | QW_HVM_MONITOR_F_FAIL_VMLAUNCH |
                   QW_HVM_MONITOR_F_FAIL_VMRESUME | QW_HVM_MONITOR_F_TIMEOUT |
                   QW_HVM_MONITOR_F_ENTRY_FAILURE | QW_HVM_MONITOR_F_UNEXPECTED_EXIT |
                   QW_HVM_MONITOR_F_VMCS_FAULT | QW_HVM_MONITOR_F_CONTROL_MISMATCH |
                   QW_HVM_MONITOR_F_RIP_MISMATCH;
    need_mask = QW_HVM_MONITOR_F_LAUNCHED | QW_HVM_MONITOR_F_EXIT_MONITOR |
                QW_HVM_MONITOR_F_CLEANUP_OK | QW_HVM_MONITOR_F_CONTROL_CONFIGURED |
                QW_HVM_MONITOR_F_EXIT_VMCALL | QW_HVM_MONITOR_F_POLICY_ACTIVE |
                QW_HVM_MONITOR_F_PERSISTENT_LOOP | QW_HVM_MONITOR_F_AUTO_STOPPED |
                QW_HVM_MONITOR_F_VMCALL_RIP_MATCH | QW_HVM_MONITOR_F_ROUND_COMPLETE |
                QW_HVM_MONITOR_F_MONITOR_COUNT_MATCH | QW_HVM_MONITOR_F_STEP_MATCH |
                QW_HVM_MONITOR_F_CONTROL_PATH_OK | QW_HVM_MONITOR_F_MONITOR1_RIP_MATCH |
                QW_HVM_MONITOR_F_MONITOR2_RIP_MATCH | QW_HVM_MONITOR_F_FINAL_ROUND_MATCH;
    if ((g_monitor.Flags & need_mask) == need_mask &&
        (g_monitor.Flags & failure_mask) == 0 &&
        g_monitor.TargetIterations > 0 &&
        g_monitor.Iterations == g_monitor.TargetIterations &&
        g_monitor.MonitorExits == g_monitor.TargetIterations * QW_HVM_MONITOR_STEPS_PER_ROUND &&
        g_monitor.VmcallExits == g_monitor.TargetIterations &&
        g_monitor.ExitCount == g_monitor.MonitorExits + g_monitor.VmcallExits &&
        g_monitor.ExitsHandled == g_monitor.ExitCount &&
        g_monitor.Entries == g_monitor.TargetIterations * QW_HVM_MONITOR_ENTRIES_PER_ROUND &&
        (g_monitor.ControlBase & QW_HVM_MONITOR_BIT) == 0 &&
        (g_monitor.ControlMonitor & QW_HVM_MONITOR_BIT) != 0 &&
        g_monitor.ControlMonitor == (g_monitor.ControlBase | QW_HVM_MONITOR_BIT) &&
        g_monitor.ControlReadback == g_monitor.ControlMonitor &&
        (g_monitor.PostExitControl & QW_HVM_MONITOR_BIT) != 0 &&
        (g_monitor.PostExitReadback & QW_HVM_MONITOR_BIT) != 0 &&
        g_monitor.StepInRound == 0 &&
        g_monitor.FirstExitReason == 39ULL &&
        g_monitor.LastExitReason == 18ULL &&
        (g_monitor.ReasonBitmap & (1ULL << 39)) != 0 &&
        (g_monitor.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_monitor.GuestRipSet == QW_HVM_MONITOR_GUEST_RIP &&
        g_monitor.GuestRspSet == QW_HVM_MONITOR_GUEST_RSP &&
        (g_monitor.VmcallRip == QW_HVM_MONITOR_VMCALL_RIP ||
         g_monitor.VmcallRip == QW_HVM_MONITOR_VMCALL_NEXT) &&
        (g_monitor.Monitor1Rip == QW_HVM_MONITOR1_RIP ||
         g_monitor.Monitor1Rip == QW_HVM_MONITOR1_NEXT) &&
        (g_monitor.Monitor2Rip == QW_HVM_MONITOR2_RIP ||
         g_monitor.Monitor2Rip == QW_HVM_MONITOR2_NEXT)) {
        g_monitor.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_monitor.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwMonitorExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_monitor.Launched = 1;
    g_monitor.Flags |= QW_HVM_MONITOR_F_LAUNCHED;
    g_monitor.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_monitor.LastExitReason = reason;
    if (g_monitor.ExitCount == 1) g_monitor.FirstExitReason = reason;
    if (reason < 64) g_monitor.ReasonBitmap |= (1ULL << reason);
    g_monitor.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_monitor.Flags |= QW_HVM_MONITOR_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 39ULL && reason != 18ULL) {
        g_monitor.Flags |= QW_HVM_MONITOR_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x4002, &v) != 0) {
        g_monitor.FailedField = 0x4002ULL;
        g_monitor.Flags |= QW_HVM_MONITOR_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_monitor.PostExitControl = ctl;
    g_monitor.PostExitReadback = ctl;
    if ((ctl & QW_HVM_MONITOR_BIT) == 0) {
        g_monitor.FailedField = 0x4002ULL;
        g_monitor.Flags |= QW_HVM_MONITOR_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 39ULL) {
        g_monitor.Flags |= QW_HVM_MONITOR_F_EXIT_MONITOR;
        g_monitor.MonitorExits++;
        g_monitor.StepInRound++;
        if (g_monitor.FirstMonitorRip == 0) g_monitor.FirstMonitorRip = grip;
        g_monitor.LastMonitorRip = grip;
        if (g_monitor.StepInRound == 1) {
            if (grip == QW_HVM_MONITOR1_RIP || grip == QW_HVM_MONITOR1_NEXT) {
                g_monitor.Monitor1Rip = grip;
                g_monitor.Flags |= QW_HVM_MONITOR_F_MONITOR1_RIP_MATCH;
                nextrip = QW_HVM_MONITOR1_NEXT;
            } else {
                g_monitor.Flags |= QW_HVM_MONITOR_F_RIP_MISMATCH;
                goto done;
            }
        } else if (g_monitor.StepInRound == 2) {
            if (grip == QW_HVM_MONITOR2_RIP || grip == QW_HVM_MONITOR2_NEXT) {
                g_monitor.Monitor2Rip = grip;
                g_monitor.Flags |= QW_HVM_MONITOR_F_MONITOR2_RIP_MATCH;
                nextrip = QW_HVM_MONITOR2_NEXT;
            } else {
                g_monitor.Flags |= QW_HVM_MONITOR_F_RIP_MISMATCH;
                goto done;
            }
        } else {
            g_monitor.Flags |= QW_HVM_MONITOR_F_RIP_MISMATCH;
            goto done;
        }
        g_monitor.ExpectedMonitorRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_monitor.FailedField = 0x681EULL;
            g_monitor.Flags |= QW_HVM_MONITOR_F_VMCS_FAULT;
            goto done;
        }
        g_monitor.ExitsHandled++;
        g_monitor.Entries++;
        g_monitor.Flags |= QW_HVM_MONITOR_F_STEP_MATCH | QW_HVM_MONITOR_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_monitor.Flags |= QW_HVM_MONITOR_F_EXIT_VMCALL;
        if (grip != QW_HVM_MONITOR_VMCALL_RIP && grip != QW_HVM_MONITOR_VMCALL_NEXT) {
            g_monitor.Flags |= QW_HVM_MONITOR_F_RIP_MISMATCH;
            goto done;
        }
        g_monitor.VmcallRip = grip;
        g_monitor.Flags |= QW_HVM_MONITOR_F_VMCALL_RIP_MATCH;
        if (g_monitor.StepInRound != QW_HVM_MONITOR_STEPS_PER_ROUND) {
            g_monitor.Flags |= QW_HVM_MONITOR_F_RIP_MISMATCH;
            goto done;
        }
        g_monitor.VmcallExits++;
        g_monitor.ExitsHandled++;
        g_monitor.Iterations++;
        g_monitor.StepInRound = 0;
        g_monitor.Flags |= QW_HVM_MONITOR_F_ROUND_COMPLETE | QW_HVM_MONITOR_F_PERSISTENT_LOOP;
        if (g_monitor.MonitorExits != g_monitor.Iterations * QW_HVM_MONITOR_STEPS_PER_ROUND) {
            g_monitor.Flags |= QW_HVM_MONITOR_F_RIP_MISMATCH;
            goto done;
        }
        g_monitor.Flags |= QW_HVM_MONITOR_F_MONITOR_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_monitor.StopRequested != 0) {
            if (g_monitor.StopReason == 1) {
                g_monitor.Flags |= QW_HVM_MONITOR_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_monitor.Iterations >= g_monitor.TargetIterations) {
            g_monitor.StopReason = 2;
            g_monitor.Flags |= QW_HVM_MONITOR_F_AUTO_STOPPED;
            if (g_monitor.Iterations == g_monitor.TargetIterations) {
                g_monitor.Flags |= QW_HVM_MONITOR_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_monitor.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_MONITOR_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_MONITOR_GUEST_RSP) != 0) {
            g_monitor.FailedField = 0x681EULL;
            g_monitor.Flags |= QW_HVM_MONITOR_F_VMCS_FAULT;
            goto done;
        }
        g_monitor.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_monitor.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_monitor.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_monitor.VmInstructionError = (ULONGLONG)err;
        }
        g_monitor.Flags |= QW_HVM_MONITOR_F_FAIL_VMRESUME;
    }
done:
    QwMonitorComplete();
}

static VOID QwMonitorThread(PVOID StartContext)
{
    static const UCHAR monitor_guest[] = {
        0xB8,0x00,0x20,0x40,0x00,                         // mov eax,0x402000 @ 0x400000 -> 0x400005
        0x31,0xC9,                                       // xor ecx,ecx @ 0x400005 -> 0x400007
        0x31,0xD2,                                       // xor edx,edx @ 0x400007 -> 0x400009
        0x0F,0x01,0xC8,                                  // monitor @ 0x400009 -> 0x40000C
        0x0F,0x01,0xC8,                                  // monitor @ 0x40000C -> 0x40000F
        0x0F,0x01,0xC1,                                  // vmcall @ 0x40000F -> 0x400012
        0xEB,0xFE                                        // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_monitor.Attempted = 1;
    g_monitor.StartTick = __rdtsc();
    g_monitor.LastStep = 1;
    g_monitor.FieldsWritten = 0;
    g_monitor.FieldsVerified = 0;
    g_monitor.Flags |= QW_HVM_MONITOR_F_POLICY_ACTIVE;
    if (g_monitor.TargetIterations == 0) {
        g_monitor.TargetIterations = QW_HVM_MONITOR_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_monitor.Flags |= QW_HVM_MONITOR_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBased >> 32) & QW_HVM_MONITOR_BIT) == 0) {
        g_monitor.Flags |= QW_HVM_MONITOR_F_UNSUPPORTED;
        goto early_done;
    }
    g_monitor.ControlBase = g_plan.ProcBasedCtls & ~QW_HVM_MONITOR_BIT;
    g_monitor.ControlMonitor = g_monitor.ControlBase | QW_HVM_MONITOR_BIT;
    g_monitor.GuestRipSet = QW_HVM_MONITOR_GUEST_RIP;
    g_monitor.GuestRspSet = QW_HVM_MONITOR_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_monitor.Flags |= QW_HVM_MONITOR_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, monitor_guest, sizeof(monitor_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_monitor.Cr4Before = cr4_before;
    g_monitor.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_monitor.Flags |= QW_HVM_MONITOR_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_monitor.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_monitor.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_monitor.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_monitor.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_monitor.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_monitor.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_monitor.FailedField = fields[i];
            g_monitor.Flags |= QW_HVM_MONITOR_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_monitor.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_monitor.FailedField = fields[i];
            g_monitor.Flags |= QW_HVM_MONITOR_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_monitor.FieldsVerified++;
    }

    g_monitor.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x4002, (size_t)g_monitor.ControlMonitor);
    if (rc != 0) {
        g_monitor.FailedField = 0x4002ULL;
        g_monitor.Flags |= QW_HVM_MONITOR_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_monitor.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x4002, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_monitor.ControlMonitor) {
        g_monitor.FailedField = 0x4002ULL;
        g_monitor.Flags |= QW_HVM_MONITOR_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_monitor.ControlReadback = (ULONGLONG)rb;
    g_monitor.FieldsVerified++;
    g_monitor.Entries = 1;
    g_monitor.Flags |= QW_HVM_MONITOR_F_CONTROL_CONFIGURED | QW_HVM_MONITOR_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwMonitorExitHandler;
    KeMemoryBarrier();

    g_monitor.LastStep = 6;
    *(volatile ULONGLONG *)&g_monitor.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_monitor.VmLaunchRc = (ULONGLONG)rc;
    g_monitor.Flags |= QW_HVM_MONITOR_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_monitor.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwMonitorComplete();

early_done:
    g_monitor.EndTick = __rdtsc();
    g_monitor.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwInvlpgComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_invlpg.Flags, &g_invlpg.Cr4After);
    g_invlpg.Running = 0;
    g_invlpg.EndTick = __rdtsc();
    failure_mask = QW_HVM_INVLPG_F_UNSUPPORTED | QW_HVM_INVLPG_F_FAIL_VMLAUNCH |
                   QW_HVM_INVLPG_F_FAIL_VMRESUME | QW_HVM_INVLPG_F_TIMEOUT |
                   QW_HVM_INVLPG_F_ENTRY_FAILURE | QW_HVM_INVLPG_F_UNEXPECTED_EXIT |
                   QW_HVM_INVLPG_F_VMCS_FAULT | QW_HVM_INVLPG_F_CONTROL_MISMATCH |
                   QW_HVM_INVLPG_F_RIP_MISMATCH;
    need_mask = QW_HVM_INVLPG_F_LAUNCHED | QW_HVM_INVLPG_F_EXIT_INVLPG |
                QW_HVM_INVLPG_F_CLEANUP_OK | QW_HVM_INVLPG_F_CONTROL_CONFIGURED |
                QW_HVM_INVLPG_F_EXIT_VMCALL | QW_HVM_INVLPG_F_POLICY_ACTIVE |
                QW_HVM_INVLPG_F_PERSISTENT_LOOP | QW_HVM_INVLPG_F_AUTO_STOPPED |
                QW_HVM_INVLPG_F_VMCALL_RIP_MATCH | QW_HVM_INVLPG_F_ROUND_COMPLETE |
                QW_HVM_INVLPG_F_INVLPG_COUNT_MATCH | QW_HVM_INVLPG_F_STEP_MATCH |
                QW_HVM_INVLPG_F_CONTROL_PATH_OK | QW_HVM_INVLPG_F_INVLPG1_RIP_MATCH |
                QW_HVM_INVLPG_F_INVLPG2_RIP_MATCH | QW_HVM_INVLPG_F_FINAL_ROUND_MATCH;
    if ((g_invlpg.Flags & need_mask) == need_mask &&
        (g_invlpg.Flags & failure_mask) == 0 &&
        g_invlpg.TargetIterations > 0 &&
        g_invlpg.Iterations == g_invlpg.TargetIterations &&
        g_invlpg.InvlpgExits == g_invlpg.TargetIterations * QW_HVM_INVLPG_STEPS_PER_ROUND &&
        g_invlpg.VmcallExits == g_invlpg.TargetIterations &&
        g_invlpg.ExitCount == g_invlpg.InvlpgExits + g_invlpg.VmcallExits &&
        g_invlpg.ExitsHandled == g_invlpg.ExitCount &&
        g_invlpg.Entries == g_invlpg.TargetIterations * QW_HVM_INVLPG_ENTRIES_PER_ROUND &&
        (g_invlpg.ControlBase & QW_HVM_INVLPG_BIT) == 0 &&
        (g_invlpg.ControlInvlpg & QW_HVM_INVLPG_BIT) != 0 &&
        g_invlpg.ControlInvlpg == (g_invlpg.ControlBase | QW_HVM_INVLPG_BIT) &&
        g_invlpg.ControlReadback == g_invlpg.ControlInvlpg &&
        (g_invlpg.PostExitControl & QW_HVM_INVLPG_BIT) != 0 &&
        (g_invlpg.PostExitReadback & QW_HVM_INVLPG_BIT) != 0 &&
        g_invlpg.StepInRound == 0 &&
        g_invlpg.FirstExitReason == 14ULL &&
        g_invlpg.LastExitReason == 18ULL &&
        (g_invlpg.ReasonBitmap & (1ULL << 14)) != 0 &&
        (g_invlpg.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_invlpg.GuestRipSet == QW_HVM_INVLPG_GUEST_RIP &&
        g_invlpg.GuestRspSet == QW_HVM_INVLPG_GUEST_RSP &&
        (g_invlpg.VmcallRip == QW_HVM_INVLPG_VMCALL_RIP ||
         g_invlpg.VmcallRip == QW_HVM_INVLPG_VMCALL_NEXT) &&
        (g_invlpg.Invlpg1Rip == QW_HVM_INVLPG1_RIP ||
         g_invlpg.Invlpg1Rip == QW_HVM_INVLPG1_NEXT) &&
        (g_invlpg.Invlpg2Rip == QW_HVM_INVLPG2_RIP ||
         g_invlpg.Invlpg2Rip == QW_HVM_INVLPG2_NEXT)) {
        g_invlpg.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_invlpg.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwInvlpgExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_invlpg.Launched = 1;
    g_invlpg.Flags |= QW_HVM_INVLPG_F_LAUNCHED;
    g_invlpg.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_invlpg.LastExitReason = reason;
    if (g_invlpg.ExitCount == 1) g_invlpg.FirstExitReason = reason;
    if (reason < 64) g_invlpg.ReasonBitmap |= (1ULL << reason);
    g_invlpg.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_invlpg.Flags |= QW_HVM_INVLPG_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 14ULL && reason != 18ULL) {
        g_invlpg.Flags |= QW_HVM_INVLPG_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x4002, &v) != 0) {
        g_invlpg.FailedField = 0x4002ULL;
        g_invlpg.Flags |= QW_HVM_INVLPG_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_invlpg.PostExitControl = ctl;
    g_invlpg.PostExitReadback = ctl;
    if ((ctl & QW_HVM_INVLPG_BIT) == 0) {
        g_invlpg.FailedField = 0x4002ULL;
        g_invlpg.Flags |= QW_HVM_INVLPG_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 14ULL) {
        g_invlpg.Flags |= QW_HVM_INVLPG_F_EXIT_INVLPG;
        g_invlpg.InvlpgExits++;
        g_invlpg.StepInRound++;
        if (g_invlpg.FirstInvlpgRip == 0) g_invlpg.FirstInvlpgRip = grip;
        g_invlpg.LastInvlpgRip = grip;
        if (g_invlpg.StepInRound == 1) {
            if (grip == QW_HVM_INVLPG1_RIP || grip == QW_HVM_INVLPG1_NEXT) {
                g_invlpg.Invlpg1Rip = grip;
                g_invlpg.Flags |= QW_HVM_INVLPG_F_INVLPG1_RIP_MATCH;
                nextrip = QW_HVM_INVLPG1_NEXT;
            } else {
                g_invlpg.Flags |= QW_HVM_INVLPG_F_RIP_MISMATCH;
                goto done;
            }
        } else if (g_invlpg.StepInRound == 2) {
            if (grip == QW_HVM_INVLPG2_RIP || grip == QW_HVM_INVLPG2_NEXT) {
                g_invlpg.Invlpg2Rip = grip;
                g_invlpg.Flags |= QW_HVM_INVLPG_F_INVLPG2_RIP_MATCH;
                nextrip = QW_HVM_INVLPG2_NEXT;
            } else {
                g_invlpg.Flags |= QW_HVM_INVLPG_F_RIP_MISMATCH;
                goto done;
            }
        } else {
            g_invlpg.Flags |= QW_HVM_INVLPG_F_RIP_MISMATCH;
            goto done;
        }
        g_invlpg.ExpectedInvlpgRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_invlpg.FailedField = 0x681EULL;
            g_invlpg.Flags |= QW_HVM_INVLPG_F_VMCS_FAULT;
            goto done;
        }
        g_invlpg.ExitsHandled++;
        g_invlpg.Entries++;
        g_invlpg.Flags |= QW_HVM_INVLPG_F_STEP_MATCH | QW_HVM_INVLPG_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_invlpg.Flags |= QW_HVM_INVLPG_F_EXIT_VMCALL;
        if (grip != QW_HVM_INVLPG_VMCALL_RIP && grip != QW_HVM_INVLPG_VMCALL_NEXT) {
            g_invlpg.Flags |= QW_HVM_INVLPG_F_RIP_MISMATCH;
            goto done;
        }
        g_invlpg.VmcallRip = grip;
        g_invlpg.Flags |= QW_HVM_INVLPG_F_VMCALL_RIP_MATCH;
        if (g_invlpg.StepInRound != QW_HVM_INVLPG_STEPS_PER_ROUND) {
            g_invlpg.Flags |= QW_HVM_INVLPG_F_RIP_MISMATCH;
            goto done;
        }
        g_invlpg.VmcallExits++;
        g_invlpg.ExitsHandled++;
        g_invlpg.Iterations++;
        g_invlpg.StepInRound = 0;
        g_invlpg.Flags |= QW_HVM_INVLPG_F_ROUND_COMPLETE | QW_HVM_INVLPG_F_PERSISTENT_LOOP;
        if (g_invlpg.InvlpgExits != g_invlpg.Iterations * QW_HVM_INVLPG_STEPS_PER_ROUND) {
            g_invlpg.Flags |= QW_HVM_INVLPG_F_RIP_MISMATCH;
            goto done;
        }
        g_invlpg.Flags |= QW_HVM_INVLPG_F_INVLPG_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_invlpg.StopRequested != 0) {
            if (g_invlpg.StopReason == 1) {
                g_invlpg.Flags |= QW_HVM_INVLPG_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_invlpg.Iterations >= g_invlpg.TargetIterations) {
            g_invlpg.StopReason = 2;
            g_invlpg.Flags |= QW_HVM_INVLPG_F_AUTO_STOPPED;
            if (g_invlpg.Iterations == g_invlpg.TargetIterations) {
                g_invlpg.Flags |= QW_HVM_INVLPG_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_invlpg.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_INVLPG_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_INVLPG_GUEST_RSP) != 0) {
            g_invlpg.FailedField = 0x681EULL;
            g_invlpg.Flags |= QW_HVM_INVLPG_F_VMCS_FAULT;
            goto done;
        }
        g_invlpg.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_invlpg.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_invlpg.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_invlpg.VmInstructionError = (ULONGLONG)err;
        }
        g_invlpg.Flags |= QW_HVM_INVLPG_F_FAIL_VMRESUME;
    }
done:
    QwInvlpgComplete();
}

static VOID QwInvlpgThread(PVOID StartContext)
{
    static const UCHAR invlpg_guest[] = {
        0xB8,0x00,0x00,0x40,0x00,                         // mov eax,0x400000 @ 0x400000 -> 0x400005
        0x0F,0x01,0x38,                                  // invlpg [rax] @ 0x400005 -> 0x400008
        0x0F,0x01,0x38,                                  // invlpg [rax] @ 0x400008 -> 0x40000B
        0x0F,0x01,0xC1,                                  // vmcall @ 0x40000B -> 0x40000E
        0xEB,0xFE                                        // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_invlpg.Attempted = 1;
    g_invlpg.StartTick = __rdtsc();
    g_invlpg.LastStep = 1;
    g_invlpg.FieldsWritten = 0;
    g_invlpg.FieldsVerified = 0;
    g_invlpg.Flags |= QW_HVM_INVLPG_F_POLICY_ACTIVE;
    if (g_invlpg.TargetIterations == 0) {
        g_invlpg.TargetIterations = QW_HVM_INVLPG_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_invlpg.Flags |= QW_HVM_INVLPG_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBased >> 32) & QW_HVM_INVLPG_BIT) == 0) {
        g_invlpg.Flags |= QW_HVM_INVLPG_F_UNSUPPORTED;
        goto early_done;
    }
    g_invlpg.ControlBase = g_plan.ProcBasedCtls & ~QW_HVM_INVLPG_BIT;
    g_invlpg.ControlInvlpg = g_invlpg.ControlBase | QW_HVM_INVLPG_BIT;
    g_invlpg.GuestRipSet = QW_HVM_INVLPG_GUEST_RIP;
    g_invlpg.GuestRspSet = QW_HVM_INVLPG_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_invlpg.Flags |= QW_HVM_INVLPG_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, invlpg_guest, sizeof(invlpg_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_invlpg.Cr4Before = cr4_before;
    g_invlpg.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_invlpg.Flags |= QW_HVM_INVLPG_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_invlpg.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_invlpg.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_invlpg.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_invlpg.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_invlpg.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_invlpg.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_invlpg.FailedField = fields[i];
            g_invlpg.Flags |= QW_HVM_INVLPG_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_invlpg.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_invlpg.FailedField = fields[i];
            g_invlpg.Flags |= QW_HVM_INVLPG_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_invlpg.FieldsVerified++;
    }

    g_invlpg.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x4002, (size_t)g_invlpg.ControlInvlpg);
    if (rc != 0) {
        g_invlpg.FailedField = 0x4002ULL;
        g_invlpg.Flags |= QW_HVM_INVLPG_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_invlpg.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x4002, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_invlpg.ControlInvlpg) {
        g_invlpg.FailedField = 0x4002ULL;
        g_invlpg.Flags |= QW_HVM_INVLPG_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_invlpg.ControlReadback = (ULONGLONG)rb;
    g_invlpg.FieldsVerified++;
    g_invlpg.Entries = 1;
    g_invlpg.Flags |= QW_HVM_INVLPG_F_CONTROL_CONFIGURED | QW_HVM_INVLPG_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwInvlpgExitHandler;
    KeMemoryBarrier();

    g_invlpg.LastStep = 6;
    *(volatile ULONGLONG *)&g_invlpg.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_invlpg.VmLaunchRc = (ULONGLONG)rc;
    g_invlpg.Flags |= QW_HVM_INVLPG_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_invlpg.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwInvlpgComplete();

early_done:
    g_invlpg.EndTick = __rdtsc();
    g_invlpg.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwRdtscComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_rdtsc.Flags, &g_rdtsc.Cr4After);
    g_rdtsc.Running = 0;
    g_rdtsc.EndTick = __rdtsc();
    failure_mask = QW_HVM_RDTSC_F_UNSUPPORTED | QW_HVM_RDTSC_F_FAIL_VMLAUNCH |
                   QW_HVM_RDTSC_F_FAIL_VMRESUME | QW_HVM_RDTSC_F_TIMEOUT |
                   QW_HVM_RDTSC_F_ENTRY_FAILURE | QW_HVM_RDTSC_F_UNEXPECTED_EXIT |
                   QW_HVM_RDTSC_F_VMCS_FAULT | QW_HVM_RDTSC_F_CONTROL_MISMATCH |
                   QW_HVM_RDTSC_F_RIP_MISMATCH | QW_HVM_RDTSC_F_GPR_MISMATCH;
    need_mask = QW_HVM_RDTSC_F_LAUNCHED | QW_HVM_RDTSC_F_EXIT_RDTSC |
                QW_HVM_RDTSC_F_CLEANUP_OK | QW_HVM_RDTSC_F_CONTROL_CONFIGURED |
                QW_HVM_RDTSC_F_EXIT_VMCALL | QW_HVM_RDTSC_F_POLICY_ACTIVE |
                QW_HVM_RDTSC_F_PERSISTENT_LOOP | QW_HVM_RDTSC_F_AUTO_STOPPED |
                QW_HVM_RDTSC_F_VMCALL_RIP_MATCH | QW_HVM_RDTSC_F_ROUND_COMPLETE |
                QW_HVM_RDTSC_F_RDTSC_COUNT_MATCH | QW_HVM_RDTSC_F_STEP_MATCH |
                QW_HVM_RDTSC_F_CONTROL_PATH_OK | QW_HVM_RDTSC_F_RDTSC_RIP_MATCH |
                QW_HVM_RDTSC_F_EMULATED_RAX_MATCH | QW_HVM_RDTSC_F_EMULATED_RDX_MATCH |
                QW_HVM_RDTSC_F_GPR_PRESERVED | QW_HVM_RDTSC_F_FINAL_ROUND_MATCH;
    if ((g_rdtsc.Flags & need_mask) == need_mask &&
        (g_rdtsc.Flags & failure_mask) == 0 &&
        g_rdtsc.TargetIterations > 0 &&
        g_rdtsc.Iterations == g_rdtsc.TargetIterations &&
        g_rdtsc.RdtscExits == g_rdtsc.TargetIterations &&
        g_rdtsc.VmcallExits == g_rdtsc.TargetIterations &&
        g_rdtsc.ExitCount == g_rdtsc.RdtscExits + g_rdtsc.VmcallExits &&
        g_rdtsc.ExitsHandled == g_rdtsc.ExitCount &&
        g_rdtsc.Entries == g_rdtsc.TargetIterations * QW_HVM_RDTSC_ENTRIES_PER_ROUND &&
        g_rdtsc.StepInRound == 0 &&
        (g_rdtsc.ControlBase & QW_HVM_RDTSC_BIT) == 0 &&
        (g_rdtsc.ControlRdtsc & QW_HVM_RDTSC_BIT) != 0 &&
        g_rdtsc.ControlRdtsc == (g_rdtsc.ControlBase | QW_HVM_RDTSC_BIT) &&
        g_rdtsc.ControlReadback == g_rdtsc.ControlRdtsc &&
        (g_rdtsc.PostExitControl & QW_HVM_RDTSC_BIT) != 0 &&
        (g_rdtsc.PostExitReadback & QW_HVM_RDTSC_BIT) != 0 &&
        g_rdtsc.FirstExitReason == 16ULL &&
        g_rdtsc.LastExitReason == 18ULL &&
        (g_rdtsc.ReasonBitmap & (1ULL << 16)) != 0 &&
        (g_rdtsc.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_rdtsc.GuestRipSet == QW_HVM_RDTSC_GUEST_RIP &&
        g_rdtsc.GuestRspSet == QW_HVM_RDTSC_GUEST_RSP &&
        (g_rdtsc.RdtscRip == QW_HVM_RDTSC_RDTSC_RIP ||
         g_rdtsc.RdtscRip == QW_HVM_RDTSC_RDTSC_NEXT) &&
        (g_rdtsc.VmcallRip == QW_HVM_RDTSC_VMCALL_RIP ||
         g_rdtsc.VmcallRip == QW_HVM_RDTSC_VMCALL_NEXT) &&
        g_rdtsc.GprChecks == g_rdtsc.TargetIterations &&
        g_rdtsc.GprMismatches == 0 &&
        g_rdtsc.EmulatedRax == QW_HVM_RDTSC_EMU_RAX &&
        g_rdtsc.EmulatedRdx == QW_HVM_RDTSC_EMU_RDX &&
        g_rdtsc.ObservedRax == QW_HVM_RDTSC_EMU_RAX &&
        g_rdtsc.ObservedRdx == QW_HVM_RDTSC_EMU_RDX) {
        g_rdtsc.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_rdtsc.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwRdtscExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_rdtsc.Launched = 1;
    g_rdtsc.Flags |= QW_HVM_RDTSC_F_LAUNCHED;
    g_rdtsc.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_rdtsc.LastExitReason = reason;
    if (g_rdtsc.ExitCount == 1) g_rdtsc.FirstExitReason = reason;
    if (reason < 64) g_rdtsc.ReasonBitmap |= (1ULL << reason);
    g_rdtsc.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 16ULL && reason != 18ULL) {
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x4002, &v) != 0) {
        g_rdtsc.FailedField = 0x4002ULL;
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_rdtsc.PostExitControl = ctl;
    g_rdtsc.PostExitReadback = ctl;
    if ((ctl & QW_HVM_RDTSC_BIT) == 0) {
        g_rdtsc.FailedField = 0x4002ULL;
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 16ULL) {
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_EXIT_RDTSC;
        g_rdtsc.RdtscExits++;
        g_rdtsc.StepInRound++;
        if (g_rdtsc.StepInRound != QW_HVM_RDTSC_STEPS_PER_ROUND) {
            g_rdtsc.Flags |= QW_HVM_RDTSC_F_RIP_MISMATCH;
            goto done;
        }
        if (grip != QW_HVM_RDTSC_RDTSC_RIP && grip != QW_HVM_RDTSC_RDTSC_NEXT) {
            g_rdtsc.Flags |= QW_HVM_RDTSC_F_RIP_MISMATCH;
            goto done;
        }
        g_rdtsc.RdtscRip = grip;
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_RDTSC_RIP_MATCH;
        if (g_guest_save[QW_HVM_GS_RAX] != QW_HVM_RDTSC_RAX_INITIAL ||
            g_guest_save[QW_HVM_GS_RDX] != QW_HVM_RDTSC_RDX_INITIAL) {
            g_rdtsc.GprMismatches++;
            g_rdtsc.Flags |= QW_HVM_RDTSC_F_GPR_MISMATCH;
            goto done;
        }
        g_rdtsc.InitialRax = g_guest_save[QW_HVM_GS_RAX];
        g_rdtsc.InitialRdx = g_guest_save[QW_HVM_GS_RDX];
        g_rdtsc.EmulatedRax = QW_HVM_RDTSC_EMU_RAX;
        g_rdtsc.EmulatedRdx = QW_HVM_RDTSC_EMU_RDX;
        g_guest_save[QW_HVM_GS_RAX] = g_rdtsc.EmulatedRax;
        g_guest_save[QW_HVM_GS_RDX] = g_rdtsc.EmulatedRdx;
        nextrip = (grip == QW_HVM_RDTSC_RDTSC_RIP) ? QW_HVM_RDTSC_RDTSC_NEXT : grip;
        g_rdtsc.ExpectedRdtscRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_rdtsc.FailedField = 0x681EULL;
            g_rdtsc.Flags |= QW_HVM_RDTSC_F_VMCS_FAULT;
            goto done;
        }
        g_rdtsc.ExitsHandled++;
        g_rdtsc.Entries++;
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_STEP_MATCH | QW_HVM_RDTSC_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_EXIT_VMCALL;
        if (grip != QW_HVM_RDTSC_VMCALL_RIP && grip != QW_HVM_RDTSC_VMCALL_NEXT) {
            g_rdtsc.Flags |= QW_HVM_RDTSC_F_RIP_MISMATCH;
            goto done;
        }
        g_rdtsc.VmcallRip = grip;
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_VMCALL_RIP_MATCH;
        if (g_rdtsc.StepInRound != QW_HVM_RDTSC_STEPS_PER_ROUND) {
            g_rdtsc.Flags |= QW_HVM_RDTSC_F_RIP_MISMATCH;
            goto done;
        }
        if (g_guest_save[QW_HVM_GS_RAX] != QW_HVM_RDTSC_RAX_FINAL ||
            g_guest_save[QW_HVM_GS_RDX] != QW_HVM_RDTSC_RDX_FINAL ||
            g_guest_save[QW_HVM_GS_RBX] != QW_HVM_RDTSC_EMU_RAX ||
            g_guest_save[QW_HVM_GS_RSI] != QW_HVM_RDTSC_EMU_RDX ||
            g_guest_save[QW_HVM_GS_RCX] != QW_HVM_RDTSC_RCX_MARKER ||
            g_guest_save[QW_HVM_GS_RDI] != 0x7777777777777777ULL ||
            g_guest_save[QW_HVM_GS_RBP] != 0x8888888888888888ULL ||
            g_guest_save[QW_HVM_GS_R8]  != 0x9999999999999999ULL ||
            g_guest_save[QW_HVM_GS_R9]  != 0xAAAAAAAAAAAAAAAAULL ||
            g_guest_save[QW_HVM_GS_R10] != 0xBBBBBBBBBBBBBBBBULL ||
            g_guest_save[QW_HVM_GS_R11] != 0xCCCCCCCCCCCCCCCCULL ||
            g_guest_save[QW_HVM_GS_R12] != 0xDDDDDDDDDDDDDDDDULL ||
            g_guest_save[QW_HVM_GS_R13] != 0xEEEEEEEEEEEEEEEEULL ||
            g_guest_save[QW_HVM_GS_R14] != 0x1111222233334444ULL ||
            g_guest_save[QW_HVM_GS_R15] != 0x5555666677778888ULL) {
            g_rdtsc.GprMismatches++;
            g_rdtsc.Flags |= QW_HVM_RDTSC_F_GPR_MISMATCH;
            goto done;
        }
        g_rdtsc.ObservedRax = g_guest_save[QW_HVM_GS_RBX];
        g_rdtsc.ObservedRdx = g_guest_save[QW_HVM_GS_RSI];
        g_rdtsc.GprChecks++;
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_GPR_PRESERVED |
                         QW_HVM_RDTSC_F_EMULATED_RAX_MATCH |
                         QW_HVM_RDTSC_F_EMULATED_RDX_MATCH;
        g_rdtsc.VmcallExits++;
        g_rdtsc.ExitsHandled++;
        g_rdtsc.Iterations++;
        g_rdtsc.StepInRound = 0;
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_ROUND_COMPLETE | QW_HVM_RDTSC_F_PERSISTENT_LOOP;
        if (g_rdtsc.RdtscExits != g_rdtsc.Iterations * QW_HVM_RDTSC_STEPS_PER_ROUND) {
            g_rdtsc.Flags |= QW_HVM_RDTSC_F_RIP_MISMATCH;
            goto done;
        }
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_RDTSC_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_rdtsc.StopRequested != 0) {
            if (g_rdtsc.StopReason == 1) {
                g_rdtsc.Flags |= QW_HVM_RDTSC_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_rdtsc.Iterations >= g_rdtsc.TargetIterations) {
            g_rdtsc.StopReason = 2;
            g_rdtsc.Flags |= QW_HVM_RDTSC_F_AUTO_STOPPED;
            if (g_rdtsc.Iterations == g_rdtsc.TargetIterations) {
                g_rdtsc.Flags |= QW_HVM_RDTSC_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_rdtsc.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_RDTSC_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_RDTSC_GUEST_RSP) != 0) {
            g_rdtsc.FailedField = 0x681EULL;
            g_rdtsc.Flags |= QW_HVM_RDTSC_F_VMCS_FAULT;
            goto done;
        }
        g_rdtsc.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_rdtsc.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_rdtsc.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_rdtsc.VmInstructionError = (ULONGLONG)err;
        }
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_FAIL_VMRESUME;
    }
done:
    QwRdtscComplete();
}

static VOID QwRdtscThread(PVOID StartContext)
{
    static const UCHAR rdtsc_guest[] = {
        0x48,0xB8,0x00,0x11,0x11,0x11,0x11,0x11,0x11,0x11, // mov rax,0x1111111111111100 @0x00
        0x48,0xBA,0x00,0x22,0x22,0x22,0x22,0x22,0x22,0x22, // mov rdx,0x2222222222222200 @0x0A
        0x0F,0x31,                                           // rdtsc @0x14 -> 0x16
        0x48,0x89,0xC3,                                     // mov rbx,rax @0x16
        0x48,0x89,0xD6,                                     // mov rsi,rdx @0x19
        0xB8,0xEF,0xBE,0xAD,0xDE,                           // mov eax,0xDEADBEEF @0x1C
        0xBA,0xBE,0xBA,0xFE,0xCA,                           // mov edx,0xCAFEBABE @0x21
        0x48,0xB9,0xA1,0xA1,0xA1,0xA1,0xA1,0xA1,0xA1,0xA1,   // mov rcx,0xA1A1... @0x26
        0x48,0xBF,0x77,0x77,0x77,0x77,0x77,0x77,0x77,0x77,   // mov rdi,0x7777... @0x30
        0x48,0xBD,0x88,0x88,0x88,0x88,0x88,0x88,0x88,0x88,   // mov rbp,0x8888... @0x3A
        0x49,0xB8,0x99,0x99,0x99,0x99,0x99,0x99,0x99,0x99,   // mov r8,0x9999... @0x44
        0x49,0xB9,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,   // mov r9,0xAAAA... @0x4E
        0x49,0xBA,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,   // mov r10,0xBBBB... @0x58
        0x49,0xBB,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,   // mov r11,0xCCCC... @0x62
        0x49,0xBC,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,   // mov r12,0xDDDD... @0x6C
        0x49,0xBD,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE,   // mov r13,0xEEEE... @0x76
        0x49,0xBE,0x44,0x44,0x33,0x33,0x22,0x22,0x11,0x11,   // mov r14,0x1111222233334444 @0x80
        0x49,0xBF,0x88,0x88,0x77,0x77,0x66,0x66,0x55,0x55,   // mov r15,0x5555666677778888 @0x8A
        0x0F,0x01,0xC1,                                     // vmcall @0x94 -> 0x97
        0xF4,                                               // hlt @0x97
        0xE9,0x63,0xFF,0xFF,0xFF                            // jmp 0x400000 @0x98
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_rdtsc.Attempted = 1;
    g_rdtsc.StartTick = __rdtsc();
    g_rdtsc.LastStep = 1;
    g_rdtsc.FieldsWritten = 0;
    g_rdtsc.FieldsVerified = 0;
    g_rdtsc.Flags |= QW_HVM_RDTSC_F_POLICY_ACTIVE;
    if (g_rdtsc.TargetIterations == 0) {
        g_rdtsc.TargetIterations = QW_HVM_RDTSC_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBased >> 32) & QW_HVM_RDTSC_BIT) == 0) {
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_UNSUPPORTED;
        goto early_done;
    }
    g_rdtsc.ControlBase = g_plan.ProcBasedCtls & ~QW_HVM_RDTSC_BIT;
    g_rdtsc.ControlRdtsc = g_rdtsc.ControlBase | QW_HVM_RDTSC_BIT;
    g_rdtsc.GuestRipSet = QW_HVM_RDTSC_GUEST_RIP;
    g_rdtsc.GuestRspSet = QW_HVM_RDTSC_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, rdtsc_guest, sizeof(rdtsc_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_rdtsc.Cr4Before = cr4_before;
    g_rdtsc.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_rdtsc.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_rdtsc.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_rdtsc.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_rdtsc.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_rdtsc.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_rdtsc.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_rdtsc.FailedField = fields[i];
            g_rdtsc.Flags |= QW_HVM_RDTSC_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_rdtsc.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_rdtsc.FailedField = fields[i];
            g_rdtsc.Flags |= QW_HVM_RDTSC_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_rdtsc.FieldsVerified++;
    }

    g_rdtsc.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x4002, (size_t)g_rdtsc.ControlRdtsc);
    if (rc != 0) {
        g_rdtsc.FailedField = 0x4002ULL;
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_rdtsc.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x4002, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_rdtsc.ControlRdtsc) {
        g_rdtsc.FailedField = 0x4002ULL;
        g_rdtsc.Flags |= QW_HVM_RDTSC_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_rdtsc.ControlReadback = (ULONGLONG)rb;
    g_rdtsc.FieldsVerified++;
    g_rdtsc.Entries = 1;
    g_rdtsc.Flags |= QW_HVM_RDTSC_F_CONTROL_CONFIGURED | QW_HVM_RDTSC_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwRdtscExitHandler;
    KeMemoryBarrier();

    g_rdtsc.LastStep = 6;
    *(volatile ULONGLONG *)&g_rdtsc.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_rdtsc.VmLaunchRc = (ULONGLONG)rc;
    g_rdtsc.Flags |= QW_HVM_RDTSC_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_rdtsc.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwRdtscComplete();

early_done:
    g_rdtsc.EndTick = __rdtsc();
    g_rdtsc.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwTimerComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_timer.Flags, &g_timer.Cr4After);
    g_timer.Running = 0;
    g_timer.EndTick = __rdtsc();
    failure_mask = QW_HVM_TIMER_F_UNSUPPORTED | QW_HVM_TIMER_F_FAIL_VMLAUNCH |
                   QW_HVM_TIMER_F_FAIL_VMRESUME | QW_HVM_TIMER_F_TIMEOUT |
                   QW_HVM_TIMER_F_ENTRY_FAILURE | QW_HVM_TIMER_F_UNEXPECTED_EXIT |
                   QW_HVM_TIMER_F_VMCS_FAULT | QW_HVM_TIMER_F_CONTROL_MISMATCH |
                   QW_HVM_TIMER_F_RIP_MISMATCH;
    need_mask = QW_HVM_TIMER_F_LAUNCHED | QW_HVM_TIMER_F_EXIT_TIMER |
                QW_HVM_TIMER_F_CLEANUP_OK | QW_HVM_TIMER_F_CONTROL_CONFIGURED |
                QW_HVM_TIMER_F_POLICY_ACTIVE | QW_HVM_TIMER_F_PERSISTENT_LOOP |
                QW_HVM_TIMER_F_AUTO_STOPPED | QW_HVM_TIMER_F_TIMER_REARMED |
                QW_HVM_TIMER_F_EXIT_COUNT_MATCH | QW_HVM_TIMER_F_CONTROL_PATH_OK |
                QW_HVM_TIMER_F_TIMER_FIELD_MATCH | QW_HVM_TIMER_F_TIMER_COUNT_MATCH |
                QW_HVM_TIMER_F_REARM_MATCH | QW_HVM_TIMER_F_FINAL_ROUND_MATCH;
    if ((g_timer.Flags & need_mask) == need_mask &&
        (g_timer.Flags & failure_mask) == 0 &&
        g_timer.TargetIterations > 0 &&
        g_timer.Iterations == g_timer.TargetIterations &&
        g_timer.TimerExits == g_timer.TargetIterations &&
        g_timer.ExitCount == g_timer.TimerExits &&
        g_timer.ExitsHandled == g_timer.ExitCount &&
        g_timer.Entries == g_timer.TargetIterations &&
        (g_timer.ControlBase & QW_HVM_TIMER_BIT) == 0 &&
        (g_timer.ControlTimer & QW_HVM_TIMER_BIT) != 0 &&
        g_timer.ControlTimer == (g_timer.ControlBase | QW_HVM_TIMER_BIT) &&
        g_timer.ControlReadback == g_timer.ControlTimer &&
        (g_timer.PostExitControl & QW_HVM_TIMER_BIT) != 0 &&
        (g_timer.PostExitReadback & QW_HVM_TIMER_BIT) != 0 &&
        g_timer.TimerValueInitial == QW_HVM_TIMER_VALUE &&
        g_timer.TimerValueReadback == QW_HVM_TIMER_VALUE &&
        g_timer.FirstExitReason == 52ULL &&
        g_timer.LastExitReason == 52ULL &&
        (g_timer.ReasonBitmap & (1ULL << 52)) != 0 &&
        g_timer.GuestRipSet == QW_HVM_TIMER_GUEST_RIP &&
        g_timer.GuestRspSet == QW_HVM_TIMER_GUEST_RSP &&
        g_timer.ObservedGuestRip == QW_HVM_TIMER_GUEST_RIP &&
        g_timer.RipMismatches == 0) {
        g_timer.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_timer.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwTimerExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG rflags = 0;
    ULONGLONG rb = 0;

    g_timer.Launched = 1;
    g_timer.Flags |= QW_HVM_TIMER_F_LAUNCHED;
    g_timer.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_timer.LastExitReason = reason;
    if (g_timer.ExitCount == 1) g_timer.FirstExitReason = reason;
    if (reason < 64) g_timer.ReasonBitmap |= (1ULL << reason);
    g_timer.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_timer.Flags |= QW_HVM_TIMER_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 52ULL) {
        g_timer.Flags |= QW_HVM_TIMER_F_UNEXPECTED_EXIT;
        goto done;
    }
    if (__vmx_vmread((size_t)0x4000, &v) != 0) {
        g_timer.FailedField = 0x4000ULL;
        g_timer.Flags |= QW_HVM_TIMER_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_timer.PostExitControl = ctl;
    g_timer.PostExitReadback = ctl;
    if ((ctl & QW_HVM_TIMER_BIT) == 0) {
        g_timer.FailedField = 0x4000ULL;
        g_timer.Flags |= QW_HVM_TIMER_F_CONTROL_MISMATCH;
        goto done;
    }
    if (__vmx_vmread((size_t)0x482E, &v) == 0) {
        g_timer.TimerValueAfterExit = (ULONGLONG)v;
    }
    g_timer.ObservedGuestRip = grip;
    if (grip != QW_HVM_TIMER_GUEST_RIP) {
        g_timer.RipMismatches++;
        g_timer.Flags |= QW_HVM_TIMER_F_RIP_MISMATCH;
        goto done;
    }
    g_timer.TimerExits++;
    g_timer.ExitsHandled++;
    g_timer.Iterations++;
    g_timer.Flags |= QW_HVM_TIMER_F_EXIT_TIMER | QW_HVM_TIMER_F_POLICY_ACTIVE;
    if (g_timer.ExitCount == g_timer.TimerExits) {
        g_timer.Flags |= QW_HVM_TIMER_F_EXIT_COUNT_MATCH;
    }
    if (g_timer.TimerExits == g_timer.Iterations) {
        g_timer.Flags |= QW_HVM_TIMER_F_TIMER_COUNT_MATCH;
    }

    if (*(volatile ULONGLONG *)&g_timer.StopRequested != 0) {
        if (g_timer.StopReason == 1) {
            g_timer.Flags |= QW_HVM_TIMER_F_USER_STOPPED;
        }
        goto done;
    }
    if (g_timer.Iterations >= g_timer.TargetIterations) {
        g_timer.StopReason = 2;
        g_timer.Flags |= QW_HVM_TIMER_F_AUTO_STOPPED | QW_HVM_TIMER_F_EXIT_COUNT_MATCH;
        if (g_timer.Iterations == g_timer.TargetIterations) {
            g_timer.Flags |= QW_HVM_TIMER_F_FINAL_ROUND_MATCH;
        }
        KeMemoryBarrier();
        *(volatile ULONGLONG *)&g_timer.StopRequested = 1;
        goto done;
    }

    if (__vmx_vmwrite((size_t)0x482E, (size_t)QW_HVM_TIMER_VALUE) != 0) {
        g_timer.FailedField = 0x482EULL;
        g_timer.Flags |= QW_HVM_TIMER_F_VMCS_FAULT;
        goto done;
    }
    rb = 0;
    if (__vmx_vmread((size_t)0x482E, &rb) != 0 || (ULONGLONG)rb != QW_HVM_TIMER_VALUE) {
        g_timer.FailedField = 0x482EULL;
        g_timer.Flags |= QW_HVM_TIMER_F_CONTROL_MISMATCH;
        goto done;
    }
    g_timer.Entries++;
    g_timer.Flags |= QW_HVM_TIMER_F_TIMER_REARMED | QW_HVM_TIMER_F_PERSISTENT_LOOP |
                     QW_HVM_TIMER_F_REARM_MATCH;
    g_timer.LastStep = 6;
    rflags = QwCallVmResumeFull();
    g_timer.VmResumeRc = rflags;
    err = 0;
    if (__vmx_vmread((size_t)0x4400, &err) == 0) {
        g_timer.VmInstructionError = (ULONGLONG)err;
    }
    g_timer.Flags |= QW_HVM_TIMER_F_FAIL_VMRESUME;
done:
    QwTimerComplete();
}

static VOID QwTimerThread(PVOID StartContext)
{
    static const UCHAR timer_guest[] = {
        0xEB, 0xFE // jmp $ @0x400000
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_timer.Attempted = 1;
    g_timer.StartTick = __rdtsc();
    g_timer.LastStep = 1;
    g_timer.FieldsWritten = 0;
    g_timer.FieldsVerified = 0;
    g_timer.Flags |= QW_HVM_TIMER_F_POLICY_ACTIVE;
    if (g_timer.TargetIterations == 0) {
        g_timer.TargetIterations = QW_HVM_TIMER_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_timer.Flags |= QW_HVM_TIMER_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxPinBased >> 32) & QW_HVM_TIMER_BIT) == 0) {
        g_timer.Flags |= QW_HVM_TIMER_F_UNSUPPORTED;
        goto early_done;
    }
    g_timer.ControlBase = g_plan.PinBasedCtls & ~QW_HVM_TIMER_BIT;
    g_timer.ControlTimer = g_timer.ControlBase | QW_HVM_TIMER_BIT;
    g_timer.TimerValueInitial = QW_HVM_TIMER_VALUE;
    g_timer.GuestRipSet = QW_HVM_TIMER_GUEST_RIP;
    g_timer.GuestRspSet = QW_HVM_TIMER_GUEST_RSP;
    g_timer.LoopRip = QW_HVM_TIMER_GUEST_RIP;
    if (!QwCaptureVmentryState()) {
        g_timer.Flags |= QW_HVM_TIMER_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, timer_guest, sizeof(timer_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_timer.Cr4Before = cr4_before;
    g_timer.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_timer.Flags |= QW_HVM_TIMER_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_timer.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_timer.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_timer.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_timer.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_timer.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_timer.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_timer.FailedField = fields[i];
            g_timer.Flags |= QW_HVM_TIMER_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_timer.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_timer.FailedField = fields[i];
            g_timer.Flags |= QW_HVM_TIMER_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_timer.FieldsVerified++;
    }

    g_timer.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x4000, (size_t)g_timer.ControlTimer);
    if (rc != 0) {
        g_timer.FailedField = 0x4000ULL;
        g_timer.Flags |= QW_HVM_TIMER_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_timer.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x4000, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_timer.ControlTimer) {
        g_timer.FailedField = 0x4000ULL;
        g_timer.Flags |= QW_HVM_TIMER_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_timer.ControlReadback = (ULONGLONG)rb;
    g_timer.FieldsVerified++;
    rc = __vmx_vmwrite((size_t)0x482E, (size_t)g_timer.TimerValueInitial);
    if (rc != 0) {
        g_timer.FailedField = 0x482EULL;
        g_timer.Flags |= QW_HVM_TIMER_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_timer.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x482E, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_timer.TimerValueInitial) {
        g_timer.FailedField = 0x482EULL;
        g_timer.Flags |= QW_HVM_TIMER_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_timer.TimerValueReadback = (ULONGLONG)rb;
    g_timer.FieldsVerified++;
    g_timer.Entries = 1;
    g_timer.Flags |= QW_HVM_TIMER_F_CONTROL_CONFIGURED | QW_HVM_TIMER_F_CONTROL_PATH_OK |
                     QW_HVM_TIMER_F_TIMER_FIELD_MATCH;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwTimerExitHandler;
    KeMemoryBarrier();

    g_timer.LastStep = 6;
    *(volatile ULONGLONG *)&g_timer.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_timer.VmLaunchRc = (ULONGLONG)rc;
    g_timer.Flags |= QW_HVM_TIMER_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_timer.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwTimerComplete();

early_done:
    g_timer.EndTick = __rdtsc();
    g_timer.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwWbinvdComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_wbinvd.Flags, &g_wbinvd.Cr4After);
    g_wbinvd.Running = 0;
    g_wbinvd.EndTick = __rdtsc();
    failure_mask = QW_HVM_WBINVD_F_UNSUPPORTED | QW_HVM_WBINVD_F_FAIL_VMLAUNCH |
                   QW_HVM_WBINVD_F_FAIL_VMRESUME | QW_HVM_WBINVD_F_TIMEOUT |
                   QW_HVM_WBINVD_F_ENTRY_FAILURE | QW_HVM_WBINVD_F_UNEXPECTED_EXIT |
                   QW_HVM_WBINVD_F_VMCS_FAULT | QW_HVM_WBINVD_F_CONTROL_MISMATCH |
                   QW_HVM_WBINVD_F_RIP_MISMATCH;
    need_mask = QW_HVM_WBINVD_F_LAUNCHED | QW_HVM_WBINVD_F_EXIT_WBINVD |
                QW_HVM_WBINVD_F_CLEANUP_OK | QW_HVM_WBINVD_F_CONTROL_CONFIGURED |
                QW_HVM_WBINVD_F_EXIT_VMCALL | QW_HVM_WBINVD_F_POLICY_ACTIVE |
                QW_HVM_WBINVD_F_PERSISTENT_LOOP | QW_HVM_WBINVD_F_AUTO_STOPPED |
                QW_HVM_WBINVD_F_VMCALL_RIP_MATCH | QW_HVM_WBINVD_F_ROUND_COMPLETE |
                QW_HVM_WBINVD_F_WBINVD_COUNT_MATCH | QW_HVM_WBINVD_F_STEP_MATCH |
                QW_HVM_WBINVD_F_CONTROL_PATH_OK | QW_HVM_WBINVD_F_WBINVD1_RIP_MATCH |
                QW_HVM_WBINVD_F_WBINVD2_RIP_MATCH | QW_HVM_WBINVD_F_FINAL_ROUND_MATCH;
    if ((g_wbinvd.Flags & need_mask) == need_mask &&
        (g_wbinvd.Flags & failure_mask) == 0 &&
        g_wbinvd.TargetIterations > 0 &&
        g_wbinvd.Iterations == g_wbinvd.TargetIterations &&
        g_wbinvd.WbinvdExits == g_wbinvd.TargetIterations * QW_HVM_WBINVD_STEPS_PER_ROUND &&
        g_wbinvd.VmcallExits == g_wbinvd.TargetIterations &&
        g_wbinvd.ExitCount == g_wbinvd.WbinvdExits + g_wbinvd.VmcallExits &&
        g_wbinvd.ExitsHandled == g_wbinvd.ExitCount &&
        g_wbinvd.Entries == g_wbinvd.TargetIterations * QW_HVM_WBINVD_ENTRIES_PER_ROUND &&
        (g_wbinvd.ControlBase & QW_HVM_WBINVD_BIT) == 0 &&
        (g_wbinvd.ControlWbinvd & QW_HVM_WBINVD_BIT) != 0 &&
        g_wbinvd.ControlWbinvd == (g_wbinvd.ControlBase | QW_HVM_WBINVD_BIT) &&
        g_wbinvd.ControlReadback == g_wbinvd.ControlWbinvd &&
        (g_wbinvd.PostExitControl & QW_HVM_WBINVD_BIT) != 0 &&
        (g_wbinvd.PostExitReadback & QW_HVM_WBINVD_BIT) != 0 &&
        g_wbinvd.StepInRound == 0 &&
        g_wbinvd.FirstExitReason == 54ULL &&
        g_wbinvd.LastExitReason == 18ULL &&
        (g_wbinvd.ReasonBitmap & (1ULL << 54)) != 0 &&
        (g_wbinvd.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_wbinvd.GuestRipSet == QW_HVM_WBINVD_GUEST_RIP &&
        g_wbinvd.GuestRspSet == QW_HVM_WBINVD_GUEST_RSP &&
        (g_wbinvd.VmcallRip == QW_HVM_WBINVD_VMCALL_RIP ||
         g_wbinvd.VmcallRip == QW_HVM_WBINVD_VMCALL_NEXT) &&
        (g_wbinvd.Wbinvd1Rip == QW_HVM_WBINVD1_RIP ||
         g_wbinvd.Wbinvd1Rip == QW_HVM_WBINVD1_NEXT) &&
        (g_wbinvd.Wbinvd2Rip == QW_HVM_WBINVD2_RIP ||
         g_wbinvd.Wbinvd2Rip == QW_HVM_WBINVD2_NEXT)) {
        g_wbinvd.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_wbinvd.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwWbinvdExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_wbinvd.Launched = 1;
    g_wbinvd.Flags |= QW_HVM_WBINVD_F_LAUNCHED;
    g_wbinvd.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_wbinvd.LastExitReason = reason;
    if (g_wbinvd.ExitCount == 1) g_wbinvd.FirstExitReason = reason;
    if (reason < 64) g_wbinvd.ReasonBitmap |= (1ULL << reason);
    g_wbinvd.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 54ULL && reason != 18ULL) {
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x401E, &v) != 0) {
        g_wbinvd.FailedField = 0x401EULL;
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_wbinvd.PostExitControl = ctl;
    g_wbinvd.PostExitReadback = ctl;
    if ((ctl & QW_HVM_WBINVD_BIT) == 0) {
        g_wbinvd.FailedField = 0x401EULL;
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 54ULL) {
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_EXIT_WBINVD;
        g_wbinvd.WbinvdExits++;
        g_wbinvd.StepInRound++;
        if (g_wbinvd.FirstWbinvdRip == 0) g_wbinvd.FirstWbinvdRip = grip;
        g_wbinvd.LastWbinvdRip = grip;
        if (g_wbinvd.StepInRound == 1) {
            if (grip == QW_HVM_WBINVD1_RIP || grip == QW_HVM_WBINVD1_NEXT) {
                g_wbinvd.Wbinvd1Rip = grip;
                g_wbinvd.Flags |= QW_HVM_WBINVD_F_WBINVD1_RIP_MATCH;
                nextrip = QW_HVM_WBINVD1_NEXT;
            } else {
                g_wbinvd.Flags |= QW_HVM_WBINVD_F_RIP_MISMATCH;
                goto done;
            }
        } else if (g_wbinvd.StepInRound == 2) {
            if (grip == QW_HVM_WBINVD2_RIP || grip == QW_HVM_WBINVD2_NEXT) {
                g_wbinvd.Wbinvd2Rip = grip;
                g_wbinvd.Flags |= QW_HVM_WBINVD_F_WBINVD2_RIP_MATCH;
                nextrip = QW_HVM_WBINVD2_NEXT;
            } else {
                g_wbinvd.Flags |= QW_HVM_WBINVD_F_RIP_MISMATCH;
                goto done;
            }
        } else {
            g_wbinvd.Flags |= QW_HVM_WBINVD_F_RIP_MISMATCH;
            goto done;
        }
        g_wbinvd.ExpectedWbinvdRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_wbinvd.FailedField = 0x681EULL;
            g_wbinvd.Flags |= QW_HVM_WBINVD_F_VMCS_FAULT;
            goto done;
        }
        g_wbinvd.ExitsHandled++;
        g_wbinvd.Entries++;
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_STEP_MATCH | QW_HVM_WBINVD_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_EXIT_VMCALL;
        if (grip != QW_HVM_WBINVD_VMCALL_RIP && grip != QW_HVM_WBINVD_VMCALL_NEXT) {
            g_wbinvd.Flags |= QW_HVM_WBINVD_F_RIP_MISMATCH;
            goto done;
        }
        g_wbinvd.VmcallRip = grip;
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_VMCALL_RIP_MATCH;
        if (g_wbinvd.StepInRound != QW_HVM_WBINVD_STEPS_PER_ROUND) {
            g_wbinvd.Flags |= QW_HVM_WBINVD_F_RIP_MISMATCH;
            goto done;
        }
        g_wbinvd.VmcallExits++;
        g_wbinvd.ExitsHandled++;
        g_wbinvd.Iterations++;
        g_wbinvd.StepInRound = 0;
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_ROUND_COMPLETE | QW_HVM_WBINVD_F_PERSISTENT_LOOP;
        if (g_wbinvd.WbinvdExits != g_wbinvd.Iterations * QW_HVM_WBINVD_STEPS_PER_ROUND) {
            g_wbinvd.Flags |= QW_HVM_WBINVD_F_RIP_MISMATCH;
            goto done;
        }
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_WBINVD_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_wbinvd.StopRequested != 0) {
            if (g_wbinvd.StopReason == 1) {
                g_wbinvd.Flags |= QW_HVM_WBINVD_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_wbinvd.Iterations >= g_wbinvd.TargetIterations) {
            g_wbinvd.StopReason = 2;
            g_wbinvd.Flags |= QW_HVM_WBINVD_F_AUTO_STOPPED;
            if (g_wbinvd.Iterations == g_wbinvd.TargetIterations) {
                g_wbinvd.Flags |= QW_HVM_WBINVD_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_wbinvd.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_WBINVD_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_WBINVD_GUEST_RSP) != 0) {
            g_wbinvd.FailedField = 0x681EULL;
            g_wbinvd.Flags |= QW_HVM_WBINVD_F_VMCS_FAULT;
            goto done;
        }
        g_wbinvd.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_wbinvd.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_wbinvd.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_wbinvd.VmInstructionError = (ULONGLONG)err;
        }
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_FAIL_VMRESUME;
    }
done:
    QwWbinvdComplete();
}

static VOID QwWbinvdThread(PVOID StartContext)
{
    static const UCHAR wbinvd_guest[] = {
        0x0F,0x09,                                       // wbinvd @ 0x400000 -> 0x400002
        0x0F,0x09,                                       // wbinvd @ 0x400002 -> 0x400004
        0x0F,0x01,0xC1,                                  // vmcall @ 0x400004 -> 0x400007
        0xEB,0xFE                                        // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_wbinvd.Attempted = 1;
    g_wbinvd.StartTick = __rdtsc();
    g_wbinvd.LastStep = 1;
    g_wbinvd.FieldsWritten = 0;
    g_wbinvd.FieldsVerified = 0;
    g_wbinvd.Flags |= QW_HVM_WBINVD_F_POLICY_ACTIVE;
    if (g_wbinvd.TargetIterations == 0) {
        g_wbinvd.TargetIterations = QW_HVM_WBINVD_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBasedCtls2 >> 32) & QW_HVM_WBINVD_BIT) == 0) {
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_UNSUPPORTED;
        goto early_done;
    }
    g_wbinvd.ControlBase = g_plan.SecondaryProcCtls & ~QW_HVM_WBINVD_BIT;
    g_wbinvd.ControlWbinvd = g_wbinvd.ControlBase | QW_HVM_WBINVD_BIT;
    g_wbinvd.GuestRipSet = QW_HVM_WBINVD_GUEST_RIP;
    g_wbinvd.GuestRspSet = QW_HVM_WBINVD_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, wbinvd_guest, sizeof(wbinvd_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_wbinvd.Cr4Before = cr4_before;
    g_wbinvd.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_wbinvd.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_wbinvd.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_wbinvd.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_wbinvd.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_wbinvd.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_wbinvd.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_wbinvd.FailedField = fields[i];
            g_wbinvd.Flags |= QW_HVM_WBINVD_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_wbinvd.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_wbinvd.FailedField = fields[i];
            g_wbinvd.Flags |= QW_HVM_WBINVD_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_wbinvd.FieldsVerified++;
    }

    g_wbinvd.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x401E, (size_t)g_wbinvd.ControlWbinvd);
    if (rc != 0) {
        g_wbinvd.FailedField = 0x401EULL;
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_wbinvd.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x401E, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_wbinvd.ControlWbinvd) {
        g_wbinvd.FailedField = 0x401EULL;
        g_wbinvd.Flags |= QW_HVM_WBINVD_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_wbinvd.ControlReadback = (ULONGLONG)rb;
    g_wbinvd.FieldsVerified++;
    g_wbinvd.Entries = 1;
    g_wbinvd.Flags |= QW_HVM_WBINVD_F_CONTROL_CONFIGURED | QW_HVM_WBINVD_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwWbinvdExitHandler;
    KeMemoryBarrier();

    g_wbinvd.LastStep = 6;
    *(volatile ULONGLONG *)&g_wbinvd.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_wbinvd.VmLaunchRc = (ULONGLONG)rc;
    g_wbinvd.Flags |= QW_HVM_WBINVD_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_wbinvd.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwWbinvdComplete();

early_done:
    g_wbinvd.EndTick = __rdtsc();
    g_wbinvd.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwXsetbvComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_xsetbv.Flags, &g_xsetbv.Cr4After);
    g_xsetbv.Running = 0;
    g_xsetbv.EndTick = __rdtsc();
    failure_mask = QW_HVM_XSETBV_F_UNSUPPORTED | QW_HVM_XSETBV_F_FAIL_VMLAUNCH |
                   QW_HVM_XSETBV_F_FAIL_VMRESUME | QW_HVM_XSETBV_F_TIMEOUT |
                   QW_HVM_XSETBV_F_ENTRY_FAILURE | QW_HVM_XSETBV_F_UNEXPECTED_EXIT |
                   QW_HVM_XSETBV_F_VMCS_FAULT | QW_HVM_XSETBV_F_CONTROL_MISMATCH |
                   QW_HVM_XSETBV_F_RIP_MISMATCH;
    need_mask = QW_HVM_XSETBV_F_LAUNCHED | QW_HVM_XSETBV_F_EXIT_XSETBV |
                QW_HVM_XSETBV_F_CLEANUP_OK | QW_HVM_XSETBV_F_CONTROL_CONFIGURED |
                QW_HVM_XSETBV_F_EXIT_VMCALL | QW_HVM_XSETBV_F_POLICY_ACTIVE |
                QW_HVM_XSETBV_F_PERSISTENT_LOOP | QW_HVM_XSETBV_F_AUTO_STOPPED |
                QW_HVM_XSETBV_F_VMCALL_RIP_MATCH | QW_HVM_XSETBV_F_ROUND_COMPLETE |
                QW_HVM_XSETBV_F_XSETBV_COUNT_MATCH | QW_HVM_XSETBV_F_STEP_MATCH |
                QW_HVM_XSETBV_F_CONTROL_PATH_OK | QW_HVM_XSETBV_F_XSETBV1_RIP_MATCH |
                QW_HVM_XSETBV_F_XSETBV2_RIP_MATCH | QW_HVM_XSETBV_F_FINAL_ROUND_MATCH;
    if ((g_xsetbv.Flags & need_mask) == need_mask &&
        (g_xsetbv.Flags & failure_mask) == 0 &&
        g_xsetbv.TargetIterations > 0 &&
        g_xsetbv.Iterations == g_xsetbv.TargetIterations &&
        g_xsetbv.XsetbvExits == g_xsetbv.TargetIterations * QW_HVM_XSETBV_STEPS_PER_ROUND &&
        g_xsetbv.VmcallExits == g_xsetbv.TargetIterations &&
        g_xsetbv.ExitCount == g_xsetbv.XsetbvExits + g_xsetbv.VmcallExits &&
        g_xsetbv.ExitsHandled == g_xsetbv.ExitCount &&
        g_xsetbv.Entries == g_xsetbv.TargetIterations * QW_HVM_XSETBV_ENTRIES_PER_ROUND &&
        (g_xsetbv.ControlBase & QW_HVM_XSETBV_BIT) == 0 &&
        (g_xsetbv.ControlXsetbv & QW_HVM_XSETBV_BIT) != 0 &&
        g_xsetbv.ControlXsetbv == (g_xsetbv.ControlBase | QW_HVM_XSETBV_BIT) &&
        g_xsetbv.ControlReadback == g_xsetbv.ControlXsetbv &&
        (g_xsetbv.PostExitControl & QW_HVM_XSETBV_BIT) != 0 &&
        (g_xsetbv.PostExitReadback & QW_HVM_XSETBV_BIT) != 0 &&
        g_xsetbv.StepInRound == 0 &&
        g_xsetbv.FirstExitReason == 55ULL &&
        g_xsetbv.LastExitReason == 18ULL &&
        (g_xsetbv.ReasonBitmap & (1ULL << 55)) != 0 &&
        (g_xsetbv.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_xsetbv.GuestRipSet == QW_HVM_XSETBV_GUEST_RIP &&
        g_xsetbv.GuestRspSet == QW_HVM_XSETBV_GUEST_RSP &&
        (g_xsetbv.VmcallRip == QW_HVM_XSETBV_VMCALL_RIP ||
         g_xsetbv.VmcallRip == QW_HVM_XSETBV_VMCALL_NEXT) &&
        (g_xsetbv.Xsetbv1Rip == QW_HVM_XSETBV1_RIP ||
         g_xsetbv.Xsetbv1Rip == QW_HVM_XSETBV1_NEXT) &&
        (g_xsetbv.Xsetbv2Rip == QW_HVM_XSETBV2_RIP ||
         g_xsetbv.Xsetbv2Rip == QW_HVM_XSETBV2_NEXT)) {
        g_xsetbv.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_xsetbv.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwXsetbvExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_xsetbv.Launched = 1;
    g_xsetbv.Flags |= QW_HVM_XSETBV_F_LAUNCHED;
    g_xsetbv.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_xsetbv.LastExitReason = reason;
    if (g_xsetbv.ExitCount == 1) g_xsetbv.FirstExitReason = reason;
    if (reason < 64) g_xsetbv.ReasonBitmap |= (1ULL << reason);
    g_xsetbv.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 55ULL && reason != 18ULL) {
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x401E, &v) != 0) {
        g_xsetbv.FailedField = 0x401EULL;
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_xsetbv.PostExitControl = ctl;
    g_xsetbv.PostExitReadback = ctl;
    if ((ctl & QW_HVM_XSETBV_BIT) == 0) {
        g_xsetbv.FailedField = 0x401EULL;
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 55ULL) {
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_EXIT_XSETBV;
        g_xsetbv.XsetbvExits++;
        g_xsetbv.StepInRound++;
        if (g_xsetbv.FirstXsetbvRip == 0) g_xsetbv.FirstXsetbvRip = grip;
        g_xsetbv.LastXsetbvRip = grip;
        if (g_xsetbv.StepInRound == 1) {
            if (grip == QW_HVM_XSETBV1_RIP || grip == QW_HVM_XSETBV1_NEXT) {
                g_xsetbv.Xsetbv1Rip = grip;
                g_xsetbv.Flags |= QW_HVM_XSETBV_F_XSETBV1_RIP_MATCH;
                nextrip = QW_HVM_XSETBV1_NEXT;
            } else {
                g_xsetbv.Flags |= QW_HVM_XSETBV_F_RIP_MISMATCH;
                goto done;
            }
        } else if (g_xsetbv.StepInRound == 2) {
            if (grip == QW_HVM_XSETBV2_RIP || grip == QW_HVM_XSETBV2_NEXT) {
                g_xsetbv.Xsetbv2Rip = grip;
                g_xsetbv.Flags |= QW_HVM_XSETBV_F_XSETBV2_RIP_MATCH;
                nextrip = QW_HVM_XSETBV2_NEXT;
            } else {
                g_xsetbv.Flags |= QW_HVM_XSETBV_F_RIP_MISMATCH;
                goto done;
            }
        } else {
            g_xsetbv.Flags |= QW_HVM_XSETBV_F_RIP_MISMATCH;
            goto done;
        }
        g_xsetbv.ExpectedXsetbvRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_xsetbv.FailedField = 0x681EULL;
            g_xsetbv.Flags |= QW_HVM_XSETBV_F_VMCS_FAULT;
            goto done;
        }
        g_xsetbv.ExitsHandled++;
        g_xsetbv.Entries++;
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_STEP_MATCH | QW_HVM_XSETBV_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_EXIT_VMCALL;
        if (grip != QW_HVM_XSETBV_VMCALL_RIP && grip != QW_HVM_XSETBV_VMCALL_NEXT) {
            g_xsetbv.Flags |= QW_HVM_XSETBV_F_RIP_MISMATCH;
            goto done;
        }
        g_xsetbv.VmcallRip = grip;
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_VMCALL_RIP_MATCH;
        if (g_xsetbv.StepInRound != QW_HVM_XSETBV_STEPS_PER_ROUND) {
            g_xsetbv.Flags |= QW_HVM_XSETBV_F_RIP_MISMATCH;
            goto done;
        }
        g_xsetbv.VmcallExits++;
        g_xsetbv.ExitsHandled++;
        g_xsetbv.Iterations++;
        g_xsetbv.StepInRound = 0;
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_ROUND_COMPLETE | QW_HVM_XSETBV_F_PERSISTENT_LOOP;
        if (g_xsetbv.XsetbvExits != g_xsetbv.Iterations * QW_HVM_XSETBV_STEPS_PER_ROUND) {
            g_xsetbv.Flags |= QW_HVM_XSETBV_F_RIP_MISMATCH;
            goto done;
        }
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_XSETBV_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_xsetbv.StopRequested != 0) {
            if (g_xsetbv.StopReason == 1) {
                g_xsetbv.Flags |= QW_HVM_XSETBV_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_xsetbv.Iterations >= g_xsetbv.TargetIterations) {
            g_xsetbv.StopReason = 2;
            g_xsetbv.Flags |= QW_HVM_XSETBV_F_AUTO_STOPPED;
            if (g_xsetbv.Iterations == g_xsetbv.TargetIterations) {
                g_xsetbv.Flags |= QW_HVM_XSETBV_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_xsetbv.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_XSETBV_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_XSETBV_GUEST_RSP) != 0) {
            g_xsetbv.FailedField = 0x681EULL;
            g_xsetbv.Flags |= QW_HVM_XSETBV_F_VMCS_FAULT;
            goto done;
        }
        g_xsetbv.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_xsetbv.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_xsetbv.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_xsetbv.VmInstructionError = (ULONGLONG)err;
        }
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_FAIL_VMRESUME;
    }
done:
    QwXsetbvComplete();
}

static VOID QwXsetbvThread(PVOID StartContext)
{
    static const UCHAR xsetbv_guest[] = {
        0x0F,0x01,0xD1,                                  // xsetbv @ 0x400000 -> 0x400003
        0x0F,0x01,0xD1,                                  // xsetbv @ 0x400003 -> 0x400006
        0x0F,0x01,0xC1,                                  // vmcall @ 0x400006 -> 0x400009
        0xEB,0xFE                                        // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_xsetbv.Attempted = 1;
    g_xsetbv.StartTick = __rdtsc();
    g_xsetbv.LastStep = 1;
    g_xsetbv.FieldsWritten = 0;
    g_xsetbv.FieldsVerified = 0;
    g_xsetbv.Flags |= QW_HVM_XSETBV_F_POLICY_ACTIVE;
    if (g_xsetbv.TargetIterations == 0) {
        g_xsetbv.TargetIterations = QW_HVM_XSETBV_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBasedCtls2 >> 32) & QW_HVM_XSETBV_BIT) == 0) {
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_UNSUPPORTED;
        goto early_done;
    }
    g_xsetbv.ControlBase = g_plan.SecondaryProcCtls & ~QW_HVM_XSETBV_BIT;
    g_xsetbv.ControlXsetbv = g_xsetbv.ControlBase | QW_HVM_XSETBV_BIT;
    g_xsetbv.GuestRipSet = QW_HVM_XSETBV_GUEST_RIP;
    g_xsetbv.GuestRspSet = QW_HVM_XSETBV_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, xsetbv_guest, sizeof(xsetbv_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_xsetbv.Cr4Before = cr4_before;
    g_xsetbv.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_xsetbv.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_xsetbv.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_xsetbv.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_xsetbv.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_xsetbv.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_xsetbv.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_xsetbv.FailedField = fields[i];
            g_xsetbv.Flags |= QW_HVM_XSETBV_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_xsetbv.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_xsetbv.FailedField = fields[i];
            g_xsetbv.Flags |= QW_HVM_XSETBV_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_xsetbv.FieldsVerified++;
    }

    g_xsetbv.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x401E, (size_t)g_xsetbv.ControlXsetbv);
    if (rc != 0) {
        g_xsetbv.FailedField = 0x401EULL;
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_xsetbv.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x401E, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_xsetbv.ControlXsetbv) {
        g_xsetbv.FailedField = 0x401EULL;
        g_xsetbv.Flags |= QW_HVM_XSETBV_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_xsetbv.ControlReadback = (ULONGLONG)rb;
    g_xsetbv.FieldsVerified++;
    g_xsetbv.Entries = 1;
    g_xsetbv.Flags |= QW_HVM_XSETBV_F_CONTROL_CONFIGURED | QW_HVM_XSETBV_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwXsetbvExitHandler;
    KeMemoryBarrier();

    g_xsetbv.LastStep = 6;
    *(volatile ULONGLONG *)&g_xsetbv.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_xsetbv.VmLaunchRc = (ULONGLONG)rc;
    g_xsetbv.Flags |= QW_HVM_XSETBV_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_xsetbv.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwXsetbvComplete();

early_done:
    g_xsetbv.EndTick = __rdtsc();
    g_xsetbv.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwRdseedComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_rdseed.Flags, &g_rdseed.Cr4After);
    g_rdseed.Running = 0;
    g_rdseed.EndTick = __rdtsc();
    failure_mask = QW_HVM_RDSEED_F_UNSUPPORTED | QW_HVM_RDSEED_F_FAIL_VMLAUNCH |
                   QW_HVM_RDSEED_F_FAIL_VMRESUME | QW_HVM_RDSEED_F_TIMEOUT |
                   QW_HVM_RDSEED_F_ENTRY_FAILURE | QW_HVM_RDSEED_F_UNEXPECTED_EXIT |
                   QW_HVM_RDSEED_F_VMCS_FAULT | QW_HVM_RDSEED_F_CONTROL_MISMATCH |
                   QW_HVM_RDSEED_F_RIP_MISMATCH;
    need_mask = QW_HVM_RDSEED_F_LAUNCHED | QW_HVM_RDSEED_F_EXIT_RDSEED |
                QW_HVM_RDSEED_F_CLEANUP_OK | QW_HVM_RDSEED_F_CONTROL_CONFIGURED |
                QW_HVM_RDSEED_F_EXIT_VMCALL | QW_HVM_RDSEED_F_POLICY_ACTIVE |
                QW_HVM_RDSEED_F_PERSISTENT_LOOP | QW_HVM_RDSEED_F_AUTO_STOPPED |
                QW_HVM_RDSEED_F_VMCALL_RIP_MATCH | QW_HVM_RDSEED_F_ROUND_COMPLETE |
                QW_HVM_RDSEED_F_RDSEED_COUNT_MATCH | QW_HVM_RDSEED_F_STEP_MATCH |
                QW_HVM_RDSEED_F_CONTROL_PATH_OK | QW_HVM_RDSEED_F_RDSEED1_RIP_MATCH |
                QW_HVM_RDSEED_F_RDSEED2_RIP_MATCH | QW_HVM_RDSEED_F_FINAL_ROUND_MATCH;
    if ((g_rdseed.Flags & need_mask) == need_mask &&
        (g_rdseed.Flags & failure_mask) == 0 &&
        g_rdseed.TargetIterations > 0 &&
        g_rdseed.Iterations == g_rdseed.TargetIterations &&
        g_rdseed.RdseedExits == g_rdseed.TargetIterations * QW_HVM_RDSEED_STEPS_PER_ROUND &&
        g_rdseed.VmcallExits == g_rdseed.TargetIterations &&
        g_rdseed.ExitCount == g_rdseed.RdseedExits + g_rdseed.VmcallExits &&
        g_rdseed.ExitsHandled == g_rdseed.ExitCount &&
        g_rdseed.Entries == g_rdseed.TargetIterations * QW_HVM_RDSEED_ENTRIES_PER_ROUND &&
        (g_rdseed.ControlBase & QW_HVM_RDSEED_BIT) == 0 &&
        (g_rdseed.ControlRdseed & QW_HVM_RDSEED_BIT) != 0 &&
        g_rdseed.ControlRdseed == (g_rdseed.ControlBase | QW_HVM_RDSEED_BIT) &&
        g_rdseed.ControlReadback == g_rdseed.ControlRdseed &&
        (g_rdseed.PostExitControl & QW_HVM_RDSEED_BIT) != 0 &&
        (g_rdseed.PostExitReadback & QW_HVM_RDSEED_BIT) != 0 &&
        g_rdseed.StepInRound == 0 &&
        g_rdseed.FirstExitReason == 61ULL &&
        g_rdseed.LastExitReason == 18ULL &&
        (g_rdseed.ReasonBitmap & (1ULL << 61)) != 0 &&
        (g_rdseed.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_rdseed.GuestRipSet == QW_HVM_RDSEED_GUEST_RIP &&
        g_rdseed.GuestRspSet == QW_HVM_RDSEED_GUEST_RSP &&
        (g_rdseed.VmcallRip == QW_HVM_RDSEED_VMCALL_RIP ||
         g_rdseed.VmcallRip == QW_HVM_RDSEED_VMCALL_NEXT) &&
        (g_rdseed.Rdseed1Rip == QW_HVM_RDSEED1_RIP ||
         g_rdseed.Rdseed1Rip == QW_HVM_RDSEED1_NEXT) &&
        (g_rdseed.Rdseed2Rip == QW_HVM_RDSEED2_RIP ||
         g_rdseed.Rdseed2Rip == QW_HVM_RDSEED2_NEXT)) {
        g_rdseed.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_rdseed.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwRdseedExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_rdseed.Launched = 1;
    g_rdseed.Flags |= QW_HVM_RDSEED_F_LAUNCHED;
    g_rdseed.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_rdseed.LastExitReason = reason;
    if (g_rdseed.ExitCount == 1) g_rdseed.FirstExitReason = reason;
    if (reason < 64) g_rdseed.ReasonBitmap |= (1ULL << reason);
    g_rdseed.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_rdseed.Flags |= QW_HVM_RDSEED_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 61ULL && reason != 18ULL) {
        g_rdseed.Flags |= QW_HVM_RDSEED_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x401E, &v) != 0) {
        g_rdseed.FailedField = 0x401EULL;
        g_rdseed.Flags |= QW_HVM_RDSEED_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_rdseed.PostExitControl = ctl;
    g_rdseed.PostExitReadback = ctl;
    if ((ctl & QW_HVM_RDSEED_BIT) == 0) {
        g_rdseed.FailedField = 0x401EULL;
        g_rdseed.Flags |= QW_HVM_RDSEED_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 61ULL) {
        g_rdseed.Flags |= QW_HVM_RDSEED_F_EXIT_RDSEED;
        g_rdseed.RdseedExits++;
        g_rdseed.StepInRound++;
        if (g_rdseed.FirstRdseedRip == 0) g_rdseed.FirstRdseedRip = grip;
        g_rdseed.LastRdseedRip = grip;
        if (g_rdseed.StepInRound == 1) {
            if (grip == QW_HVM_RDSEED1_RIP || grip == QW_HVM_RDSEED1_NEXT) {
                g_rdseed.Rdseed1Rip = grip;
                g_rdseed.Flags |= QW_HVM_RDSEED_F_RDSEED1_RIP_MATCH;
                nextrip = QW_HVM_RDSEED1_NEXT;
            } else {
                g_rdseed.Flags |= QW_HVM_RDSEED_F_RIP_MISMATCH;
                goto done;
            }
        } else if (g_rdseed.StepInRound == 2) {
            if (grip == QW_HVM_RDSEED2_RIP || grip == QW_HVM_RDSEED2_NEXT) {
                g_rdseed.Rdseed2Rip = grip;
                g_rdseed.Flags |= QW_HVM_RDSEED_F_RDSEED2_RIP_MATCH;
                nextrip = QW_HVM_RDSEED2_NEXT;
            } else {
                g_rdseed.Flags |= QW_HVM_RDSEED_F_RIP_MISMATCH;
                goto done;
            }
        } else {
            g_rdseed.Flags |= QW_HVM_RDSEED_F_RIP_MISMATCH;
            goto done;
        }
        g_rdseed.ExpectedRdseedRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_rdseed.FailedField = 0x681EULL;
            g_rdseed.Flags |= QW_HVM_RDSEED_F_VMCS_FAULT;
            goto done;
        }
        g_rdseed.ExitsHandled++;
        g_rdseed.Entries++;
        g_rdseed.Flags |= QW_HVM_RDSEED_F_STEP_MATCH | QW_HVM_RDSEED_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_rdseed.Flags |= QW_HVM_RDSEED_F_EXIT_VMCALL;
        if (grip != QW_HVM_RDSEED_VMCALL_RIP && grip != QW_HVM_RDSEED_VMCALL_NEXT) {
            g_rdseed.Flags |= QW_HVM_RDSEED_F_RIP_MISMATCH;
            goto done;
        }
        g_rdseed.VmcallRip = grip;
        g_rdseed.Flags |= QW_HVM_RDSEED_F_VMCALL_RIP_MATCH;
        if (g_rdseed.StepInRound != QW_HVM_RDSEED_STEPS_PER_ROUND) {
            g_rdseed.Flags |= QW_HVM_RDSEED_F_RIP_MISMATCH;
            goto done;
        }
        g_rdseed.VmcallExits++;
        g_rdseed.ExitsHandled++;
        g_rdseed.Iterations++;
        g_rdseed.StepInRound = 0;
        g_rdseed.Flags |= QW_HVM_RDSEED_F_ROUND_COMPLETE | QW_HVM_RDSEED_F_PERSISTENT_LOOP;
        if (g_rdseed.RdseedExits != g_rdseed.Iterations * QW_HVM_RDSEED_STEPS_PER_ROUND) {
            g_rdseed.Flags |= QW_HVM_RDSEED_F_RIP_MISMATCH;
            goto done;
        }
        g_rdseed.Flags |= QW_HVM_RDSEED_F_RDSEED_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_rdseed.StopRequested != 0) {
            if (g_rdseed.StopReason == 1) {
                g_rdseed.Flags |= QW_HVM_RDSEED_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_rdseed.Iterations >= g_rdseed.TargetIterations) {
            g_rdseed.StopReason = 2;
            g_rdseed.Flags |= QW_HVM_RDSEED_F_AUTO_STOPPED;
            if (g_rdseed.Iterations == g_rdseed.TargetIterations) {
                g_rdseed.Flags |= QW_HVM_RDSEED_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_rdseed.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_RDSEED_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_RDSEED_GUEST_RSP) != 0) {
            g_rdseed.FailedField = 0x681EULL;
            g_rdseed.Flags |= QW_HVM_RDSEED_F_VMCS_FAULT;
            goto done;
        }
        g_rdseed.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_rdseed.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_rdseed.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_rdseed.VmInstructionError = (ULONGLONG)err;
        }
        g_rdseed.Flags |= QW_HVM_RDSEED_F_FAIL_VMRESUME;
    }
done:
    QwRdseedComplete();
}

static VOID QwRdseedThread(PVOID StartContext)
{
    static const UCHAR rdseed_guest[] = {
        0x0F,0xC7,0xF8,                                  // rdseed @ 0x400000 -> 0x400003
        0x0F,0xC7,0xF8,                                  // rdseed @ 0x400003 -> 0x400006
        0x0F,0x01,0xC1,                                  // vmcall @ 0x400006 -> 0x400009
        0xEB,0xFE                                        // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_rdseed.Attempted = 1;
    g_rdseed.StartTick = __rdtsc();
    g_rdseed.LastStep = 1;
    g_rdseed.FieldsWritten = 0;
    g_rdseed.FieldsVerified = 0;
    g_rdseed.Flags |= QW_HVM_RDSEED_F_POLICY_ACTIVE;
    if (g_rdseed.TargetIterations == 0) {
        g_rdseed.TargetIterations = QW_HVM_RDSEED_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_rdseed.Flags |= QW_HVM_RDSEED_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBasedCtls2 >> 32) & QW_HVM_RDSEED_BIT) == 0) {
        g_rdseed.Flags |= QW_HVM_RDSEED_F_UNSUPPORTED;
        goto early_done;
    }
    g_rdseed.ControlBase = g_plan.SecondaryProcCtls & ~QW_HVM_RDSEED_BIT;
    g_rdseed.ControlRdseed = g_rdseed.ControlBase | QW_HVM_RDSEED_BIT;
    g_rdseed.GuestRipSet = QW_HVM_RDSEED_GUEST_RIP;
    g_rdseed.GuestRspSet = QW_HVM_RDSEED_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_rdseed.Flags |= QW_HVM_RDSEED_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, rdseed_guest, sizeof(rdseed_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_rdseed.Cr4Before = cr4_before;
    g_rdseed.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_rdseed.Flags |= QW_HVM_RDSEED_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_rdseed.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_rdseed.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_rdseed.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_rdseed.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_rdseed.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_rdseed.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_rdseed.FailedField = fields[i];
            g_rdseed.Flags |= QW_HVM_RDSEED_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_rdseed.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_rdseed.FailedField = fields[i];
            g_rdseed.Flags |= QW_HVM_RDSEED_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_rdseed.FieldsVerified++;
    }

    g_rdseed.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x401E, (size_t)g_rdseed.ControlRdseed);
    if (rc != 0) {
        g_rdseed.FailedField = 0x401EULL;
        g_rdseed.Flags |= QW_HVM_RDSEED_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_rdseed.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x401E, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_rdseed.ControlRdseed) {
        g_rdseed.FailedField = 0x401EULL;
        g_rdseed.Flags |= QW_HVM_RDSEED_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_rdseed.ControlReadback = (ULONGLONG)rb;
    g_rdseed.FieldsVerified++;
    g_rdseed.Entries = 1;
    g_rdseed.Flags |= QW_HVM_RDSEED_F_CONTROL_CONFIGURED | QW_HVM_RDSEED_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwRdseedExitHandler;
    KeMemoryBarrier();

    g_rdseed.LastStep = 6;
    *(volatile ULONGLONG *)&g_rdseed.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_rdseed.VmLaunchRc = (ULONGLONG)rc;
    g_rdseed.Flags |= QW_HVM_RDSEED_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_rdseed.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwRdseedComplete();

early_done:
    g_rdseed.EndTick = __rdtsc();
    g_rdseed.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwRdrandComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_rdrand.Flags, &g_rdrand.Cr4After);
    g_rdrand.Running = 0;
    g_rdrand.EndTick = __rdtsc();
    failure_mask = QW_HVM_RDRAND_F_UNSUPPORTED | QW_HVM_RDRAND_F_FAIL_VMLAUNCH |
                   QW_HVM_RDRAND_F_FAIL_VMRESUME | QW_HVM_RDRAND_F_TIMEOUT |
                   QW_HVM_RDRAND_F_ENTRY_FAILURE | QW_HVM_RDRAND_F_UNEXPECTED_EXIT |
                   QW_HVM_RDRAND_F_VMCS_FAULT | QW_HVM_RDRAND_F_CONTROL_MISMATCH |
                   QW_HVM_RDRAND_F_RIP_MISMATCH;
    need_mask = QW_HVM_RDRAND_F_LAUNCHED | QW_HVM_RDRAND_F_EXIT_RDRAND |
                QW_HVM_RDRAND_F_CLEANUP_OK | QW_HVM_RDRAND_F_CONTROL_CONFIGURED |
                QW_HVM_RDRAND_F_EXIT_VMCALL | QW_HVM_RDRAND_F_POLICY_ACTIVE |
                QW_HVM_RDRAND_F_PERSISTENT_LOOP | QW_HVM_RDRAND_F_AUTO_STOPPED |
                QW_HVM_RDRAND_F_VMCALL_RIP_MATCH | QW_HVM_RDRAND_F_ROUND_COMPLETE |
                QW_HVM_RDRAND_F_RDRAND_COUNT_MATCH | QW_HVM_RDRAND_F_STEP_MATCH |
                QW_HVM_RDRAND_F_CONTROL_PATH_OK | QW_HVM_RDRAND_F_RDRAND1_RIP_MATCH |
                QW_HVM_RDRAND_F_RDRAND2_RIP_MATCH | QW_HVM_RDRAND_F_FINAL_ROUND_MATCH;
    if ((g_rdrand.Flags & need_mask) == need_mask &&
        (g_rdrand.Flags & failure_mask) == 0 &&
        g_rdrand.TargetIterations > 0 &&
        g_rdrand.Iterations == g_rdrand.TargetIterations &&
        g_rdrand.RdrandExits == g_rdrand.TargetIterations * QW_HVM_RDRAND_STEPS_PER_ROUND &&
        g_rdrand.VmcallExits == g_rdrand.TargetIterations &&
        g_rdrand.ExitCount == g_rdrand.RdrandExits + g_rdrand.VmcallExits &&
        g_rdrand.ExitsHandled == g_rdrand.ExitCount &&
        g_rdrand.Entries == g_rdrand.TargetIterations * QW_HVM_RDRAND_ENTRIES_PER_ROUND &&
        (g_rdrand.ControlBase & QW_HVM_RDRAND_BIT) == 0 &&
        (g_rdrand.ControlRdrand & QW_HVM_RDRAND_BIT) != 0 &&
        g_rdrand.ControlRdrand == (g_rdrand.ControlBase | QW_HVM_RDRAND_BIT) &&
        g_rdrand.ControlReadback == g_rdrand.ControlRdrand &&
        (g_rdrand.PostExitControl & QW_HVM_RDRAND_BIT) != 0 &&
        (g_rdrand.PostExitReadback & QW_HVM_RDRAND_BIT) != 0 &&
        g_rdrand.StepInRound == 0 &&
        g_rdrand.FirstExitReason == 57ULL &&
        g_rdrand.LastExitReason == 18ULL &&
        (g_rdrand.ReasonBitmap & (1ULL << 57)) != 0 &&
        (g_rdrand.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_rdrand.GuestRipSet == QW_HVM_RDRAND_GUEST_RIP &&
        g_rdrand.GuestRspSet == QW_HVM_RDRAND_GUEST_RSP &&
        (g_rdrand.VmcallRip == QW_HVM_RDRAND_VMCALL_RIP ||
         g_rdrand.VmcallRip == QW_HVM_RDRAND_VMCALL_NEXT) &&
        (g_rdrand.Rdrand1Rip == QW_HVM_RDRAND1_RIP ||
         g_rdrand.Rdrand1Rip == QW_HVM_RDRAND1_NEXT) &&
        (g_rdrand.Rdrand2Rip == QW_HVM_RDRAND2_RIP ||
         g_rdrand.Rdrand2Rip == QW_HVM_RDRAND2_NEXT)) {
        g_rdrand.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_rdrand.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwRdrandExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_rdrand.Launched = 1;
    g_rdrand.Flags |= QW_HVM_RDRAND_F_LAUNCHED;
    g_rdrand.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_rdrand.LastExitReason = reason;
    if (g_rdrand.ExitCount == 1) g_rdrand.FirstExitReason = reason;
    if (reason < 64) g_rdrand.ReasonBitmap |= (1ULL << reason);
    g_rdrand.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_rdrand.Flags |= QW_HVM_RDRAND_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 57ULL && reason != 18ULL) {
        g_rdrand.Flags |= QW_HVM_RDRAND_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x401E, &v) != 0) {
        g_rdrand.FailedField = 0x401EULL;
        g_rdrand.Flags |= QW_HVM_RDRAND_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_rdrand.PostExitControl = ctl;
    g_rdrand.PostExitReadback = ctl;
    if ((ctl & QW_HVM_RDRAND_BIT) == 0) {
        g_rdrand.FailedField = 0x401EULL;
        g_rdrand.Flags |= QW_HVM_RDRAND_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 57ULL) {
        g_rdrand.Flags |= QW_HVM_RDRAND_F_EXIT_RDRAND;
        g_rdrand.RdrandExits++;
        g_rdrand.StepInRound++;
        if (g_rdrand.FirstRdrandRip == 0) g_rdrand.FirstRdrandRip = grip;
        g_rdrand.LastRdrandRip = grip;
        if (g_rdrand.StepInRound == 1) {
            if (grip == QW_HVM_RDRAND1_RIP || grip == QW_HVM_RDRAND1_NEXT) {
                g_rdrand.Rdrand1Rip = grip;
                g_rdrand.Flags |= QW_HVM_RDRAND_F_RDRAND1_RIP_MATCH;
                nextrip = QW_HVM_RDRAND1_NEXT;
            } else {
                g_rdrand.Flags |= QW_HVM_RDRAND_F_RIP_MISMATCH;
                goto done;
            }
        } else if (g_rdrand.StepInRound == 2) {
            if (grip == QW_HVM_RDRAND2_RIP || grip == QW_HVM_RDRAND2_NEXT) {
                g_rdrand.Rdrand2Rip = grip;
                g_rdrand.Flags |= QW_HVM_RDRAND_F_RDRAND2_RIP_MATCH;
                nextrip = QW_HVM_RDRAND2_NEXT;
            } else {
                g_rdrand.Flags |= QW_HVM_RDRAND_F_RIP_MISMATCH;
                goto done;
            }
        } else {
            g_rdrand.Flags |= QW_HVM_RDRAND_F_RIP_MISMATCH;
            goto done;
        }
        g_rdrand.ExpectedRdrandRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_rdrand.FailedField = 0x681EULL;
            g_rdrand.Flags |= QW_HVM_RDRAND_F_VMCS_FAULT;
            goto done;
        }
        g_rdrand.ExitsHandled++;
        g_rdrand.Entries++;
        g_rdrand.Flags |= QW_HVM_RDRAND_F_STEP_MATCH | QW_HVM_RDRAND_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_rdrand.Flags |= QW_HVM_RDRAND_F_EXIT_VMCALL;
        if (grip != QW_HVM_RDRAND_VMCALL_RIP && grip != QW_HVM_RDRAND_VMCALL_NEXT) {
            g_rdrand.Flags |= QW_HVM_RDRAND_F_RIP_MISMATCH;
            goto done;
        }
        g_rdrand.VmcallRip = grip;
        g_rdrand.Flags |= QW_HVM_RDRAND_F_VMCALL_RIP_MATCH;
        if (g_rdrand.StepInRound != QW_HVM_RDRAND_STEPS_PER_ROUND) {
            g_rdrand.Flags |= QW_HVM_RDRAND_F_RIP_MISMATCH;
            goto done;
        }
        g_rdrand.VmcallExits++;
        g_rdrand.ExitsHandled++;
        g_rdrand.Iterations++;
        g_rdrand.StepInRound = 0;
        g_rdrand.Flags |= QW_HVM_RDRAND_F_ROUND_COMPLETE | QW_HVM_RDRAND_F_PERSISTENT_LOOP;
        if (g_rdrand.RdrandExits != g_rdrand.Iterations * QW_HVM_RDRAND_STEPS_PER_ROUND) {
            g_rdrand.Flags |= QW_HVM_RDRAND_F_RIP_MISMATCH;
            goto done;
        }
        g_rdrand.Flags |= QW_HVM_RDRAND_F_RDRAND_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_rdrand.StopRequested != 0) {
            if (g_rdrand.StopReason == 1) {
                g_rdrand.Flags |= QW_HVM_RDRAND_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_rdrand.Iterations >= g_rdrand.TargetIterations) {
            g_rdrand.StopReason = 2;
            g_rdrand.Flags |= QW_HVM_RDRAND_F_AUTO_STOPPED;
            if (g_rdrand.Iterations == g_rdrand.TargetIterations) {
                g_rdrand.Flags |= QW_HVM_RDRAND_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_rdrand.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_RDRAND_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_RDRAND_GUEST_RSP) != 0) {
            g_rdrand.FailedField = 0x681EULL;
            g_rdrand.Flags |= QW_HVM_RDRAND_F_VMCS_FAULT;
            goto done;
        }
        g_rdrand.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_rdrand.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_rdrand.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_rdrand.VmInstructionError = (ULONGLONG)err;
        }
        g_rdrand.Flags |= QW_HVM_RDRAND_F_FAIL_VMRESUME;
    }
done:
    QwRdrandComplete();
}

static VOID QwRdrandThread(PVOID StartContext)
{
    static const UCHAR rdrand_guest[] = {
        0x0F,0xC7,0xF0,                                  // rdrand @ 0x400000 -> 0x400003
        0x0F,0xC7,0xF0,                                  // rdrand @ 0x400003 -> 0x400006
        0x0F,0x01,0xC1,                                  // vmcall @ 0x400006 -> 0x400009
        0xEB,0xFE                                        // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_rdrand.Attempted = 1;
    g_rdrand.StartTick = __rdtsc();
    g_rdrand.LastStep = 1;
    g_rdrand.FieldsWritten = 0;
    g_rdrand.FieldsVerified = 0;
    g_rdrand.Flags |= QW_HVM_RDRAND_F_POLICY_ACTIVE;
    if (g_rdrand.TargetIterations == 0) {
        g_rdrand.TargetIterations = QW_HVM_RDRAND_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_rdrand.Flags |= QW_HVM_RDRAND_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBasedCtls2 >> 32) & QW_HVM_RDRAND_BIT) == 0) {
        g_rdrand.Flags |= QW_HVM_RDRAND_F_UNSUPPORTED;
        goto early_done;
    }
    g_rdrand.ControlBase = g_plan.SecondaryProcCtls & ~QW_HVM_RDRAND_BIT;
    g_rdrand.ControlRdrand = g_rdrand.ControlBase | QW_HVM_RDRAND_BIT;
    g_rdrand.GuestRipSet = QW_HVM_RDRAND_GUEST_RIP;
    g_rdrand.GuestRspSet = QW_HVM_RDRAND_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_rdrand.Flags |= QW_HVM_RDRAND_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, rdrand_guest, sizeof(rdrand_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_rdrand.Cr4Before = cr4_before;
    g_rdrand.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_rdrand.Flags |= QW_HVM_RDRAND_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_rdrand.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_rdrand.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_rdrand.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_rdrand.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_rdrand.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_rdrand.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_rdrand.FailedField = fields[i];
            g_rdrand.Flags |= QW_HVM_RDRAND_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_rdrand.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_rdrand.FailedField = fields[i];
            g_rdrand.Flags |= QW_HVM_RDRAND_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_rdrand.FieldsVerified++;
    }

    g_rdrand.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x401E, (size_t)g_rdrand.ControlRdrand);
    if (rc != 0) {
        g_rdrand.FailedField = 0x401EULL;
        g_rdrand.Flags |= QW_HVM_RDRAND_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_rdrand.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x401E, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_rdrand.ControlRdrand) {
        g_rdrand.FailedField = 0x401EULL;
        g_rdrand.Flags |= QW_HVM_RDRAND_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_rdrand.ControlReadback = (ULONGLONG)rb;
    g_rdrand.FieldsVerified++;
    g_rdrand.Entries = 1;
    g_rdrand.Flags |= QW_HVM_RDRAND_F_CONTROL_CONFIGURED | QW_HVM_RDRAND_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwRdrandExitHandler;
    KeMemoryBarrier();

    g_rdrand.LastStep = 6;
    *(volatile ULONGLONG *)&g_rdrand.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_rdrand.VmLaunchRc = (ULONGLONG)rc;
    g_rdrand.Flags |= QW_HVM_RDRAND_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_rdrand.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwRdrandComplete();

early_done:
    g_rdrand.EndTick = __rdtsc();
    g_rdrand.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwRdtscpComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_rdtscp.Flags, &g_rdtscp.Cr4After);
    g_rdtscp.Running = 0;
    g_rdtscp.EndTick = __rdtsc();
    failure_mask = QW_HVM_RDTSCP_F_UNSUPPORTED | QW_HVM_RDTSCP_F_FAIL_VMLAUNCH |
                   QW_HVM_RDTSCP_F_FAIL_VMRESUME | QW_HVM_RDTSCP_F_TIMEOUT |
                   QW_HVM_RDTSCP_F_ENTRY_FAILURE | QW_HVM_RDTSCP_F_UNEXPECTED_EXIT |
                   QW_HVM_RDTSCP_F_VMCS_FAULT | QW_HVM_RDTSCP_F_CONTROL_MISMATCH |
                   QW_HVM_RDTSCP_F_RIP_MISMATCH;
    need_mask = QW_HVM_RDTSCP_F_LAUNCHED | QW_HVM_RDTSCP_F_EXIT_RDTSCP |
                QW_HVM_RDTSCP_F_CLEANUP_OK | QW_HVM_RDTSCP_F_CONTROL_CONFIGURED |
                QW_HVM_RDTSCP_F_EXIT_VMCALL | QW_HVM_RDTSCP_F_POLICY_ACTIVE |
                QW_HVM_RDTSCP_F_PERSISTENT_LOOP | QW_HVM_RDTSCP_F_AUTO_STOPPED |
                QW_HVM_RDTSCP_F_VMCALL_RIP_MATCH | QW_HVM_RDTSCP_F_ROUND_COMPLETE |
                QW_HVM_RDTSCP_F_RDTSCP_COUNT_MATCH | QW_HVM_RDTSCP_F_STEP_MATCH |
                QW_HVM_RDTSCP_F_CONTROL_PATH_OK | QW_HVM_RDTSCP_F_RDTSCP1_RIP_MATCH |
                QW_HVM_RDTSCP_F_RDTSCP2_RIP_MATCH | QW_HVM_RDTSCP_F_FINAL_ROUND_MATCH;
    if ((g_rdtscp.Flags & need_mask) == need_mask &&
        (g_rdtscp.Flags & failure_mask) == 0 &&
        g_rdtscp.TargetIterations > 0 &&
        g_rdtscp.Iterations == g_rdtscp.TargetIterations &&
        g_rdtscp.RdtscpExits == g_rdtscp.TargetIterations * QW_HVM_RDTSCP_STEPS_PER_ROUND &&
        g_rdtscp.VmcallExits == g_rdtscp.TargetIterations &&
        g_rdtscp.ExitCount == g_rdtscp.RdtscpExits + g_rdtscp.VmcallExits &&
        g_rdtscp.ExitsHandled == g_rdtscp.ExitCount &&
        g_rdtscp.Entries == g_rdtscp.TargetIterations * QW_HVM_RDTSCP_ENTRIES_PER_ROUND &&
        (g_rdtscp.ControlBase & QW_HVM_RDTSCP_BIT) == 0 &&
        (g_rdtscp.ControlRdtscp & QW_HVM_RDTSCP_BIT) != 0 &&
        g_rdtscp.ControlRdtscp == (g_rdtscp.ControlBase | QW_HVM_RDTSCP_BIT) &&
        g_rdtscp.ControlReadback == g_rdtscp.ControlRdtscp &&
        (g_rdtscp.PostExitControl & QW_HVM_RDTSCP_BIT) != 0 &&
        (g_rdtscp.PostExitReadback & QW_HVM_RDTSCP_BIT) != 0 &&
        g_rdtscp.StepInRound == 0 &&
        g_rdtscp.FirstExitReason == 51ULL &&
        g_rdtscp.LastExitReason == 18ULL &&
        (g_rdtscp.ReasonBitmap & (1ULL << 51)) != 0 &&
        (g_rdtscp.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_rdtscp.GuestRipSet == QW_HVM_RDTSCP_GUEST_RIP &&
        g_rdtscp.GuestRspSet == QW_HVM_RDTSCP_GUEST_RSP &&
        (g_rdtscp.VmcallRip == QW_HVM_RDTSCP_VMCALL_RIP ||
         g_rdtscp.VmcallRip == QW_HVM_RDTSCP_VMCALL_NEXT) &&
        (g_rdtscp.Rdtscp1Rip == QW_HVM_RDTSCP1_RIP ||
         g_rdtscp.Rdtscp1Rip == QW_HVM_RDTSCP1_NEXT) &&
        (g_rdtscp.Rdtscp2Rip == QW_HVM_RDTSCP2_RIP ||
         g_rdtscp.Rdtscp2Rip == QW_HVM_RDTSCP2_NEXT)) {
        g_rdtscp.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_rdtscp.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwRdtscpExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_rdtscp.Launched = 1;
    g_rdtscp.Flags |= QW_HVM_RDTSCP_F_LAUNCHED;
    g_rdtscp.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_rdtscp.LastExitReason = reason;
    if (g_rdtscp.ExitCount == 1) g_rdtscp.FirstExitReason = reason;
    if (reason < 64) g_rdtscp.ReasonBitmap |= (1ULL << reason);
    g_rdtscp.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 51ULL && reason != 18ULL) {
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x401E, &v) != 0) {
        g_rdtscp.FailedField = 0x401EULL;
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_rdtscp.PostExitControl = ctl;
    g_rdtscp.PostExitReadback = ctl;
    if ((ctl & QW_HVM_RDTSCP_BIT) == 0) {
        g_rdtscp.FailedField = 0x401EULL;
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 51ULL) {
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_EXIT_RDTSCP;
        g_rdtscp.RdtscpExits++;
        g_rdtscp.StepInRound++;
        if (g_rdtscp.FirstRdtscpRip == 0) g_rdtscp.FirstRdtscpRip = grip;
        g_rdtscp.LastRdtscpRip = grip;
        if (g_rdtscp.StepInRound == 1) {
            if (grip == QW_HVM_RDTSCP1_RIP || grip == QW_HVM_RDTSCP1_NEXT) {
                g_rdtscp.Rdtscp1Rip = grip;
                g_rdtscp.Flags |= QW_HVM_RDTSCP_F_RDTSCP1_RIP_MATCH;
                nextrip = QW_HVM_RDTSCP1_NEXT;
            } else {
                g_rdtscp.Flags |= QW_HVM_RDTSCP_F_RIP_MISMATCH;
                goto done;
            }
        } else if (g_rdtscp.StepInRound == 2) {
            if (grip == QW_HVM_RDTSCP2_RIP || grip == QW_HVM_RDTSCP2_NEXT) {
                g_rdtscp.Rdtscp2Rip = grip;
                g_rdtscp.Flags |= QW_HVM_RDTSCP_F_RDTSCP2_RIP_MATCH;
                nextrip = QW_HVM_RDTSCP2_NEXT;
            } else {
                g_rdtscp.Flags |= QW_HVM_RDTSCP_F_RIP_MISMATCH;
                goto done;
            }
        } else {
            g_rdtscp.Flags |= QW_HVM_RDTSCP_F_RIP_MISMATCH;
            goto done;
        }
        g_rdtscp.ExpectedRdtscpRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_rdtscp.FailedField = 0x681EULL;
            g_rdtscp.Flags |= QW_HVM_RDTSCP_F_VMCS_FAULT;
            goto done;
        }
        g_rdtscp.ExitsHandled++;
        g_rdtscp.Entries++;
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_STEP_MATCH | QW_HVM_RDTSCP_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_EXIT_VMCALL;
        if (grip != QW_HVM_RDTSCP_VMCALL_RIP && grip != QW_HVM_RDTSCP_VMCALL_NEXT) {
            g_rdtscp.Flags |= QW_HVM_RDTSCP_F_RIP_MISMATCH;
            goto done;
        }
        g_rdtscp.VmcallRip = grip;
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_VMCALL_RIP_MATCH;
        if (g_rdtscp.StepInRound != QW_HVM_RDTSCP_STEPS_PER_ROUND) {
            g_rdtscp.Flags |= QW_HVM_RDTSCP_F_RIP_MISMATCH;
            goto done;
        }
        g_rdtscp.VmcallExits++;
        g_rdtscp.ExitsHandled++;
        g_rdtscp.Iterations++;
        g_rdtscp.StepInRound = 0;
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_ROUND_COMPLETE | QW_HVM_RDTSCP_F_PERSISTENT_LOOP;
        if (g_rdtscp.RdtscpExits != g_rdtscp.Iterations * QW_HVM_RDTSCP_STEPS_PER_ROUND) {
            g_rdtscp.Flags |= QW_HVM_RDTSCP_F_RIP_MISMATCH;
            goto done;
        }
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_RDTSCP_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_rdtscp.StopRequested != 0) {
            if (g_rdtscp.StopReason == 1) {
                g_rdtscp.Flags |= QW_HVM_RDTSCP_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_rdtscp.Iterations >= g_rdtscp.TargetIterations) {
            g_rdtscp.StopReason = 2;
            g_rdtscp.Flags |= QW_HVM_RDTSCP_F_AUTO_STOPPED;
            if (g_rdtscp.Iterations == g_rdtscp.TargetIterations) {
                g_rdtscp.Flags |= QW_HVM_RDTSCP_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_rdtscp.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_RDTSCP_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_RDTSCP_GUEST_RSP) != 0) {
            g_rdtscp.FailedField = 0x681EULL;
            g_rdtscp.Flags |= QW_HVM_RDTSCP_F_VMCS_FAULT;
            goto done;
        }
        g_rdtscp.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_rdtscp.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_rdtscp.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_rdtscp.VmInstructionError = (ULONGLONG)err;
        }
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_FAIL_VMRESUME;
    }
done:
    QwRdtscpComplete();
}

static VOID QwRdtscpThread(PVOID StartContext)
{
    static const UCHAR rdtscp_guest[] = {
        0x0F,0x01,0xF9,                                  // rdtscp @ 0x400000 -> 0x400003
        0x0F,0x01,0xF9,                                  // rdtscp @ 0x400003 -> 0x400006
        0x0F,0x01,0xC1,                                  // vmcall @ 0x400006 -> 0x400009
        0xEB,0xFE                                        // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_rdtscp.Attempted = 1;
    g_rdtscp.StartTick = __rdtsc();
    g_rdtscp.LastStep = 1;
    g_rdtscp.FieldsWritten = 0;
    g_rdtscp.FieldsVerified = 0;
    g_rdtscp.Flags |= QW_HVM_RDTSCP_F_POLICY_ACTIVE;
    if (g_rdtscp.TargetIterations == 0) {
        g_rdtscp.TargetIterations = QW_HVM_RDTSCP_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBasedCtls2 >> 32) & QW_HVM_RDTSCP_BIT) == 0) {
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_UNSUPPORTED;
        goto early_done;
    }
    g_rdtscp.ControlBase = g_plan.SecondaryProcCtls & ~QW_HVM_RDTSCP_BIT;
    g_rdtscp.ControlRdtscp = g_rdtscp.ControlBase | QW_HVM_RDTSCP_BIT;
    g_rdtscp.GuestRipSet = QW_HVM_RDTSCP_GUEST_RIP;
    g_rdtscp.GuestRspSet = QW_HVM_RDTSCP_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, rdtscp_guest, sizeof(rdtscp_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_rdtscp.Cr4Before = cr4_before;
    g_rdtscp.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_rdtscp.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_rdtscp.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_rdtscp.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_rdtscp.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_rdtscp.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_rdtscp.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_rdtscp.FailedField = fields[i];
            g_rdtscp.Flags |= QW_HVM_RDTSCP_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_rdtscp.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_rdtscp.FailedField = fields[i];
            g_rdtscp.Flags |= QW_HVM_RDTSCP_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_rdtscp.FieldsVerified++;
    }

    g_rdtscp.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x401E, (size_t)g_rdtscp.ControlRdtscp);
    if (rc != 0) {
        g_rdtscp.FailedField = 0x401EULL;
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_rdtscp.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x401E, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_rdtscp.ControlRdtscp) {
        g_rdtscp.FailedField = 0x401EULL;
        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_rdtscp.ControlReadback = (ULONGLONG)rb;
    g_rdtscp.FieldsVerified++;
    g_rdtscp.Entries = 1;
    g_rdtscp.Flags |= QW_HVM_RDTSCP_F_CONTROL_CONFIGURED | QW_HVM_RDTSCP_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwRdtscpExitHandler;
    KeMemoryBarrier();

    g_rdtscp.LastStep = 6;
    *(volatile ULONGLONG *)&g_rdtscp.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_rdtscp.VmLaunchRc = (ULONGLONG)rc;
    g_rdtscp.Flags |= QW_HVM_RDTSCP_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_rdtscp.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwRdtscpComplete();

early_done:
    g_rdtscp.EndTick = __rdtsc();
    g_rdtscp.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwInvpcidComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_invpcid.Flags, &g_invpcid.Cr4After);
    g_invpcid.Running = 0;
    g_invpcid.EndTick = __rdtsc();
    failure_mask = QW_HVM_INVPCID_F_UNSUPPORTED | QW_HVM_INVPCID_F_FAIL_VMLAUNCH |
                   QW_HVM_INVPCID_F_FAIL_VMRESUME | QW_HVM_INVPCID_F_TIMEOUT |
                   QW_HVM_INVPCID_F_ENTRY_FAILURE | QW_HVM_INVPCID_F_UNEXPECTED_EXIT |
                   QW_HVM_INVPCID_F_VMCS_FAULT | QW_HVM_INVPCID_F_CONTROL_MISMATCH |
                   QW_HVM_INVPCID_F_RIP_MISMATCH;
    need_mask = QW_HVM_INVPCID_F_LAUNCHED | QW_HVM_INVPCID_F_EXIT_INVPCID |
                QW_HVM_INVPCID_F_CLEANUP_OK | QW_HVM_INVPCID_F_CONTROL_CONFIGURED |
                QW_HVM_INVPCID_F_EXIT_VMCALL | QW_HVM_INVPCID_F_POLICY_ACTIVE |
                QW_HVM_INVPCID_F_PERSISTENT_LOOP | QW_HVM_INVPCID_F_AUTO_STOPPED |
                QW_HVM_INVPCID_F_VMCALL_RIP_MATCH | QW_HVM_INVPCID_F_ROUND_COMPLETE |
                QW_HVM_INVPCID_F_INVPCID_COUNT_MATCH | QW_HVM_INVPCID_F_STEP_MATCH |
                QW_HVM_INVPCID_F_CONTROL_PATH_OK | QW_HVM_INVPCID_F_INVPCID1_RIP_MATCH |
                QW_HVM_INVPCID_F_INVPCID2_RIP_MATCH | QW_HVM_INVPCID_F_FINAL_ROUND_MATCH;
    if ((g_invpcid.Flags & need_mask) == need_mask &&
        (g_invpcid.Flags & failure_mask) == 0 &&
        g_invpcid.TargetIterations > 0 &&
        g_invpcid.Iterations == g_invpcid.TargetIterations &&
        g_invpcid.InvpcidExits == g_invpcid.TargetIterations * QW_HVM_INVPCID_STEPS_PER_ROUND &&
        g_invpcid.VmcallExits == g_invpcid.TargetIterations &&
        g_invpcid.ExitCount == g_invpcid.InvpcidExits + g_invpcid.VmcallExits &&
        g_invpcid.ExitsHandled == g_invpcid.ExitCount &&
        g_invpcid.Entries == g_invpcid.TargetIterations * QW_HVM_INVPCID_ENTRIES_PER_ROUND &&
        (g_invpcid.ControlBase & QW_HVM_INVPCID_BIT) == 0 &&
        (g_invpcid.ControlInvpcid & QW_HVM_INVPCID_BIT) != 0 &&
        g_invpcid.ControlInvpcid == (g_invpcid.ControlBase | QW_HVM_INVPCID_BIT) &&
        g_invpcid.ControlReadback == g_invpcid.ControlInvpcid &&
        (g_invpcid.PostExitControl & QW_HVM_INVPCID_BIT) != 0 &&
        (g_invpcid.PostExitReadback & QW_HVM_INVPCID_BIT) != 0 &&
        g_invpcid.StepInRound == 0 &&
        g_invpcid.FirstExitReason == 58ULL &&
        g_invpcid.LastExitReason == 18ULL &&
        (g_invpcid.ReasonBitmap & (1ULL << 58)) != 0 &&
        (g_invpcid.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_invpcid.GuestRipSet == QW_HVM_INVPCID_GUEST_RIP &&
        g_invpcid.GuestRspSet == QW_HVM_INVPCID_GUEST_RSP &&
        (g_invpcid.VmcallRip == QW_HVM_INVPCID_VMCALL_RIP ||
         g_invpcid.VmcallRip == QW_HVM_INVPCID_VMCALL_NEXT) &&
        (g_invpcid.Invpcid1Rip == QW_HVM_INVPCID1_RIP ||
         g_invpcid.Invpcid1Rip == QW_HVM_INVPCID1_NEXT) &&
        (g_invpcid.Invpcid2Rip == QW_HVM_INVPCID2_RIP ||
         g_invpcid.Invpcid2Rip == QW_HVM_INVPCID2_NEXT)) {
        g_invpcid.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_invpcid.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwInvpcidExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_invpcid.Launched = 1;
    g_invpcid.Flags |= QW_HVM_INVPCID_F_LAUNCHED;
    g_invpcid.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_invpcid.LastExitReason = reason;
    if (g_invpcid.ExitCount == 1) g_invpcid.FirstExitReason = reason;
    if (reason < 64) g_invpcid.ReasonBitmap |= (1ULL << reason);
    g_invpcid.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_invpcid.Flags |= QW_HVM_INVPCID_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 58ULL && reason != 18ULL) {
        g_invpcid.Flags |= QW_HVM_INVPCID_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x401E, &v) != 0) {
        g_invpcid.FailedField = 0x401EULL;
        g_invpcid.Flags |= QW_HVM_INVPCID_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_invpcid.PostExitControl = ctl;
    g_invpcid.PostExitReadback = ctl;
    if ((ctl & QW_HVM_INVPCID_BIT) == 0) {
        g_invpcid.FailedField = 0x401EULL;
        g_invpcid.Flags |= QW_HVM_INVPCID_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 58ULL) {
        g_invpcid.Flags |= QW_HVM_INVPCID_F_EXIT_INVPCID;
        g_invpcid.InvpcidExits++;
        g_invpcid.StepInRound++;
        if (g_invpcid.FirstInvpcidRip == 0) g_invpcid.FirstInvpcidRip = grip;
        g_invpcid.LastInvpcidRip = grip;
        if (g_invpcid.StepInRound == 1) {
            if (grip == QW_HVM_INVPCID1_RIP || grip == QW_HVM_INVPCID1_NEXT) {
                g_invpcid.Invpcid1Rip = grip;
                g_invpcid.Flags |= QW_HVM_INVPCID_F_INVPCID1_RIP_MATCH;
                nextrip = QW_HVM_INVPCID1_NEXT;
            } else {
                g_invpcid.Flags |= QW_HVM_INVPCID_F_RIP_MISMATCH;
                goto done;
            }
        } else if (g_invpcid.StepInRound == 2) {
            if (grip == QW_HVM_INVPCID2_RIP || grip == QW_HVM_INVPCID2_NEXT) {
                g_invpcid.Invpcid2Rip = grip;
                g_invpcid.Flags |= QW_HVM_INVPCID_F_INVPCID2_RIP_MATCH;
                nextrip = QW_HVM_INVPCID2_NEXT;
            } else {
                g_invpcid.Flags |= QW_HVM_INVPCID_F_RIP_MISMATCH;
                goto done;
            }
        } else {
            g_invpcid.Flags |= QW_HVM_INVPCID_F_RIP_MISMATCH;
            goto done;
        }
        g_invpcid.ExpectedInvpcidRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_invpcid.FailedField = 0x681EULL;
            g_invpcid.Flags |= QW_HVM_INVPCID_F_VMCS_FAULT;
            goto done;
        }
        g_invpcid.ExitsHandled++;
        g_invpcid.Entries++;
        g_invpcid.Flags |= QW_HVM_INVPCID_F_STEP_MATCH | QW_HVM_INVPCID_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_invpcid.Flags |= QW_HVM_INVPCID_F_EXIT_VMCALL;
        if (grip != QW_HVM_INVPCID_VMCALL_RIP && grip != QW_HVM_INVPCID_VMCALL_NEXT) {
            g_invpcid.Flags |= QW_HVM_INVPCID_F_RIP_MISMATCH;
            goto done;
        }
        g_invpcid.VmcallRip = grip;
        g_invpcid.Flags |= QW_HVM_INVPCID_F_VMCALL_RIP_MATCH;
        if (g_invpcid.StepInRound != QW_HVM_INVPCID_STEPS_PER_ROUND) {
            g_invpcid.Flags |= QW_HVM_INVPCID_F_RIP_MISMATCH;
            goto done;
        }
        g_invpcid.VmcallExits++;
        g_invpcid.ExitsHandled++;
        g_invpcid.Iterations++;
        g_invpcid.StepInRound = 0;
        g_invpcid.Flags |= QW_HVM_INVPCID_F_ROUND_COMPLETE | QW_HVM_INVPCID_F_PERSISTENT_LOOP;
        if (g_invpcid.InvpcidExits != g_invpcid.Iterations * QW_HVM_INVPCID_STEPS_PER_ROUND) {
            g_invpcid.Flags |= QW_HVM_INVPCID_F_RIP_MISMATCH;
            goto done;
        }
        g_invpcid.Flags |= QW_HVM_INVPCID_F_INVPCID_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_invpcid.StopRequested != 0) {
            if (g_invpcid.StopReason == 1) {
                g_invpcid.Flags |= QW_HVM_INVPCID_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_invpcid.Iterations >= g_invpcid.TargetIterations) {
            g_invpcid.StopReason = 2;
            g_invpcid.Flags |= QW_HVM_INVPCID_F_AUTO_STOPPED;
            if (g_invpcid.Iterations == g_invpcid.TargetIterations) {
                g_invpcid.Flags |= QW_HVM_INVPCID_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_invpcid.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_INVPCID_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_INVPCID_GUEST_RSP) != 0) {
            g_invpcid.FailedField = 0x681EULL;
            g_invpcid.Flags |= QW_HVM_INVPCID_F_VMCS_FAULT;
            goto done;
        }
        g_invpcid.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_invpcid.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_invpcid.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_invpcid.VmInstructionError = (ULONGLONG)err;
        }
        g_invpcid.Flags |= QW_HVM_INVPCID_F_FAIL_VMRESUME;
    }
done:
    QwInvpcidComplete();
}

static VOID QwInvpcidThread(PVOID StartContext)
{
    static const UCHAR invpcid_guest[] = {
        0x31,0xC0,                                        // xor eax,eax @ 0x400000 -> 0x400002
        0xBB,0x00,0x20,0x40,0x00,                         // mov ebx,0x402000 @ 0x400002 -> 0x400007
        0x66,0x0F,0x38,0x82,0x03,                         // invpcid eax,[rbx] @ 0x400007 -> 0x40000C
        0x66,0x0F,0x38,0x82,0x03,                         // invpcid eax,[rbx] @ 0x40000C -> 0x400011
        0x0F,0x01,0xC1,                                  // vmcall @ 0x400011 -> 0x400014
        0xEB,0xFE                                         // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_invpcid.Attempted = 1;
    g_invpcid.StartTick = __rdtsc();
    g_invpcid.LastStep = 1;
    g_invpcid.FieldsWritten = 0;
    g_invpcid.FieldsVerified = 0;
    g_invpcid.Flags |= QW_HVM_INVPCID_F_POLICY_ACTIVE;
    if (g_invpcid.TargetIterations == 0) {
        g_invpcid.TargetIterations = QW_HVM_INVPCID_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_invpcid.Flags |= QW_HVM_INVPCID_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBasedCtls2 >> 32) & QW_HVM_INVPCID_BIT) == 0) {
        g_invpcid.Flags |= QW_HVM_INVPCID_F_UNSUPPORTED;
        goto early_done;
    }
    g_invpcid.ControlBase = g_plan.SecondaryProcCtls & ~QW_HVM_INVPCID_BIT;
    g_invpcid.ControlInvpcid = g_invpcid.ControlBase | QW_HVM_INVPCID_BIT;
    g_invpcid.GuestRipSet = QW_HVM_INVPCID_GUEST_RIP;
    g_invpcid.GuestRspSet = QW_HVM_INVPCID_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_invpcid.Flags |= QW_HVM_INVPCID_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, invpcid_guest, sizeof(invpcid_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_invpcid.Cr4Before = cr4_before;
    g_invpcid.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_invpcid.Flags |= QW_HVM_INVPCID_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_invpcid.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_invpcid.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_invpcid.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_invpcid.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_invpcid.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_invpcid.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_invpcid.FailedField = fields[i];
            g_invpcid.Flags |= QW_HVM_INVPCID_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_invpcid.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_invpcid.FailedField = fields[i];
            g_invpcid.Flags |= QW_HVM_INVPCID_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_invpcid.FieldsVerified++;
    }

    g_invpcid.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x401E, (size_t)g_invpcid.ControlInvpcid);
    if (rc != 0) {
        g_invpcid.FailedField = 0x401EULL;
        g_invpcid.Flags |= QW_HVM_INVPCID_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_invpcid.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x401E, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_invpcid.ControlInvpcid) {
        g_invpcid.FailedField = 0x401EULL;
        g_invpcid.Flags |= QW_HVM_INVPCID_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_invpcid.ControlReadback = (ULONGLONG)rb;
    g_invpcid.FieldsVerified++;
    g_invpcid.Entries = 1;
    g_invpcid.Flags |= QW_HVM_INVPCID_F_CONTROL_CONFIGURED | QW_HVM_INVPCID_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwInvpcidExitHandler;
    KeMemoryBarrier();

    g_invpcid.LastStep = 6;
    *(volatile ULONGLONG *)&g_invpcid.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_invpcid.VmLaunchRc = (ULONGLONG)rc;
    g_invpcid.Flags |= QW_HVM_INVPCID_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_invpcid.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwInvpcidComplete();

early_done:
    g_invpcid.EndTick = __rdtsc();
    g_invpcid.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwSgdtComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_sgdt.Flags, &g_sgdt.Cr4After);
    g_sgdt.Running = 0;
    g_sgdt.EndTick = __rdtsc();
    failure_mask = QW_HVM_SGDT_F_UNSUPPORTED | QW_HVM_SGDT_F_FAIL_VMLAUNCH |
                   QW_HVM_SGDT_F_FAIL_VMRESUME | QW_HVM_SGDT_F_TIMEOUT |
                   QW_HVM_SGDT_F_ENTRY_FAILURE | QW_HVM_SGDT_F_UNEXPECTED_EXIT |
                   QW_HVM_SGDT_F_VMCS_FAULT | QW_HVM_SGDT_F_CONTROL_MISMATCH |
                   QW_HVM_SGDT_F_RIP_MISMATCH;
    need_mask = QW_HVM_SGDT_F_LAUNCHED | QW_HVM_SGDT_F_EXIT_SGDT |
                QW_HVM_SGDT_F_CLEANUP_OK | QW_HVM_SGDT_F_CONTROL_CONFIGURED |
                QW_HVM_SGDT_F_EXIT_VMCALL | QW_HVM_SGDT_F_POLICY_ACTIVE |
                QW_HVM_SGDT_F_PERSISTENT_LOOP | QW_HVM_SGDT_F_AUTO_STOPPED |
                QW_HVM_SGDT_F_VMCALL_RIP_MATCH | QW_HVM_SGDT_F_ROUND_COMPLETE |
                QW_HVM_SGDT_F_SGDT_COUNT_MATCH | QW_HVM_SGDT_F_STEP_MATCH |
                QW_HVM_SGDT_F_CONTROL_PATH_OK | QW_HVM_SGDT_F_SGDT1_RIP_MATCH |
                QW_HVM_SGDT_F_SGDT2_RIP_MATCH | QW_HVM_SGDT_F_FINAL_ROUND_MATCH;
    if ((g_sgdt.Flags & need_mask) == need_mask &&
        (g_sgdt.Flags & failure_mask) == 0 &&
        g_sgdt.TargetIterations > 0 &&
        g_sgdt.Iterations == g_sgdt.TargetIterations &&
        g_sgdt.SgdtExits == g_sgdt.TargetIterations * QW_HVM_SGDT_STEPS_PER_ROUND &&
        g_sgdt.VmcallExits == g_sgdt.TargetIterations &&
        g_sgdt.ExitCount == g_sgdt.SgdtExits + g_sgdt.VmcallExits &&
        g_sgdt.ExitsHandled == g_sgdt.ExitCount &&
        g_sgdt.Entries == g_sgdt.TargetIterations * QW_HVM_SGDT_ENTRIES_PER_ROUND &&
        (g_sgdt.ControlBase & QW_HVM_SGDT_BIT) == 0 &&
        (g_sgdt.ControlSgdt & QW_HVM_SGDT_BIT) != 0 &&
        g_sgdt.ControlSgdt == (g_sgdt.ControlBase | QW_HVM_SGDT_BIT) &&
        g_sgdt.ControlReadback == g_sgdt.ControlSgdt &&
        (g_sgdt.PostExitControl & QW_HVM_SGDT_BIT) != 0 &&
        (g_sgdt.PostExitReadback & QW_HVM_SGDT_BIT) != 0 &&
        g_sgdt.StepInRound == 0 &&
        g_sgdt.FirstExitReason == 46ULL &&
        g_sgdt.LastExitReason == 18ULL &&
        (g_sgdt.ReasonBitmap & (1ULL << 46)) != 0 &&
        (g_sgdt.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_sgdt.GuestRipSet == QW_HVM_SGDT_GUEST_RIP &&
        g_sgdt.GuestRspSet == QW_HVM_SGDT_GUEST_RSP &&
        (g_sgdt.VmcallRip == QW_HVM_SGDT_VMCALL_RIP ||
         g_sgdt.VmcallRip == QW_HVM_SGDT_VMCALL_NEXT) &&
        (g_sgdt.Sgdt1Rip == QW_HVM_SGDT1_RIP ||
         g_sgdt.Sgdt1Rip == QW_HVM_SGDT1_NEXT) &&
        (g_sgdt.Sgdt2Rip == QW_HVM_SGDT2_RIP ||
         g_sgdt.Sgdt2Rip == QW_HVM_SGDT2_NEXT)) {
        g_sgdt.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_sgdt.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwSgdtExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG nextrip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_sgdt.Launched = 1;
    g_sgdt.Flags |= QW_HVM_SGDT_F_LAUNCHED;
    g_sgdt.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_sgdt.LastExitReason = reason;
    if (g_sgdt.ExitCount == 1) g_sgdt.FirstExitReason = reason;
    if (reason < 64) g_sgdt.ReasonBitmap |= (1ULL << reason);
    g_sgdt.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_sgdt.Flags |= QW_HVM_SGDT_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 46ULL && reason != 18ULL) {
        g_sgdt.Flags |= QW_HVM_SGDT_F_UNEXPECTED_EXIT;
        goto done;
    }

    if (__vmx_vmread((size_t)0x401E, &v) != 0) {
        g_sgdt.FailedField = 0x401EULL;
        g_sgdt.Flags |= QW_HVM_SGDT_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    g_sgdt.PostExitControl = ctl;
    g_sgdt.PostExitReadback = ctl;
    if ((ctl & QW_HVM_SGDT_BIT) == 0) {
        g_sgdt.FailedField = 0x401EULL;
        g_sgdt.Flags |= QW_HVM_SGDT_F_CONTROL_MISMATCH;
        goto done;
    }

    if (reason == 46ULL) {
        g_sgdt.Flags |= QW_HVM_SGDT_F_EXIT_SGDT;
        g_sgdt.SgdtExits++;
        g_sgdt.StepInRound++;
        if (g_sgdt.FirstSgdtRip == 0) g_sgdt.FirstSgdtRip = grip;
        g_sgdt.LastSgdtRip = grip;
        if (g_sgdt.StepInRound == 1) {
            if (grip == QW_HVM_SGDT1_RIP || grip == QW_HVM_SGDT1_NEXT) {
                g_sgdt.Sgdt1Rip = grip;
                g_sgdt.Flags |= QW_HVM_SGDT_F_SGDT1_RIP_MATCH;
                nextrip = QW_HVM_SGDT1_NEXT;
            } else {
                g_sgdt.Flags |= QW_HVM_SGDT_F_RIP_MISMATCH;
                goto done;
            }
        } else if (g_sgdt.StepInRound == 2) {
            if (grip == QW_HVM_SGDT2_RIP || grip == QW_HVM_SGDT2_NEXT) {
                g_sgdt.Sgdt2Rip = grip;
                g_sgdt.Flags |= QW_HVM_SGDT_F_SGDT2_RIP_MATCH;
                nextrip = QW_HVM_SGDT2_NEXT;
            } else {
                g_sgdt.Flags |= QW_HVM_SGDT_F_RIP_MISMATCH;
                goto done;
            }
        } else {
            g_sgdt.Flags |= QW_HVM_SGDT_F_RIP_MISMATCH;
            goto done;
        }
        g_sgdt.ExpectedSgdtRip = nextrip;
        if (__vmx_vmwrite((size_t)0x681E, (size_t)nextrip) != 0) {
            g_sgdt.FailedField = 0x681EULL;
            g_sgdt.Flags |= QW_HVM_SGDT_F_VMCS_FAULT;
            goto done;
        }
        g_sgdt.ExitsHandled++;
        g_sgdt.Entries++;
        g_sgdt.Flags |= QW_HVM_SGDT_F_STEP_MATCH | QW_HVM_SGDT_F_POLICY_ACTIVE;
        keep_going = TRUE;
    } else {
        g_sgdt.Flags |= QW_HVM_SGDT_F_EXIT_VMCALL;
        if (grip != QW_HVM_SGDT_VMCALL_RIP && grip != QW_HVM_SGDT_VMCALL_NEXT) {
            g_sgdt.Flags |= QW_HVM_SGDT_F_RIP_MISMATCH;
            goto done;
        }
        g_sgdt.VmcallRip = grip;
        g_sgdt.Flags |= QW_HVM_SGDT_F_VMCALL_RIP_MATCH;
        if (g_sgdt.StepInRound != QW_HVM_SGDT_STEPS_PER_ROUND) {
            g_sgdt.Flags |= QW_HVM_SGDT_F_RIP_MISMATCH;
            goto done;
        }
        g_sgdt.VmcallExits++;
        g_sgdt.ExitsHandled++;
        g_sgdt.Iterations++;
        g_sgdt.StepInRound = 0;
        g_sgdt.Flags |= QW_HVM_SGDT_F_ROUND_COMPLETE | QW_HVM_SGDT_F_PERSISTENT_LOOP;
        if (g_sgdt.SgdtExits != g_sgdt.Iterations * QW_HVM_SGDT_STEPS_PER_ROUND) {
            g_sgdt.Flags |= QW_HVM_SGDT_F_RIP_MISMATCH;
            goto done;
        }
        g_sgdt.Flags |= QW_HVM_SGDT_F_SGDT_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_sgdt.StopRequested != 0) {
            if (g_sgdt.StopReason == 1) {
                g_sgdt.Flags |= QW_HVM_SGDT_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_sgdt.Iterations >= g_sgdt.TargetIterations) {
            g_sgdt.StopReason = 2;
            g_sgdt.Flags |= QW_HVM_SGDT_F_AUTO_STOPPED;
            if (g_sgdt.Iterations == g_sgdt.TargetIterations) {
                g_sgdt.Flags |= QW_HVM_SGDT_F_FINAL_ROUND_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_sgdt.StopRequested = 1;
            goto done;
        }

        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_SGDT_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_SGDT_GUEST_RSP) != 0) {
            g_sgdt.FailedField = 0x681EULL;
            g_sgdt.Flags |= QW_HVM_SGDT_F_VMCS_FAULT;
            goto done;
        }
        g_sgdt.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_sgdt.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_sgdt.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_sgdt.VmInstructionError = (ULONGLONG)err;
        }
        g_sgdt.Flags |= QW_HVM_SGDT_F_FAIL_VMRESUME;
    }
done:
    QwSgdtComplete();
}

static VOID QwSgdtThread(PVOID StartContext)
{
    static const UCHAR sgdt_guest[] = {
        0xB8,0x00,0x20,0x40,0x00,                         // mov eax,0x402000 @ 0x400000 -> 0x400005
        0x0F,0x01,0x00,                                  // sgdt [rax] @ 0x400005 -> 0x400008
        0x0F,0x01,0x00,                                  // sgdt [rax] @ 0x400008 -> 0x40000B
        0x0F,0x01,0xC1,                                  // vmcall @ 0x40000B -> 0x40000E
        0xEB,0xFE                                        // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_sgdt.Attempted = 1;
    g_sgdt.StartTick = __rdtsc();
    g_sgdt.LastStep = 1;
    g_sgdt.FieldsWritten = 0;
    g_sgdt.FieldsVerified = 0;
    g_sgdt.Flags |= QW_HVM_SGDT_F_POLICY_ACTIVE;
    if (g_sgdt.TargetIterations == 0) {
        g_sgdt.TargetIterations = QW_HVM_SGDT_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_sgdt.Flags |= QW_HVM_SGDT_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBasedCtls2 >> 32) & QW_HVM_SGDT_BIT) == 0) {
        g_sgdt.Flags |= QW_HVM_SGDT_F_UNSUPPORTED;
        goto early_done;
    }
    g_sgdt.ControlBase = g_plan.SecondaryProcCtls & ~QW_HVM_SGDT_BIT;
    g_sgdt.ControlSgdt = g_sgdt.ControlBase | QW_HVM_SGDT_BIT;
    g_sgdt.GuestRipSet = QW_HVM_SGDT_GUEST_RIP;
    g_sgdt.GuestRspSet = QW_HVM_SGDT_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_sgdt.Flags |= QW_HVM_SGDT_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, sgdt_guest, sizeof(sgdt_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_sgdt.Cr4Before = cr4_before;
    g_sgdt.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_sgdt.Flags |= QW_HVM_SGDT_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_sgdt.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_sgdt.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_sgdt.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_sgdt.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_sgdt.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_sgdt.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_sgdt.FailedField = fields[i];
            g_sgdt.Flags |= QW_HVM_SGDT_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_sgdt.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_sgdt.FailedField = fields[i];
            g_sgdt.Flags |= QW_HVM_SGDT_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_sgdt.FieldsVerified++;
    }

    g_sgdt.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x401E, (size_t)g_sgdt.ControlSgdt);
    if (rc != 0) {
        g_sgdt.FailedField = 0x401EULL;
        g_sgdt.Flags |= QW_HVM_SGDT_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_sgdt.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x401E, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_sgdt.ControlSgdt) {
        g_sgdt.FailedField = 0x401EULL;
        g_sgdt.Flags |= QW_HVM_SGDT_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_sgdt.ControlReadback = (ULONGLONG)rb;
    g_sgdt.FieldsVerified++;
    g_sgdt.Entries = 1;
    g_sgdt.Flags |= QW_HVM_SGDT_F_CONTROL_CONFIGURED | QW_HVM_SGDT_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwSgdtExitHandler;
    KeMemoryBarrier();

    g_sgdt.LastStep = 6;
    *(volatile ULONGLONG *)&g_sgdt.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_sgdt.VmLaunchRc = (ULONGLONG)rc;
    g_sgdt.Flags |= QW_HVM_SGDT_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_sgdt.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwSgdtComplete();

early_done:
    g_sgdt.EndTick = __rdtsc();
    g_sgdt.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwMtfComplete(VOID)
{
    ULONGLONG failure_mask;
    ULONGLONG need_mask;

    QwVmxCleanupCore(&g_mtf.Flags, &g_mtf.Cr4After);
    g_mtf.Running = 0;
    g_mtf.EndTick = __rdtsc();
    failure_mask = QW_HVM_MTF_F_UNSUPPORTED | QW_HVM_MTF_F_FAIL_VMLAUNCH |
                   QW_HVM_MTF_F_FAIL_VMRESUME | QW_HVM_MTF_F_TIMEOUT |
                   QW_HVM_MTF_F_ENTRY_FAILURE | QW_HVM_MTF_F_UNEXPECTED_EXIT |
                   QW_HVM_MTF_F_VMCS_FAULT | QW_HVM_MTF_F_CONTROL_MISMATCH |
                   QW_HVM_MTF_F_RIP_MISMATCH | QW_HVM_MTF_F_COUNTER_MISMATCH;
    need_mask = QW_HVM_MTF_F_LAUNCHED | QW_HVM_MTF_F_EXIT_MTF |
                QW_HVM_MTF_F_CLEANUP_OK | QW_HVM_MTF_F_CONTROL_CONFIGURED |
                QW_HVM_MTF_F_EXIT_VMCALL | QW_HVM_MTF_F_CONTROL_CLEARED |
                QW_HVM_MTF_F_CONTROL_REENABLED | QW_HVM_MTF_F_POLICY_ACTIVE |
                QW_HVM_MTF_F_PERSISTENT_LOOP | QW_HVM_MTF_F_AUTO_STOPPED |
                QW_HVM_MTF_F_VMCALL_RIP_MATCH | QW_HVM_MTF_F_ROUND_COMPLETE |
                QW_HVM_MTF_F_MTF_COUNT_MATCH | QW_HVM_MTF_F_STEP_MATCH |
                QW_HVM_MTF_F_FINAL_COUNTER_MATCH | QW_HVM_MTF_F_CONTROL_PATH_OK;
    if ((g_mtf.Flags & need_mask) == need_mask &&
        (g_mtf.Flags & failure_mask) == 0 &&
        g_mtf.TargetIterations > 0 &&
        g_mtf.Iterations == g_mtf.TargetIterations &&
        g_mtf.MtfExits == g_mtf.TargetIterations * QW_HVM_MTF_STEPS_PER_ROUND &&
        g_mtf.VmcallExits == g_mtf.TargetIterations &&
        g_mtf.ExitCount == g_mtf.MtfExits + g_mtf.VmcallExits &&
        g_mtf.ExitsHandled == g_mtf.ExitCount &&
        g_mtf.Entries == g_mtf.TargetIterations * QW_HVM_MTF_ENTRIES_PER_ROUND &&
        g_mtf.ControlSets == g_mtf.Entries &&
        g_mtf.ControlClears == g_mtf.ExitCount &&
        (g_mtf.ControlBase & QW_HVM_MTF_BIT) == 0 &&
        (g_mtf.ControlMtf & QW_HVM_MTF_BIT) != 0 &&
        g_mtf.ControlMtf == (g_mtf.ControlBase | QW_HVM_MTF_BIT) &&
        g_mtf.ControlReadback == g_mtf.ControlMtf &&
        (g_mtf.PostExitReadback & QW_HVM_MTF_BIT) == 0 &&
        g_mtf.StepInRound == 0 &&
        g_mtf.FirstExitReason == 37ULL &&
        g_mtf.LastExitReason == 18ULL &&
        (g_mtf.ReasonBitmap & (1ULL << 37)) != 0 &&
        (g_mtf.ReasonBitmap & (1ULL << 18)) != 0 &&
        g_mtf.CounterChecks == g_mtf.TargetIterations * 5ULL &&
        g_mtf.CounterMismatches == 0 &&
        g_mtf.RipMismatches == 0 &&
        g_mtf.CounterLast == g_mtf.TargetIterations &&
        g_mtf.CounterExpected == g_mtf.TargetIterations &&
        g_mtf.GuestRipSet == QW_HVM_MTF_GUEST_RIP &&
        g_mtf.GuestRspSet == QW_HVM_MTF_GUEST_RSP &&
        g_mtf.FirstMtfRip == QW_HVM_MTF_AFTER_NOP1 &&
        g_mtf.RipAfterNop1 == QW_HVM_MTF_AFTER_NOP1 &&
        g_mtf.RipAfterInc == QW_HVM_MTF_AFTER_INC &&
        g_mtf.RipAfterNop2 == QW_HVM_MTF_AFTER_NOP2 &&
        g_mtf.RipAfterNop3 == QW_HVM_MTF_AFTER_NOP3 &&
        g_mtf.LastMtfRip == QW_HVM_MTF_AFTER_NOP3 &&
        g_mtf.ExpectedMtfRip == QW_HVM_MTF_AFTER_NOP3 &&
        (g_mtf.VmcallRip == QW_HVM_MTF_VMCALL_RIP ||
         g_mtf.VmcallRip == QW_HVM_MTF_VMCALL_NEXT)) {
        g_mtf.Success = 1;
    }
    if (g_exec_stubs) {
        *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
            (ULONGLONG)(ULONG_PTR)&QwProtectExitHandler;
    }
    g_mtf.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID QwMtfExitHandler(VOID)
{
    size_t v;
    size_t err;
    ULONGLONG raw_reason = 0;
    ULONGLONG reason = 0;
    ULONGLONG grip = 0;
    ULONGLONG ctl = 0;
    ULONGLONG cleared = 0;
    ULONGLONG reenabled = 0;
    ULONGLONG counter = 0;
    ULONGLONG expected_counter = 0;
    ULONGLONG expected_rip = 0;
    ULONGLONG rflags = 0;
    BOOLEAN keep_going = FALSE;

    g_mtf.Launched = 1;
    g_mtf.Flags |= QW_HVM_MTF_F_LAUNCHED;
    g_mtf.ExitCount++;

    if (__vmx_vmread((size_t)0x4402, &v) == 0) raw_reason = (ULONGLONG)v;
    reason = raw_reason & 0xFFFFULL;
    if (__vmx_vmread((size_t)0x681E, &v) == 0) grip = (ULONGLONG)v;
    g_mtf.LastExitReason = reason;
    if (g_mtf.ExitCount == 1) g_mtf.FirstExitReason = reason;
    if (reason < 64) g_mtf.ReasonBitmap |= (1ULL << reason);
    g_mtf.LastStep = 6;

    if ((raw_reason & 0x80000000ULL) != 0) {
        g_mtf.Flags |= QW_HVM_MTF_F_ENTRY_FAILURE;
        goto done;
    }
    if (reason != 37ULL && reason != 18ULL) {
        g_mtf.Flags |= QW_HVM_MTF_F_UNEXPECTED_EXIT;
        goto done;
    }

    // 每次退出后显式清除主控 MTF 位（bit27）并回读，确保下一次 VMRESUME 前状态可控。
    if (__vmx_vmread((size_t)0x4002, &v) != 0) {
        g_mtf.FailedField = 0x4002ULL;
        g_mtf.Flags |= QW_HVM_MTF_F_VMCS_FAULT;
        goto done;
    }
    ctl = (ULONGLONG)v;
    if (g_mtf.ExitCount == 1) g_mtf.PostExitControl = ctl;
    cleared = ctl & ~QW_HVM_MTF_BIT;
    if (__vmx_vmwrite((size_t)0x4002, (size_t)cleared) != 0) {
        g_mtf.FailedField = 0x4002ULL;
        g_mtf.Flags |= QW_HVM_MTF_F_VMCS_FAULT;
        goto done;
    }
    g_mtf.FieldsWritten++;
    v = 0;
    if (__vmx_vmread((size_t)0x4002, &v) != 0 ||
        ((ULONGLONG)v & QW_HVM_MTF_BIT) != 0) {
        g_mtf.FailedField = 0x4002ULL;
        g_mtf.Flags |= QW_HVM_MTF_F_CONTROL_MISMATCH;
        goto done;
    }
    g_mtf.PostExitReadback = (ULONGLONG)v;
    g_mtf.FieldsVerified++;
    g_mtf.ControlClears++;
    g_mtf.Flags |= QW_HVM_MTF_F_CONTROL_CLEARED;

    if (reason == 37ULL) {
        g_mtf.Flags |= QW_HVM_MTF_F_EXIT_MTF;
        g_mtf.MtfExits++;
        g_mtf.StepInRound++;
        if (g_mtf.FirstMtfRip == 0) g_mtf.FirstMtfRip = grip;
        g_mtf.LastMtfRip = grip;
        if (g_mtf.StepInRound == 1) {
            expected_rip = QW_HVM_MTF_AFTER_NOP1;
            g_mtf.RipAfterNop1 = grip;
            expected_counter = g_mtf.Iterations;
        } else if (g_mtf.StepInRound == 2) {
            expected_rip = QW_HVM_MTF_AFTER_INC;
            g_mtf.RipAfterInc = grip;
            expected_counter = g_mtf.Iterations + 1ULL;
        } else if (g_mtf.StepInRound == 3) {
            expected_rip = QW_HVM_MTF_AFTER_NOP2;
            g_mtf.RipAfterNop2 = grip;
            expected_counter = g_mtf.Iterations + 1ULL;
        } else if (g_mtf.StepInRound == 4) {
            expected_rip = QW_HVM_MTF_AFTER_NOP3;
            g_mtf.RipAfterNop3 = grip;
            expected_counter = g_mtf.Iterations + 1ULL;
        } else {
            g_mtf.RipMismatches++;
            g_mtf.Flags |= QW_HVM_MTF_F_RIP_MISMATCH;
            goto done;
        }
        g_mtf.ExpectedMtfRip = expected_rip;
        if (grip != expected_rip) {
            g_mtf.RipMismatches++;
            g_mtf.Flags |= QW_HVM_MTF_F_RIP_MISMATCH;
            goto done;
        }
        g_mtf.Flags |= QW_HVM_MTF_F_STEP_MATCH;

        counter = *(volatile ULONGLONG *)((PUCHAR)g_guest_block + 6ULL * PAGE_SIZE +
                                          QW_HVM_MTF_COUNTER_OFF);
        g_mtf.CounterLast = counter;
        g_mtf.CounterExpected = expected_counter;
        g_mtf.CounterChecks++;
        if (counter != expected_counter) {
            g_mtf.CounterMismatches++;
            g_mtf.Flags |= QW_HVM_MTF_F_COUNTER_MISMATCH;
            goto done;
        }
        g_mtf.ExitsHandled++;
        g_mtf.Flags |= QW_HVM_MTF_F_POLICY_ACTIVE;

        reenabled = cleared | QW_HVM_MTF_BIT;
        if (__vmx_vmwrite((size_t)0x4002, (size_t)reenabled) != 0) {
            g_mtf.FailedField = 0x4002ULL;
            g_mtf.Flags |= QW_HVM_MTF_F_VMCS_FAULT;
            goto done;
        }
        g_mtf.FieldsWritten++;
        v = 0;
        if (__vmx_vmread((size_t)0x4002, &v) != 0 ||
            ((ULONGLONG)v & QW_HVM_MTF_BIT) == 0) {
            g_mtf.FailedField = 0x4002ULL;
            g_mtf.Flags |= QW_HVM_MTF_F_CONTROL_MISMATCH;
            goto done;
        }
        g_mtf.FieldsVerified++;
        g_mtf.ControlSets++;
        g_mtf.Flags |= QW_HVM_MTF_F_CONTROL_REENABLED;
        g_mtf.Entries++;
        keep_going = TRUE;
    } else {
        g_mtf.Flags |= QW_HVM_MTF_F_EXIT_VMCALL;
        if (grip != QW_HVM_MTF_VMCALL_RIP && grip != QW_HVM_MTF_VMCALL_NEXT) {
            g_mtf.Flags |= QW_HVM_MTF_F_UNEXPECTED_EXIT;
            goto done;
        }
        g_mtf.VmcallRip = grip;
        g_mtf.Flags |= QW_HVM_MTF_F_VMCALL_RIP_MATCH;
        if (g_mtf.StepInRound != QW_HVM_MTF_STEPS_PER_ROUND) {
            g_mtf.RipMismatches++;
            g_mtf.Flags |= QW_HVM_MTF_F_RIP_MISMATCH;
            goto done;
        }

        counter = *(volatile ULONGLONG *)((PUCHAR)g_guest_block + 6ULL * PAGE_SIZE +
                                          QW_HVM_MTF_COUNTER_OFF);
        expected_counter = g_mtf.Iterations + 1ULL;
        g_mtf.CounterLast = counter;
        g_mtf.CounterExpected = expected_counter;
        g_mtf.CounterChecks++;
        if (counter != expected_counter) {
            g_mtf.CounterMismatches++;
            g_mtf.Flags |= QW_HVM_MTF_F_COUNTER_MISMATCH;
            goto done;
        }

        g_mtf.VmcallExits++;
        g_mtf.ExitsHandled++;
        g_mtf.Iterations++;
        g_mtf.StepInRound = 0;
        g_mtf.Flags |= QW_HVM_MTF_F_ROUND_COMPLETE | QW_HVM_MTF_F_PERSISTENT_LOOP;
        if (g_mtf.MtfExits != g_mtf.Iterations * QW_HVM_MTF_STEPS_PER_ROUND) {
            g_mtf.RipMismatches++;
            g_mtf.Flags |= QW_HVM_MTF_F_RIP_MISMATCH;
            goto done;
        }
        g_mtf.Flags |= QW_HVM_MTF_F_MTF_COUNT_MATCH;

        if (*(volatile ULONGLONG *)&g_mtf.StopRequested != 0) {
            if (g_mtf.StopReason == 1) {
                g_mtf.Flags |= QW_HVM_MTF_F_USER_STOPPED;
            }
            goto done;
        }
        if (g_mtf.Iterations >= g_mtf.TargetIterations) {
            g_mtf.StopReason = 2;
            g_mtf.Flags |= QW_HVM_MTF_F_AUTO_STOPPED;
            if (g_mtf.Iterations == g_mtf.TargetIterations &&
                g_mtf.CounterLast == g_mtf.TargetIterations) {
                g_mtf.Flags |= QW_HVM_MTF_F_FINAL_COUNTER_MATCH;
            }
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_mtf.StopRequested = 1;
            goto done;
        }

        // 下一轮：重置 GuestRIP/RSP 并重新置 MTF 位，继续单步。
        if (__vmx_vmwrite((size_t)0x681E, (size_t)QW_HVM_MTF_GUEST_RIP) != 0 ||
            __vmx_vmwrite((size_t)0x681C, (size_t)QW_HVM_MTF_GUEST_RSP) != 0) {
            g_mtf.FailedField = 0x681EULL;
            g_mtf.Flags |= QW_HVM_MTF_F_VMCS_FAULT;
            goto done;
        }
        reenabled = cleared | QW_HVM_MTF_BIT;
        if (__vmx_vmwrite((size_t)0x4002, (size_t)reenabled) != 0) {
            g_mtf.FailedField = 0x4002ULL;
            g_mtf.Flags |= QW_HVM_MTF_F_VMCS_FAULT;
            goto done;
        }
        g_mtf.FieldsWritten++;
        v = 0;
        if (__vmx_vmread((size_t)0x4002, &v) != 0 ||
            ((ULONGLONG)v & QW_HVM_MTF_BIT) == 0) {
            g_mtf.FailedField = 0x4002ULL;
            g_mtf.Flags |= QW_HVM_MTF_F_CONTROL_MISMATCH;
            goto done;
        }
        g_mtf.FieldsVerified++;
        g_mtf.ControlSets++;
        g_mtf.Flags |= QW_HVM_MTF_F_CONTROL_REENABLED;
        g_mtf.Entries++;
        keep_going = TRUE;
    }

    if (keep_going) {
        g_mtf.LastStep = 6;
        rflags = QwCallVmResumeFull();
        g_mtf.VmResumeRc = rflags;
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_mtf.VmInstructionError = (ULONGLONG)err;
        }
        g_mtf.Flags |= QW_HVM_MTF_F_FAIL_VMRESUME;
    }
done:
    QwMtfComplete();
}

static VOID QwMtfThread(PVOID StartContext)
{
    static const UCHAR mtf_guest[] = {
        0x90,                                             // nop @ 0x400000 -> 0x400001
        0x48,0xFF,0x04,0x25,0x00,0x28,0x40,0x00,          // inc qword ptr [0x402800] @ 0x400001 -> 0x400009
        0x90,                                             // nop @ 0x400009 -> 0x40000A
        0x90,                                             // nop @ 0x40000A -> 0x40000B
        0x0F,0x01,0xC1,                                   // vmcall @ 0x40000B -> 0x40000E
        0xEB,0xFE                                         // jmp $
    };
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    ULONGLONG required;
    ULONG count;
    ULONG i;
    unsigned char rc;
    ULONGLONG fields[128];
    ULONGLONG values[128];
    size_t rb;
    size_t err;
    PUCHAR code_page;
    PUCHAR stack_page;
    PUCHAR data_page;

    UNREFERENCED_PARAMETER(StartContext);
    g_mtf.Attempted = 1;
    g_mtf.StartTick = __rdtsc();
    g_mtf.LastStep = 1;
    g_mtf.FieldsWritten = 0;
    g_mtf.FieldsVerified = 0;
    g_mtf.Flags |= QW_HVM_MTF_F_POLICY_ACTIVE;
    if (g_mtf.TargetIterations == 0) {
        g_mtf.TargetIterations = QW_HVM_MTF_DEFAULT_ITERS;
    }
    if (g_guest_save) {
        RtlZeroMemory(g_guest_save, 16ULL * sizeof(ULONGLONG));
    }
    required = QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED |
               QW_HVM_PLAN_F_EPT_ALLOCATED | QW_HVM_PLAN_F_IA32E_GUEST_PLAN |
               QW_HVM_PLAN_F_EXEC_STUB_ALLOC | QW_HVM_PLAN_F_GUEST_STACK_ALLOC |
               QW_HVM_PLAN_F_HOST_STACK_ALLOC | QW_HVM_PLAN_F_GUEST_BLOCK_ALLOC;
    if (!g_plan.VmxReady || (g_plan.Flags & required) != required || !g_guest_save) {
        g_mtf.Flags |= QW_HVM_MTF_F_NOT_READY;
        goto early_done;
    }
    if (((g_details.VmxProcBased >> 32) & QW_HVM_MTF_BIT) == 0) {
        g_mtf.Flags |= QW_HVM_MTF_F_UNSUPPORTED;
        goto early_done;
    }
    g_mtf.ControlBase = g_plan.ProcBasedCtls & ~QW_HVM_MTF_BIT;
    g_mtf.ControlMtf = g_mtf.ControlBase | QW_HVM_MTF_BIT;
    g_mtf.GuestRipSet = QW_HVM_MTF_GUEST_RIP;
    g_mtf.GuestRspSet = QW_HVM_MTF_GUEST_RSP;
    if (!QwCaptureVmentryState()) {
        g_mtf.Flags |= QW_HVM_MTF_F_NOT_READY;
        goto early_done;
    }

    code_page = (PUCHAR)g_guest_block + 4ULL * PAGE_SIZE;
    stack_page = (PUCHAR)g_guest_block + 5ULL * PAGE_SIZE;
    data_page = (PUCHAR)g_guest_block + 6ULL * PAGE_SIZE;
    RtlZeroMemory(code_page, PAGE_SIZE);
    RtlZeroMemory(stack_page, PAGE_SIZE);
    RtlZeroMemory(data_page, PAGE_SIZE);
    RtlCopyMemory(code_page, mtf_guest, sizeof(mtf_guest));
    KeMemoryBarrier();

    cr4_before = (ULONGLONG)__readcr4();
    g_mtf.Cr4Before = cr4_before;
    g_mtf.Cr4After = cr4_before;
    if ((cr4_before & (1ULL << 13)) != 0) {
        g_mtf.Flags |= QW_HVM_MTF_F_VMXE_ALREADY_SET;
        goto early_done;
    }
    vmxon_pa = g_plan.VmxOnRegionPa;
    vmcs_pa = g_plan.VmcsRegionPa;
    g_vmx_cr4_before = cr4_before;
    g_vmx_vmcs_pa = vmcs_pa;
    g_vmx_vmxon_active = FALSE;
    g_vmx_vmptrld_active = FALSE;
    KeRaiseIrql(HIGH_LEVEL, &g_vmx_old_irql);
    __writecr4(cr4_before | (1ULL << 13));
    g_mtf.LastStep = 2;
    rc = __vmx_on(&vmxon_pa);
    g_mtf.VmxOnRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmxon_active = TRUE;
    g_mtf.LastStep = 3;
    rc = __vmx_vmclear(&vmcs_pa);
    g_mtf.VmClearRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    rc = __vmx_vmptrld(&vmcs_pa);
    g_mtf.VmPtrLdRc = (ULONGLONG)rc;
    if (rc != 0) {
        goto cleanup_fail;
    }
    g_vmx_vmptrld_active = TRUE;

    g_mtf.LastStep = 4;
    QwBuildVmcsFields(fields, values, &count);
    for (i = 0; i < count; i++) {
        rc = __vmx_vmwrite((size_t)fields[i], (size_t)values[i]);
        if (rc != 0) {
            g_mtf.FailedField = fields[i];
            g_mtf.Flags |= QW_HVM_MTF_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_mtf.FieldsWritten++;
    }
    for (i = 0; i < count; i++) {
        size_t rd = 0;
        rc = __vmx_vmread((size_t)fields[i], &rd);
        if (rc != 0 || (ULONGLONG)rd != values[i]) {
            g_mtf.FailedField = fields[i];
            g_mtf.Flags |= QW_HVM_MTF_F_VMCS_FAULT;
            goto cleanup_fail;
        }
        g_mtf.FieldsVerified++;
    }

    // 阶段十七：在主控（字段 0x4002）中置 MTF 位（bit27）并回读校验。
    g_mtf.LastStep = 5;
    rc = __vmx_vmwrite((size_t)0x4002, (size_t)g_mtf.ControlMtf);
    if (rc != 0) {
        g_mtf.FailedField = 0x4002ULL;
        g_mtf.Flags |= QW_HVM_MTF_F_VMCS_FAULT;
        goto cleanup_fail;
    }
    g_mtf.FieldsWritten++;
    rb = 0;
    rc = __vmx_vmread((size_t)0x4002, &rb);
    if (rc != 0 || (ULONGLONG)rb != g_mtf.ControlMtf) {
        g_mtf.FailedField = 0x4002ULL;
        g_mtf.Flags |= QW_HVM_MTF_F_CONTROL_MISMATCH;
        goto cleanup_fail;
    }
    g_mtf.ControlReadback = (ULONGLONG)rb;
    g_mtf.FieldsVerified++;
    g_mtf.ControlSets = 1;
    g_mtf.Entries = 1;
    g_mtf.Flags |= QW_HVM_MTF_F_CONTROL_CONFIGURED | QW_HVM_MTF_F_CONTROL_PATH_OK;

    *(volatile ULONGLONG *)((PUCHAR)g_exec_stubs + QW_HVM_HANDLER_PTR_OFF) =
        (ULONGLONG)(ULONG_PTR)&QwMtfExitHandler;
    KeMemoryBarrier();

    g_mtf.LastStep = 6;
    *(volatile ULONGLONG *)&g_mtf.Running = 1;
    KeMemoryBarrier();
    rc = __vmx_vmlaunch();
    g_mtf.VmLaunchRc = (ULONGLONG)rc;
    g_mtf.Flags |= QW_HVM_MTF_F_FAIL_VMLAUNCH;

cleanup_fail:
    if (g_vmx_vmptrld_active) {
        err = 0;
        if (__vmx_vmread((size_t)0x4400, &err) == 0) {
            g_mtf.VmInstructionError = (ULONGLONG)err;
        }
    }
    QwMtfComplete();

early_done:
    g_mtf.EndTick = __rdtsc();
    g_mtf.LastStep = 8;
    InterlockedExchange(&g_selftest_busy, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static NTSTATUS QwCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS QwDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG in_len = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG out_len = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG info = 0;

    UNREFERENCED_PARAMETER(DeviceObject);
    if (code == QW_HVM_IOCTL_GET_CAPS) {
        if (out_len < sizeof(QW_HVM_CAPS) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_caps, sizeof(QW_HVM_CAPS));
            info = sizeof(QW_HVM_CAPS);
        }
    } else if (code == QW_HVM_IOCTL_GET_DETAILS) {
        if (out_len < sizeof(QW_HVM_DETAILS) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_details, sizeof(QW_HVM_DETAILS));
            info = sizeof(QW_HVM_DETAILS);
        }
    } else if (code == QW_HVM_IOCTL_GET_PLAN) {
        if (out_len < sizeof(QW_HVM_PLAN) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_plan, sizeof(QW_HVM_PLAN));
            info = sizeof(QW_HVM_PLAN);
        }
    } else if (code == QW_HVM_IOCTL_GET_SELFTEST) {
        if (out_len < sizeof(QW_HVM_SELFTEST) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_selftest, sizeof(QW_HVM_SELFTEST));
            info = sizeof(QW_HVM_SELFTEST);
        }
    } else if (code == QW_HVM_IOCTL_RUN_SELFTEST) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_SELFTEST_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            QwRunSelfTest();
            InterlockedExchange(&g_selftest_busy, 0);
        }
    } else if (code == QW_HVM_IOCTL_GET_LAUNCH) {
        if (out_len < sizeof(QW_HVM_LAUNCH) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_launch, sizeof(QW_HVM_LAUNCH));
            info = sizeof(QW_HVM_LAUNCH);
        }
    } else if (code == QW_HVM_IOCTL_RUN_LAUNCH) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_LAUNCH_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_launch, sizeof(g_launch));
            g_launch.Version = QW_HVM_LAUNCH_VER;
            g_launch.Stage = QW_HVM_STAGE_LAUNCH;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwVmentryThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_launch.Flags |= QW_HVM_LN_F_THREAD_FAILED;
                g_launch.LastStep = 7;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -15LL * 10000000LL; // 15 秒
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_launch.Flags |= QW_HVM_LN_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_launch.Flags |= QW_HVM_LN_F_THREAD_FAILED;
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_DISPATCH) {
        if (out_len < sizeof(QW_HVM_DISPATCH) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_dispatch, sizeof(QW_HVM_DISPATCH));
            info = sizeof(QW_HVM_DISPATCH);
        }
    } else if (code == QW_HVM_IOCTL_RUN_DISPATCH) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_DISPATCH_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_dispatch, sizeof(g_dispatch));
            g_dispatch.Version = QW_HVM_DISPATCH_VER;
            g_dispatch.Stage = QW_HVM_STAGE_DISPATCH;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwDispatchThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_dispatch.Flags |= QW_HVM_DP_F_THREAD_FAILED;
                g_dispatch.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -15LL * 10000000LL; // 15 秒
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_dispatch.Flags |= QW_HVM_DP_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_dispatch.Flags |= QW_HVM_DP_F_THREAD_FAILED;
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_PERSIST) {
        if (out_len < sizeof(QW_HVM_PERSIST) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_persist, sizeof(QW_HVM_PERSIST));
            info = sizeof(QW_HVM_PERSIST);
        }
    } else if (code == QW_HVM_IOCTL_STOP_PERSIST) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_PERSIST_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_persist.Running != 0) {
            g_persist.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_persist.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_PERSIST) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_PERSIST_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_persist, sizeof(g_persist));
            g_persist.Version = QW_HVM_PERSIST_VER;
            g_persist.Stage = QW_HVM_STAGE_PERSIST;
            g_persist.TargetIterations = QW_HVM_PERSIST_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwPersistThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_persist.Flags |= QW_HVM_PS_F_THREAD_FAILED;
                g_persist.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL; // 20 秒（64 轮约 191 次退出）
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_persist.Flags |= QW_HVM_PS_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_persist.Flags |= QW_HVM_PS_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_PROTECT) {
        if (out_len < sizeof(QW_HVM_PROTECT) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_protect, sizeof(QW_HVM_PROTECT));
            info = sizeof(QW_HVM_PROTECT);
        }
    } else if (code == QW_HVM_IOCTL_STOP_PROTECT) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_PROTECT_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_protect.Running != 0) {
            g_protect.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_protect.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_PROTECT) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_PROTECT_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_protect, sizeof(g_protect));
            g_protect.Version = QW_HVM_PROTECT_VER;
            g_protect.Stage = QW_HVM_STAGE_PROTECT;
            g_protect.TargetIterations = QW_HVM_PROTECT_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwProtectThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_protect.Flags |= QW_HVM_PR_F_THREAD_FAILED;
                g_protect.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL; // 20 秒（16 轮约 111 次退出）
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_protect.Flags |= QW_HVM_PR_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_protect.Flags |= QW_HVM_PR_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_GUARD) {
        if (out_len < sizeof(QW_HVM_GUARD) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_guard, sizeof(QW_HVM_GUARD));
            info = sizeof(QW_HVM_GUARD);
        }
    } else if (code == QW_HVM_IOCTL_STOP_GUARD) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_GUARD_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_guard.Running != 0) {
            g_guard.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_guard.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_GUARD) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_GUARD_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_guard, sizeof(g_guard));
            g_guard.Version = QW_HVM_GUARD_VER;
            g_guard.Stage = QW_HVM_STAGE_GUARD;
            g_guard.TargetIterations = QW_HVM_GUARD_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwGuardThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_guard.Flags |= QW_HVM_GD_F_THREAD_FAILED;
                g_guard.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL; // 20 秒（16 轮约 32 次退出）
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_guard.Flags |= QW_HVM_GD_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_guard.Flags |= QW_HVM_GD_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_MSR) {
        if (out_len < sizeof(QW_HVM_MSR) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_msr, sizeof(QW_HVM_MSR));
            info = sizeof(QW_HVM_MSR);
        }
    } else if (code == QW_HVM_IOCTL_STOP_MSR) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_MSR_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_msr.Running != 0) {
            g_msr.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_msr.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_MSR) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_MSR_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_msr, sizeof(g_msr));
            g_msr.Version = QW_HVM_MSR_VER;
            g_msr.Stage = QW_HVM_STAGE_MSR;
            g_msr.TargetIterations = QW_HVM_MSR_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwMsrThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_msr.Flags |= QW_HVM_MS_F_THREAD_FAILED;
                g_msr.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL; // 20 秒（16 轮约 48 次退出）
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_msr.Flags |= QW_HVM_MS_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_msr.Flags |= QW_HVM_MS_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_IO) {
        if (out_len < sizeof(QW_HVM_IO) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_io, sizeof(QW_HVM_IO));
            info = sizeof(QW_HVM_IO);
        }
    } else if (code == QW_HVM_IOCTL_STOP_IO) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_IO_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_io.Running != 0) {
            g_io.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_io.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_IO) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_IO_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_io, sizeof(g_io));
            g_io.Version = QW_HVM_IO_VER;
            g_io.Stage = QW_HVM_STAGE_IO;
            g_io.TargetIterations = QW_HVM_IO_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwIoThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_io.Flags |= QW_HVM_IO_F_THREAD_FAILED;
                g_io.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL; // 20 秒（16 轮约 48 次退出）
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_io.Flags |= QW_HVM_IO_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_io.Flags |= QW_HVM_IO_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_CR) {
        if (out_len < sizeof(QW_HVM_CR) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_cr, sizeof(QW_HVM_CR));
            info = sizeof(QW_HVM_CR);
        }
    } else if (code == QW_HVM_IOCTL_STOP_CR) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_CR_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_cr.Running != 0) {
            g_cr.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_cr.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_CR) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_CR_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_cr, sizeof(g_cr));
            g_cr.Version = QW_HVM_CR_VER;
            g_cr.Stage = QW_HVM_STAGE_CR;
            g_cr.TargetIterations = QW_HVM_CR_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwCrThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_cr.Flags |= QW_HVM_CR_F_THREAD_FAILED;
                g_cr.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL; // 20 秒（16 轮约 48 次退出）
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_cr.Flags |= QW_HVM_CR_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_cr.Flags |= QW_HVM_CR_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_EX) {
        if (out_len < sizeof(QW_HVM_EX) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_ex, sizeof(QW_HVM_EX));
            info = sizeof(QW_HVM_EX);
        }
    } else if (code == QW_HVM_IOCTL_STOP_EX) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_EX_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_ex.Running != 0) {
            g_ex.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_ex.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_EX) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_EX_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_ex, sizeof(g_ex));
            g_ex.Version = QW_HVM_EX_VER;
            g_ex.Stage = QW_HVM_STAGE_EX;
            g_ex.TargetIterations = QW_HVM_EX_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwExThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_ex.Flags |= QW_HVM_EX_F_THREAD_FAILED;
                g_ex.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL; // 20 秒（16 轮约 48 次退出）
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_ex.Flags |= QW_HVM_EX_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_ex.Flags |= QW_HVM_EX_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_INJ) {
        if (out_len < sizeof(QW_HVM_INJ) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_inj, sizeof(QW_HVM_INJ));
            info = sizeof(QW_HVM_INJ);
        }
    } else if (code == QW_HVM_IOCTL_STOP_INJ) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_INJ_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_inj.Running != 0) {
            g_inj.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_inj.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_INJ) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_INJ_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_inj, sizeof(g_inj));
            g_inj.Version = QW_HVM_INJ_VER;
            g_inj.Stage = QW_HVM_STAGE_INJ;
            g_inj.TargetIterations = QW_HVM_INJ_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwInjThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_inj.Flags |= QW_HVM_INJ_F_THREAD_FAILED;
                g_inj.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL; // 20 秒（16 轮事件注入）
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_inj.Flags |= QW_HVM_INJ_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_inj.Flags |= QW_HVM_INJ_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_MTF) {
        if (out_len < sizeof(QW_HVM_MTF) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_mtf, sizeof(QW_HVM_MTF));
            info = sizeof(QW_HVM_MTF);
        }
    } else if (code == QW_HVM_IOCTL_STOP_MTF) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_MTF_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_mtf.Running != 0) {
            g_mtf.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_mtf.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_MTF) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_MTF_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_mtf, sizeof(g_mtf));
            g_mtf.Version = QW_HVM_MTF_VER;
            g_mtf.Stage = QW_HVM_STAGE_MTF;
            g_mtf.TargetIterations = QW_HVM_MTF_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwMtfThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_mtf.Flags |= QW_HVM_MTF_F_THREAD_FAILED;
                g_mtf.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL; // 20 秒（16 轮单步约 80 次退出）
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_mtf.Flags |= QW_HVM_MTF_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_mtf.Flags |= QW_HVM_MTF_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_PAUSE) {
        if (out_len < sizeof(QW_HVM_PAUSE) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_pause, sizeof(QW_HVM_PAUSE));
            info = sizeof(QW_HVM_PAUSE);
        }
    } else if (code == QW_HVM_IOCTL_STOP_PAUSE) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_PAUSE_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_pause.Running != 0) {
            g_pause.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_pause.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_PAUSE) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_PAUSE_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_pause, sizeof(g_pause));
            g_pause.Version = QW_HVM_PAUSE_VER;
            g_pause.Stage = QW_HVM_STAGE_PAUSE;
            g_pause.TargetIterations = QW_HVM_PAUSE_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwPauseThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_pause.Flags |= QW_HVM_PAUSE_F_THREAD_FAILED;
                g_pause.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_pause.Flags |= QW_HVM_PAUSE_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_pause.Flags |= QW_HVM_PAUSE_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_MWAIT) {
        if (out_len < sizeof(QW_HVM_MWAIT) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_mwait, sizeof(QW_HVM_MWAIT));
            info = sizeof(QW_HVM_MWAIT);
        }
    } else if (code == QW_HVM_IOCTL_STOP_MWAIT) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_MWAIT_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_mwait.Running != 0) {
            g_mwait.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_mwait.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_MWAIT) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_MWAIT_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_mwait, sizeof(g_mwait));
            g_mwait.Version = QW_HVM_MWAIT_VER;
            g_mwait.Stage = QW_HVM_STAGE_MWAIT;
            g_mwait.TargetIterations = QW_HVM_MWAIT_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwMwaitThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_mwait.Flags |= QW_HVM_MWAIT_F_THREAD_FAILED;
                g_mwait.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_mwait.Flags |= QW_HVM_MWAIT_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_mwait.Flags |= QW_HVM_MWAIT_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_HLT) {
        if (out_len < sizeof(QW_HVM_HLT) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_hlt, sizeof(QW_HVM_HLT));
            info = sizeof(QW_HVM_HLT);
        }
    } else if (code == QW_HVM_IOCTL_STOP_HLT) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_HLT_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_hlt.Running != 0) {
            g_hlt.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_hlt.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_HLT) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_HLT_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_hlt, sizeof(g_hlt));
            g_hlt.Version = QW_HVM_HLT_VER;
            g_hlt.Stage = QW_HVM_STAGE_HLT;
            g_hlt.TargetIterations = QW_HVM_HLT_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwHltThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_hlt.Flags |= QW_HVM_HLT_F_THREAD_FAILED;
                g_hlt.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_hlt.Flags |= QW_HVM_HLT_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_hlt.Flags |= QW_HVM_HLT_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_RDTSC) {
        if (out_len < sizeof(QW_HVM_RDTSC) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_rdtsc, sizeof(QW_HVM_RDTSC));
            info = sizeof(QW_HVM_RDTSC);
        }
    } else if (code == QW_HVM_IOCTL_STOP_RDTSC) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_RDTSC_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_rdtsc.Running != 0) {
            g_rdtsc.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_rdtsc.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_RDTSC) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_RDTSC_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_rdtsc, sizeof(g_rdtsc));
            g_rdtsc.Version = QW_HVM_RDTSC_VER;
            g_rdtsc.Stage = QW_HVM_STAGE_RDTSC;
            g_rdtsc.TargetIterations = QW_HVM_RDTSC_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwRdtscThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_rdtsc.Flags |= QW_HVM_RDTSC_F_THREAD_FAILED;
                g_rdtsc.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_rdtsc.Flags |= QW_HVM_RDTSC_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_rdtsc.Flags |= QW_HVM_RDTSC_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_TIMER) {
        if (out_len < sizeof(QW_HVM_TIMER) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_timer, sizeof(QW_HVM_TIMER));
            info = sizeof(QW_HVM_TIMER);
        }
    } else if (code == QW_HVM_IOCTL_STOP_TIMER) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_TIMER_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_timer.Running != 0) {
            g_timer.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_timer.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_TIMER) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_TIMER_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_timer, sizeof(g_timer));
            g_timer.Version = QW_HVM_TIMER_VER;
            g_timer.Stage = QW_HVM_STAGE_TIMER;
            g_timer.TargetIterations = QW_HVM_TIMER_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwTimerThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_timer.Flags |= QW_HVM_TIMER_F_THREAD_FAILED;
                g_timer.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_timer.Flags |= QW_HVM_TIMER_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_timer.Flags |= QW_HVM_TIMER_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_WBINVD) {
        if (out_len < sizeof(QW_HVM_WBINVD) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_wbinvd, sizeof(QW_HVM_WBINVD));
            info = sizeof(QW_HVM_WBINVD);
        }
    } else if (code == QW_HVM_IOCTL_STOP_WBINVD) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_WBINVD_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_wbinvd.Running != 0) {
            g_wbinvd.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_wbinvd.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_WBINVD) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_WBINVD_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_wbinvd, sizeof(g_wbinvd));
            g_wbinvd.Version = QW_HVM_WBINVD_VER;
            g_wbinvd.Stage = QW_HVM_STAGE_WBINVD;
            g_wbinvd.TargetIterations = QW_HVM_WBINVD_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwWbinvdThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_wbinvd.Flags |= QW_HVM_WBINVD_F_THREAD_FAILED;
                g_wbinvd.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_wbinvd.Flags |= QW_HVM_WBINVD_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_wbinvd.Flags |= QW_HVM_WBINVD_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_XSETBV) {
        if (out_len < sizeof(QW_HVM_XSETBV) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_xsetbv, sizeof(QW_HVM_XSETBV));
            info = sizeof(QW_HVM_XSETBV);
        }
    } else if (code == QW_HVM_IOCTL_STOP_XSETBV) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_XSETBV_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_xsetbv.Running != 0) {
            g_xsetbv.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_xsetbv.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_XSETBV) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_XSETBV_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_xsetbv, sizeof(g_xsetbv));
            g_xsetbv.Version = QW_HVM_XSETBV_VER;
            g_xsetbv.Stage = QW_HVM_STAGE_XSETBV;
            g_xsetbv.TargetIterations = QW_HVM_XSETBV_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwXsetbvThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_xsetbv.Flags |= QW_HVM_XSETBV_F_THREAD_FAILED;
                g_xsetbv.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_xsetbv.Flags |= QW_HVM_XSETBV_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_xsetbv.Flags |= QW_HVM_XSETBV_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_RDSEED) {
        if (out_len < sizeof(QW_HVM_RDSEED) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_rdseed, sizeof(QW_HVM_RDSEED));
            info = sizeof(QW_HVM_RDSEED);
        }
    } else if (code == QW_HVM_IOCTL_STOP_RDSEED) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_RDSEED_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_rdseed.Running != 0) {
            g_rdseed.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_rdseed.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_RDSEED) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_RDSEED_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_rdseed, sizeof(g_rdseed));
            g_rdseed.Version = QW_HVM_RDSEED_VER;
            g_rdseed.Stage = QW_HVM_STAGE_RDSEED;
            g_rdseed.TargetIterations = QW_HVM_RDSEED_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwRdseedThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_rdseed.Flags |= QW_HVM_RDSEED_F_THREAD_FAILED;
                g_rdseed.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_rdseed.Flags |= QW_HVM_RDSEED_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_rdseed.Flags |= QW_HVM_RDSEED_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_RDRAND) {
        if (out_len < sizeof(QW_HVM_RDRAND) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_rdrand, sizeof(QW_HVM_RDRAND));
            info = sizeof(QW_HVM_RDRAND);
        }
    } else if (code == QW_HVM_IOCTL_STOP_RDRAND) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_RDRAND_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_rdrand.Running != 0) {
            g_rdrand.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_rdrand.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_RDRAND) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_RDRAND_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_rdrand, sizeof(g_rdrand));
            g_rdrand.Version = QW_HVM_RDRAND_VER;
            g_rdrand.Stage = QW_HVM_STAGE_RDRAND;
            g_rdrand.TargetIterations = QW_HVM_RDRAND_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwRdrandThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_rdrand.Flags |= QW_HVM_RDRAND_F_THREAD_FAILED;
                g_rdrand.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_rdrand.Flags |= QW_HVM_RDRAND_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_rdrand.Flags |= QW_HVM_RDRAND_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_RDTSCP) {
        if (out_len < sizeof(QW_HVM_RDTSCP) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_rdtscp, sizeof(QW_HVM_RDTSCP));
            info = sizeof(QW_HVM_RDTSCP);
        }
    } else if (code == QW_HVM_IOCTL_STOP_RDTSCP) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_RDTSCP_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_rdtscp.Running != 0) {
            g_rdtscp.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_rdtscp.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_RDTSCP) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_RDTSCP_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_rdtscp, sizeof(g_rdtscp));
            g_rdtscp.Version = QW_HVM_RDTSCP_VER;
            g_rdtscp.Stage = QW_HVM_STAGE_RDTSCP;
            g_rdtscp.TargetIterations = QW_HVM_RDTSCP_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwRdtscpThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_rdtscp.Flags |= QW_HVM_RDTSCP_F_THREAD_FAILED;
                g_rdtscp.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_rdtscp.Flags |= QW_HVM_RDTSCP_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_rdtscp.Flags |= QW_HVM_RDTSCP_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_INVPCID) {
        if (out_len < sizeof(QW_HVM_INVPCID) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_invpcid, sizeof(QW_HVM_INVPCID));
            info = sizeof(QW_HVM_INVPCID);
        }
    } else if (code == QW_HVM_IOCTL_STOP_INVPCID) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_INVPCID_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_invpcid.Running != 0) {
            g_invpcid.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_invpcid.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_INVPCID) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_INVPCID_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_invpcid, sizeof(g_invpcid));
            g_invpcid.Version = QW_HVM_INVPCID_VER;
            g_invpcid.Stage = QW_HVM_STAGE_INVPCID;
            g_invpcid.TargetIterations = QW_HVM_INVPCID_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwInvpcidThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_invpcid.Flags |= QW_HVM_INVPCID_F_THREAD_FAILED;
                g_invpcid.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_invpcid.Flags |= QW_HVM_INVPCID_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_invpcid.Flags |= QW_HVM_INVPCID_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_SGDT) {
        if (out_len < sizeof(QW_HVM_SGDT) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_sgdt, sizeof(QW_HVM_SGDT));
            info = sizeof(QW_HVM_SGDT);
        }
    } else if (code == QW_HVM_IOCTL_STOP_SGDT) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_SGDT_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_sgdt.Running != 0) {
            g_sgdt.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_sgdt.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_SGDT) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_SGDT_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_sgdt, sizeof(g_sgdt));
            g_sgdt.Version = QW_HVM_SGDT_VER;
            g_sgdt.Stage = QW_HVM_STAGE_SGDT;
            g_sgdt.TargetIterations = QW_HVM_SGDT_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwSgdtThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_sgdt.Flags |= QW_HVM_SGDT_F_THREAD_FAILED;
                g_sgdt.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_sgdt.Flags |= QW_HVM_SGDT_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_sgdt.Flags |= QW_HVM_SGDT_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_RDPMC) {
        if (out_len < sizeof(QW_HVM_RDPMC) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_rdpmc, sizeof(QW_HVM_RDPMC));
            info = sizeof(QW_HVM_RDPMC);
        }
    } else if (code == QW_HVM_IOCTL_STOP_RDPMC) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_RDPMC_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_rdpmc.Running != 0) {
            g_rdpmc.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_rdpmc.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_RDPMC) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_RDPMC_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_rdpmc, sizeof(g_rdpmc));
            g_rdpmc.Version = QW_HVM_RDPMC_VER;
            g_rdpmc.Stage = QW_HVM_STAGE_RDPMC;
            g_rdpmc.TargetIterations = QW_HVM_RDPMC_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwRdpmcThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_rdpmc.Flags |= QW_HVM_RDPMC_F_THREAD_FAILED;
                g_rdpmc.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_rdpmc.Flags |= QW_HVM_RDPMC_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_rdpmc.Flags |= QW_HVM_RDPMC_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_MONITOR) {
        if (out_len < sizeof(QW_HVM_MONITOR) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_monitor, sizeof(QW_HVM_MONITOR));
            info = sizeof(QW_HVM_MONITOR);
        }
    } else if (code == QW_HVM_IOCTL_STOP_MONITOR) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_MONITOR_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_monitor.Running != 0) {
            g_monitor.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_monitor.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_MONITOR) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_MONITOR_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_monitor, sizeof(g_monitor));
            g_monitor.Version = QW_HVM_MONITOR_VER;
            g_monitor.Stage = QW_HVM_STAGE_MONITOR;
            g_monitor.TargetIterations = QW_HVM_MONITOR_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwMonitorThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_monitor.Flags |= QW_HVM_MONITOR_F_THREAD_FAILED;
                g_monitor.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_monitor.Flags |= QW_HVM_MONITOR_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_monitor.Flags |= QW_HVM_MONITOR_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_INVLPG) {
        if (out_len < sizeof(QW_HVM_INVLPG) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_invlpg, sizeof(QW_HVM_INVLPG));
            info = sizeof(QW_HVM_INVLPG);
        }
    } else if (code == QW_HVM_IOCTL_STOP_INVLPG) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_INVLPG_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_invlpg.Running != 0) {
            g_invlpg.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_invlpg.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_INVLPG) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_INVLPG_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_invlpg, sizeof(g_invlpg));
            g_invlpg.Version = QW_HVM_INVLPG_VER;
            g_invlpg.Stage = QW_HVM_STAGE_INVLPG;
            g_invlpg.TargetIterations = QW_HVM_INVLPG_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwInvlpgThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_invlpg.Flags |= QW_HVM_INVLPG_F_THREAD_FAILED;
                g_invlpg.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_invlpg.Flags |= QW_HVM_INVLPG_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_invlpg.Flags |= QW_HVM_INVLPG_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_MWAIT) {
        if (out_len < sizeof(QW_HVM_MWAIT) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_mwait, sizeof(QW_HVM_MWAIT));
            info = sizeof(QW_HVM_MWAIT);
        }
    } else if (code == QW_HVM_IOCTL_STOP_MWAIT) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_MWAIT_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_mwait.Running != 0) {
            g_mwait.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_mwait.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_MWAIT) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_MWAIT_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_mwait, sizeof(g_mwait));
            g_mwait.Version = QW_HVM_MWAIT_VER;
            g_mwait.Stage = QW_HVM_STAGE_MWAIT;
            g_mwait.TargetIterations = QW_HVM_MWAIT_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwMwaitThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_mwait.Flags |= QW_HVM_MWAIT_F_THREAD_FAILED;
                g_mwait.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_mwait.Flags |= QW_HVM_MWAIT_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_mwait.Flags |= QW_HVM_MWAIT_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_HLT) {
        if (out_len < sizeof(QW_HVM_HLT) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_hlt, sizeof(QW_HVM_HLT));
            info = sizeof(QW_HVM_HLT);
        }
    } else if (code == QW_HVM_IOCTL_STOP_HLT) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_HLT_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_hlt.Running != 0) {
            g_hlt.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_hlt.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_HLT) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_HLT_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_hlt, sizeof(g_hlt));
            g_hlt.Version = QW_HVM_HLT_VER;
            g_hlt.Stage = QW_HVM_STAGE_HLT;
            g_hlt.TargetIterations = QW_HVM_HLT_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwHltThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_hlt.Flags |= QW_HVM_HLT_F_THREAD_FAILED;
                g_hlt.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_hlt.Flags |= QW_HVM_HLT_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_hlt.Flags |= QW_HVM_HLT_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_RDTSC) {
        if (out_len < sizeof(QW_HVM_RDTSC) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_rdtsc, sizeof(QW_HVM_RDTSC));
            info = sizeof(QW_HVM_RDTSC);
        }
    } else if (code == QW_HVM_IOCTL_STOP_RDTSC) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_RDTSC_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_rdtsc.Running != 0) {
            g_rdtsc.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_rdtsc.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_RDTSC) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_RDTSC_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_rdtsc, sizeof(g_rdtsc));
            g_rdtsc.Version = QW_HVM_RDTSC_VER;
            g_rdtsc.Stage = QW_HVM_STAGE_RDTSC;
            g_rdtsc.TargetIterations = QW_HVM_RDTSC_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwRdtscThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_rdtsc.Flags |= QW_HVM_RDTSC_F_THREAD_FAILED;
                g_rdtsc.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_rdtsc.Flags |= QW_HVM_RDTSC_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_rdtsc.Flags |= QW_HVM_RDTSC_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else if (code == QW_HVM_IOCTL_GET_TIMER) {
        if (out_len < sizeof(QW_HVM_TIMER) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(buf, &g_timer, sizeof(QW_HVM_TIMER));
            info = sizeof(QW_HVM_TIMER);
        }
    } else if (code == QW_HVM_IOCTL_STOP_TIMER) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_TIMER_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (*(volatile ULONGLONG *)&g_timer.Running != 0) {
            g_timer.StopReason = 1;
            KeMemoryBarrier();
            *(volatile ULONGLONG *)&g_timer.StopRequested = 1;
        }
    } else if (code == QW_HVM_IOCTL_RUN_TIMER) {
        if (in_len < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_TIMER_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            HANDLE thread_handle = NULL;
            PETHREAD thread_obj = NULL;
            OBJECT_ATTRIBUTES oa;
            NTSTATUS create_status;
            NTSTATUS wait_status;
            LARGE_INTEGER timeout;

            RtlZeroMemory(&g_timer, sizeof(g_timer));
            g_timer.Version = QW_HVM_TIMER_VER;
            g_timer.Stage = QW_HVM_STAGE_TIMER;
            g_timer.TargetIterations = QW_HVM_TIMER_DEFAULT_ITERS;
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            create_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, &oa, NULL,
                                                 NULL, QwTimerThread, NULL);
            if (!NT_SUCCESS(create_status) || thread_handle == NULL) {
                g_timer.Flags |= QW_HVM_TIMER_F_THREAD_FAILED;
                g_timer.LastStep = 8;
                InterlockedExchange(&g_selftest_busy, 0);
            } else {
                wait_status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS,
                                                        NULL, KernelMode,
                                                        (PVOID *)&thread_obj, NULL);
                if (NT_SUCCESS(wait_status) && thread_obj != NULL) {
                    timeout.QuadPart = -20LL * 10000000LL;
                    wait_status = KeWaitForSingleObject(thread_obj, Executive, KernelMode,
                                                        FALSE, &timeout);
                    if (wait_status == STATUS_SUCCESS) {
                        InterlockedExchange(&g_selftest_busy, 0);
                    } else if (wait_status == STATUS_TIMEOUT) {
                        g_timer.Flags |= QW_HVM_TIMER_F_TIMEOUT;
                    }
                    ObDereferenceObject(thread_obj);
                } else {
                    g_timer.Flags |= QW_HVM_TIMER_F_THREAD_FAILED;
                    InterlockedExchange(&g_selftest_busy, 0);
                }
                ZwClose(thread_handle);
            }
        }
    } else {
        status = STATUS_INVALID_DEVICE_REQUEST;
    }
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID QwUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING dos_name;
    UNREFERENCED_PARAMETER(DriverObject);
    RtlInitUnicodeString(&dos_name, QW_HVM_DOS_NAME);
    IoDeleteSymbolicLink(&dos_name);
    if (g_device) {
        IoDeleteDevice(g_device);
        g_device = NULL;
    }
    QwFreeRegions();
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING device_name;
    UNICODE_STRING dos_name;
    PDEVICE_OBJECT device = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);
    QwCollectCaps();
    QwBuildPlan();
    RtlZeroMemory(&g_selftest, sizeof(g_selftest));
    g_selftest.Version = QW_HVM_SELFTEST_VER;
    g_selftest.Stage = QW_HVM_STAGE_FULLSTATE;
    RtlZeroMemory(&g_launch, sizeof(g_launch));
    g_launch.Version = QW_HVM_LAUNCH_VER;
    g_launch.Stage = QW_HVM_STAGE_LAUNCH;
    RtlZeroMemory(&g_dispatch, sizeof(g_dispatch));
    g_dispatch.Version = QW_HVM_DISPATCH_VER;
    g_dispatch.Stage = QW_HVM_STAGE_DISPATCH;
    RtlZeroMemory(&g_persist, sizeof(g_persist));
    g_persist.Version = QW_HVM_PERSIST_VER;
    g_persist.Stage = QW_HVM_STAGE_PERSIST;
    g_persist.TargetIterations = QW_HVM_PERSIST_DEFAULT_ITERS;
    RtlZeroMemory(&g_protect, sizeof(g_protect));
    g_protect.Version = QW_HVM_PROTECT_VER;
    g_protect.Stage = QW_HVM_STAGE_PROTECT;
    g_protect.TargetIterations = QW_HVM_PROTECT_DEFAULT_ITERS;
    RtlZeroMemory(&g_guard, sizeof(g_guard));
    g_guard.Version = QW_HVM_GUARD_VER;
    g_guard.Stage = QW_HVM_STAGE_GUARD;
    g_guard.TargetIterations = QW_HVM_GUARD_DEFAULT_ITERS;
    RtlZeroMemory(&g_msr, sizeof(g_msr));
    g_msr.Version = QW_HVM_MSR_VER;
    g_msr.Stage = QW_HVM_STAGE_MSR;
    g_msr.TargetIterations = QW_HVM_MSR_DEFAULT_ITERS;
    RtlZeroMemory(&g_io, sizeof(g_io));
    g_io.Version = QW_HVM_IO_VER;
    g_io.Stage = QW_HVM_STAGE_IO;
    g_io.TargetIterations = QW_HVM_IO_DEFAULT_ITERS;
    RtlZeroMemory(&g_cr, sizeof(g_cr));
    g_cr.Version = QW_HVM_CR_VER;
    g_cr.Stage = QW_HVM_STAGE_CR;
    g_cr.TargetIterations = QW_HVM_CR_DEFAULT_ITERS;
    RtlZeroMemory(&g_ex, sizeof(g_ex));
    g_ex.Version = QW_HVM_EX_VER;
    g_ex.Stage = QW_HVM_STAGE_EX;
    g_ex.TargetIterations = QW_HVM_EX_DEFAULT_ITERS;
    RtlZeroMemory(&g_inj, sizeof(g_inj));
    g_inj.Version = QW_HVM_INJ_VER;
    g_inj.Stage = QW_HVM_STAGE_INJ;
    g_inj.TargetIterations = QW_HVM_INJ_DEFAULT_ITERS;
    RtlZeroMemory(&g_mtf, sizeof(g_mtf));
    g_mtf.Version = QW_HVM_MTF_VER;
    g_mtf.Stage = QW_HVM_STAGE_MTF;
    g_mtf.TargetIterations = QW_HVM_MTF_DEFAULT_ITERS;
    RtlZeroMemory(&g_pause, sizeof(g_pause));
    g_pause.Version = QW_HVM_PAUSE_VER;
    g_pause.Stage = QW_HVM_STAGE_PAUSE;
    g_pause.TargetIterations = QW_HVM_PAUSE_DEFAULT_ITERS;
    RtlZeroMemory(&g_mwait, sizeof(g_mwait));
    g_mwait.Version = QW_HVM_MWAIT_VER;
    g_mwait.Stage = QW_HVM_STAGE_MWAIT;
    g_mwait.TargetIterations = QW_HVM_MWAIT_DEFAULT_ITERS;
    RtlZeroMemory(&g_hlt, sizeof(g_hlt));
    g_hlt.Version = QW_HVM_HLT_VER;
    g_hlt.Stage = QW_HVM_STAGE_HLT;
    g_hlt.TargetIterations = QW_HVM_HLT_DEFAULT_ITERS;
    RtlZeroMemory(&g_rdtsc, sizeof(g_rdtsc));
    g_rdtsc.Version = QW_HVM_RDTSC_VER;
    g_rdtsc.Stage = QW_HVM_STAGE_RDTSC;
    g_rdtsc.TargetIterations = QW_HVM_RDTSC_DEFAULT_ITERS;
    RtlZeroMemory(&g_timer, sizeof(g_timer));
    g_timer.Version = QW_HVM_TIMER_VER;
    g_timer.Stage = QW_HVM_STAGE_TIMER;
    g_timer.TargetIterations = QW_HVM_TIMER_DEFAULT_ITERS;
    RtlZeroMemory(&g_wbinvd, sizeof(g_wbinvd));
    g_wbinvd.Version = QW_HVM_WBINVD_VER;
    g_wbinvd.Stage = QW_HVM_STAGE_WBINVD;
    g_wbinvd.TargetIterations = QW_HVM_WBINVD_DEFAULT_ITERS;
    RtlZeroMemory(&g_xsetbv, sizeof(g_xsetbv));
    g_xsetbv.Version = QW_HVM_XSETBV_VER;
    g_xsetbv.Stage = QW_HVM_STAGE_XSETBV;
    g_xsetbv.TargetIterations = QW_HVM_XSETBV_DEFAULT_ITERS;
    RtlZeroMemory(&g_rdseed, sizeof(g_rdseed));
    g_rdseed.Version = QW_HVM_RDSEED_VER;
    g_rdseed.Stage = QW_HVM_STAGE_RDSEED;
    g_rdseed.TargetIterations = QW_HVM_RDSEED_DEFAULT_ITERS;
    RtlZeroMemory(&g_rdrand, sizeof(g_rdrand));
    g_rdrand.Version = QW_HVM_RDRAND_VER;
    g_rdrand.Stage = QW_HVM_STAGE_RDRAND;
    g_rdrand.TargetIterations = QW_HVM_RDRAND_DEFAULT_ITERS;
    RtlZeroMemory(&g_rdtscp, sizeof(g_rdtscp));
    g_rdtscp.Version = QW_HVM_RDTSCP_VER;
    g_rdtscp.Stage = QW_HVM_STAGE_RDTSCP;
    g_rdtscp.TargetIterations = QW_HVM_RDTSCP_DEFAULT_ITERS;
    RtlZeroMemory(&g_invpcid, sizeof(g_invpcid));
    g_invpcid.Version = QW_HVM_INVPCID_VER;
    g_invpcid.Stage = QW_HVM_STAGE_INVPCID;
    g_invpcid.TargetIterations = QW_HVM_INVPCID_DEFAULT_ITERS;
    RtlZeroMemory(&g_sgdt, sizeof(g_sgdt));
    g_sgdt.Version = QW_HVM_SGDT_VER;
    g_sgdt.Stage = QW_HVM_STAGE_SGDT;
    g_sgdt.TargetIterations = QW_HVM_SGDT_DEFAULT_ITERS;
    RtlZeroMemory(&g_rdpmc, sizeof(g_rdpmc));
    g_rdpmc.Version = QW_HVM_RDPMC_VER;
    g_rdpmc.Stage = QW_HVM_STAGE_RDPMC;
    g_rdpmc.TargetIterations = QW_HVM_RDPMC_DEFAULT_ITERS;
    RtlZeroMemory(&g_monitor, sizeof(g_monitor));
    g_monitor.Version = QW_HVM_MONITOR_VER;
    g_monitor.Stage = QW_HVM_STAGE_MONITOR;
    g_monitor.TargetIterations = QW_HVM_MONITOR_DEFAULT_ITERS;
    RtlZeroMemory(&g_invlpg, sizeof(g_invlpg));
    g_invlpg.Version = QW_HVM_INVLPG_VER;
    g_invlpg.Stage = QW_HVM_STAGE_INVLPG;
    g_invlpg.TargetIterations = QW_HVM_INVLPG_DEFAULT_ITERS;
    g_selftest_busy = 0;

    DriverObject->DriverUnload = QwUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = QwCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = QwCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = QwDeviceControl;

    RtlInitUnicodeString(&device_name, QW_HVM_DEVICE_NAME);
    RtlInitUnicodeString(&dos_name, QW_HVM_DOS_NAME);
    status = IoCreateDevice(DriverObject, 0, &device_name, FILE_DEVICE_UNKNOWN, 0, FALSE, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = IoCreateSymbolicLink(&dos_name, &device_name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(device);
        return status;
    }
    g_device = device;
    return STATUS_SUCCESS;
}