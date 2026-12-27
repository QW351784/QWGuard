// QWGuard HVM 硬件虚拟化驱动（阶段五：VMCS 控制字段初始化自检，Windows x64）
//
// 说明：本文件是自研核晶式 HVM 驱动的基础层。阶段一/二完成供应商、VMX/SVM、
// EPT/NPT、VMCS 版本/大小、VMX 控制位、CR0/CR4 固定位等硬件虚拟化能力探测；
// 阶段三在只读探测之上继续做 VMX 启动规划：按 CPU 能力 MSR 计算合法的 VMX
// 控制位、预分配并初始化 VMXON/VMCS 区域、构建 4GB 2MB 大页 EPT 恒等映射。
// 默认路径仍不执行 VMXON/VMRUN、不写 MSR/CR4；阶段四新增“管理员显式触发”的
// 单核 VMX 操作自检：短暂设置 CR4.VMXE，执行 VMXON -> VMCLEAR -> VMPTRLD ->
// VMWRITE/VMREAD 校验 -> VMCLEAR -> VMXOFF，并恢复原 CR4；阶段五把单字段校验
// 扩展为 18 个 VMCS 控制/CR/EPTP 字段的批量初始化与回读校验；仍不执行 VMLAUNCH、
// 不启动客户机、不持久驻留 VMX 根模式，预构建对象只在卸载时释放。
//
// 安全约束：仅在确认 CPUID 支持 VMX/SVM 后才读取对应 MSR；驱动不写 MSR、
// 不修改 CR4，也不拦截系统进程。测试环境需要管理员 + 测试签名加载。

#include <ntddk.h>
#include <intrin.h>

#define QW_HVM_DEVICE_NAME L"\\Device\\QWGuardHvm"
#define QW_HVM_DOS_NAME    L"\\DosDevices\\QWGuardHvm"
#define QW_HVM_VERSION       0x00010400UL
#define QW_HVM_STAGE_CAPS    2UL
#define QW_HVM_STAGE_PLAN    3UL
#define QW_HVM_STAGE_VMCS    5UL
#define QW_HVM_DETAILS_VER   0x00020000ULL
#define QW_HVM_PLAN_VER      0x00030000ULL
#define QW_HVM_SELFTEST_VER  0x00050000ULL
#define QW_HVM_SELFTEST_MAGIC 0x51574D5854455354ULL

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

// 阶段五 VMX/VMCS 操作自检结果：20 x 8 = 160 字节。
typedef struct _QW_HVM_SELFTEST {
    ULONGLONG Version;              // 0x00050000
    ULONGLONG Stage;                // 5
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

#define QW_HVM_IOCTL_GET_CAPS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x850, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_GET_DETAILS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x851, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_GET_PLAN    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x852, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_GET_SELFTEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x853, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_RUN_SELFTEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x854, METHOD_BUFFERED, FILE_WRITE_DATA)

static PDEVICE_OBJECT g_device;
static QW_HVM_CAPS g_caps;
static QW_HVM_DETAILS g_details;
static QW_HVM_PLAN g_plan;
static QW_HVM_SELFTEST g_selftest;
static LONG g_selftest_busy;
static PVOID g_vmxon;
static PVOID g_vmcs;
static PVOID g_ept;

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
    g_caps.Stage = QW_HVM_STAGE_VMCS;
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

static VOID QwFreeRegions(VOID)
{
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
    g_plan.ProcBasedCtls = QwAdjustControls(1ULL << 31, g_details.VmxProcBased);
    g_plan.ExitCtls = QwAdjustControls(1ULL << 9, g_details.VmxExitCtls);
    g_plan.EntryCtls = QwAdjustControls(1ULL << 9, g_details.VmxEntryCtls);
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

    // 构建 4GB 2MB 大页 EPT 恒等映射（PML4 1 页 + PDPT 1 页 + PD 4 页）。
    ept_cap = g_details.VmxEptVpidCap;
    if (g_vmxon && g_vmcs && g_ept == NULL &&
        (ept_cap & (1ULL << 6)) && (ept_cap & (1ULL << 14)) && (ept_cap & (1ULL << 16))) {
        g_ept = QwAllocContiguous(6 * PAGE_SIZE);
        if (g_ept) {
            RtlZeroMemory(g_ept, 6 * PAGE_SIZE);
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
            g_plan.EptPageCount = 6;
            g_plan.Flags |= QW_HVM_PLAN_F_EPT_ALLOCATED |
                            QW_HVM_PLAN_F_EPT_IDENTITY_4G |
                            QW_HVM_PLAN_F_EPT_WB_PLAN;
        }
    }
}

// 阶段五：管理员显式触发的单核 VMX/VMCS 字段初始化自检。只在当前 CPU 上短暂
// 进入 VMX 操作并立即退出；写入 VMCS 控制/CR/EPTP 字段但绝不 VMLAUNCH。
static VOID QwRunSelfTest(VOID)
{
    KIRQL old_irql;
    ULONGLONG vmxon_pa;
    ULONGLONG vmcs_pa;
    ULONGLONG cr4_before;
    unsigned char rc;
    size_t rb;
    size_t err;
    ULONGLONG fields[18];
    ULONGLONG values[18];
    ULONG count;
    ULONG i;

    RtlZeroMemory(&g_selftest, sizeof(g_selftest));
    g_selftest.Version = QW_HVM_SELFTEST_VER;
    g_selftest.Stage = QW_HVM_STAGE_VMCS;
    g_selftest.VmcsRegionPa = g_plan.VmcsRegionPa;
    g_selftest.Eptp = g_plan.Eptp;

    if (!g_plan.VmxReady ||
        (g_plan.Flags & (QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED | QW_HVM_PLAN_F_EPT_ALLOCATED)) !=
            (QW_HVM_PLAN_F_VMXON_ALLOCATED | QW_HVM_PLAN_F_VMCS_ALLOCATED | QW_HVM_PLAN_F_EPT_ALLOCATED)) {
        g_selftest.Flags |= QW_HVM_ST_F_NOT_READY;
        return;
    }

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

    // 阶段五：批量写入 18 个 VMCS 控制位/CR/EPTP 字段，并逐项 VMREAD 回读校验。
    fields[0] = 0x4000ULL; values[0] = g_plan.PinBasedCtls;
    fields[1] = 0x4002ULL; values[1] = g_plan.ProcBasedCtls;
    fields[2] = 0x4004ULL; values[2] = 0;
    fields[3] = 0x4006ULL; values[3] = 0;
    fields[4] = 0x4008ULL; values[4] = 0;
    fields[5] = 0x400AULL; values[5] = 0;
    fields[6] = 0x400CULL; values[6] = g_plan.ExitCtls;
    fields[7] = 0x400EULL; values[7] = 0;
    fields[8] = 0x4010ULL; values[8] = 0;
    fields[9] = 0x4012ULL; values[9] = g_plan.EntryCtls;
    fields[10] = 0x4014ULL; values[10] = 0;
    fields[11] = 0x4016ULL; values[11] = 0;
    fields[12] = 0x401EULL; values[12] = g_plan.SecondaryProcCtls;
    fields[13] = 0x201AULL; values[13] = g_plan.Eptp;
    fields[14] = 0x6800ULL; values[14] = g_plan.GuestCr0;
    fields[15] = 0x6804ULL; values[15] = g_plan.GuestCr4;
    fields[16] = 0x6C00ULL; values[16] = g_plan.HostCr0;
    fields[17] = 0x6C04ULL; values[17] = g_plan.HostCr4;
    count = 18;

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
    g_selftest.Flags |= QW_HVM_ST_F_VMWRITE_OK | QW_HVM_ST_F_VMCS_WRITE_OK;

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
                        QW_HVM_ST_F_VMCS_VERIFY_OK;
    g_selftest.ReadBackValue = (ULONGLONG)rb;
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
        if (stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(ULONGLONG) || !buf) {
            status = STATUS_INVALID_PARAMETER;
        } else if (*(volatile ULONGLONG *)buf != QW_HVM_SELFTEST_MAGIC) {
            status = STATUS_ACCESS_DENIED;
        } else if (InterlockedCompareExchange(&g_selftest_busy, 1, 0) != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            QwRunSelfTest();
            InterlockedExchange(&g_selftest_busy, 0);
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
    g_selftest.Stage = QW_HVM_STAGE_VMCS;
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