// QWGuard HVM 硬件虚拟化驱动（阶段二：完整能力矩阵与启动规划，Windows x64）
//
// 说明：本文件是自研核晶式 HVM 驱动的基础层，做供应商、VMX/SVM、EPT/NPT、
// VMCS 版本/大小、VMX 控制位、CR0/CR4 固定位等硬件虚拟化能力的内核态只读
// 探测，并通过控制设备 \Device\QWGuardHvm 暴露给用户态。当前阶段仍不会执行
// VMXON/VMRUN 或进入 VMX/SVM 根模式，避免在尚未完成真机调试时触发蓝屏；
// 后续阶段在此之上实现 VMX/SVM 根模式、EPT/NPT 页表和自保护策略。
//
// 安全约束：仅在确认 CPUID 支持 VMX/SVM 后才读取对应 MSR；驱动不写 MSR、
// 不修改 CR4，也不拦截系统进程。测试环境需要管理员 + 测试签名加载。

#include <ntddk.h>
#include <intrin.h>

#define QW_HVM_DEVICE_NAME L"\\Device\\QWGuardHvm"
#define QW_HVM_DOS_NAME    L"\\DosDevices\\QWGuardHvm"
#define QW_HVM_VERSION     0x00010100UL
#define QW_HVM_STAGE_CAPS  2UL
#define QW_HVM_DETAILS_VER 0x00020000ULL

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

#define QW_HVM_IOCTL_GET_CAPS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x850, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_HVM_IOCTL_GET_DETAILS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x851, METHOD_BUFFERED, FILE_READ_DATA)

static PDEVICE_OBJECT g_device;
static QW_HVM_CAPS g_caps;
static QW_HVM_DETAILS g_details;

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
    g_caps.Stage = QW_HVM_STAGE_CAPS;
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
        g_caps.EptSupported = (ULONG)((proc_ctl2 >> 1) & 1ULL);
        if (g_caps.EptSupported) {
            g_details.Flags |= QW_HVM_F_EPT_ALLOWED;
        }
        if ((proc_ctl2 >> 5) & 1ULL) {
            g_details.Flags |= QW_HVM_F_VPID_ALLOWED;
        }
        if ((proc_ctl2 >> 7) & 1ULL) {
            g_details.Flags |= QW_HVM_F_UNRESTRICTED_GUEST;
        }
        if ((g_details.VmxEptVpidCap >> 6) & 1ULL) {
            g_details.Flags |= QW_HVM_F_EPT_PAGE_WALK_4;
        }
        if ((g_details.VmxEptVpidCap >> 10) & 1ULL) {
            g_details.Flags |= QW_HVM_F_EPT_2MB;
        }
        if ((g_details.VmxEptVpidCap >> 11) & 1ULL) {
            g_details.Flags |= QW_HVM_F_EPT_1GB;
        }
        if ((g_details.VmxEptVpidCap >> 12) & 1ULL) {
            g_details.Flags |= QW_HVM_F_EPT_INVEPT;
        }
        if ((g_details.VmxEptVpidCap >> 17) & 1ULL) {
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
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING device_name;
    UNICODE_STRING dos_name;
    PDEVICE_OBJECT device = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);
    QwCollectCaps();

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