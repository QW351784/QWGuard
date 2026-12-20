// QWGuard 文件级 HIPS 微过滤驱动（Windows x64 Minifilter，纯内核态）
//
// 功能：
//   1. 通过 FltRegisterFilter 注册文件系统微过滤驱动（altitude 328000）。
//   2. 用户态下发受保护目录（已经是 NT 设备路径，如 \Device\HarddiskVolume3\Users\A\Documents）。
//   3. 在 PreCreate / PreWrite / PreSetInformation 阶段拦截对受保护路径的
//      写入、删除、重命名、覆盖、截断等修改操作，返回 STATUS_ACCESS_DENIED；
//      只读打开不受影响。
//   4. 控制设备 \Device\QWGuardFs / \DosDevices\QWGuardFs 提供统计、规则、开关 IOCTL。
//
// 说明：微过滤驱动属于内核驱动，正式加载需要微软签名；测试时自签名 +
// 开启测试签名（bcdedit /set testsigning on）后用 fltmc load QWGuardFs 加载。

#include <fltKernel.h>

#define QW_FS_DEVICE_NAME L"\\Device\\QWGuardFs"
#define QW_FS_DOS_NAME    L"\\DosDevices\\QWGuardFs"
#define QW_FS_MAX_RULES   32
#define QW_FS_MAX_PATH    260
#define QW_FS_VERSION     0x00010000UL

typedef struct _QW_FS_STATS {
    ULONGLONG TotalBlocked;
    ULONG RuleCount;
    ULONG Enabled;
    ULONG DriverVersion;
    ULONG Reserved;
} QW_FS_STATS;

typedef struct _QW_FS_RULES {
    ULONG Count;
    ULONG Reserved;
    WCHAR Paths[QW_FS_MAX_RULES][QW_FS_MAX_PATH];
} QW_FS_RULES;

#define QW_FS_IOCTL_GET_STATS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_FS_IOCTL_SET_RULES  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x821, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_FS_IOCTL_SET_ENABLED CTL_CODE(FILE_DEVICE_UNKNOWN, 0x822, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_FS_IOCTL_CLEAR      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x823, METHOD_BUFFERED, FILE_WRITE_DATA)

static PFLT_FILTER g_filter;
static PDEVICE_OBJECT g_device;
static KSPIN_LOCK g_rules_lock;
static QW_FS_RULES g_rules;
static volatile LONG g_enabled;
static volatile LONG64 g_blocked;

static BOOLEAN QwIsProtected(const UNICODE_STRING *Name)
{
    ULONG i, j;
    ULONG count;
    WCHAR a, b;
    KIRQL old;

    if (!Name || !Name->Buffer || Name->Length == 0) return FALSE;

    KeAcquireSpinLock(&g_rules_lock, &old);
    count = g_rules.Count;
    if (count > QW_FS_MAX_RULES) count = QW_FS_MAX_RULES;
    for (i = 0; i < count; i++) {
        const WCHAR *rule = g_rules.Paths[i];
        ULONG rlen = 0;
        while (rlen < QW_FS_MAX_PATH && rule[rlen] != L'\0') rlen++;
        if (rlen == 0 || Name->Length / sizeof(WCHAR) < rlen) continue;
        for (j = 0; j < rlen; j++) {
            a = Name->Buffer[j];
            b = rule[j];
            if (a >= L'a' && a <= L'z') a = (WCHAR)(a - 32);
            if (b >= L'a' && b <= L'z') b = (WCHAR)(b - 32);
            if (a != b) break;
        }
        if (j == rlen) {
            ULONG nlen = Name->Length / sizeof(WCHAR);
            if (nlen == rlen || Name->Buffer[rlen] == L'\\' || rule[rlen - 1] == L'\\') {
                KeReleaseSpinLock(&g_rules_lock, old);
                return TRUE;
            }
        }
    }
    KeReleaseSpinLock(&g_rules_lock, old);
    return FALSE;
}

static NTSTATUS QwGetName(PFLT_CALLBACK_DATA Data, PFLT_FILE_NAME_INFORMATION *Info)
{
    NTSTATUS st = FltGetFileNameInformation(Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, Info);
    if (!NT_SUCCESS(st)) return st;
    st = FltParseFileNameInformation(*Info);
    if (!NT_SUCCESS(st)) {
        FltReleaseFileNameInformation(*Info);
        *Info = NULL;
    }
    return st;
}

static BOOLEAN QwCreateIsModify(PFLT_CALLBACK_DATA Data)
{
    ACCESS_MASK access = 0;
    ULONG options = Data->Iopb->Parameters.Create.Options;
    ULONG disposition = (options >> 24) & 0xFF;

    if (Data->Iopb->Parameters.Create.SecurityContext) {
        access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }
    if (access & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                  DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED)) {
        return TRUE;
    }
    if ((options & FILE_DELETE_ON_CLOSE) || (options & FILE_OPEN_FOR_BACKUP_INTENT)) return TRUE;
    if (disposition == FILE_SUPERSEDE || disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF) return TRUE;
    return FALSE;
}

static FLT_PREOP_CALLBACK_STATUS QwPreCreate(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext)
{
    PFLT_FILE_NAME_INFORMATION info = NULL;
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!g_enabled) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!QwCreateIsModify(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!NT_SUCCESS(QwGetName(Data, &info))) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (QwIsProtected(&info->Name)) {
        InterlockedIncrement64(&g_blocked);
        FltReleaseFileNameInformation(info);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    FltReleaseFileNameInformation(info);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS QwPreWrite(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext)
{
    PFLT_FILE_NAME_INFORMATION info = NULL;
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!g_enabled) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!NT_SUCCESS(QwGetName(Data, &info))) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (QwIsProtected(&info->Name)) {
        InterlockedIncrement64(&g_blocked);
        FltReleaseFileNameInformation(info);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    FltReleaseFileNameInformation(info);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static BOOLEAN QwSetInfoIsModify(const FILE_INFORMATION_CLASS cls)
{
    switch (cls) {
    case FileDispositionInformation:
    case FileDispositionInformationEx:
    case FileRenameInformation:
    case FileRenameInformationEx:
    case FileLinkInformation:
    case FileLinkInformationEx:
    case FileEndOfFileInformation:
    case FileAllocationInformation:
    case FileValidDataLengthInformation:
    case FileBasicInformation:
    case FilePositionInformation:
        return TRUE;
    default:
        return FALSE;
    }
}

static FLT_PREOP_CALLBACK_STATUS QwPreSetInformation(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext)
{
    PFLT_FILE_NAME_INFORMATION info = NULL;
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!g_enabled) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!QwSetInfoIsModify(Data->Iopb->Parameters.SetFileInformation.FileInformationClass))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!NT_SUCCESS(QwGetName(Data, &info))) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (QwIsProtected(&info->Name)) {
        InterlockedIncrement64(&g_blocked);
        FltReleaseFileNameInformation(info);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    FltReleaseFileNameInformation(info);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static const FLT_OPERATION_REGISTRATION g_callbacks[] = {
    { IRP_MJ_CREATE, 0, QwPreCreate, NULL },
    { IRP_MJ_WRITE, 0, QwPreWrite, NULL },
    { IRP_MJ_SET_INFORMATION, 0, QwPreSetInformation, NULL },
    { IRP_MJ_OPERATION_END }
};

static NTSTATUS QwDispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS QwDispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;
    UNREFERENCED_PARAMETER(DeviceObject);

    switch (sp->Parameters.DeviceIoControl.IoControlCode) {
    case QW_FS_IOCTL_GET_STATS: {
        if (sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(QW_FS_STATS)) {
            QW_FS_STATS *st = (QW_FS_STATS *)Irp->AssociatedIrp.SystemBuffer;
            RtlZeroMemory(st, sizeof(*st));
            st->TotalBlocked = (ULONGLONG)g_blocked;
            st->RuleCount = g_rules.Count;
            st->Enabled = g_enabled ? 1 : 0;
            st->DriverVersion = QW_FS_VERSION;
            info = sizeof(QW_FS_STATS);
            status = STATUS_SUCCESS;
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    }
    case QW_FS_IOCTL_SET_RULES: {
        if (sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(QW_FS_RULES)) {
            QW_FS_RULES *in = (QW_FS_RULES *)Irp->AssociatedIrp.SystemBuffer;
            KIRQL old;
            ULONG n = in->Count;
            if (n > QW_FS_MAX_RULES) n = QW_FS_MAX_RULES;
            KeAcquireSpinLock(&g_rules_lock, &old);
            RtlZeroMemory(&g_rules, sizeof(g_rules));
            g_rules.Count = n;
            if (n > 0) RtlCopyMemory(g_rules.Paths, in->Paths, n * sizeof(g_rules.Paths[0]));
            KeReleaseSpinLock(&g_rules_lock, old);
            g_enabled = (n > 0) ? 1 : 0;
            status = STATUS_SUCCESS;
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    }
    case QW_FS_IOCTL_SET_ENABLED: {
        if (sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG)) {
            ULONG *v = (ULONG *)Irp->AssociatedIrp.SystemBuffer;
            g_enabled = (*v != 0) ? 1 : 0;
            status = STATUS_SUCCESS;
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    }
    case QW_FS_IOCTL_CLEAR: {
        KIRQL old;
        KeAcquireSpinLock(&g_rules_lock, &old);
        RtlZeroMemory(&g_rules, sizeof(g_rules));
        g_rules.Count = 0;
        KeReleaseSpinLock(&g_rules_lock, old);
        g_enabled = 0;
        g_blocked = 0;
        status = STATUS_SUCCESS;
        break;
    }
    default:
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS QwUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    if (g_device) {
        UNICODE_STRING dosName;
        RtlInitUnicodeString(&dosName, QW_FS_DOS_NAME);
        IoDeleteSymbolicLink(&dosName);
        IoDeleteDevice(g_device);
        g_device = NULL;
    }
    if (g_filter) {
        FltUnregisterFilter(g_filter);
        g_filter = NULL;
    }
    return STATUS_SUCCESS;
}

static const FLT_REGISTRATION g_registration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    g_callbacks,
    QwUnload,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING devName, dosName;
    PDEVICE_OBJECT dev = NULL;
    UNREFERENCED_PARAMETER(RegistryPath);

    KeInitializeSpinLock(&g_rules_lock);
    RtlZeroMemory(&g_rules, sizeof(g_rules));
    g_enabled = 0;
    g_blocked = 0;

    RtlInitUnicodeString(&devName, QW_FS_DEVICE_NAME);
    RtlInitUnicodeString(&dosName, QW_FS_DOS_NAME);
    status = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &dev);
    if (!NT_SUCCESS(status)) return status;
    dev->Flags |= DO_BUFFERED_IO;
    status = IoCreateSymbolicLink(&dosName, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(dev);
        return status;
    }
    g_device = dev;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = QwDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = QwDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = QwDispatchDeviceControl;

    status = FltRegisterFilter(DriverObject, &g_registration, &g_filter);
    if (!NT_SUCCESS(status)) {
        IoDeleteSymbolicLink(&dosName);
        IoDeleteDevice(dev);
        g_device = NULL;
        return status;
    }
    status = FltStartFiltering(g_filter);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_filter);
        g_filter = NULL;
        IoDeleteSymbolicLink(&dosName);
        IoDeleteDevice(dev);
        g_device = NULL;
        return status;
    }
    return STATUS_SUCCESS;
}