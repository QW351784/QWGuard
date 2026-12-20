// QWGuard 内核防护驱动（Windows x64 WDM，纯内核态）
//
// 功能：
//   1. PsSetCreateProcessNotifyRoutineEx2 进程创建回调：记录每个新建进程
//      （PID、父 PID、镜像路径、是否被拦截）。
//   2. 内核态拦截：用户态可下发“文件名子串”黑名单，命中时把
//      CreateInfo->CreationStatus 置为 STATUS_ACCESS_DENIED，进程创建在
//      内核阶段就被拒绝（用户态 CreateProcess 返回拒绝访问）。
//   3. 控制设备 \Device\QWGuardKernel / \DosDevices\QWGuardKernel，
//      用户态通过 DeviceIoControl 读取事件、下发名单、取统计。
//
// 说明：Ex2 回调属于内核认可的受保护回调，驱动镜像需签名；测试时可
// 用自签名证书 + 开启测试签名（bcdedit /set testsigning on）加载。

#include <ntddk.h>

// 内核头不引入用户态 winnt.h 的进程权限位，这里按 WDK 定义手写。
#define QW_PROCESS_TERMINATE 0x0001UL
#define QW_PROCESS_VM_WRITE  0x0020UL
#ifndef NTKERNELAPI
#define NTKERNELAPI DECLSPEC_IMPORT
#endif
NTKERNELAPI VOID ObUnregisterCallbacks(_In_ PVOID RegistrationHandle);

#define QW_DEVICE_NAME L"\\Device\\QWGuardKernel"
#define QW_DOS_NAME    L"\\DosDevices\\QWGuardKernel"

#define QW_MAX_EVENTS 256
#define QW_MAX_BLOCK 32
#define QW_MAX_NAME 64
#define QW_DRIVER_VERSION 0x00010100UL

typedef struct _QW_EVENT {
    LONGLONG Time;
    ULONG Pid;
    ULONG ParentPid;
    ULONG Blocked;
    ULONG Reserved;
    WCHAR ImageName[260];
} QW_EVENT;

typedef struct _QW_STATS {
    ULONGLONG TotalCreated;
    ULONGLONG TotalBlocked;
    ULONG QueueCount;
    ULONG BlockRuleCount;
    ULONG DriverVersion;
    ULONG Flags;
    ULONG ProtectedPid;
    ULONG Reserved;
} QW_STATS;

typedef struct _QW_BLOCK_RULES {
    ULONG Count;
    WCHAR Names[QW_MAX_BLOCK][QW_MAX_NAME];
} QW_BLOCK_RULES;

#define QW_IOCTL_GET_EVENTS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_IOCTL_SET_RULES  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_IOCTL_GET_STATS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x812, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_IOCTL_CLEAR      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_IOCTL_SET_PROTECT_PID CTL_CODE(FILE_DEVICE_UNKNOWN, 0x814, METHOD_BUFFERED, FILE_WRITE_DATA)
#define QW_STATS_FLAG_SELF_PROTECT 0x00000001UL

static QW_EVENT g_events[QW_MAX_EVENTS];
static ULONG g_head;
static ULONG g_tail;
static ULONG g_count;
static KSPIN_LOCK g_lock;
static QW_BLOCK_RULES g_rules;
static volatile LONG64 g_total_created;
static volatile LONG64 g_total_blocked;
static ULONG g_protect_pid;
static BOOLEAN g_ob_registered;
static PVOID g_ob_handle;
static UNICODE_STRING g_ob_altitude;
static OB_OPERATION_REGISTRATION g_ob_ops[1];
static OB_CALLBACK_REGISTRATION g_ob_reg;

// 自我保护：阻止其它进程通过 OpenProcess 获取 ProtectedPid 的 PROCESS_TERMINATE / VM_WRITE 权限。
// 对内核/同驱动发起的句柄复制同样生效，但不会阻止进程自身退出。
static OB_PREOP_CALLBACK_STATUS QwPreOperation(
    _In_ PVOID RegistrationContext,
    _In_ POB_PRE_OPERATION_INFORMATION Info)
{
    ULONG pid;
    ULONG protected_pid;

    UNREFERENCED_PARAMETER(RegistrationContext);
    if (Info->ObjectType != *PsProcessType) {
        return OB_PREOP_SUCCESS;
    }
    protected_pid = (ULONG)InterlockedCompareExchange((volatile LONG *)&g_protect_pid, 0, 0);
    if (protected_pid == 0) {
        return OB_PREOP_SUCCESS;
    }
    pid = (ULONG)(ULONG_PTR)PsGetProcessId((PEPROCESS)Info->Object);
    if (pid != protected_pid) {
        return OB_PREOP_SUCCESS;
    }
    Info->Parameters->CreateHandleInformation.DesiredAccess &= ~(QW_PROCESS_TERMINATE | QW_PROCESS_VM_WRITE);
    return OB_PREOP_SUCCESS;
}

// 不区分大小写的子串匹配（内核里没有 wcsstr，手写一份）
static BOOLEAN QwNameHit(
    _In_reads_(nameLen) const WCHAR *name, ULONG nameLen,
    _In_reads_(patLen) const WCHAR *pat, ULONG patLen)
{
    ULONG i, j;
    if (patLen == 0 || patLen > nameLen) {
        return FALSE;
    }
    for (i = 0; i + patLen <= nameLen; i++) {
        for (j = 0; j < patLen; j++) {
            WCHAR a = name[i + j];
            WCHAR b = pat[j];
            if (a >= L'A' && a <= L'Z') a = (WCHAR)(a - L'A' + L'a');
            if (b >= L'A' && b <= L'Z') b = (WCHAR)(b - L'A' + L'a');
            if (a != b) break;
        }
        if (j == patLen) return TRUE;
    }
    return FALSE;
}

static VOID QwProcessNotify(
    _In_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    WCHAR nameBuf[260];
    ULONG len = 0;
    ULONG idx;
    QW_EVENT *ev;
    BOOLEAN blocked = FALSE;
    KIRQL oldIrql;
    ULONG r;

    UNREFERENCED_PARAMETER(Process);
    if (CreateInfo == NULL) {
        // 进程退出事件：这里不关心，只记录创建
        return;
    }

    if (CreateInfo->ImageFileName != NULL && CreateInfo->ImageFileName->Buffer != NULL) {
        len = CreateInfo->ImageFileName->Length / sizeof(WCHAR);
        if (len > 259) {
            len = 259;
        }
        RtlCopyMemory(nameBuf, CreateInfo->ImageFileName->Buffer, len * sizeof(WCHAR));
    }
    nameBuf[len] = 0;

    KeAcquireSpinLock(&g_lock, &oldIrql);
    for (r = 0; r < g_rules.Count && r < QW_MAX_BLOCK; r++) {
        const WCHAR *p = g_rules.Names[r];
        ULONG plen = 0;
        while (plen < QW_MAX_NAME && p[plen] != 0) {
            plen++;
        }
        if (QwNameHit(nameBuf, len, p, plen)) {
            blocked = TRUE;
            break;
        }
    }
    if (blocked) {
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
        InterlockedIncrement64(&g_total_blocked);
    }
    InterlockedIncrement64(&g_total_created);

    idx = g_head;
    ev = &g_events[idx];
    {
        LARGE_INTEGER now;
        KeQuerySystemTime(&now);
        ev->Time = now.QuadPart;
    }
    ev->Pid = (ULONG)(ULONG_PTR)ProcessId;
    ev->ParentPid = (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId;
    ev->Blocked = blocked ? 1UL : 0UL;
    RtlCopyMemory(ev->ImageName, nameBuf, (len + 1) * sizeof(WCHAR));

    g_head = (g_head + 1) % QW_MAX_EVENTS;
    if (g_count < QW_MAX_EVENTS) {
        g_count++;
    } else {
        g_tail = (g_tail + 1) % QW_MAX_EVENTS;
    }
    KeReleaseSpinLock(&g_lock, oldIrql);
}

static NTSTATUS QwCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS QwPassThrough(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS QwIoControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION st;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG info = 0;
    ULONG code;
    ULONG inLen;
    ULONG outLen;
    PVOID buf;
    KIRQL oldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    st = IoGetCurrentIrpStackLocation(Irp);
    code = st->Parameters.DeviceIoControl.IoControlCode;
    inLen = st->Parameters.DeviceIoControl.InputBufferLength;
    outLen = st->Parameters.DeviceIoControl.OutputBufferLength;
    buf = Irp->AssociatedIrp.SystemBuffer;

    switch (code) {
    case QW_IOCTL_GET_EVENTS: {
        ULONG cap;
        PULONG pcount;
        QW_EVENT *out;
        ULONG n = 0;

        if (outLen < sizeof(ULONG)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        cap = (outLen - sizeof(ULONG)) / sizeof(QW_EVENT);
        pcount = (PULONG)buf;
        out = (QW_EVENT *)(pcount + 1);

        KeAcquireSpinLock(&g_lock, &oldIrql);
        while (n < cap && n < g_count) {
            out[n] = g_events[(g_tail + n) % QW_MAX_EVENTS];
            n++;
        }
        g_tail = (g_tail + n) % QW_MAX_EVENTS;
        g_count -= n;
        KeReleaseSpinLock(&g_lock, oldIrql);

        *pcount = n;
        info = sizeof(ULONG) + n * sizeof(QW_EVENT);
        status = STATUS_SUCCESS;
        break;
    }
    case QW_IOCTL_SET_RULES: {
        QW_BLOCK_RULES *in;
        ULONG cnt;
        ULONG i;

        if (inLen < sizeof(QW_BLOCK_RULES)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        in = (QW_BLOCK_RULES *)buf;
        cnt = in->Count;
        if (cnt > QW_MAX_BLOCK) {
            cnt = QW_MAX_BLOCK;
        }
        KeAcquireSpinLock(&g_lock, &oldIrql);
        for (i = 0; i < cnt; i++) {
            in->Names[i][QW_MAX_NAME - 1] = 0;
            RtlCopyMemory(g_rules.Names[i], in->Names[i], sizeof(g_rules.Names[i]));
        }
        g_rules.Count = cnt;
        KeReleaseSpinLock(&g_lock, oldIrql);
        status = STATUS_SUCCESS;
        break;
    }
    case QW_IOCTL_GET_STATS: {
        QW_STATS *s;
        ULONG qc;
        ULONG rc;

        if (outLen < sizeof(QW_STATS)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        KeAcquireSpinLock(&g_lock, &oldIrql);
        qc = g_count;
        rc = g_rules.Count;
        KeReleaseSpinLock(&g_lock, oldIrql);
        s = (QW_STATS *)buf;
        s->TotalCreated = (ULONGLONG)InterlockedCompareExchange64(&g_total_created, 0, 0);
        s->TotalBlocked = (ULONGLONG)InterlockedCompareExchange64(&g_total_blocked, 0, 0);
        s->QueueCount = qc;
        s->BlockRuleCount = rc;
        s->DriverVersion = QW_DRIVER_VERSION;
        s->Flags = g_ob_registered ? QW_STATS_FLAG_SELF_PROTECT : 0UL;
        s->ProtectedPid = (ULONG)InterlockedCompareExchange((volatile LONG *)&g_protect_pid, 0, 0);
        s->Reserved = 0;
        info = sizeof(QW_STATS);
        status = STATUS_SUCCESS;
        break;
    }
    case QW_IOCTL_SET_PROTECT_PID: {
        ULONG pid;
        if (inLen < sizeof(ULONG) || buf == NULL) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (!g_ob_registered) {
            status = STATUS_NOT_SUPPORTED;
            break;
        }
        pid = *(PULONG)buf;
        InterlockedExchange((volatile LONG *)&g_protect_pid, (LONG)pid);
        status = STATUS_SUCCESS;
        info = sizeof(ULONG);
        break;
    }
    case QW_IOCTL_CLEAR: {
        KeAcquireSpinLock(&g_lock, &oldIrql);
        g_head = 0;
        g_tail = 0;
        g_count = 0;
        KeReleaseSpinLock(&g_lock, oldIrql);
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

static VOID QwUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING dos;

    PsSetCreateProcessNotifyRoutineEx2(PsCreateProcessNotifySubsystems, QwProcessNotify, TRUE);
    InterlockedExchange((volatile LONG *)&g_protect_pid, 0);
    if (g_ob_registered) {
        ObUnregisterCallbacks(g_ob_handle);
        g_ob_registered = FALSE;
        g_ob_handle = NULL;
    }
    RtlInitUnicodeString(&dos, QW_DOS_NAME);
    IoDeleteSymbolicLink(&dos);
    if (DriverObject->DeviceObject != NULL) {
        IoDeleteDevice(DriverObject->DeviceObject);
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    PDEVICE_OBJECT dev = NULL;
    UNICODE_STRING devName;
    UNICODE_STRING dosName;
    ULONG i;

    UNREFERENCED_PARAMETER(RegistryPath);

    KeInitializeSpinLock(&g_lock);
    InterlockedExchange((volatile LONG *)&g_protect_pid, 0);
    DriverObject->DriverUnload = QwUnload;

    // 注册进程句柄预操作回调：用于保护 QWGuard 主进程不被任务管理器/恶意进程结束。
    // 注册失败不阻塞驱动加载，进程创建拦截仍可用；状态通过 GET_STATS.Flags 暴露。
    RtlZeroMemory(g_ob_ops, sizeof(g_ob_ops));
    RtlZeroMemory(&g_ob_reg, sizeof(g_ob_reg));
    RtlInitUnicodeString(&g_ob_altitude, L"321000");
    g_ob_ops[0].ObjectType = PsProcessType;
    g_ob_ops[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    g_ob_ops[0].PreOperation = QwPreOperation;
    g_ob_ops[0].PostOperation = NULL;
    g_ob_reg.Version = OB_FLT_REGISTRATION_VERSION;
    g_ob_reg.OperationRegistrationCount = 1;
    g_ob_reg.Altitude = g_ob_altitude;
    g_ob_reg.RegistrationContext = NULL;
    g_ob_reg.OperationRegistration = g_ob_ops;
    status = ObRegisterCallbacks(&g_ob_reg, &g_ob_handle);
    if (NT_SUCCESS(status)) {
        g_ob_registered = TRUE;
    } else {
        g_ob_registered = FALSE;
        g_ob_handle = NULL;
    }

    RtlInitUnicodeString(&devName, QW_DEVICE_NAME);
    RtlInitUnicodeString(&dosName, QW_DOS_NAME);

    status = IoCreateDevice(
        DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &dev);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = IoCreateSymbolicLink(&dosName, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(dev);
        return status;
    }

    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++) {
        DriverObject->MajorFunction[i] = QwPassThrough;
    }
    DriverObject->MajorFunction[IRP_MJ_CREATE] = QwCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = QwCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = QwIoControl;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = QwPassThrough;

    dev->Flags &= ~DO_DEVICE_INITIALIZING;

    status = PsSetCreateProcessNotifyRoutineEx2(
        PsCreateProcessNotifySubsystems, QwProcessNotify, FALSE);
    if (!NT_SUCCESS(status)) {
        IoDeleteSymbolicLink(&dosName);
        IoDeleteDevice(dev);
        return status;
    }

    return STATUS_SUCCESS;
}