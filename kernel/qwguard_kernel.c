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

#define QW_DEVICE_NAME L"\\Device\\QWGuardKernel"
#define QW_DOS_NAME    L"\\DosDevices\\QWGuardKernel"

#define QW_MAX_EVENTS 256
#define QW_MAX_BLOCK 32
#define QW_MAX_NAME 64
#define QW_DRIVER_VERSION 0x00010000UL

typedef struct _QW_EVENT {
    LONGLONG Time;
    ULONG Pid;
    ULONG ParentPid;
    ULONG Blocked;
    WCHAR ImageName[260];
} QW_EVENT;

typedef struct _QW_STATS {
    ULONGLONG TotalCreated;
    ULONGLONG TotalBlocked;
    ULONG QueueCount;
    ULONG BlockRuleCount;
    ULONG DriverVersion;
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

static QW_EVENT g_events[QW_MAX_EVENTS];
static ULONG g_head;
static ULONG g_tail;
static ULONG g_count;
static KSPIN_LOCK g_lock;
static QW_BLOCK_RULES g_rules;
static volatile LONG64 g_total_created;
static volatile LONG64 g_total_blocked;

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
        s->Reserved = 0;
        info = sizeof(QW_STATS);
        status = STATUS_SUCCESS;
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
    DriverObject->DriverUnload = QwUnload;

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