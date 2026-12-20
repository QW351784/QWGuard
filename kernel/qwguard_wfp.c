// QWGuard 内核态 WFP 网络拦截驱动（Windows x64 WFP Callout，纯内核态）
//
// 功能：
//   1. 在 ALE_AUTH_CONNECT_V4 层注册 WFP 呼出（callout）和终止过滤规则。
//   2. 用户态通过控制设备下发最多 64 个 IPv4 地址（网络字节序）黑名单；
//      命中黑名单的外连请求在 TCP/UDP 建连前由内核直接返回 FWP_ACTION_BLOCK。
//   3. 控制设备 \Device\QWGuardWfp / \DosDevices\QWGuardWfp 提供
//      统计/设置黑名单 IOCTL，供主程序安装、启停和查看拦截次数。
//
// 说明：WFP 呼出驱动属于内核驱动，正式加载需要微软签名；测试时自签名 +
// 开启测试签名（bcdedit /set testsigning on）后用 sc start QWGuardWfp 加载。

#define NDIS630 1
#include <ntddk.h>
#include <ndis.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include <initguid.h>

#define QW_WFP_DEVICE_NAME L"\\Device\\QWGuardWfp"
#define QW_WFP_DOS_NAME    L"\\DosDevices\\QWGuardWfp"
#define QW_WFP_MAX_IPS     64
#define QW_WFP_VERSION     0x00010000UL

typedef struct _QW_WFP_STATS {
    ULONGLONG TotalBlocked;
    ULONG IpCount;
    ULONG Enabled;
    ULONG DriverVersion;
    ULONG Reserved;
} QW_WFP_STATS;

typedef struct _QW_WFP_IPS {
    ULONG Count;
    ULONG Reserved;
    ULONG Ips[QW_WFP_MAX_IPS];
} QW_WFP_IPS;

#define QW_WFP_IOCTL_GET_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x830, METHOD_BUFFERED, FILE_READ_DATA)
#define QW_WFP_IOCTL_SET_IPS   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x831, METHOD_BUFFERED, FILE_WRITE_DATA)

// 固定 GUID，与用户态无需共享：驱动自己注册/清理即可
DEFINE_GUID(QW_WFP_CALLOUT_V4,
    0x9d1f0d21, 0x7c3a, 0x4b6e, 0x9f, 0x11, 0x51, 0x51, 0x47, 0x55, 0x41, 0x52);

static PDEVICE_OBJECT g_device;
static HANDLE g_engine;
static UINT32 g_fwps_callout_id;
static UINT32 g_fwpm_callout_id;
static UINT64 g_filter_id;
static BOOLEAN g_filter_added;
static KSPIN_LOCK g_ip_lock;
static volatile LONG g_enabled = 1;
static volatile LONG64 g_blocked;
static ULONG g_ip_count;
static ULONG g_ips[QW_WFP_MAX_IPS];

static VOID NTAPI QwClassifyV4(
    const FWPS_INCOMING_VALUES0 *inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
    VOID *layerData,
    const void *classifyContext,
    const FWPS_FILTER0 *filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0 *classifyOut)
{
    ULONG ip;
    ULONG i, count;
    KIRQL old;
    BOOLEAN hit = FALSE;

    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!classifyOut || !inFixedValues || !g_enabled) return;
    ip = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;

    KeAcquireSpinLock(&g_ip_lock, &old);
    count = g_ip_count;
    if (count > QW_WFP_MAX_IPS) count = QW_WFP_MAX_IPS;
    for (i = 0; i < count; i++) {
        if (g_ips[i] == ip) {
            hit = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_ip_lock, old);

    if (hit) {
        classifyOut->actionType = FWP_ACTION_BLOCK;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        InterlockedIncrement64(&g_blocked);
    }
}

static NTSTATUS NTAPI QwNotifyFn(
    FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    const GUID *filterKey,
    FWPS_FILTER0 *filter)
{
    UNREFERENCED_PARAMETER(notifyType);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

static NTSTATUS QwRegisterWfp(VOID)
{
    NTSTATUS status;
    FWPS_CALLOUT0 callout;
    FWPM_CALLOUT0 fwpmCallout;
    FWPM_FILTER0 filter;
    FWPM_SESSION0 session;

    RtlZeroMemory(&callout, sizeof(callout));
    callout.calloutKey = QW_WFP_CALLOUT_V4;
    callout.flags = 0;
    callout.classifyFn = QwClassifyV4;
    callout.notifyFn = QwNotifyFn;
    callout.flowDeleteFn = NULL;

    status = FwpsCalloutRegister0(g_device, &callout, &g_fwps_callout_id);
    if (!NT_SUCCESS(status)) return status;

    RtlZeroMemory(&session, sizeof(session));
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_engine);
    if (!NT_SUCCESS(status)) return status;

    RtlZeroMemory(&fwpmCallout, sizeof(fwpmCallout));
    fwpmCallout.calloutKey = QW_WFP_CALLOUT_V4;
    fwpmCallout.displayData.name = L"QWGuard WFP IPv4 Block Callout";
    fwpmCallout.displayData.description = L"QWGuard kernel outbound IPv4 blocklist";
    fwpmCallout.applicableLayer = FWPM_LAYER_ALE_AUTH_CONNECT_V4;

    status = FwpmCalloutAdd0(g_engine, &fwpmCallout, NULL, &g_fwpm_callout_id);
    if (!NT_SUCCESS(status)) return status;

    RtlZeroMemory(&filter, sizeof(filter));
    filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    filter.displayData.name = L"QWGuard WFP IPv4 Block Filter";
    filter.displayData.description = L"QWGuard kernel outbound IPv4 block filter";
    filter.action.type = FWP_ACTION_CALLOUT_TERMINATING;
    filter.action.calloutKey = QW_WFP_CALLOUT_V4;
    filter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
    filter.weight.type = FWP_EMPTY;
    filter.numFilterConditions = 0;
    filter.filterCondition = NULL;

    status = FwpmFilterAdd0(g_engine, &filter, NULL, &g_filter_id);
    if (!NT_SUCCESS(status)) return status;
    g_filter_added = TRUE;
    return STATUS_SUCCESS;
}

static VOID QwUnregisterWfp(VOID)
{
    if (g_engine) {
        if (g_filter_added) {
            FwpmFilterDeleteById0(g_engine, g_filter_id);
            g_filter_added = FALSE;
        }
        if (g_fwpm_callout_id) {
            FwpmCalloutDeleteById0(g_engine, g_fwpm_callout_id);
            g_fwpm_callout_id = 0;
        }
        FwpmEngineClose0(g_engine);
        g_engine = NULL;
    }
    if (g_fwps_callout_id) {
        FwpsCalloutUnregisterById0(g_fwps_callout_id);
        g_fwps_callout_id = 0;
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
    ULONG inLen = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG info = 0;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (code == QW_WFP_IOCTL_GET_STATS) {
        if (outLen < sizeof(QW_WFP_STATS) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            QW_WFP_STATS *st = (QW_WFP_STATS *)buf;
            KIRQL old;
            st->TotalBlocked = (ULONGLONG)InterlockedCompareExchange64(&g_blocked, 0, 0);
            KeAcquireSpinLock(&g_ip_lock, &old);
            st->IpCount = g_ip_count;
            KeReleaseSpinLock(&g_ip_lock, old);
            st->Enabled = (ULONG)g_enabled;
            st->DriverVersion = QW_WFP_VERSION;
            st->Reserved = 0;
            info = sizeof(QW_WFP_STATS);
        }
    } else if (code == QW_WFP_IOCTL_SET_IPS) {
        if (inLen < sizeof(QW_WFP_IPS) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            QW_WFP_IPS *req = (QW_WFP_IPS *)buf;
            ULONG n = req->Count;
            KIRQL old;
            if (n > QW_WFP_MAX_IPS) n = QW_WFP_MAX_IPS;
            KeAcquireSpinLock(&g_ip_lock, &old);
            g_ip_count = n;
            if (n > 0) RtlCopyMemory(g_ips, req->Ips, n * sizeof(ULONG));
            KeReleaseSpinLock(&g_ip_lock, old);
            g_enabled = 1;
            info = 0;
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
    UNICODE_STRING dosName;
    UNREFERENCED_PARAMETER(DriverObject);
    QwUnregisterWfp();
    RtlInitUnicodeString(&dosName, QW_WFP_DOS_NAME);
    IoDeleteSymbolicLink(&dosName);
    if (g_device) {
        IoDeleteDevice(g_device);
        g_device = NULL;
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING devName, dosName;

    UNREFERENCED_PARAMETER(RegistryPath);
    KeInitializeSpinLock(&g_ip_lock);
    g_ip_count = 0;
    g_blocked = 0;

    RtlInitUnicodeString(&devName, QW_WFP_DEVICE_NAME);
    RtlInitUnicodeString(&dosName, QW_WFP_DOS_NAME);

    status = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_device);
    if (!NT_SUCCESS(status)) return status;
    status = IoCreateSymbolicLink(&dosName, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_device);
        g_device = NULL;
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = QwCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = QwCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = QwDeviceControl;
    DriverObject->DriverUnload = QwUnload;

    status = QwRegisterWfp();
    if (!NT_SUCCESS(status)) {
        QwUnload(DriverObject);
        return status;
    }
    return STATUS_SUCCESS;
}