// QWGuard ELAM 早期启动反恶意软件驱动（Windows x64，纯内核态）
//
// 功能：
//   1. DriverEntry 调用 IoRegisterBootDriverCallback 注册早期启动回调。
//   2. 在 BdCbInitializeImage 阶段检查即将加载的启动驱动镜像路径；
//      若来自 \Temp\、\Downloads\、\Users\Public\ 等临时位置，将其
//      标记为 BdCbClassificationKnownBadImage，交由启动策略阻止加载。
//   3. 控制设备 \Device\QWGuardElam / \DosDevices\QWGuardElam 提供只读
//      统计 IOCTL（检查总数、可疑/阻止数）。
//
// 说明：ELAM 驱动必须使用微软 ELAM 证书签名并在 boot 阶段加载；测试时可
// 自签名 + 开启测试签名做编译/接口验证，量产需向微软提交 EV 签名与 ELAM 审核。

#include <ntddk.h>

#define QW_ELAM_DEVICE_NAME L"\\Device\\QWGuardElam"
#define QW_ELAM_DOS_NAME    L"\\DosDevices\\QWGuardElam"
#define QW_ELAM_VERSION     0x00010000UL

typedef struct _QW_ELAM_STATS {
    ULONGLONG TotalImages;
    ULONGLONG Suspicious;
    ULONG DriverVersion;
    ULONG CallbackActive;
} QW_ELAM_STATS;

#define QW_ELAM_IOCTL_GET_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x840, METHOD_BUFFERED, FILE_READ_DATA)

static PDEVICE_OBJECT g_device;
static PVOID g_callback_handle;
static volatile LONG64 g_total_images;
static volatile LONG64 g_suspicious;
static volatile LONG g_callback_active;

static BOOLEAN QwContainsNoCase(const UNICODE_STRING *Name, const WCHAR *Needle)
{
    ULONG i, j, nlen, needle_len = 0;
    if (!Name || !Name->Buffer || Name->Length == 0 || !Needle) return FALSE;
    while (Needle[needle_len] != L'\0') needle_len++;
    if (needle_len == 0) return FALSE;
    nlen = Name->Length / sizeof(WCHAR);
    if (nlen < needle_len) return FALSE;
    for (i = 0; i + needle_len <= nlen; i++) {
        for (j = 0; j < needle_len; j++) {
            WCHAR a = Name->Buffer[i + j];
            WCHAR b = Needle[j];
            if (a >= L'a' && a <= L'z') a = (WCHAR)(a - 32);
            if (b >= L'a' && b <= L'z') b = (WCHAR)(b - 32);
            if (a != b) break;
        }
        if (j == needle_len) return TRUE;
    }
    return FALSE;
}

static BOOLEAN QwPathSuspicious(const UNICODE_STRING *Name)
{
    if (QwContainsNoCase(Name, L"\\temp\\")) return TRUE;
    if (QwContainsNoCase(Name, L"\\downloads\\")) return TRUE;
    if (QwContainsNoCase(Name, L"\\users\\public\\")) return TRUE;
    if (QwContainsNoCase(Name, L"\\appdata\\local\\temp\\")) return TRUE;
    if (QwContainsNoCase(Name, L"\\recycle")) return TRUE;
    return FALSE;
}

static VOID QwBootDriverCallback(
    PVOID CallbackContext,
    BDCB_CALLBACK_TYPE Classification,
    PBDCB_IMAGE_INFORMATION ImageInformation)
{
    UNREFERENCED_PARAMETER(CallbackContext);
    if (!ImageInformation) return;
    if (Classification == BdCbInitializeImage) {
        InterlockedIncrement64(&g_total_images);
        if (QwPathSuspicious(&ImageInformation->ImageName)) {
            InterlockedIncrement64(&g_suspicious);
            ImageInformation->Classification = BdCbClassificationKnownBadImage;
        }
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
    ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG info = 0;

    UNREFERENCED_PARAMETER(DeviceObject);
    if (code == QW_ELAM_IOCTL_GET_STATS) {
        if (outLen < sizeof(QW_ELAM_STATS) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            QW_ELAM_STATS *st = (QW_ELAM_STATS *)buf;
            st->TotalImages = (ULONGLONG)InterlockedCompareExchange64(&g_total_images, 0, 0);
            st->Suspicious = (ULONGLONG)InterlockedCompareExchange64(&g_suspicious, 0, 0);
            st->DriverVersion = QW_ELAM_VERSION;
            st->CallbackActive = (ULONG)g_callback_active;
            info = sizeof(QW_ELAM_STATS);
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
    if (g_callback_handle) {
        IoUnregisterBootDriverCallback(g_callback_handle);
        g_callback_handle = NULL;
    }
    g_callback_active = 0;
    RtlInitUnicodeString(&dosName, QW_ELAM_DOS_NAME);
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
    g_total_images = 0;
    g_suspicious = 0;
    g_callback_active = 0;

    RtlInitUnicodeString(&devName, QW_ELAM_DEVICE_NAME);
    RtlInitUnicodeString(&dosName, QW_ELAM_DOS_NAME);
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

    g_callback_handle = IoRegisterBootDriverCallback(QwBootDriverCallback, NULL);
    if (g_callback_handle) {
        g_callback_active = 1;
    }
    return STATUS_SUCCESS;
}