#include <fltKernel.h>

#define SAFELY_PORT_NAME L"\\SafelyAIFilePort"
#define SAFELY_PROTOCOL_VERSION 1UL
#define SAFELY_PATH_CAPACITY_CHARS 512UL

typedef struct _SAFELY_FILE_EVENT {
    ULONG Version;
    ULONG Size;
    ULONG ProcessId;
    NTSTATUS CreateStatus;
    ULONG PathLengthBytes;
    WCHAR Path[SAFELY_PATH_CAPACITY_CHARS];
} SAFELY_FILE_EVENT, *PSAFELY_FILE_EVENT;
C_ASSERT(sizeof(SAFELY_FILE_EVENT) == 1044);

static PFLT_FILTER gFilter;
static PFLT_PORT gServerPort;
static PFLT_PORT gClientPort;

static NTSTATUS SafelyUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);

static NTSTATUS SafelyInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    return VolumeFilesystemType == FLT_FSTYPE_NTFS ? STATUS_SUCCESS : STATUS_FLT_DO_NOT_ATTACH;
}

static NTSTATUS SafelyConnectNotify(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionCookie = NULL;

    if (InterlockedCompareExchangePointer((PVOID volatile *)&gClientPort, ClientPort, NULL) != NULL) {
        return STATUS_DEVICE_BUSY;
    }
    return STATUS_SUCCESS;
}

static VOID SafelyDisconnectNotify(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    if (gFilter != NULL) {
        FltCloseClientPort(gFilter, &gClientPort);
    }
}

static NTSTATUS SafelyMessageNotify(
    _In_ PVOID PortCookie,
    _In_reads_bytes_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength)
{
    UNREFERENCED_PARAMETER(PortCookie);
    UNREFERENCED_PARAMETER(InputBuffer);
    UNREFERENCED_PARAMETER(InputBufferLength);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferLength);
    *ReturnOutputBufferLength = 0;
    return STATUS_INVALID_DEVICE_REQUEST;
}

static VOID SafelyCopyNormalizedName(_Inout_ PSAFELY_FILE_EVENT Event, _In_ PFLT_CALLBACK_DATA Data)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo);

    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        return;
    }

    status = FltParseFileNameInformation(nameInfo);
    if (NT_SUCCESS(status) && nameInfo->Name.Buffer != NULL) {
        ULONG sourceBytes = nameInfo->Name.Length;
        ULONG capacityBytes = (SAFELY_PATH_CAPACITY_CHARS - 1) * sizeof(WCHAR);
        ULONG copyBytes = min(sourceBytes, capacityBytes);
        copyBytes &= ~((ULONG)sizeof(WCHAR) - 1);
        if (copyBytes != 0) {
            RtlCopyMemory(Event->Path, nameInfo->Name.Buffer, copyBytes);
            Event->PathLengthBytes = copyBytes;
        }
    }

    FltReleaseFileNameInformation(nameInfo);
}

static FLT_POSTOP_CALLBACK_STATUS SafelyPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if ((Flags & FLTFL_POST_OPERATION_DRAINING) != 0 ||
        !NT_SUCCESS(Data->IoStatus.Status) ||
        gClientPort == NULL ||
        KeGetCurrentIrql() > APC_LEVEL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    SAFELY_FILE_EVENT event = { 0 };
    event.Version = SAFELY_PROTOCOL_VERSION;
    event.Size = sizeof(event);
    event.ProcessId = FltGetRequestorProcessId(Data);
    event.CreateStatus = Data->IoStatus.Status;
    SafelyCopyNormalizedName(&event, Data);

    LARGE_INTEGER noWait;
    noWait.QuadPart = 0;
    ULONG replyLength = 0;
    (VOID)FltSendMessage(
        gFilter,
        &gClientPort,
        &event,
        sizeof(event),
        NULL,
        &replyLength,
        &noWait);

    return FLT_POSTOP_FINISHED_PROCESSING;
}

static const FLT_OPERATION_REGISTRATION gCallbacks[] = {
    { IRP_MJ_CREATE, 0, NULL, SafelyPostCreate },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION gRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    gCallbacks,
    SafelyUnload,
    SafelyInstanceSetup,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

static NTSTATUS SafelyUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    if (gServerPort != NULL) {
        FltCloseCommunicationPort(gServerPort);
        gServerPort = NULL;
    }
    if (gFilter != NULL && gClientPort != NULL) {
        FltCloseClientPort(gFilter, &gClientPort);
    }
    if (gFilter != NULL) {
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    NTSTATUS status = FltRegisterFilter(DriverObject, &gRegistration, &gFilter);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PSECURITY_DESCRIPTOR securityDescriptor = NULL;
    status = FltBuildDefaultSecurityDescriptor(&securityDescriptor, FLT_PORT_CONNECT);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
        return status;
    }

    UNICODE_STRING portName;
    RtlInitUnicodeString(&portName, SAFELY_PORT_NAME);
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(
        &attributes,
        &portName,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
        NULL,
        securityDescriptor);

    status = FltCreateCommunicationPort(
        gFilter,
        &gServerPort,
        &attributes,
        NULL,
        SafelyConnectNotify,
        SafelyDisconnectNotify,
        SafelyMessageNotify,
        1);
    FltFreeSecurityDescriptor(securityDescriptor);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
        return status;
    }

    status = FltStartFiltering(gFilter);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(gServerPort);
        gServerPort = NULL;
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
    }
    return status;
}
