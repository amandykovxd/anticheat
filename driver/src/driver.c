/* ntifs.h declares PsLookupProcessByProcessId and must precede ntddk.h. */
#include <ntifs.h>
#include <ntddk.h>
#include <wdmsec.h>

#include "ac_driver_protocol.h"

AC_DRIVER_STATIC_ASSERT(
    sizeof(WCHAR) == sizeof(uint16_t),
    "driver protocol requires 16-bit WCHAR");

/*
 * wdm.h defines PROCESS_DUP_HANDLE, but the remaining process access rights
 * this driver treats as dangerous are declared only in the user-mode winnt.h.
 */
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE 0x0001u
#endif
#ifndef PROCESS_CREATE_THREAD
#define PROCESS_CREATE_THREAD 0x0002u
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION 0x0008u
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ 0x0010u
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE 0x0020u
#endif
#ifndef PROCESS_SUSPEND_RESUME
#define PROCESS_SUSPEND_RESUME 0x0800u
#endif

#if defined(__MINGW32__)
NTKERNELAPI NTSTATUS NTAPI PsLookupProcessByProcessId(
    HANDLE process_id,
    PEPROCESS *process);
NTKERNELAPI NTSTATUS NTAPI PsGetProcessExitStatus(PEPROCESS process);
#endif

/*
 * Locking and lifetime rules for the fields below:
 *
 * - Every field is read and written only while holding `lock` (a spin lock,
 *   so at DISPATCH_LEVEL). DriverEntry and DriverUnload are the exceptions:
 *   they run before any callback is registered or after all callbacks are
 *   removed.
 * - `target_process` owns one reference taken by PsLookupProcessByProcessId.
 *   It is non-NULL exactly when `target_pid` is nonzero. Holding the
 *   reference keeps the EPROCESS, and therefore its PID, from being reused
 *   while the target is published. Whoever clears the field takes the
 *   reference with it and calls ObDereferenceObject after releasing `lock`.
 * - `session_file` is the FILE_OBJECT that registered `session_id`. It is
 *   compared, never dereferenced, and is cleared by IRP_MJ_CLEANUP for that
 *   file object, which the I/O manager always sends before IRP_MJ_CLOSE frees
 *   it.
 */
typedef struct AcDeviceExtension {
    KSPIN_LOCK lock;
    AcDriverEvent events[AC_DRIVER_QUEUE_CAPACITY];
    ULONG head;
    ULONG count;
    ULONG target_pid;
    PEPROCESS target_process;
    ULONGLONG session_id;
    PFILE_OBJECT session_file;
    ULONG session_owner_pid;
    ULONG abandoned_owner_pid;
    ULONG sessions_abandoned;
    BOOLEAN abandoned_report_pending;
    ULONGLONG next_sequence;
    ULONGLONG events_generated;
    ULONGLONG events_dropped;
    BOOLEAN process_callback_registered;
    BOOLEAN image_callback_registered;
    BOOLEAN thread_callback_registered;
    PVOID handle_callback_registration;
} AcDeviceExtension;

/*
 * A copy of the published target taken under the lock. `process` is used
 * only as an identity for pointer comparison and is never dereferenced: the
 * snapshot does not own a reference.
 */
typedef struct AcTargetSnapshot {
    ULONG pid;
    PEPROCESS process;
} AcTargetSnapshot;

static AcDeviceExtension *g_extension;

/*
 * Stored in FILE_OBJECT::FsContext2, under the lock, when IRP_MJ_CLEANUP
 * has run for that file object. A SET_TARGET request that was already in
 * flight on another thread when the last handle was closed sees it and does
 * not register a session that no later cleanup would release. The device is
 * not a file system, so FsContext2 belongs to this driver.
 */
static UCHAR g_cleanup_marker;

static const GUID g_device_class_guid = {
    0xd329269a,
    0x8b93,
    0x4fc5,
    {0xa0, 0x74, 0xf1, 0xb3, 0x53, 0x7b, 0x66, 0x29}
};

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD AcDriverUnload;

/*
 * Code Analysis for Drivers checks every MajorFunction assignment against
 * these _Dispatch_type_ annotations (C28168, C28169), so each dispatch
 * routine names the IRP major functions it is installed for. Every other
 * entry keeps the I/O manager's default, which completes the request with
 * STATUS_INVALID_DEVICE_REQUEST.
 */
_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLOSE)
DRIVER_DISPATCH AcDispatchCreateClose;

_Dispatch_type_(IRP_MJ_CLEANUP)
DRIVER_DISPATCH AcDispatchCleanup;

_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
DRIVER_DISPATCH AcDispatchDeviceControl;

static NTSTATUS AcCompleteIrp(PIRP irp, NTSTATUS status, ULONG_PTR information)
{
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = information;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static ULONG AcHandleToPid(HANDLE process_id)
{
    return (ULONG)(ULONG_PTR)process_id;
}

static ACCESS_MASK AcDangerousProcessAccessMask(VOID)
{
    return PROCESS_TERMINATE |
           PROCESS_CREATE_THREAD |
           PROCESS_VM_OPERATION |
           PROCESS_VM_READ |
           PROCESS_VM_WRITE |
           PROCESS_DUP_HANDLE |
           PROCESS_SUSPEND_RESUME;
}

static VOID AcCopyUnicodePath(
    AcDriverEvent *event,
    PCUNICODE_STRING path)
{
    USHORT characters;
    USHORT copy_characters;

    if (path == NULL || path->Buffer == NULL || path->Length == 0) {
        event->flags |= AC_DRIVER_EVENT_FLAG_PATH_UNAVAILABLE;
        return;
    }

    characters = path->Length / (USHORT)sizeof(WCHAR);
    copy_characters = characters;
    if (copy_characters >= AC_DRIVER_IMAGE_PATH_CHARS) {
        copy_characters = (USHORT)(AC_DRIVER_IMAGE_PATH_CHARS - 1u);
        event->flags |= AC_DRIVER_EVENT_FLAG_PATH_TRUNCATED;
    }

    RtlCopyMemory(
        event->image_path,
        path->Buffer,
        (SIZE_T)copy_characters * sizeof(WCHAR));
    event->image_path[copy_characters] = 0;
}

static AcTargetSnapshot AcGetTarget(VOID)
{
    KIRQL old_irql;
    AcTargetSnapshot target;

    target.pid = 0;
    target.process = NULL;
    if (g_extension == NULL) {
        return target;
    }

    KeAcquireSpinLock(&g_extension->lock, &old_irql);
    target.pid = g_extension->target_pid;
    target.process = g_extension->target_process;
    KeReleaseSpinLock(&g_extension->lock, old_irql);
    return target;
}

/* Fills the fields that do not depend on queue state. Any IRQL. */
static VOID AcPrepareEvent(AcDriverEvent *event)
{
    LARGE_INTEGER timestamp;

    KeQuerySystemTime(&timestamp);
    event->size = (uint32_t)sizeof(*event);
    event->protocol_version = AC_DRIVER_PROTOCOL_VERSION;
    event->timestamp_100ns = (uint64_t)timestamp.QuadPart;
}

/* The caller holds g_extension->lock. */
static VOID AcEnqueueEventLocked(AcDriverEvent *event)
{
    ULONG tail;

    ++g_extension->next_sequence;
    event->sequence = g_extension->next_sequence;
    ++g_extension->events_generated;

    if (g_extension->count == AC_DRIVER_QUEUE_CAPACITY) {
        g_extension->head =
            (g_extension->head + 1u) % AC_DRIVER_QUEUE_CAPACITY;
        --g_extension->count;
        ++g_extension->events_dropped;
    }

    tail = (g_extension->head + g_extension->count) %
           AC_DRIVER_QUEUE_CAPACITY;
    g_extension->events[tail] = *event;
    ++g_extension->count;
}

/*
 * Queues a callback event only if `required` is still the published target,
 * compared by EPROCESS identity and PID under the lock, so an event observed
 * for one target is never attributed to a target registered later.
 */
static VOID AcEnqueueTargetEvent(
    AcDriverEvent *event,
    const AcTargetSnapshot *required)
{
    KIRQL old_irql;

    if (g_extension == NULL || event == NULL || required == NULL ||
        required->process == NULL) {
        return;
    }

    AcPrepareEvent(event);
    KeAcquireSpinLock(&g_extension->lock, &old_irql);
    if (g_extension->target_process == required->process &&
        g_extension->target_pid == required->pid) {
        AcEnqueueEventLocked(event);
    }
    KeReleaseSpinLock(&g_extension->lock, old_irql);
}

/*
 * Queues the exit transition for `process` and unpublishes it, atomically
 * and at most once: only the caller that still finds `process` published
 * emits the event. Called from the process-exit callback and from
 * AcSetTarget when the target exited while it was being registered.
 * IRQL: PASSIVE_LEVEL (drops an object reference after the lock).
 */
static VOID AcCompleteTargetExit(PEPROCESS process, ULONG pid)
{
    KIRQL old_irql;
    AcDriverEvent event;
    PEPROCESS released = NULL;

    if (g_extension == NULL || process == NULL) {
        return;
    }

    RtlZeroMemory(&event, sizeof(event));
    event.type = AC_DRIVER_EVENT_PROCESS_EXITED;
    event.process_id = pid;
    AcPrepareEvent(&event);

    KeAcquireSpinLock(&g_extension->lock, &old_irql);
    if (g_extension->target_process == process) {
        AcEnqueueEventLocked(&event);
        released = g_extension->target_process;
        g_extension->target_process = NULL;
        g_extension->target_pid = 0;
    }
    KeReleaseSpinLock(&g_extension->lock, old_irql);

    if (released != NULL) {
        ObDereferenceObject(released);
    }
}

static VOID AcProcessNotify(
    PEPROCESS process,
    HANDLE process_id,
    PPS_CREATE_NOTIFY_INFO create_info)
{
    AcDriverEvent event;
    ULONG parent_pid;
    const ULONG pid = AcHandleToPid(process_id);
    const AcTargetSnapshot target = AcGetTarget();

    if (target.process == NULL) {
        return;
    }

    if (create_info == NULL) {
        if (process == target.process) {
            AcCompleteTargetExit(process, pid);
        }
        return;
    }

    /*
     * The target is an existing process whose EPROCESS reference is held,
     * so a newly created process can neither be the target nor reuse its
     * PID, and a PID match identifies the target as the parent.
     */
    parent_pid = AcHandleToPid(create_info->ParentProcessId);
    if (parent_pid != target.pid) {
        return;
    }

    RtlZeroMemory(&event, sizeof(event));
    event.type = AC_DRIVER_EVENT_PROCESS_CREATED;
    event.process_id = pid;
    event.parent_process_id = parent_pid;
    event.status = (int32_t)create_info->CreationStatus;
    AcCopyUnicodePath(&event, create_info->ImageFileName);
    AcEnqueueTargetEvent(&event, &target);
}

static VOID AcImageNotify(
    PUNICODE_STRING full_image_name,
    HANDLE process_id,
    PIMAGE_INFO image_info)
{
    AcDriverEvent event;
    const ULONG pid = AcHandleToPid(process_id);
    const AcTargetSnapshot target = AcGetTarget();
    BOOLEAN system_image;

    if (image_info == NULL || target.process == NULL) {
        return;
    }
    system_image = image_info->SystemModeImage != 0;
    if (!system_image && pid != target.pid) {
        return;
    }

    RtlZeroMemory(&event, sizeof(event));
    event.type = AC_DRIVER_EVENT_IMAGE_LOADED;
    event.process_id = system_image ? 0 : pid;
    event.image_base = (uint64_t)(ULONG_PTR)image_info->ImageBase;
    event.image_size = (uint64_t)image_info->ImageSize;
    if (system_image) {
        event.flags |= AC_DRIVER_EVENT_FLAG_SYSTEM_IMAGE;
    }
    AcCopyUnicodePath(&event, full_image_name);
    AcEnqueueTargetEvent(&event, &target);
}

static VOID AcThreadNotify(
    HANDLE process_id,
    HANDLE thread_id,
    BOOLEAN create)
{
    AcDriverEvent event;
    const ULONG pid = AcHandleToPid(process_id);
    const AcTargetSnapshot target = AcGetTarget();

    if (target.process == NULL || pid != target.pid) {
        return;
    }

    RtlZeroMemory(&event, sizeof(event));
    event.type = create
        ? AC_DRIVER_EVENT_THREAD_CREATED
        : AC_DRIVER_EVENT_THREAD_EXITED;
    event.process_id = pid;
    event.parent_process_id = AcHandleToPid(thread_id);
    event.reserved = AcHandleToPid(PsGetCurrentProcessId());
    event.status = create ? 1 : 0;
    AcEnqueueTargetEvent(&event, &target);
}

static OB_PREOP_CALLBACK_STATUS AcProcessHandlePreOperation(
    PVOID registration_context,
    POB_PRE_OPERATION_INFORMATION operation_information)
{
    AcDriverEvent event;
    ACCESS_MASK original_access;
    ACCESS_MASK desired_access;
    const AcTargetSnapshot target = AcGetTarget();
    ULONG requestor_pid;

    UNREFERENCED_PARAMETER(registration_context);

    if (target.process == NULL || operation_information == NULL ||
        operation_information->ObjectType != *PsProcessType) {
        return OB_PREOP_SUCCESS;
    }

    /* Compare by object identity: a reused PID cannot match. */
    if ((PEPROCESS)operation_information->Object != target.process ||
        PsGetCurrentProcess() == target.process) {
        return OB_PREOP_SUCCESS;
    }
    requestor_pid = AcHandleToPid(PsGetCurrentProcessId());

    if (operation_information->Operation == OB_OPERATION_HANDLE_CREATE) {
        original_access = operation_information->Parameters
            ->CreateHandleInformation.OriginalDesiredAccess;
        desired_access = operation_information->Parameters
            ->CreateHandleInformation.DesiredAccess;
    } else if (operation_information->Operation ==
               OB_OPERATION_HANDLE_DUPLICATE) {
        original_access = operation_information->Parameters
            ->DuplicateHandleInformation.OriginalDesiredAccess;
        desired_access = operation_information->Parameters
            ->DuplicateHandleInformation.DesiredAccess;
    } else {
        return OB_PREOP_SUCCESS;
    }

    if ((original_access & AcDangerousProcessAccessMask()) == 0) {
        return OB_PREOP_SUCCESS;
    }

    RtlZeroMemory(&event, sizeof(event));
    event.type = AC_DRIVER_EVENT_PROCESS_HANDLE;
    event.process_id = requestor_pid;
    event.parent_process_id = target.pid;
    event.status = (int32_t)operation_information->Operation;
    event.image_base = (uint64_t)original_access;
    event.image_size = (uint64_t)desired_access;
    event.flags |= AC_DRIVER_EVENT_FLAG_PATH_UNAVAILABLE;
    if (operation_information->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        event.flags |= AC_DRIVER_EVENT_FLAG_HANDLE_DUPLICATE;
    }
    if (operation_information->KernelHandle) {
        event.flags |= AC_DRIVER_EVENT_FLAG_KERNEL_HANDLE;
    }
    AcEnqueueTargetEvent(&event, &target);
    return OB_PREOP_SUCCESS;
}

static NTSTATUS AcRegisterHandleCallback(VOID)
{
    OB_OPERATION_REGISTRATION operation;
    OB_CALLBACK_REGISTRATION registration;
    UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"385200");

    RtlZeroMemory(&operation, sizeof(operation));
    operation.ObjectType = PsProcessType;
    operation.Operations =
        OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operation.PreOperation = AcProcessHandlePreOperation;

    RtlZeroMemory(&registration, sizeof(registration));
    registration.Version = OB_FLT_REGISTRATION_VERSION;
    registration.OperationRegistrationCount = 1;
    registration.Altitude = altitude;
    registration.RegistrationContext = g_extension;
    registration.OperationRegistration = &operation;

    return ObRegisterCallbacks(
        &registration,
        &g_extension->handle_callback_registration);
}

/*
 * A request may change the registration when no session is active, or when
 * it carries the active session ID through the file object that registered
 * it. The caller holds g_extension->lock.
 */
static BOOLEAN AcSessionAllowsLocked(
    ULONGLONG session_id,
    PFILE_OBJECT file_object)
{
    if (g_extension->session_id == 0) {
        return TRUE;
    }
    return (BOOLEAN)(g_extension->session_id == session_id &&
                     g_extension->session_file == file_object);
}

/*
 * IRQL: PASSIVE_LEVEL (IRP_MJ_DEVICE_CONTROL from a top-level caller).
 * PsLookupProcessByProcessId, PsGetProcessExitStatus and
 * ObDereferenceObject are called only outside the spin lock.
 */
static NTSTATUS AcSetTarget(
    const AcDriverTargetRequest *request,
    PFILE_OBJECT file_object)
{
    PEPROCESS process = NULL;
    PEPROCESS released = NULL;
    KIRQL old_irql;
    AcDriverEvent event;
    NTSTATUS status;
    BOOLEAN allowed;

    if (request->session_id == 0 || file_object == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&g_extension->lock, &old_irql);
    allowed = AcSessionAllowsLocked(request->session_id, file_object);
    KeReleaseSpinLock(&g_extension->lock, old_irql);
    if (!allowed) {
        return STATUS_ACCESS_DENIED;
    }

    if (request->target_pid != 0) {
        status = PsLookupProcessByProcessId(
            (HANDLE)(ULONG_PTR)request->target_pid,
            &process);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        /*
         * The lookup also succeeds for a process that has exited but is
         * still kept alive by a handle or reference. Its exit callback has
         * already run, so it would never be unpublished.
         */
        if (PsGetProcessExitStatus(process) != STATUS_PENDING) {
            ObDereferenceObject(process);
            return STATUS_PROCESS_IS_TERMINATING;
        }
        /*
         * The lookup reference moves into the extension below. Take a
         * second one so the post-publication exit check cannot touch a
         * process that the exit callback or another request released.
         */
        ObReferenceObject(process);
    }

    RtlZeroMemory(&event, sizeof(event));
    event.type = AC_DRIVER_EVENT_TARGET_CHANGED;
    event.process_id = request->target_pid;
    AcPrepareEvent(&event);

    KeAcquireSpinLock(&g_extension->lock, &old_irql);
    if (file_object->FsContext2 == &g_cleanup_marker) {
        status = STATUS_FILE_CLOSED;
    } else if (!AcSessionAllowsLocked(request->session_id, file_object)) {
        status = STATUS_ACCESS_DENIED;
    } else {
        status = STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(status)) {
        KeReleaseSpinLock(&g_extension->lock, old_irql);
        if (process != NULL) {
            ObDereferenceObject(process);
            ObDereferenceObject(process);
        }
        return status;
    }
    if (g_extension->session_id == 0 && request->target_pid != 0) {
        g_extension->head = 0;
        g_extension->count = 0;
        g_extension->next_sequence = 0;
        g_extension->events_generated = 0;
        g_extension->events_dropped = 0;
        if (g_extension->abandoned_report_pending) {
            event.flags |=
                AC_DRIVER_EVENT_FLAG_PREVIOUS_SESSION_ABANDONED;
            event.parent_process_id = g_extension->abandoned_owner_pid;
            event.reserved = g_extension->sessions_abandoned;
            g_extension->abandoned_report_pending = FALSE;
            g_extension->abandoned_owner_pid = 0;
        }
    }
    released = g_extension->target_process;
    g_extension->target_process = process;
    g_extension->target_pid = request->target_pid;
    if (request->target_pid == 0) {
        g_extension->session_id = 0;
        g_extension->session_file = NULL;
        g_extension->session_owner_pid = 0;
    } else {
        g_extension->session_id = request->session_id;
        g_extension->session_file = file_object;
        g_extension->session_owner_pid =
            AcHandleToPid(PsGetCurrentProcessId());
    }
    AcEnqueueEventLocked(&event);
    KeReleaseSpinLock(&g_extension->lock, old_irql);

    if (released != NULL) {
        ObDereferenceObject(released);
    }

    if (process != NULL) {
        /*
         * The process exit status is set before the exit notification runs.
         * If it is set now, the notification may have run before the target
         * was published and found nothing to do; complete the exit here.
         * AcCompleteTargetExit emits the event only if the target is still
         * published, so exactly one exit transition is queued either way.
         */
        if (PsGetProcessExitStatus(process) != STATUS_PENDING) {
            AcCompleteTargetExit(process, request->target_pid);
        }
        ObDereferenceObject(process);
    }
    return STATUS_SUCCESS;
}

/*
 * Releases the session registered through `file_object`, if any. Called for
 * IRP_MJ_CLEANUP, at PASSIVE_LEVEL, when the last handle to that file object
 * is closed, including when the I/O manager closes the handles of a process
 * that crashed or was terminated. A different file object never releases
 * the session.
 */
static VOID AcReleaseSessionForFile(PFILE_OBJECT file_object)
{
    KIRQL old_irql;
    PEPROCESS released = NULL;

    if (g_extension == NULL || file_object == NULL) {
        return;
    }

    KeAcquireSpinLock(&g_extension->lock, &old_irql);
    file_object->FsContext2 = &g_cleanup_marker;
    if (g_extension->session_id != 0 &&
        g_extension->session_file == file_object) {
        released = g_extension->target_process;
        g_extension->target_process = NULL;
        g_extension->target_pid = 0;
        g_extension->session_id = 0;
        g_extension->session_file = NULL;
        g_extension->abandoned_owner_pid = g_extension->session_owner_pid;
        g_extension->session_owner_pid = 0;
        if (g_extension->sessions_abandoned != MAXULONG) {
            ++g_extension->sessions_abandoned;
        }
        g_extension->abandoned_report_pending = TRUE;
    }
    KeReleaseSpinLock(&g_extension->lock, old_irql);

    if (released != NULL) {
        ObDereferenceObject(released);
    }
}

static ULONG AcReadEvents(AcDriverEvent *output, ULONG output_length)
{
    KIRQL old_irql;
    ULONG capacity;
    ULONG copied = 0;

    capacity = output_length / (ULONG)sizeof(AcDriverEvent);
    if (capacity > AC_DRIVER_MAX_BATCH_EVENTS) {
        capacity = AC_DRIVER_MAX_BATCH_EVENTS;
    }

    KeAcquireSpinLock(&g_extension->lock, &old_irql);
    while (copied < capacity && g_extension->count > 0) {
        output[copied] = g_extension->events[g_extension->head];
        g_extension->head =
            (g_extension->head + 1u) % AC_DRIVER_QUEUE_CAPACITY;
        --g_extension->count;
        ++copied;
    }
    KeReleaseSpinLock(&g_extension->lock, old_irql);

    return copied;
}

static VOID AcGetStats(AcDriverStats *stats)
{
    KIRQL old_irql;

    RtlZeroMemory(stats, sizeof(*stats));
    stats->size = (uint32_t)sizeof(*stats);
    stats->protocol_version = AC_DRIVER_PROTOCOL_VERSION;
    stats->queue_capacity = AC_DRIVER_QUEUE_CAPACITY;

    KeAcquireSpinLock(&g_extension->lock, &old_irql);
    stats->events_generated = g_extension->events_generated;
    stats->events_dropped = g_extension->events_dropped;
    stats->next_sequence = g_extension->next_sequence + 1u;
    stats->target_pid = g_extension->target_pid;
    stats->queue_depth = g_extension->count;
    stats->callbacks_active =
        (g_extension->process_callback_registered
            ? AC_DRIVER_CALLBACK_PROCESS : 0u) |
        (g_extension->image_callback_registered
            ? AC_DRIVER_CALLBACK_IMAGE : 0u) |
        (g_extension->thread_callback_registered
            ? AC_DRIVER_CALLBACK_THREAD : 0u) |
        (g_extension->handle_callback_registration != NULL
            ? AC_DRIVER_CALLBACK_HANDLE : 0u);
    stats->session_id = g_extension->session_id;
    KeReleaseSpinLock(&g_extension->lock, old_irql);
}

_Use_decl_annotations_
NTSTATUS AcDispatchCreateClose(
    PDEVICE_OBJECT device_object,
    PIRP irp)
{
    UNREFERENCED_PARAMETER(device_object);
    return AcCompleteIrp(irp, STATUS_SUCCESS, 0);
}

/*
 * IRP_MJ_CLEANUP arrives at PASSIVE_LEVEL when the last user handle to a
 * file object is closed, even while other references keep the file object
 * itself alive, so the session is released as soon as its owner goes away.
 * IRP_MJ_CLOSE may be delayed by such references and is not used for this.
 */
_Use_decl_annotations_
NTSTATUS AcDispatchCleanup(
    PDEVICE_OBJECT device_object,
    PIRP irp)
{
    UNREFERENCED_PARAMETER(device_object);
    AcReleaseSessionForFile(IoGetCurrentIrpStackLocation(irp)->FileObject);
    return AcCompleteIrp(irp, STATUS_SUCCESS, 0);
}

_Use_decl_annotations_
NTSTATUS AcDispatchDeviceControl(
    PDEVICE_OBJECT device_object,
    PIRP irp)
{
    PIO_STACK_LOCATION stack;
    ULONG input_length;
    ULONG output_length;
    ULONG code;
    PVOID buffer;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR information = 0;

    UNREFERENCED_PARAMETER(device_object);

    stack = IoGetCurrentIrpStackLocation(irp);
    input_length =
        stack->Parameters.DeviceIoControl.InputBufferLength;
    output_length =
        stack->Parameters.DeviceIoControl.OutputBufferLength;
    code = stack->Parameters.DeviceIoControl.IoControlCode;
    buffer = irp->AssociatedIrp.SystemBuffer;

    switch (code) {
        case IOCTL_AC_GET_VERSION:
            if (buffer == NULL ||
                output_length < (ULONG)sizeof(AcDriverVersion)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            {
                AcDriverVersion *version = (AcDriverVersion *)buffer;
                RtlZeroMemory(version, sizeof(*version));
                version->size = (uint32_t)sizeof(*version);
                version->protocol_version =
                    AC_DRIVER_PROTOCOL_VERSION;
                version->event_size =
                    (uint32_t)sizeof(AcDriverEvent);
                version->queue_capacity =
                    AC_DRIVER_QUEUE_CAPACITY;
                information = (ULONG_PTR)sizeof(*version);
                status = STATUS_SUCCESS;
            }
            break;

        case IOCTL_AC_SET_TARGET:
            if (buffer == NULL ||
                input_length <
                    (ULONG)sizeof(AcDriverTargetRequest)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            {
                const AcDriverTargetRequest *request =
                    (const AcDriverTargetRequest *)buffer;
                if (request->size !=
                        (uint32_t)sizeof(*request) ||
                    request->protocol_version !=
                        AC_DRIVER_PROTOCOL_VERSION ||
                    request->reserved != 0) {
                    status = STATUS_REVISION_MISMATCH;
                    break;
                }
                status = AcSetTarget(request, stack->FileObject);
            }
            break;

        case IOCTL_AC_READ_EVENTS:
            if (buffer == NULL ||
                output_length < (ULONG)sizeof(AcDriverEvent)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            {
                const ULONG count = AcReadEvents(
                    (AcDriverEvent *)buffer,
                    output_length);
                information =
                    (ULONG_PTR)count * sizeof(AcDriverEvent);
                status = STATUS_SUCCESS;
            }
            break;

        case IOCTL_AC_GET_STATS:
            if (buffer == NULL ||
                output_length < (ULONG)sizeof(AcDriverStats)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            AcGetStats((AcDriverStats *)buffer);
            information = (ULONG_PTR)sizeof(AcDriverStats);
            status = STATUS_SUCCESS;
            break;

        default:
            break;
    }

    return AcCompleteIrp(irp, status, information);
}

VOID AcDriverUnload(PDRIVER_OBJECT driver_object)
{
    UNICODE_STRING symbolic_link =
        RTL_CONSTANT_STRING(AC_DRIVER_DOS_DEVICE_NAME);

    if (g_extension != NULL &&
        g_extension->handle_callback_registration != NULL) {
        ObUnRegisterCallbacks(
            g_extension->handle_callback_registration);
        g_extension->handle_callback_registration = NULL;
    }
    if (g_extension != NULL &&
        g_extension->thread_callback_registered) {
        (void)PsRemoveCreateThreadNotifyRoutine(AcThreadNotify);
        g_extension->thread_callback_registered = FALSE;
    }
    if (g_extension != NULL &&
        g_extension->image_callback_registered) {
        (void)PsRemoveLoadImageNotifyRoutine(AcImageNotify);
        g_extension->image_callback_registered = FALSE;
    }
    if (g_extension != NULL &&
        g_extension->process_callback_registered) {
        (void)PsSetCreateProcessNotifyRoutineEx(
            AcProcessNotify,
            TRUE);
        g_extension->process_callback_registered = FALSE;
    }

    /*
     * Every callback has been removed, and the removal routines wait for
     * callbacks in flight, so nothing else can reach the target now. The
     * I/O manager does not unload a driver whose device still has open
     * handles, so IRP_MJ_CLEANUP has normally released the session already;
     * release whatever is left so no EPROCESS reference outlives the driver.
     */
    if (g_extension != NULL) {
        KIRQL old_irql;
        PEPROCESS released;

        KeAcquireSpinLock(&g_extension->lock, &old_irql);
        released = g_extension->target_process;
        g_extension->target_process = NULL;
        g_extension->target_pid = 0;
        g_extension->session_id = 0;
        g_extension->session_file = NULL;
        KeReleaseSpinLock(&g_extension->lock, old_irql);
        if (released != NULL) {
            ObDereferenceObject(released);
        }
    }

    (void)IoDeleteSymbolicLink(&symbolic_link);
    g_extension = NULL;
    if (driver_object->DeviceObject != NULL) {
        IoDeleteDevice(driver_object->DeviceObject);
    }
}

NTSTATUS DriverEntry(
    PDRIVER_OBJECT driver_object,
    PUNICODE_STRING registry_path)
{
    UNICODE_STRING device_name =
        RTL_CONSTANT_STRING(AC_DRIVER_NT_DEVICE_NAME);
    UNICODE_STRING symbolic_link =
        RTL_CONSTANT_STRING(AC_DRIVER_DOS_DEVICE_NAME);
    UNICODE_STRING security_descriptor =
        RTL_CONSTANT_STRING(
            L"D:P(A;;GA;;;SY)");
    PDEVICE_OBJECT device_object = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(registry_path);

    driver_object->MajorFunction[IRP_MJ_CREATE] =
        AcDispatchCreateClose;
    driver_object->MajorFunction[IRP_MJ_CLEANUP] =
        AcDispatchCleanup;
    driver_object->MajorFunction[IRP_MJ_CLOSE] =
        AcDispatchCreateClose;
    driver_object->MajorFunction[IRP_MJ_DEVICE_CONTROL] =
        AcDispatchDeviceControl;
    driver_object->DriverUnload = AcDriverUnload;

    status = IoCreateDeviceSecure(
        driver_object,
        (ULONG)sizeof(AcDeviceExtension),
        &device_name,
        AC_DRIVER_DEVICE_TYPE,
        FILE_DEVICE_SECURE_OPEN,
        TRUE,
        &security_descriptor,
        &g_device_class_guid,
        &device_object);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    g_extension =
        (AcDeviceExtension *)device_object->DeviceExtension;
    RtlZeroMemory(g_extension, sizeof(*g_extension));
    KeInitializeSpinLock(&g_extension->lock);
    device_object->Flags |= DO_BUFFERED_IO;

    status = IoCreateSymbolicLink(
        &symbolic_link,
        &device_name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(device_object);
        g_extension = NULL;
        return status;
    }

    status = PsSetCreateProcessNotifyRoutineEx(
        AcProcessNotify,
        FALSE);
    if (!NT_SUCCESS(status)) {
        (void)IoDeleteSymbolicLink(&symbolic_link);
        IoDeleteDevice(device_object);
        g_extension = NULL;
        return status;
    }
    g_extension->process_callback_registered = TRUE;

    status = PsSetLoadImageNotifyRoutine(AcImageNotify);
    if (!NT_SUCCESS(status)) {
        (void)PsSetCreateProcessNotifyRoutineEx(
            AcProcessNotify,
            TRUE);
        g_extension->process_callback_registered = FALSE;
        (void)IoDeleteSymbolicLink(&symbolic_link);
        IoDeleteDevice(device_object);
        g_extension = NULL;
        return status;
    }
    g_extension->image_callback_registered = TRUE;

    status = PsSetCreateThreadNotifyRoutine(AcThreadNotify);
    if (NT_SUCCESS(status)) {
        g_extension->thread_callback_registered = TRUE;
    }

    status = AcRegisterHandleCallback();
    if (!NT_SUCCESS(status)) {
        g_extension->handle_callback_registration = NULL;
    }

    device_object->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
