// test driver, writes C:\Users\Public\hypermap_hello.txt and pokes DriverObject

#include <ntddk.h>

static VOID HelloUnload(PDRIVER_OBJECT DriverObject) {
    UNREFERENCED_PARAMETER(DriverObject);
}

static NTSTATUS HelloDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);

    DriverObject->DriverUnload = HelloUnload;
    for (ULONG i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++) {
        DriverObject->MajorFunction[i] = HelloDispatch;
    }

    PDEVICE_OBJECT dev = NULL;
    UNICODE_STRING devName;
    RtlInitUnicodeString(&devName, L"\\Device\\HypermapHelloTest");
    NTSTATUS devStatus = IoCreateDevice(DriverObject, 0, &devName,
                                        FILE_DEVICE_UNKNOWN, 0, FALSE, &dev);
    if (NT_SUCCESS(devStatus) && dev) {
        IoDeleteDevice(dev);
    }

    UNICODE_STRING path;
    RtlInitUnicodeString(&path, L"\\??\\C:\\Users\\Public\\hypermap_hello.txt");
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE h = NULL;
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = ZwCreateFile(&h,
                               FILE_GENERIC_WRITE,
                               &oa,
                               &iosb,
                               NULL,
                               FILE_ATTRIBUTE_NORMAL,
                               0,
                               FILE_OVERWRITE_IF,
                               FILE_SYNCHRONOUS_IO_NONALERT,
                               NULL,
                               0);
    if (NT_SUCCESS(st)) {
        const char msg[] = "hello world from kernel\n";
        ZwWriteFile(h, NULL, NULL, NULL, &iosb, (PVOID)msg, sizeof(msg) - 1, NULL, NULL);
        ZwClose(h);
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
               "[hello_world] DriverEntry via hypermap: device=0x%08X file=0x%08X\n",
               devStatus, st);
    return STATUS_SUCCESS;
}
