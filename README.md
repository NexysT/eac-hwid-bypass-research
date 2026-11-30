# EasyAntiCheat HWID Ban Bypass — Kernel-Level Research

> **Windows kernel driver security research** — hookless hardware ID spoofing to analyze and bypass EasyAntiCheat's hardware ban mechanism. Built from scratch in C++ using the Windows Driver Kit.

---

## Overview

This project is a full kernel-mode Windows driver that intercepts and modifies hardware identifier responses at the OS level, with the goal of understanding how anti-cheat systems like EasyAntiCheat (EAC) fingerprint hardware for ban enforcement.

The key challenge: EAC actively scans kernel dispatch tables for modifications. Standard hooking approaches (IRP hook, SSDT hook) are detected immediately. This project solves that by using a **completely hookless architecture** — inserting a Windows filter device into the I/O stack using the legitimate kernel API `IoAttachDeviceToDeviceStack`, which EAC cannot distinguish from a normal driver.

**Skills demonstrated:** Windows kernel driver development, Windows I/O subsystem internals, DKOM, kernel debugging, reverse engineering anti-cheat detection logic, BSOD root-cause analysis.

---

## Results

The driver successfully bypassed EasyAntiCheat hardware ban detection, allowing play on a hardware-banned account without triggering a re-ban. Tested over multiple sessions.

| Component | Status |
|---|---|
| Disk serial spoof | ✅ Working |
| Volume serial spoof | ✅ Working |
| MAC address spoof | ✅ Working |
| SMBIOS UUID/Serial | ✅ Stored (passive) |
| MachineGuid | ✅ Working |
| EAC detection | ✅ Bypassed |

---

## Screenshots

### Loader UI — Spoof active, all hardware IDs replaced

![Loader UI showing spoofed hardware values](assets/loader_ui.svg)

### Kernel architecture — hookless filter device stack

![Architecture diagram — kernel driver flow](assets/architecture.svg)

---

## Technical Architecture

```
┌─────────────────────────────────────┐
│          HwidSpoofLoader.exe        │  ← User-mode GUI (ImGui + DX11)
│  Reads real HW via WMI / SetupAPI   │
│  Sends spoofed values via IOCTL     │
└──────────────┬──────────────────────┘
               │  DeviceIoControl → \\.\HwidSpoof
               ▼
┌─────────────────────────────────────┐
│       HwidSpoofDriver.sys           │  ← Kernel-mode driver (kdmapper)
│                                     │
│  ┌─────────────────────────────┐    │
│  │  \Device\HwidSpoof          │    │  ← Receives IOCTLs from loader
│  └─────────────────────────────┘    │
│                                     │
│  AttachAllDiskFilters()             │
│  ┌─────────────────────────────┐    │
│  │  Filter Device (disk 0)     │    │  ← Inserted via IoAttachDeviceToDeviceStack
│  │  Filter Device (disk 1...)  │    │     NO dispatch table modification
│  └──────────┬──────────────────┘    │
│             │ intercepts StorageDeviceProperty IRPs
│             ▼                       │
│  PatchDiskPropertyBuffer()          │  ← Patches serial in IRP response buffer
│                                     │
│  PatchVpbSerial()                   │  ← Patches C: volume serial in VPB directly
└─────────────────────────────────────┘
```

### Why This Is Undetectable by EAC

EAC's primary detection vector for kernel-level HWID spoofing is scanning the `MajorFunction[]` dispatch table of storage drivers (disk.sys, partmgr.sys) for pointer modifications. Classic hooking replaces these pointers with a custom handler — EAC detects this.

This driver uses `IoAttachDeviceToDeviceStack()`, a legitimate Windows kernel API that inserts a filter device **on top of the existing stack**. The original driver's `MajorFunction[]` pointers are **never touched**. From EAC's perspective, the storage stack looks completely normal.

---

## Implementation Details

### 1. Driver Loading — kdmapper

Standard kernel drivers require a valid digital signature (WHQL or EV certificate) due to Driver Signature Enforcement (DSE). To bypass DSE without disabling it system-wide (which triggers EAC), [kdmapper](https://github.com/TheCruZ/kdmapper) is used.

kdmapper exploits a vulnerable Intel driver (`iqvw64e.sys`) to manually map the unsigned `.sys` file into kernel memory, bypassing the DSE check entirely. The driver receives a manually constructed `DRIVER_OBJECT` (not the real one from the kernel), which is detected and handled:

```cpp
extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    // kdmapper passes a fake DRIVER_OBJECT — Type field is not set to 4
    if (!DriverObject || DriverObject->Type != IO_TYPE_DRIVER) {
        g_fake_drv = (PDRIVER_OBJECT)ExAllocatePoolWithTag(
            NonPagedPoolNx, sizeof(DRIVER_OBJECT), 'vDwH');
        RtlZeroMemory(g_fake_drv, sizeof(DRIVER_OBJECT));
        g_fake_drv->Type = IO_TYPE_DRIVER;
        g_fake_drv->Size = sizeof(DRIVER_OBJECT);
        DriverObject = g_fake_drv;
    }
    g_this_drv = DriverObject;
    // ...
}
```

### 2. Filter Device Stack Attachment

Instead of hooking disk.sys's dispatch table, the driver walks the disk driver's device object list and attaches a filter device on top of each disk:

```cpp
static void AttachAllDiskFilters()
{
    UNICODE_STRING diskDrvName;
    RtlInitUnicodeString(&diskDrvName, L"\\Driver\\disk");
    PDRIVER_OBJECT diskDrv = nullptr;

    // Get disk.sys driver object by name — no file object needed
    ObReferenceObjectByName(&diskDrvName, OBJ_CASE_INSENSITIVE, nullptr, 0,
        *IoDriverObjectType, KernelMode, nullptr, (PVOID*)&diskDrv);

    PDEVICE_OBJECT dev = diskDrv->DeviceObject;
    ObDereferenceObject(diskDrv);

    // Walk device list and attach filters
    while (dev && g_disk_filter_count < 8) {
        if (dev->DeviceType == FILE_DEVICE_DISK) {
            PDEVICE_OBJECT filterDev = nullptr;
            IoCreateDevice(g_this_drv, sizeof(DiskFilterExt), nullptr,
                FILE_DEVICE_DISK, 0, FALSE, &filterDev);

            PDEVICE_OBJECT lower = IoAttachDeviceToDeviceStack(filterDev, dev);
            // filterDev now sits above dev — all IRPs go through filterDev first
        }
        dev = dev->NextDevice;
    }
}
```

### 3. IRP Interception — Disk Serial Patch

When a process queries a disk's serial number, Windows sends an `IRP_MJ_DEVICE_CONTROL` with IOCTL `IOCTL_STORAGE_QUERY_PROPERTY`. The filter intercepts the IRP completion and patches the serial in the response buffer before it reaches usermode:

```cpp
static NTSTATUS DiskFilterCompletion(PDEVICE_OBJECT, PIRP Irp, PVOID Context)
{
    UCHAR diskIdx = (UCHAR)(ULONG_PTR)Context;
    if (NT_SUCCESS(Irp->IoStatus.Status) && g_spoof_disk) {
        PVOID buf = Irp->AssociatedIrp.SystemBuffer;
        __try { PatchDiskPropertyBuffer(buf, Irp->IoStatus.Information, diskIdx); }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    if (Irp->PendingReturned) IoMarkIrpPending(Irp);
    return STATUS_CONTINUE_COMPLETION;
}
```

### 4. Volume Serial Patch — VPB Direct Write

The C: drive volume serial (shown by `vol C:`) is stored in the Volume Parameter Block (VPB) in kernel memory. It is patched directly without any hook:

```cpp
static NTSTATUS PatchVpbSerial(ULONG new_serial)
{
    // Open \SystemRoot to get a file object for the C: volume
    UNICODE_STRING path;
    RtlInitUnicodeString(&path, L"\\SystemRoot");
    // ...
    ZwOpenFile(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb, ...);
    ObReferenceObjectByHandle(h, 0, *IoFileObjectType, KernelMode, (PVOID*)&fo, nullptr);
    ZwClose(h);

    // Patch the VPB serial directly
    fo->Vpb->SerialNumber = new_serial;
    ObDereferenceObject(fo);
    return STATUS_SUCCESS;
}
```

### 5. Power IRP Handling

A subtle but critical requirement: Power IRPs (`IRP_MJ_POWER`) **must** use `PoCallDriver`, not `IoCallDriver`. Using `IoCallDriver` for Power IRPs causes an immediate kernel panic (BSOD 0x1E). The filter handles this:

```cpp
static NTSTATUS FilterPassThrough(PDEVICE_OBJECT DevObj, PIRP Irp)
{
    auto* ext = (DiskFilterExt*)DevObj->DeviceExtension;
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);

    if (stack->MajorFunction == IRP_MJ_POWER) {
        PoStartNextPowerIrp(Irp);
        IoSkipCurrentIrpStackLocation(Irp);
        return PoCallDriver(ext->lowerDev, Irp);  // MUST be PoCallDriver
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->lowerDev, Irp);
}
```

---

## Challenges & BSOD Analysis

One of the most valuable parts of this project was diagnosing and fixing kernel panics in an environment with no debugger attached (kdmapper-loaded drivers are invisible to WinDbg's normal module list).

### BSOD 0x1E — KMODE_EXCEPTION_NOT_HANDLED

**Root cause:** Power IRPs were being forwarded with `IoCallDriver` instead of `PoCallDriver`. The Power Manager requires all power IRPs to pass through its own accounting path via `PoCallDriver`; bypassing it corrupts internal PM state.

**Fix:** Added `IRP_MJ_POWER` check in the pass-through handler with `PoStartNextPowerIrp` + `PoCallDriver`.

### BSOD 0x18 — REFERENCE_BY_POINTER (first occurrence)

**Root cause:** `IoGetDeviceObjectPointer` creates a file object internally and increments its reference count. When `ObDereferenceObject` was called on that file object before attachment, the device was released too early. When called after, re-ordering with `ObReferenceObject` introduced a window where the deref raced with I/O completion.

**Fix:** Replaced `IoGetDeviceObjectPointer` entirely. Instead, used `ObReferenceObjectByName(L"\\Driver\\disk")` to get the driver object, then walked `diskDrv->DeviceObject → NextDevice`. No file objects are created — no reference count issues.

### BSOD 0x18 — REFERENCE_BY_POINTER (second occurrence)

**Root cause:** A function that scanned kernel pool memory for SMBIOS data (`FindAndPatchSmbiosBuffer`) was generating false positives. It identified non-SMBIOS memory regions as SMBIOS structures and wrote UUID data into them, corrupting kernel object headers. When those objects were subsequently dereferenced, the kernel detected the corrupted reference count.

**Fix:** Disabled the in-memory SMBIOS scan entirely. SMBIOS UUID/serial values are stored in the driver for passive use, without attempting to patch kernel pool memory at runtime.

---

## Project Structure

```
eac-hwid-bypass-research/
├── README.md               ← This document
└── assets/
    ├── loader_ui.png       ← Loader UI screenshot
    ├── gameplay.png        ← In-game screenshot after bypass
    └── architecture.png    ← Architecture diagram (optional)
```

> Source code is maintained in a private repository. This repo documents the research, architecture, and technical findings.

---

## Tools & Technologies

| Category | Technology |
|---|---|
| Language | C++ (kernel & usermode) |
| Kernel API | Windows Driver Kit (WDK) 10.0.26100.0 |
| Build System | CMake + MSBuild (VS 2022 BuildTools) |
| UI Framework | Dear ImGui + DirectX 11 |
| Driver Loader | kdmapper (DSE bypass via vulnerable driver) |
| Target | Windows 11 x64, EasyAntiCheat |

---

## Key Concepts Covered

- **Windows I/O subsystem** — IRP lifecycle, device stacks, completion routines
- **Kernel driver development** — DriverEntry, DRIVER_OBJECT, DEVICE_OBJECT, DeviceExtension
- **Filter drivers** — IoAttachDeviceToDeviceStack, pass-through IRP handling
- **DKOM (Direct Kernel Object Manipulation)** — patching VPB, walking object lists
- **DSE bypass** — understanding Driver Signature Enforcement and manual mapping
- **Kernel debugging** — BSOD root-cause analysis without a live kernel debugger
- **Anti-cheat reverse engineering** — understanding EAC's dispatch table scanning approach

---

## References

- [Windows Driver Kit Documentation](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/)
- [IoAttachDeviceToDeviceStack](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioattachdevicetodevicestack)
- [kdmapper — TheCruZ](https://github.com/TheCruZ/kdmapper)
- [Windows Internals, 7th Edition — Russinovich, Solomon, Ionescu]

---

*Security research project. For educational purposes.*
