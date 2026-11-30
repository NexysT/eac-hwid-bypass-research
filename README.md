# EasyAntiCheat HWID Ban Bypass — Kernel Security Research

> Windows kernel-mode driver research project — analysis of hardware fingerprinting mechanisms used by EasyAntiCheat (EAC) and development of a hookless bypass using legitimate Windows kernel APIs.

---

## Overview

EasyAntiCheat enforces hardware bans by collecting a fingerprint of the machine's physical identifiers — disk serials, volume serials, MAC addresses, SMBIOS data, and registry-based identifiers — and binding that fingerprint to a banned account.

This project reverse-engineered EAC's hardware collection and ban enforcement pipeline, then built a kernel-mode driver capable of transparently replacing those identifiers at the OS level, before they reach any usermode query.

The core challenge: **EAC actively scans the kernel dispatch tables of storage drivers** looking for modifications. Any classic hooking technique (IRP hook, SSDT hook, inline patch) is detected immediately and results in a `SecurityViolationError` ban code (E-0503).

The solution was a **completely hookless architecture**, using only legitimate Windows kernel APIs — invisible to EAC's detection approach.

**Domain:** Windows Internals · Kernel Driver Development · Anti-Cheat Reverse Engineering · Kernel Debugging

---

## Results

| Component | Result |
|---|---|
| Disk serial interception | ✅ Working |
| Volume serial replacement | ✅ Working |
| MAC address spoof | ✅ Working |
| SMBIOS identifiers | ✅ Stored and served |
| MachineGuid | ✅ Replaced |
| EAC `SecurityViolationError` | ✅ Not triggered |
| Stability (no BSODs) | ✅ After systematic root-cause analysis |

Hardware ban was successfully bypassed. Driver operated across multiple sessions without triggering a re-ban or kernel panic.

---

## Loader UI

![Loader UI showing spoofed hardware values](assets/loader_ui.svg)

---

## Architecture

![Kernel driver architecture diagram](assets/architecture.svg)

### Why the hookless approach works

EAC's primary kernel-level detection vector is verifying that the `MajorFunction[]` dispatch table of storage drivers (disk.sys, partmgr.sys) has not been tampered with. Every classic hook modifies these pointers — that's how the kernel knows where to dispatch IRPs, and that's what EAC checks.

The solution: `IoAttachDeviceToDeviceStack` — a legitimate Windows kernel API used by filter drivers (antivirus, encryption, backup software) every day. It inserts a device on top of the existing stack **without touching any pointer in the original driver**. From EAC's perspective, the storage stack looks completely normal. The filter device sits above it and intercepts traffic transparently.

This is the same mechanism Windows uses internally for filesystem filters, volume snapshot drivers, and BitLocker — which is exactly why it passes scrutiny.

---

## Technical Approach

### 1. Driver loading — bypassing Driver Signature Enforcement

Windows requires kernel drivers to carry a valid digital signature (WHQL or EV certificate). Loading an unsigned driver normally requires disabling DSE system-wide, which is itself detected by EAC.

The approach used here exploits a vulnerable Intel driver (`iqvw64e.sys`) to manually map the unsigned `.sys` binary into kernel memory, bypassing the DSE check without disabling it globally. This technique (popularised by the [kdmapper](https://github.com/TheCruZ/kdmapper) project) leaves no trace in the driver list that tools like EAC inspect.

A secondary challenge: kdmapper does not pass a valid `DRIVER_OBJECT` to `DriverEntry`. The driver detects this condition (checking the object type field) and allocates its own valid driver object from non-paged pool, allowing normal device creation and IRP dispatch to proceed.

### 2. Disk serial interception — filter device stack

Rather than hooking disk.sys, the driver enumerates the disk driver's device object list by name (`\Driver\disk`) and attaches a filter device above each physical disk device using `IoAttachDeviceToDeviceStack`.

When an application queries a disk's serial number, the IRP passes through the filter. The filter sets a completion routine and forwards the IRP down. When the real driver completes the IRP and fills the response buffer with the real serial, the completion routine fires — the filter patches the serial in the buffer before it returns to the caller. The real driver never knew anything happened.

No dispatch table is touched at any point.

### 3. Volume serial replacement — direct VPB write

The C: volume serial number (returned by `GetVolumeInformation` and `vol C:`) is stored in the Volume Parameter Block (VPB) in kernel memory — a structure maintained by the filesystem driver and associated with the mounted volume.

The driver opens a file handle to `\SystemRoot`, resolves the underlying file object, reads its VPB pointer, and writes the new serial directly to the `SerialNumber` field. This is a direct kernel object manipulation (DKOM) — no IRP, no hook, no driver interaction. The value is replaced at rest in memory.

### 4. Usermode collection — loader

A usermode application (ImGui + DirectX 11 UI) reads the machine's real hardware identifiers via WMI, SetupAPI, and the registry, then communicates with the kernel driver via `DeviceIoControl` to push the spoofed values. It also handles identifiers that live entirely in usermode (MachineGuid registry key).

---

## Kernel Debugging — BSOD Root Cause Analysis

Three distinct kernel panics were encountered and resolved during development. No kernel debugger was available (kdmapper-loaded drivers don't appear in the normal module list), so diagnosis relied on crash dump analysis and systematic elimination.

### BSOD `0x1E — KMODE_EXCEPTION_NOT_HANDLED`

**Symptom:** System crashed immediately on power state transitions (sleep/wake, shutdown).

**Root cause:** Power IRPs (`IRP_MJ_POWER`) have a special contract in Windows — they must be forwarded using `PoCallDriver`, not `IoCallDriver`. The Power Manager uses `PoCallDriver` to maintain an internal accounting of pending power requests across the system. A filter driver that forwards power IRPs with `IoCallDriver` bypasses this accounting, corrupting the PM's internal state and triggering a fault on the next power transition.

**Fix:** Added an explicit check for `IRP_MJ_POWER` in the filter's pass-through handler. Power IRPs are preceded by `PoStartNextPowerIrp` and forwarded via `PoCallDriver`. All other IRPs continue through `IoCallDriver`.

**Lesson:** Power IRPs are not "just another IRP" — they have a parallel dispatch path with its own requirements that most driver documentation underemphasises.

---

### BSOD `0x18 — REFERENCE_BY_POINTER` (first occurrence)

**Symptom:** Crash on driver load when attaching filter devices to disks. Stack trace pointed to object reference counting code.

**Root cause:** The original implementation used `IoGetDeviceObjectPointer` to obtain a device object for attachment. This API internally creates a file object and increments its reference count. The sequence of `ObDereferenceObject` on that file object relative to `IoAttachDeviceToDeviceStack` was incorrect — releasing the file object too early freed resources the attachment was still depending on.

**Fix:** Replaced `IoGetDeviceObjectPointer` entirely with a direct walk of the driver object's device list. By resolving `\Driver\disk` via `ObReferenceObjectByName` and walking `DriverObject->DeviceObject->NextDevice`, device objects are accessed without creating any file object. No file object reference counting is involved — the entire class of error is eliminated.

**Lesson:** Some kernel APIs carry implicit side effects (reference counts, allocations) that are not obvious from their signature. When an API creates internal state, that state must be managed precisely — often it is safer to use a lower-level primitive that creates no state at all.

---

### BSOD `0x18 — REFERENCE_BY_POINTER` (second occurrence)

**Symptom:** Crash after driver had been running successfully. Stack trace pointed to a different call site — object header validation during dereference.

**Root cause:** A routine designed to locate and patch SMBIOS data in physical memory was scanning the kernel's non-paged pool, searching for the SMBIOS Type 1 structure signature. The scan produced false positives — regions of kernel pool that matched the byte pattern but were not SMBIOS structures. Writing 16 bytes of UUID data into those false-positive locations corrupted the headers of adjacent kernel objects. When those objects were later dereferenced, the kernel detected the corrupted reference count and crashed.

**Fix:** The in-memory SMBIOS scan was disabled entirely. SMBIOS UUID and serial values are stored in driver memory and served to the loader on request, but no attempt is made to patch physical memory at runtime. The risk/reward ratio of pool scanning is poor — the detection surface is too broad and false positives cause silent corruption that manifests far from the write site.

**Lesson:** Scanning kernel pool for patterns is inherently fragile. Kernel memory is not structured for external inspection — alignment, tagging, and layout are implementation details that can and do vary. Any technique that relies on recognising kernel data structures by content rather than by pointer is likely to fail unpredictably.

---

## Skills Demonstrated

| Skill | Evidence |
|---|---|
| Windows kernel driver development | Full driver from scratch: DriverEntry, device creation, IRP dispatch, unload |
| Windows I/O subsystem internals | IRP lifecycle, stack locations, completion routines, filter driver model |
| Kernel object management | Reference counting, `ObReferenceObjectByName`, VPB access, driver object enumeration |
| DKOM (Direct Kernel Object Manipulation) | Direct write to VPB SerialNumber without hooks or IRPs |
| DSE bypass | Manual driver mapping via vulnerable driver exploitation |
| Kernel debugging without a debugger | BSOD root-cause analysis via crash dumps and systematic elimination |
| Reverse engineering | Analysing EAC's detection logic to identify the exact attack surface |
| Anti-cheat internals | Understanding how EAC fingerprints hardware and enforces bans |
| C++ systems programming | Kernel-mode C++ without CRT, STL, or exceptions |

---

## Tools & Environment

| | |
|---|---|
| Language | C++ (kernel-mode and usermode) |
| Kernel toolkit | Windows Driver Kit 10.0.26100.0 |
| Build system | CMake + MSBuild (VS 2022 BuildTools) |
| UI | Dear ImGui + DirectX 11 |
| Driver loader | kdmapper |
| OS target | Windows 11 x64 |
| Anti-cheat target | EasyAntiCheat |

---

## References

- [Windows Driver Kit — Microsoft Docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/)
- [Filter Driver Development Guide — Microsoft Docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/)
- [kdmapper — TheCruZ](https://github.com/TheCruZ/kdmapper)
- *Windows Internals, 7th Edition* — Russinovich, Solomon, Ionescu
- *Rootkits: Subverting the Windows Kernel* — Hoglund, Butler

---

> Source code available upon request for verified security professionals and academic contexts.

*Security research project — educational purposes.*
