# Windows Storage Filter Stack & Kernel Stability — Security Research Report

> Technical research report examining hardware identifier enumeration paths, storage filter stacks, and kernel crash root causes (`0x1E` and `0x18`) in Windows 11 x64 using the Windows Driver Kit (WDK).

---

## Overview

Anti-cheat and system-integrity components frequently correlate host identifiers — such as disk serials, volume serials, MAC addresses, SMBIOS metadata, and registry keys — to detect repeated violations or policy enforcement events across sessions.

This research report documents an investigation into how storage stacks and identifier queries behave in Windows kernel mode, alongside the stability trade-offs of filter device attachment, Volume Parameter Block (VPB) inspection, manual driver mapping concepts, and kernel pool scanning.

A central focus of the study is why integrity monitors inspect kernel dispatch tables (`MajorFunction[]`) and why invasive or unvalidated memory-patching techniques introduce reliability hazards (`BSOD 0x1E` and `BSOD 0x18`). Observing how legitimate filter stacks operate provides insight into both attack surface exposure and defensive integrity validation.

**Domain:** Windows Internals · Kernel Driver Development · Storage Filter Stacks · Kernel Debugging & Stability Analysis

---

## Component & Stability Observations

| Area / Mechanism | Technical Observation | Status / Notes |
|---|---|---|
| Disk IRP filter path | Attachment above `\Driver\disk` via `IoAttachDeviceToDeviceStack` without altering `MajorFunction[]` pointers | Tested in lab environment |
| Volume serial (`VPB`) inspection | Direct read/write to `VPB->SerialNumber` via file handle resolution (`\SystemRoot`) | Tested as DKOM case study |
| Network / Registry identifiers | Usermode enumeration and configuration via WMI, SetupAPI, and registry APIs | Tested in usermode utility |
| SMBIOS metadata | Held passively in driver state rather than patched via raw pool signature scans | Pool scan disabled due to stability risk |
| Power IRP forwarding (`0x1E`) | Proper `PoStartNextPowerIrp` and `PoCallDriver` handling during power transitions | Root cause identified and resolved |
| Object reference & pool integrity (`0x18`) | Avoided premature `ObDereferenceObject` and eliminated false-positive pool writes | Root cause identified and resolved |

This report focuses on kernel mechanics, crash dump diagnostics, and defensive/integrity implications rather than operational evasion or production deployment.

---

## Loader UI

![Loader UI showing test environment hardware fields](assets/loader_ui.svg)

---

## Architecture

![Kernel driver architecture diagram](assets/architecture.svg)

### Storage Filter Stack & Dispatch Integrity

Kernel-mode integrity monitors commonly check whether dispatch table entries (`MajorFunction[]`) on storage drivers such as `disk.sys` or `partmgr.sys` have been overwritten. Modifying dispatch pointers directly alters driver behavior and serves as a clear integrity signal for monitoring software.

`IoAttachDeviceToDeviceStack` is a standard WDM API used by legitimate filter drivers (such as antivirus scanners, encryption tools, and backup agents) to layer a device object onto an existing device stack without overwriting pointers in the lower driver's dispatch table. Understanding how filter stacks intercept and complete IRPs clarifies both how legitimate filters operate and why integrity monitors validate dispatch table consistency and driver stack composition.

---

## Technical Approach

### 1. Driver Loading & Execution Context

In standard Windows configurations, Driver Signature Enforcement (DSE) requires valid signing (such as test signing during development or trusted certificates in production). Security research into manual mapping techniques (such as those illustrated by [kdmapper](https://github.com/TheCruZ/kdmapper)) highlights how loading outside the standard Service Control Manager / module list affects visibility, telemetry, and kernel state.

When a driver is mapped outside standard SCM initialization, `DriverEntry` may not receive a conventional `DRIVER_OBJECT` populated by the I/O manager. Accounting for object layout and initialization preconditions is critical to avoid invalid pointer dereferences during device creation and dispatch setup.

### 2. Disk Query Interception via Filter Devices

Rather than mutating `MajorFunction[]` entries on `\Driver\disk`, a filter approach enumerates target device objects (`DriverObject->DeviceObject->NextDevice` after resolving `\Driver\disk` via `ObReferenceObjectByName`) and attaches a filter device object using `IoAttachDeviceToDeviceStack`.

During an I/O request targeting a disk property or identifier, the IRP traverses the stack downward with a completion routine registered on the filter's stack location. When lower drivers complete the request, the completion path executes before control returns to the caller, illustrating how response buffers can be inspected or transformed within the I/O completion model.

### 3. Volume Parameter Block (`VPB`) Behavior

Volume serial numbers queried through standard Win32 APIs (`GetVolumeInformation`) or `vol` are associated with the mounted volume's `VPB` structure in kernel memory.

Resolving a handle to `\SystemRoot`, obtaining the underlying `FILE_OBJECT`, and inspecting its `Vpb` pointer demonstrates how filesystem metadata is linked to mounted volumes in memory — and why direct kernel object manipulation (DKOM) carries high risk if synchronization, locking, or lifetime assumptions are violated.

### 4. Usermode Collection & Control Plane

A usermode companion application (built with C++, Dear ImGui, and DirectX 11) queries host attributes via WMI, SetupAPI, and the Windows Registry, and communicates with the kernel test device over `DeviceIoControl` to exchange structured parameters and inspect behavior across test runs.

---

## Kernel Debugging — BSOD Root Cause Analysis

Three distinct bugchecks were analyzed during lab testing. Because manually mapped modules do not appear in standard loaded-module lists, diagnosis relied on crash dump inspection, stack/disassembly review, and isolating individual routines.

### BSOD `0x1E — KMODE_EXCEPTION_NOT_HANDLED`

**Symptom:** System fault occurred during power state transitions (such as sleep, wake, or shutdown).

**Root cause:** `IRP_MJ_POWER` requests follow specific Power Manager forwarding rules in WDM stacks. Forwarding power IRPs with `IoCallDriver` instead of coordinating with `PoStartNextPowerIrp` and `PoCallDriver` breaks Power Manager accounting and can trigger a fault during power state changes.

**Resolution:** Added explicit `IRP_MJ_POWER` handling in the dispatch path using `PoStartNextPowerIrp` and `PoCallDriver`, while routing standard I/O IRPs through `IoCallDriver`.

**Takeaway:** Power IRPs have strict dispatch semantics distinct from routine I/O IRPs, and overlooking them reliably surfaces during power transitions.

---

### BSOD `0x18 — REFERENCE_BY_POINTER` (First Occurrence)

**Symptom:** Bugcheck occurred during device attachment when initializing disk filters, with stack frames tied to object reference handling.

**Root cause:** Using `IoGetDeviceObjectPointer` creates and references an underlying file object. Releasing (`ObDereferenceObject`) that reference out of sequence relative to device attachment left dangling or misordered reference lifetimes.

**Resolution:** Switched to resolving `\Driver\disk` via `ObReferenceObjectByName` and walking `DriverObject->DeviceObject->NextDevice` directly without creating an extra file object handle/reference in that path.

**Takeaway:** Kernel APIs often have implicit reference-count side effects; object lifetimes must be tracked explicitly and paired accurately with cleanup paths.

---

### BSOD `0x18 — REFERENCE_BY_POINTER` (Second Occurrence)

**Symptom:** Bugcheck occurred after initial startup during runtime execution, pointing to object header validation on dereference.

**Root cause:** Scanning non-paged kernel pool memory for byte signatures resembling SMBIOS structures produced false positives. Writing into memory regions that matched a byte pattern — but were actually adjacent kernel objects — corrupted object headers/reference counts, causing a crash when those objects were later dereferenced.

**Resolution:** Removed runtime memory/pool scanning and retained SMBIOS fields only in local driver/usermode test state without writing to kernel pool memory.

**Takeaway:** Pattern scanning across kernel pool memory is brittle and unsafe: pool layouts are undocumented implementation details, and false-positive writes cause silent corruption far from the write location.

---

## Skills Demonstrated

| Skill | Evidence |
|---|---|
| Windows kernel driver fundamentals | Implementing `DriverEntry`, device objects, IRP dispatch routines, and teardown/unload logic |
| Windows I/O subsystem & filter model | IRP flow, I/O stack locations, completion routines, and `IoAttachDeviceToDeviceStack` |
| Kernel object & reference management | Reference counting, `ObReferenceObjectByName`, and `VPB` structure inspection |
| Kernel stability & crash analysis | Diagnosing `0x1E` and `0x18` bugchecks via crash dumps and isolating root causes |
| Systems C++ programming | Kernel-mode C++ constrained environment (no standard CRT/STL/exceptions) paired with usermode tooling |
| Security & integrity analysis | Understanding dispatch table integrity checks, filter visibility, and why unvalidated memory writes fail |

---

## Tools & Environment

| | |
|---|---|
| Language | C++ (kernel-mode and usermode) |
| Kernel toolkit | Windows Driver Kit (WDK) 10.0.26100.0 |
| Build system | CMake + MSBuild (Visual Studio 2022 BuildTools) |
| Usermode UI | Dear ImGui + DirectX 11 |
| OS target | Windows 11 x64 |
| Focus area | Windows Internals, Storage Filter Stacks & Kernel Crash Analysis |

---

## References

- [Windows Driver Kit — Microsoft Docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/)
- [Filter Driver Development Guide — Microsoft Docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/)
- [kdmapper — TheCruZ](https://github.com/TheCruZ/kdmapper)
- *Windows Internals, 7th Edition* — Russinovich, Solomon, Ionescu
- *Rootkits: Subverting the Windows Kernel* — Hoglund, Butler

---

> Technical notes and source excerpts available upon request for academic review or security engineering discussions.

*Prepared as a technical research report for educational and defensive/systems engineering study.*
