# hotpatch-exec

Cross-process shellcode execution that attempts the Windows kernel hot-patch
mechanism (`NtManageHotPatch`) and falls back to APC injection. It delivers
position-independent shellcode into a remote process without calling
`NtWriteVirtualMemory`, `NtAllocateVirtualMemory` (remote), or
`NtProtectVirtualMemory` from user mode: it maps the shellcode into the target
as an image section and triggers it with a user APC. The kernel hot-patch
path (class 7) rewrites function prologues from ring 0, but only in the
calling process and only for a registered patch, so on build 26300 the BOF's
class 7 call fails and the APC fallback runs the shellcode.

## Primitive chain

Read via reverse engineering of `ntoskrnl!MiCreatePatchSectionRequest` and
`ntoskrnl!MiApplyImageHotPatchRequest` on build 26300:

1. **Registered patch only (class 10).** `NtManageHotPatch` class 10
   (`ManageHotPatchCreatePatchSection`) creates a kernel image section only
   for a patch already registered for the base image, and returns
   `STATUS_PATCH_NOT_REGISTERED` otherwise. Registration (class 0 or class 3)
   requires `SeLoadDriverPrivilege`. At registration the patch file is opened
   at signing level 0, so a privileged caller can register an unsigned patch
   PE and then map it (reported by Signal Labs). Class 10 does not accept an
   arbitrary PE from an unprivileged caller.

2. **Ring-0 code page modification (calling process, registered patch).**
   `NtManageHotPatch` class 7 (`ManageHotPatchApplyImagePatch`) rewrites
   function prologues from ring 0 through a system-space mapping of the image
   pages, via `MiApplyImageHotPatch`. No user-mode `NtProtectVirtualMemory`
   call is emitted and `PAGE_EXECUTE_READWRITE` is never requested, so the
   write produces no `PROTECTVM` or `WRITEVM` ETW-TI event. The handler acts
   only on the calling process (`ProcessHandle` must be `NtCurrentProcess()`)
   and only on a registered patch. The BOF's call names another process and an
   unregistered patch, so on build 26300 it fails and the ring-0 write does
   not occur.

3. **Checksum and time-date-stamp matching.** The hot-patch base table uses
   `OriginalTimeDateStamp` and `OriginalCheckSum` to match the patch to its
   target module. Matching alone is not sufficient: the kernel applies only a
   patch file that is registered for that base image, so a PE whose base entry
   matches a loaded module's stamp and checksum is not accepted unless it is
   also registered.

The BOF targets `ntdll.dll` in the remote process. When class 7 succeeds it
redirects `NtTestAlert` to the shellcode; on build 26300 class 7 fails, so the
BOF queues a user APC whose routine is the shellcode mapped into the target.
The APC runs when the chosen thread next enters an alertable wait or calls
`NtTestAlert`.

All module and export resolution is performed via PEB walk with DJB2 hashing
(zero plaintext strings in the binary). NT syscalls are dispatched via Hell's
Hall SSN resolution with indirect gadgets and return-address spoofing.

## Usage

Operator arguments (packed binary format for `bof_exec` / `inline-execute`):

| # | Type    | Description                           |
|---|---------|---------------------------------------|
| 1 | int32   | Target process ID                     |
| 2 | bin     | Shellcode (position-independent, x64) |

Maximum shellcode size: 4096 bytes.

**Cobalt Strike:**

```
beacon> inline-execute hotpatch_exec.x64.o <pid> <shellcode_bin>
```

**COFFLoader64:**

```
COFFLoader64.exe go hotpatch_exec.x64.o <pid> <shellcode_bin>
```

**cli4bofs:**

```
cli4bofs exec hotpatch_exec.x64.o -- <pid> <shellcode_bin>
```

Output on success:

- `ok <pid> [hotpatch]` - the class 7 call returned success (no PROTECTVM or
  WRITEVM ETW-TI events); on build 26300 the class 7 call fails, so the BOF
  prints `[apc-fallback]` instead
- `ok <pid> [apc-fallback]` - class 7 failed, fell back to a direct user APC
  into the mapped section view (only the QueueApcThread ETW-TI event; the
  cross-process image-section map is not an ETW-TI event)

Error codes (terse by default, verbose with `-DVERBOSE`):

| Code | Meaning                                |
|------|----------------------------------------|
| e1   | Failed to read local ntdll PE headers  |
| e2   | Target function RVA resolution failed  |
| e3   | Heap allocation failed                 |
| e4   | Hot-patch PE construction failed       |
| e5   | Temp file path construction failed     |
| e6   | NtCreateFile failed (temp PE file)     |
| e7   | NtWriteFile failed (temp PE write)     |
| e8   | NtCreateSection (SEC_IMAGE) failed     |
| e9   | NtOpenProcess failed (target process)  |
| e10  | NtMapViewOfSection failed (cross-proc) |
| e12  | NtGetNextThread failed (no threads)    |
| e13  | NtQueueApcThread failed                |

The BOF requires `SeDebugPrivilege` for cross-process handle access.

## Build

Requires MinGW-w64 (x86_64 cross-compiler). The Makefile expects MSYS2
toolchain paths:

```
make
```

Produces `hotpatch_exec.x64.o` (COFF object, stripped).

Verification target:

```
make verify
```

Checks for CRT helper relocations, DFR symbols, and sensitive plaintext
strings. All checks must pass before deployment.

Build flags: `-Os -fno-jump-tables -fno-asynchronous-unwind-tables`. Symbols
are stripped via `objcopy --strip-unneeded`. No debug info or file paths
remain in the COFF.

## Supported Windows versions

- `NtManageHotPatch` and the hot-patch infrastructure are present from
  Windows 10 version 1809 onward; the two info classes this BOF uses require
  the hot-patch dispatcher to be enabled at boot.
- Read on Windows 11, build 26300 (kernel `ntoskrnl.exe` 10.0.26100.10248, OS
  build 26300.10251): the class 7 call fails and the BOF uses the APC fallback
  (`[apc-fallback]` output), because class 7 applies only a registered patch
  and only in the calling process.
- x64 only

`NtManageHotPatch` is present from Windows 10 version 1809 onward (its entry in
j00ru's system call tables). The BOF reads the local ntdll's `TimeDateStamp`
and `CheckSum` at runtime, so it adapts to different ntdll builds.

**Class 7 is calling-process and registered-patch only.** On build 26300
(kernel `ntoskrnl.exe` 10.0.26100.10248), `MiApplyImageHotPatchRequest` takes
the `MANAGE_HOT_PATCH_APPLY_IMAGE_PATCH` structure: `Version` must be 2,
`ProcessHandle` must be `NtCurrentProcess()` (`-1`), and `BaseImageAddress`
and `PatchImageAddress` must be nonzero. It resolves both images by their VAD
in the calling process (`MiGetVadForHotPatchInProgress`) and applies the patch
only if one of the patches registered for the base image has the same control
area as the image at `PatchImageAddress`; otherwise it returns
`STATUS_PATCH_NOT_REGISTERED`. The handler never uses a cross-process handle.
The BOF passes a shorter buffer with a target process handle and a section
handle, which the dispatcher rejects before the handler runs, so the BOF
detects the class 7 failure and falls back to a direct user APC into the
mapped section view. The fallback runs the shellcode and generates the
`QueueApcThread` ETW-TI event; the cross-process image-section map is not an
ETW-TI event.

Read against Windows 11 build 26300; on that build the BOF takes the APC
fallback path.

## Telemetry profile

### ETW-TI kernel events generated

| Event                  | Triggering call           | Notes                                                     |
|------------------------|---------------------------|-----------------------------------------------------------|
| `QueueApcThread` (ID 4)| NtQueueApcThread          | User APC queued to a thread of the target process         |

The cross-process map of the patch image (`NtMapViewOfSection`) produces no
ETW-TI map-view event, because on build 26300 the kernel writes the map-view
ETW-TI events only for views of non-image sections, and the patch is an image
section. That map invokes the image-load notify routines
(`PsSetLoadImageNotifyRoutine`) instead, with the target process ID and the
temporary file name.

**Events the chain does not generate** (on build 26300 the chain is a
cross-process image-section map plus a user APC):

| Event              | Why absent                                                                             |
|--------------------|----------------------------------------------------------------------------------------|
| `ALLOCVM_REMOTE`   | No NtAllocateVirtualMemory call; the shellcode arrives through the section map          |
| `WRITEVM_REMOTE`   | No NtWriteVirtualMemory call; the shellcode arrives through the section map             |
| `PROTECTVM_REMOTE` | No NtProtectVirtualMemory call                                                          |
| `SetContextThread` | No NtSetContextThread call; the shellcode runs through an APC, not context manipulation |

**Additional ETW providers:**

- Build 26300 registers no `Microsoft-Windows-Kernel-HotPatch` provider.
  Hot-patch management calls (class 0 `LoadPatch`, class 3 `LoadPatchForUser`,
  class 7 `ApplyImagePatch`) are logged through TraceLogging on the
  `Microsoft-Windows-Kernel-Mm` provider
  (`{7e9e8b9c-406c-5d73-e566-0f50ea3ade3e}`); the registered manifest provider
  for hot patching is `Microsoft-Windows-Hotpatch-Monitor`. The dispatcher
  writes `ApplyImagePatch` after the class 7 handler returns, for a failed
  apply too, but the BOF's class 7 request is rejected in the dispatcher before
  the handler runs, so it writes no `ApplyImagePatch` event.

### Minifilter IRPs generated

| IRP                     | Operation                                            |
|-------------------------|------------------------------------------------------|
| `IRP_MJ_CREATE`         | NtCreateFile for the temporary PE file               |
| `IRP_MJ_WRITE`          | NtWriteFile to write the constructed PE to disk      |
| `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` | NtCreateSection creating the SEC_IMAGE section of the file |
| `IRP_MJ_SET_INFORMATION`| FileDispositionInformation delete request, which fails with STATUS_CANNOT_DELETE |

The temporary file is created in `C:\Windows\Temp\` as `hp<pid_hex>.tmp`,
where `<pid_hex>` is the target process ID as eight lowercase hexadecimal
digits. The BOF requests its deletion via `FileDispositionInformation` after
the image section is created, but because the section still references the
file, NTFS fails the request with `STATUS_CANNOT_DELETE` and the file remains
on disk.

### Kernel callbacks triggered

| Callback                              | Trigger                           | Access mask                                   |
|---------------------------------------|-----------------------------------|-----------------------------------------------|
| `ObRegisterCallbacks` (process)       | NtOpenProcess for target          | `PROCESS_VM_OPERATION \| PROCESS_VM_READ \| PROCESS_QUERY_INFORMATION` (0x0418) |
| `ObRegisterCallbacks` (thread)        | NtGetNextThread for target thread | `THREAD_SET_CONTEXT` (0x0010)                 |

### Handle access masks used

| Handle   | Access mask | Value    |
|----------|-------------|----------|
| Process  | `PROCESS_VM_OPERATION \| PROCESS_VM_READ \| PROCESS_QUERY_INFORMATION` | 0x0418 |
| Thread   | `THREAD_SET_CONTEXT`  | 0x0010   |
| File     | `FILE_WRITE_DATA \| FILE_READ_DATA \| FILE_EXECUTE \| SYNCHRONIZE \| DELETE` | 0x00110023 |
| Section  | `SECTION_ALL_ACCESS`  | 0x000F001F |

`PROCESS_VM_WRITE` (0x0020) is never requested. `PROCESS_ALL_ACCESS` is
never requested.

### User-mode hook status

All NT syscalls are dispatched via indirect syscall (Hell's Hall SSN
resolution + `syscall; ret` gadget inside ntdll). Return-address spoofing is
applied to all syscall dispatch calls. Module and export resolution uses PEB
walk with DJB2 hashing; no `GetModuleHandle` / `GetProcAddress` calls and
no plaintext API name strings in the binary.

The `.rdata` section of the compiled COFF contains only generic single-word
error messages (`no args`, `bad pid`, `bad sc`, etc.). No DLL names, API
names, or tool-identifying strings are present.

### Known detection surface

The following detection logic could match this BOF's behavior:

- **NtManageHotPatch SSN monitoring.** `NtManageHotPatch` is called by the
  ntdll loader (class 9, `ManageHotPatchCheckEnabled`) during initialization
  of almost every process, and on a device that receives hotpatch updates the
  loader also calls classes 7, 8 and 10 inside ordinary processes, so a call
  to this syscall is not anomalous by itself. A class 7 or class 10 call that
  does not come from the ntdll loader routines is a more specific signal, but
  telling it apart needs call stacks, because the `ApplyImagePatch` event
  identifies only the calling process.

- **Cross-process NtMapViewOfSection with SEC_IMAGE.** Standard indicator
  for image-based techniques. Existing Sigma rules for cross-process section
  mapping (e.g., `sysmon_event_10`) may correlate this with subsequent APC
  activity.

- **NtQueueApcThread cross-process.** A well-known indicator. Sigma rule
  `win_susp_apc_queue_thread` and similar detection logic monitor for
  cross-process APC queuing. The `QueueApcThread` ETW-TI event (ID 4) is
  consumed by most EDR products.

- **Temporary file in C:\Windows\Temp with immediate deletion.** Minifilter
  products that monitor `IRP_MJ_CREATE` followed by rapid
  `FileDispositionInformation` deletion may flag this pattern.

- **Behavioral correlation.** The sequence of process-open, section-map,
  APC-queue within a short time window is a compound indicator that
  behavioral correlation engines may detect, even if individual events are
  below threshold.

- **Kernel ETW call stack collection (Elastic 2025-2026).** Collects the
  call stack at the kernel boundary. User-mode return-address spoofing does
  not affect kernel-side stack collection. The syscall origin in
  `MEM_PRIVATE` (BOF heap) is visible to this analysis.

- **Memory provenance.** The mapped patch PE section appears as `MEM_IMAGE`
  (file-backed) in the target process, which is favorable. However, the BOF
  code itself runs from `MEM_PRIVATE` (beacon heap), which is flagged by
  memory provenance scanners (Moneta, Patriot, vmemscan).

## Cleanup

On both success and error paths, the BOF:

- Closes all open handles (process, thread, section, file)
- Zeros and frees the heap buffer containing the constructed PE
- Zeros the syscall table in the stack frame
- Zeros the global API pointer table
- Requests deletion of the temporary file before closing its handle (the
  request fails while the section is open, so the file remains on disk)

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
