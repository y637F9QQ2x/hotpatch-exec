# hotpatch-exec

Cross-process code execution via the Windows kernel hot-patch mechanism
(`NtManageHotPatch`). Delivers position-independent shellcode into a remote
process without calling `NtWriteVirtualMemory`, `NtAllocateVirtualMemory`
(remote), or `NtProtectVirtualMemory` from user mode. The kernel performs
atomic function-prologue rewriting from ring 0 during an inter-processor
interrupt (IPI) synchronization window.

## Primitive chain

Three undocumented behaviors discovered via reverse engineering of
`ntoskrnl!MiHotPatchCreatePatchSection` and `ntoskrnl!MiApplyHotPatchToImage`:

1. **Unsigned patch acceptance.** `NtManageHotPatch` class 10
   (`HotPatchCreatePatchSection`) creates a kernel section object from a
   hot-patch PE image. The kernel parses `IMAGE_HOT_PATCH_INFO` but does not
   enforce Authenticode signing or Code Integrity (CI) policy on the patch PE.
   Any PE with structurally valid hot-patch metadata is accepted.

2. **Ring-0 code page modification.** `NtManageHotPatch` class 7
   (`HotPatchApplyImagePatch`) atomically rewrites function prologues in the
   target process from ring 0 via `MiApplyHotPatchToImage`. No user-mode
   `NtProtectVirtualMemory` call is emitted. `PAGE_EXECUTE_READWRITE` is never
   requested. CIG (Code Integrity Guard) enforcement on code page modification
   is not invoked. The corresponding `PROTECTEXECVM` and `WRITEVM_REMOTE`
   ETW-TI events do not fire.

3. **Stamp/checksum trust without provenance.** The hot-patch base table
   uses `TimeDateStamp` and `CheckSum` to match the patch to its target
   module. The kernel trusts these values without validating vendor
   provenance. Any PE whose base entry matches a loaded module's
   stamp/checksum is accepted as a valid patch for that module.

The BOF targets `ntdll.dll` in the remote process, redirecting `NtTestAlert`
to attacker-supplied shellcode. Execution is triggered by queuing a user APC
to a thread in the target process and alerting it.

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

- `ok <pid> [hotpatch]` - kernel hot-patch path succeeded (no PROTECTEXECVM or
  WRITEVM_REMOTE ETW-TI events)
- `ok <pid> [apc-fallback]` - class 7 hot-patch failed, fell back to direct APC
  to mapped section view (standard MapViewRemote + QueueApcThread events only)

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

- Windows 11 22H2 (build 22621) through Windows 11 24H2 (build 26100): full
  hot-patch path (`[hotpatch]` output)
- Windows 11 Insider Preview (build 29728+): APC fallback only
  (`[apc-fallback]` output)
- x64 only

The kernel hot-patch infrastructure (`NtManageHotPatch` and supporting
internal functions) is present starting from Windows 11 22H2. Earlier builds
do not expose the required info classes. The BOF reads the local ntdll's
`TimeDateStamp` and `CheckSum` at runtime, so it adapts automatically to
different ntdll builds within the supported range.

**Build 29728+ limitation:** Microsoft redesigned the `NtManageHotPatch`
class 7 (`HotPatchApplyImagePatch`) input structure in Dev channel builds.
The old layout accepted cross-process handles (`ProcessHandle` +
`PatchSectionHandle`), enabling ring-0 code modification in a remote
process. The new layout (confirmed via RE of
`ntoskrnl!MiApplyImageHotPatchRequestPerform` on build 29728) uses
current-process-only VAD-based resolution via
`MiGetVadForHotPatchInProgress` -- both `TargetBaseAddress` and
`PatchBaseAddress` must be mapped in the calling process.
Cross-process hot-patch application is no longer supported. The BOF
automatically detects class 7 failure and falls back to direct APC
execution via the mapped section view, which still works but generates
standard `MapViewRemote` and `QueueApcThread` ETW-TI events.

Tested on: Windows 11 Pro Insider Preview Build 29728.1002 (APC fallback
path verified functional).

## Telemetry profile

### ETW-TI kernel events generated

| Event                  | Triggering call           | Notes                                                     |
|------------------------|---------------------------|-----------------------------------------------------------|
| `MapViewRemote`        | NtMapViewOfSection        | Cross-process section mapping of the patch PE image       |
| `QueueApcThread` (ID 4)| NtQueueApcThread          | User APC queued to trigger shellcode execution            |

**Events NOT generated** (applies only when hot-patch path succeeds, i.e. `[hotpatch]` output;
the APC fallback path generates standard `MapViewRemote` and `QueueApcThread` events):

| Event              | Why absent                                                                             |
|--------------------|----------------------------------------------------------------------------------------|
| `ALLOCVM_REMOTE`   | No NtAllocateVirtualMemory call for the remote process; memory comes from section map  |
| `WRITEVM_REMOTE`   | No NtWriteVirtualMemory call; the kernel modifies code pages from ring 0               |
| `PROTECTEXECVM`    | No NtProtectVirtualMemory call; ring-0 hot-patch application does not use it           |
| `SetContextThread` | No NtSetContextThread call; execution is triggered via APC, not context manipulation   |

**Additional ETW providers:**

- `Microsoft-Windows-Kernel-HotPatch` provider may emit events for
  `NtManageHotPatch` calls. As of Win11 24H2, no known EDR product
  subscribes to or correlates these events. This could change.

### Minifilter IRPs generated

| IRP                     | Operation                                            |
|-------------------------|------------------------------------------------------|
| `IRP_MJ_CREATE`         | NtCreateFile for the temporary PE file               |
| `IRP_MJ_WRITE`          | NtWriteFile to write the constructed PE to disk      |
| `IRP_MJ_SET_INFORMATION`| FileDispositionInformation to mark file for deletion |
| `IRP_MJ_CLEANUP`        | File handle close triggers pending deletion          |

The temporary file is created in `C:\Windows\Temp\` as `hp<pid_hex>.tmp` and
is marked for deletion via `FileDispositionInformation` immediately after
the image section is created. The file exists on disk for the minimum time
required for `NtCreateSection` to load it as `SEC_IMAGE`.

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

- **NtManageHotPatch SSN monitoring.** This syscall is rarely used outside
  Windows Update servicing. Any call to this SSN from a non-system context
  is anomalous. No public Sigma rule exists as of December 2026, but the
  syscall number could be signatured.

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
- Marks the temporary file for deletion before closing its handle

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
