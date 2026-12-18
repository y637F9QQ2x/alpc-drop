# ALPCDrop

Local file read/write via anonymous ALPC port section view mapping. The kernel
maps file contents directly into the calling process through the ALPC subsystem's
internal mapping path, generating zero `IRP_MJ_READ`/`IRP_MJ_WRITE` from user
mode for the file data and zero `WRITEVM_REMOTE` ETW-TI events.

## How It Works

ALPCDrop chains three undocumented behaviors in the ALPC subsystem to perform
file I/O through a path that the standard EDR telemetry pipeline does not
instrument:

**1. Anonymous ALPC port (zero Object Manager footprint)**

`NtAlpcCreatePort` is called with `NULL` ObjectAttributes. This creates a fully
functional ALPC port that has no entry in the `\RPC Control\` namespace and no
named object anywhere in the Object Manager directory hierarchy. Handle
enumeration tools (Process Explorer, System Informer, kernel `ObOpenObjectByName`)
cannot discover the port by name -- it exists only as an unnamed kernel object
referenced by its handle.

**2. ALPC port section + kernel-internal view mapping**

A file-backed NT section object is created from the target file via
`NtCreateSection`, then registered with the anonymous port via
`NtAlpcCreatePortSection`. The kernel takes ownership of the section's reference
counting through ALPC internal structures (`ALPC_PORT_SECTION`,
`ALPC_SECTION_OBJECT`).

`NtAlpcCreateSectionView` then maps the file contents into the calling process.
The critical property: this mapping executes entirely through the kernel-internal
path `AlpcpCreateView` -> `MiMapViewOfSection`, which is the Memory Manager's
internal section mapping entry point. No user-mode `NtMapViewOfSection` syscall
is issued, so user-mode hooks on `NtMapViewOfSection` are completely bypassed.
The resulting VAD entry is indistinguishable from any other file-backed mapping.

**3. Paging I/O data path (minifilter blind spot)**

- **Read path**: Accessing the mapped view triggers page faults handled by the
  Memory Manager (`MmAccessFault` -> `IoPageRead`). The file data reaches user
  mode as paging I/O -- there is no `IRP_MJ_READ` originating from a user-mode
  `NtReadFile` call. Most EDR minifilters do not register for paging I/O
  callbacks on `IRP_MJ_READ`.

- **Write path**: Data is written to the mapped view as a pure memory operation
  (no IRP). `NtFlushVirtualMemory` then flushes dirty pages to disk, generating
  `IRP_MJ_WRITE` with `IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO | IRP_NOCACHE`
  flags. Most EDR minifilters skip `IRP_PAGING_IO` write callbacks for
  performance reasons, as paging I/O is normally the Memory Manager flushing
  its own modified page list.

Additionally, `NtAlpcCreateResourceReserve` guarantees kernel-managed resource
reservation for the ALPC transfer, preventing failure under memory pressure
without any user-mode equivalent.

## Usage

### Cobalt Strike (inline-execute)

```
# Read file contents (mode 0)
inline-execute alpc-drop.x64.o 0 C:\path\to\file.txt

# Write data to file (mode 1)
inline-execute alpc-drop.x64.o 1 C:\path\to\output.txt <data>

# Download file with filename header (mode 2)
inline-execute alpc-drop.x64.o 2 C:\path\to\file.txt
```

### COFFLoader64 (standalone)

```
COFFLoader64.exe go alpc-drop.x64.o <packed_args>
```

Arguments must be packed in Cobalt Strike BOF argument format (short + z-string
\+ optional binary blob). Use a BOF argument packer or the `bof_pack` utility.

### cli4bofs (standalone)

```
cli4bofs exec alpc-drop.x64.o <packed_args>
```

Same packed argument format as COFFLoader64.

## Arguments

| Position | Type     | Description                                        |
|----------|----------|----------------------------------------------------|
| 1        | short    | Mode: `0` = read, `1` = write, `2` = download      |
| 2        | z-string | Target file path (DOS path, e.g. `C:\Windows\...`) |
| 3        | binary   | Payload data (write mode only, omit for read)       |

**Modes:**

- **0 (read)**: Opens the file, maps it via ALPC section view, outputs raw
  contents via `BeaconOutput`. Final status line: `R <bytes>`.
- **1 (write)**: Creates/overwrites the file, maps it via ALPC section view,
  copies payload data into the view, flushes to disk. Status line: `W <bytes>`.
- **2 (download)**: Same as read, but prefixes output with
  `DL <filename> <size>` for C2 frameworks that parse download headers.

## OPSEC Profile

### ETW-TI Kernel Events Generated

| Event                   | Generated? | Notes                                      |
|-------------------------|------------|--------------------------------------------|
| `ALLOCVM_REMOTE`        | No         | No remote memory allocation                |
| `WRITEVM_REMOTE`        | No         | No `NtWriteVirtualMemory` call             |
| `PROTECTEXECVM`         | No         | No protection changes; no executable pages  |
| `MapViewRemote`         | No         | View mapped into own process via ALPC internal path |
| `SetContextThread`      | No         | No thread context manipulation             |
| `QueueApcThread`        | No         | No APC injection                           |
| `EtwTiLogMapExecView`   | No         | ALPC internal `AlpcpCreateView` does not call `EtwTiLogMapExecView` |
| `EtwTiLogReadWriteVm`   | No         | No user-mode read/write VM operations      |

**Zero ETW-TI events are generated by the ALPC mapping and data transfer path.**
The only NT API calls that could theoretically produce kernel telemetry are
`NtCreateFile`/`NtOpenFile` (file object creation) and `NtCreateSection`
(section object creation), neither of which has a dedicated ETW-TI event.

### Minifilter IRPs Generated

| IRP                | Generated? | Context                                            |
|--------------------|------------|----------------------------------------------------|
| `IRP_MJ_CREATE`    | Yes        | File open/create -- unavoidable and benign          |
| `IRP_MJ_READ`      | No         | Data accessed via page faults (paging I/O only)     |
| `IRP_MJ_WRITE`     | Paging only| Write path: `NtFlushVirtualMemory` generates `IRP_MJ_WRITE` with `IRP_PAGING_IO \| IRP_NOCACHE` flags; most EDR minifilters skip paging I/O |
| `IRP_MJ_CLEANUP`   | Yes        | File handle close -- unavoidable and benign         |
| `IRP_MJ_CLOSE`     | Yes        | File object teardown -- unavoidable and benign      |

**Key property**: No `IRP_MJ_READ` or standard `IRP_MJ_WRITE` from user-mode
file I/O calls. The paging I/O write path (`IRP_PAGING_IO`) is handled by the
Memory Manager's modified page writer, which most minifilters do not intercept
for performance reasons.

### Kernel Callbacks Triggered

| Callback                              | Triggered? | Notes                           |
|---------------------------------------|------------|---------------------------------|
| `ObRegisterCallbacks` (file handles)  | Yes        | File and section handle creation |
| `PsSetCreateProcessNotifyRoutine`     | No         | No process creation             |
| `PsSetCreateThreadNotifyRoutine`      | No         | No thread creation              |
| `PsSetLoadImageNotifyRoutine`         | No         | No image loading                |
| `CmRegisterCallbackEx`               | No         | No registry operations          |

### Handle Access Masks Used

| Object       | Mode  | Access Mask                                 |
|--------------|-------|---------------------------------------------|
| File handle  | Read  | `GENERIC_READ \| SYNCHRONIZE`               |
| File handle  | Write | `GENERIC_READ \| GENERIC_WRITE \| SYNCHRONIZE` |
| Section      | Read  | `SECTION_MAP_READ`                          |
| Section      | Write | `SECTION_MAP_READ \| SECTION_MAP_WRITE`     |

No `PROCESS_ALL_ACCESS`, no remote process handles, no thread handles.

### User-Mode Hook Evasion Status

- **Indirect syscalls**: All NT API calls dispatch through indirect syscall
  gadgets (`syscall; ret` sequence) located within legitimate `ntdll.dll` code.
  SSN resolution uses Hell's Hall (Tartarus Gate fallback) at runtime.
- **Return-address spoofing**: Applied to all calls except `NtCreateFile` (11
  parameters exceed the spoof trampoline's register limit). `NtCreateFile`
  dispatches through the indirect syscall stub without return-address spoofing;
  this is acceptable since `IRP_MJ_CREATE` is unavoidable and benign.
- **Module/export resolution**: PEB `InMemoryOrderModuleList` walk with DJB2
  hash comparison. Zero plaintext API name or DLL name strings in the binary.
- **DFR symbol removal**: No `NTDLL$Nt*` or other DFR symbols in the COFF.
  Stripped with `objcopy --strip-unneeded`.
- **NtMapViewOfSection hooks**: Completely bypassed -- the ALPC kernel-internal
  path (`AlpcpCreateView`) maps the section without issuing a
  `NtMapViewOfSection` syscall.

### Known Sigma Rule Mappings

No known Sigma rules or public detection logic specifically target ALPC port
section view mapping for file transfer operations. The technique is not covered
by:

- Sigma `proc_access` rules (no cross-process access)
- Sigma `file_event` rules for `NtWriteFile`-based writes (data path uses
  paging I/O, not `NtWriteFile`)
- Sysmon Event ID 15 (FileCreateStreamHash) -- no ADS creation
- Sysmon Event ID 11 (FileCreate) -- may fire on file creation in write mode

**Potential detection surfaces** (for honest assessment):

- `IRP_MJ_CREATE` with write disposition on sensitive paths (behavioral, high
  false positive rate)
- Handle creation callbacks observing section objects backed by sensitive files
- Memory-forensic tools examining VAD entries for unusual ALPC-backed mappings
- ALPC port handle enumeration on a per-process basis (unnamed ports are still
  visible as handle table entries with the `ALPC Port` object type)

## Compatibility

| Windows Build        | Status   |
|----------------------|----------|
| Windows 11 24H2 (26100) | Tested |
| Windows 11 23H2 (22631) | Expected compatible |
| Windows 10 22H2 (19045) | Expected compatible |

The ALPC port section APIs (`NtAlpcCreatePort`, `NtAlpcCreatePortSection`,
`NtAlpcCreateSectionView`) are exported from `ntdll.dll` on all Windows 10 and
Windows 11 builds. The internal kernel path (`AlpcpCreateView` ->
`MiMapViewOfSection`) has been stable since Windows 10 1607.

x64 only. x86 is not supported.

## Build

Requires MinGW-w64 (x86\_64-w64-mingw32-gcc) from MSYS2.

```
make            # Build alpc-drop.x64.o
make verify     # Check for CRT helpers, DFR symbols, sensitive strings
make clean      # Remove build artifacts
```

The `verify` target confirms:
- No CRT helper relocations (`__chkstk_ms`, `__udivdi3`, etc.)
- No DFR symbols (`NTDLL$*`, `KERNEL32$*`)
- No plaintext sensitive strings (API names, DLL names)
- `.rdata` section contents (manual inspection)
