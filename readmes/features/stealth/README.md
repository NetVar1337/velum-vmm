# Stealth and detection surfaces

[Documentation index](../../README.md) | [Setup](../../getting-started/README.md) | [Diagnostics](../diagnostics/README.md)

Velum's concealment has two halves: the *hypervisor-visible* surface (what a
guest program can measure about VMX state) and the *software* surface (what a
guest program can enumerate about the loaded driver). This page catalogs both,
states what the code mitigates, and is explicit about the residuals no
implementation of this design can remove.

## Software surface (the loaded driver)

| Artifact | State | Mechanism |
| --- | --- | --- |
| Loaded-module lists (`SystemModuleInformation`, `EnumDeviceDrivers`, `driverquery`) | Hidden | `stealth.c` unlinks the loader entry from the InLoadOrder/InMemoryOrder/InInitializationOrder lists and scrubs the image path and base name |
| `\Driver\Velum` object directory entry | Hidden | Detached from the `\Driver` hash buckets; republished only when shutdown completes so the unload handshake can resolve it by name |
| SCM service record and `HKLM\SYSTEM\CCS\Services\Velum` | Absent (stealth load) | `velum-console.exe load` creates the key only for the `NtLoadDriver` call, then deletes it; SCM never registers the driver |
| Dedicated drain thread | Absent | Telemetry drain runs as a periodic timer → DPC → system work item; no thread with a driver-text start address exists |
| `MmUnloadedDrivers` name after unload | Scrubbed | The loader entry's name buffers are zeroed before unload, so the unloaded-driver record carries no name |
| `\Device\VelumControl` + `\??\VelumControl` | **Visible** | The console needs a stable name to attach. Any object-directory walk (WinObj, `NtQueryDirectoryObject`) can find it. Residual by design |
| Driver binary on disk | **Visible** | Operational concern: load from a path you are comfortable explaining, or delete the file after `load` succeeds (the image is already mapped) |
| Pool allocations | **Visible to pool scans** | Nonpaged allocations use fixed tags (for example `rPvH`). A scanner diffing pool tags against a baseline can attribute them. Residual |

### Stealth load and removal

```bat
velum-console.exe load C:\path\to\velum.sys
velum-console.exe remove
```

`load` needs no pre-created service; it requires an elevated console (the
manifest already demands it) and `SeLoadDriverPrivilege`. `status` is pure
CPUID and works with or without a service record. `remove` shuts the
hypervisor down over the control channel, waits for every core to verify
native return, then unloads through `NtUnloadDriver` when no SCM service
exists, or through the classic SCM stop/delete flow when one does. While the
driver runs, only one console may be attached at a time.

The classic `sc.exe create/start` flow from the setup guide still works; the
driver hides itself identically in both flows. Stealth load only removes the
SCM/registry record from the equation.

## Hypervisor-visible surface (in-guest measurement)

Mitigated, with per-core startup self-checks (`conceal.c`):

- CPUID leaf-1 hypervisor-present bit cleared; vendor leaves `0x40000000+`
  pass through genuine hardware values once the runtime is launched.
- The control leaf answers only while an administrative console is attached;
  otherwise QUERY/STOP/unknown commands all return genuine hardware values.
- `IA32_FEATURE_CONTROL` reads as locked with VMX-outside-SMX clear (a
  firmware VT-x-disabled story), `CR4.VMXE` writes are sticky in the shadow,
  and `VMXON` faults exactly as locked-off firmware would (`#UD`/`#GP(0)`).
- RDTSC/RDTSCP/`RDMSR(IA32_TSC)` execute natively (no exiting, zero MSR
  bitmap except the FEATURE_CONTROL bit), so timestamp reads carry no exit
  cost and stay consistent with the interrupt clock and leaf-15 enumeration.
- No CR3/DR/IO/INVLPG/PAUSE/MWAIT/descriptor-table exiting; external
  interrupts are delivered natively; EPT + VPID keep translation behavior
  coherent.

## Residual surfaces no configuration removes

- **CPUID exit cost.** CPUID has no "do not exit" control, so every guest
  CPUID pays the VM-exit round trip (hundreds to thousands of cycles versus
  tens native). A detector that times CPUID in a tight loop — the standard
  hypervisor timing test — can measure this. The driver logs the measured
  overhead at startup; it is irreducible for any design that must intercept
  CPUID, and compensating the TSC around exits would desynchronize the TSC
  from the interrupt clock, which is itself a detection signal.
- **FEATURE_CONTROL read cost.** The locked-off firmware story requires
  intercepting that MSR read, so a detector that *times* `RDMSR(0x3A)` sees
  exit latency. The alternative story (VT-x enabled-but-idle) trades this for
  a VMXON that cannot succeed; the current choice favors the cheap, common
  probe over the exotic one.
- **Hooked-entry latency.** With EPT hooks enabled, the first execution and
  any data access on a shadowed page pay violation + MTF round trips. Keep
  hooks off when observing timing-sensitive workloads; hooks are off by
  default at load.
- **Test-signing posture.** An unsigned driver requires the F7/test-signing
  boot, and the code-integrity state (`SystemCodeIntegrityInformation`,
  bcdedit) is visible to any guest program. Only a production-signed driver
  removes this; it is an operational property, not a code property.
- **Statistical timing analysis.** Cache/TLB pressure from EPT and the exit
  paths slightly changes instruction-latency distributions. Long-window
  statistical detectors can, in principle, attribute this; no thin hypervisor
  fully closes it.

## Verification

After any change to concealment, stealth or lifecycle code: build clean
(`/W4 /WX`), load in the disposable VM, confirm `status` passes on every core,
run a module/object enumeration before and after load (the driver must appear
in neither), exercise hooks and a policy, then `remove` and confirm the
service/device/module state is gone. Capture startup and shutdown logs with
the [diagnostics guide](../diagnostics/README.md).
