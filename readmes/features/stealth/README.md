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
| `\Driver\<name>` object directory entry | Hidden | Detached from the `\Driver` hash buckets; republished only when shutdown completes so the unload handshake can resolve it by name |
| Control device and DOS link names | De-branded | Derived per machine from the machine GUID (`shared/stealth_names.h`): the object namespace contains 16 hex chars, no product string, and the console recomputes the same name with no persisted state |
| SCM service record and services registry key | Absent (stealth load) | `velum-console.exe load` creates a machine-derived key only for the `NtLoadDriver` call, then deletes it; SCM never registers the driver |
| Dedicated drain thread | Absent | Telemetry drain runs as a periodic timer → DPC → system work item; no thread with a driver-text start address exists |
| In-memory PE headers | Scrubbed | The first page of the loaded image is zeroed after startup, so pool/memory scans cannot key on the MZ/PE signature at the image base |
| Kernel debug stream | Silent (stealth build) | `build.bat stealth` compiles out every `DbgPrint` string; the release binary otherwise narrates startup/shutdown to anyone with debug privileges |
| Pool tags | Neutralized | All allocations use an unbranded tag family (`Nco*`) with no product-derived pattern |
| `MmUnloadedDrivers` name after unload | Scrubbed | The loader entry's name buffers are zeroed before unload, so the unloaded-driver record carries no name |
| Driver binary on disk | **Visible** | Operational concern: load from a path you are comfortable explaining, or delete the file after `load` succeeds (the image is already mapped) |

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
  pass through genuine hardware values once the runtime is launched, and even
  during the pre-launch load window the spoofed self-test vendor is served
  only to the probe stub's RIP — any other guest sees genuine zeros, so no
  racing detector can catch a vendor claim that contradicts the cleared bit.
- The control leaf answers only for the attached console's nonce holder:
  attaching fetches a per-load random challenge (`IOCTL_HV_CONTROL_NONCE`)
  that control CPUIDs must present in RDX. Any other guest — even while a
  console is attached — gets genuine hardware values for QUERY/STOP/unknown
  commands, cannot identify the channel, and cannot issue STOP. RIP-bound
  kernel stubs are serviced without the nonce; wrong-context probes of the
  commit commands always fall through to genuine values.
- `IA32_FEATURE_CONTROL` reads as locked with VMX-outside-SMX clear (a
  firmware VT-x-disabled story), `CR4.VMXE` writes are sticky in the shadow,
  and `VMXON` faults exactly as locked-off firmware would (`#UD`/`#GP(0)`).
- RDTSC/RDTSCP/`RDMSR(IA32_TSC)` execute natively (no exiting, zero MSR
  bitmap except the FEATURE_CONTROL bit), so timestamp reads carry no exit
  cost and stay consistent with the interrupt clock and leaf-15 enumeration.
- Clock compensation defeats the classic `RDTSC;CPUID;RDTSC` timing sandwich
  *and* its cross-clock corroboration: every runtime guest CPUID — and every
  intercepted `FEATURE_CONTROL` read or injected `#GP`/`#UD`, whose emulation
  also costs an exit bare metal does not pay — opens a short window covering
  every rate-based clock: RDTSC/RDTSCP and `RDMSR(IA32_TSC)`, plus
  `IA32_MPERF`/`IA32_APERF` and fixed counters 1/2 where the CPU enumerates
  them. Each covered read inside the window is answered as real-minus-debt,
  with the debt measured per exit against a cost drawn from the *sampled
  native CPUID cost distribution* (min plus jittered spread), so repeated
  measurements see silicon-like variance rather than one constant. Every
  clock tells one coherent story, so corroborating clocks agree with the
  compensated TSC instead of exposing it. The window closes on the first read
  after a ~60 µs deadline; the TSC offset field is never modified, no drift
  accumulates, and late reads get the real clock, preserving monotonicity for
  unrelated readers.
- No CR3/DR/IO/INVLPG/PAUSE/MWAIT/descriptor-table exiting; external
  interrupts are delivered natively; EPT + VPID keep translation behavior
  coherent.

## Residual surfaces no configuration removes

- **Image-load telemetry.** The OS itself reports the driver load before any
  Velum code runs: ETW image-load providers and Sysmon Event ID 6 record the
  image path at load time, and CI keeps signature-validation caches (the PiDDB
  cache and the kernel hash bucket list) that record the loaded file's name
  and hash. Every one of these records the *filename you load from*, so load
  from a bland path and filename — attribution then requires content
  analysis, not a name lookup. Scrubbing the CI caches in place requires
  build-specific pattern scans this project deliberately does not ship
  untested; a wrong signature is a bugcheck, not a missed cleanup.
- **VMXON/`RDMSR` fault latency.** The firmware VT-x-disabled story emulates
  the correct fault for `VMXON` and intercepted `FEATURE_CONTROL` reads, but
  the emulation pays a VM-exit round trip, so a detector that *times* these
  faults sees latency no bare-metal fault has. Executing `VMXON` is rare and
  disruptive for a detector, which is why the story favors the common cheap
  probes; the residual is real nonetheless.
- **Unbacked executable memory.** With the module entry unlinked, the driver's
  pages are executable kernel memory not backed by any listed module. Scanners
  that walk page tables or pool for unbacked executable regions can attribute
  the region (its PE headers are scrubbed, so content-based attribution is
  gone; extent-based attribution is not).
- **VMCS/EPT structures in physical RAM.** The VMCS regions carry the hardware
  revision ID and the EPT hierarchy is ordinary nonpaged memory; a scanner
  mapping physical pages can recognize them. No guest-visible API exposes
  them, but physical-memory forensics can.
- **Aggregate, retirement and off-MSR clocks.** Compensation makes a single
  `RDTSC;CPUID;RDTSC` sandwich — corroborated by the MSR rate clocks —
  measure the native cost, but it cannot help against: a tight CPUID *loop*
  timed with one outer timestamp pair (the aggregate exit cost is real);
  instruction-retirement accounting (fixed counter 0 is left native because
  instructions retired in root cannot be rewound credibly, so a
  cycles-vs-retirement ratio check still sees the exit); LBR/Intel PT traces,
  which record the discontinuity structurally; MMIO clocks (HPET, ACPI PM
  timer), which no MSR trap can reach; a second thread on another core
  comparing TSC timelines during the window; and statistical analysis of the
  compensated values themselves. Closing the retirement/LBR/MMIO surface
  means virtualizing the PMU and platform timers coherently — a product-sized
  effort and a much larger exit surface, which is its own detection signal.
- **FEATURE_CONTROL / fault-loop timing.** Single `RDMSR(0x3A)` and
  `VMXON`-fault sandwiches are compensated like CPUID, but a tight *loop* of
  intercepted MSR reads or fault injections accumulates real exit cost that
  one outer timestamp pair exposes. The locked-off firmware story requires
  intercepting that MSR read; the alternative story (VT-x enabled-but-idle)
  trades this for a VMXON that cannot succeed.
- **Hooked-entry latency.** With EPT hooks enabled, the first execution and
  any data access on a shadowed page pay violation + MTF round trips. Keep
  hooks off when observing timing-sensitive workloads; hooks are off by
  default at load. The dispatch path also skips work no exit needs: the
  dispatch-time RDTSC is sampled only on exits that can open a compensation
  window, and the entry-interruption-information clearing VMWRITE runs only
  when an injection is actually armed (`PER_CPU_DATA.EntryEventArmed`), so
  NMI/MTF/EPT exits pay one less VMCS access each.
- **Test-signing posture.** An unsigned driver requires the F7/test-signing
  boot, and the code-integrity state (`SystemCodeIntegrityInformation`,
  bcdedit) is visible to any guest program. Only a production-signed driver
  removes this; it is an operational property, not a code property.
- **Statistical timing analysis.** Cache/TLB pressure from EPT and the exit
  paths slightly changes instruction-latency distributions. Long-window
  statistical detectors can, in principle, attribute this; no thin hypervisor
  fully closes it.

## Operator-side hygiene

The remaining attribution surface is operational, not code:

- Load from a bland driver filename and path; every OS-level record (ETW,
  Sysmon, CI caches) stores that name. Delete the file after `load` succeeds.
- Rename `velum-console.exe` if process-name enumeration matters; the window
  title is already neutral, but the binary name and on-disk strings are not.
- Use the `stealth` build for anything past a debugging session; the plain
  release binary narrates startup to the debug stream.
- Hooks off when timing-sensitive workloads run; every enabled hook adds
  measurable latency to its entry page.

## What "perfect" would actually require

Full untraceability is not attainable by this design, and it is worth being
precise about why. Closing the remaining residuals would take: a
production-signed driver (removes the test-signing posture — an operational
and procurement matter, not code); a manual-mapping loader with no
`NtLoadDriver` call at all (removes image-load ETW and the CI caches, but the
standard route there is a known-vulnerable signed driver, which Microsoft's
vulnerable-driver blocklist and every EDR already flag — a louder signal than
the one it removes); build-specific CI-cache surgery (not shipped untested,
see above); and a CPUID that does not exit (architecturally impossible — the
instruction has no passthrough control). The code closes every surface that
can be closed in software; the rest is physics, procurement and operations.

## Verification

After any change to concealment, stealth or lifecycle code: build clean
(`/W4 /WX`) in both `release` and `stealth` flavors, load in the disposable
VM, confirm `status` passes on every core, run a module/object enumeration
before and after load (the driver and its device must appear in neither, and
the stealth binary must produce no debug-stream output), exercise hooks and a
policy, then `remove` and confirm the service/device/module state is gone.
Capture startup and shutdown logs with the
[diagnostics guide](../diagnostics/README.md) using a non-quiet build.
