# AGENTS.md

## Project overview

Velum is a Windows x64 research hypervisor: Intel VT-x virtualization, EPT hooking and interactive kernel telemetry, written in freestanding C11 and x64 assembly. It brings a running Windows kernel into VMX non-root operation, exposes EPT-based entry hooks on 12 Nt syscalls and 12 Ex/Mm routines (24 live targets), captures decoded input arguments as telemetry, and can apply request policies (deny, remove requested access bits). Guest-visible concealment keeps CPUID/VT-x state consistent with bare metal.

This repository is also vendored into `C:\Users\Admin\hvma\vendor\velum-vmm` with additional read-only acquisition IOCTLs; changes here do not propagate there automatically.

## Repository layout

- `hypervisor/` — kernel driver C (`src/`) and headers (`include/`). Key modules: `driver.c` (init/teardown, timer-driven drain work item), `vmcs.c`/`vmxon.c`/`vmx.asm` (VMX setup and transitions), `ept.c`/`hook.c`/`vpid.c` (mappings, EPT shadow hooks, MTF replay), `vmexit.c` (exit dispatch), `filter.c`/`kernel_telemetry.c` (guest-side capture, policies, events), `monitor.c`/`syscall.c` (IOCTL control with machine-derived device names, export resolution), `processor.c`/`tsc.c` (CPUID/TSC configuration), `persist.c`/`native.c` (persistent execution, native return), `stealth.c` (module-list and `\Driver` object hiding, PE-header scrub, republish-on-shutdown).
- `user-mode/console/` — interactive administrative console (`velum-console.exe`): `main.c` dashboard/dispatch, `service.c` SCM install/status/removal plus stealth `load`/unload via `NtLoadDriver`/`NtUnloadDriver` with machine-derived service names, `monitor.c` hook menus/policies/live events, `input.c`, `processor.c`, `cpuid.c`.
- `shared/` — kernel/user protocol headers: `control.h` (CPUID control leaf ABI), `monitor_protocol.h` (IOCTLs, config/event structs, target IDs), `kernel_telemetry.h`, `processor_config.h`, `stealth_names.h` (machine-GUID-derived device/service naming shared by both sides).
- `readmes/` — all documentation: `getting-started/`, `features/`, `syscalls/`, `kernel-routines/`, `technical-writeup/`, `engineering/`. Keep these in sync with behavior changes.
- `assets/` — screenshots, animations, capture manifests. Regenerate only via real captures.
- `build.bat` — the only build system. No CMake/MSBuild project files.
- `x64/` — build output, gitignored. The maintainer's regression suite (`/tests/`) is gitignored and not distributed; there is no test harness in this tree.

## Build

Requires Visual Studio 2022/2026 (or Build Tools) with MSVC x64 tools plus a matching Windows SDK **and WDK** (SDK-only installs cannot build the driver). `build.bat` discovers tools via `vswhere` and the highest complete SDK/WDK kit; override with `VS_PATH`, `WDK_ROOT`, `WDK_VER`.

```bat
build.bat check        :: toolchain discovery only, no compile
build.bat              :: optimized Release -> x64\Release\velum.sys + velum-console.exe
build.bat stealth      :: Release with the kernel debug stream compiled out (/DHV_QUIET)
build.bat diagnostic   :: opt-in debug build with PDBs -> x64\Diagnostic\
```

Flags are fixed in the script: hypervisor compiles `/kernel /std:c11 /W4 /WX` freestanding; console is plain user-mode C11, `/MT`, manifest `requireAdministrator`. Release must stay free of PE debug directories and PDBs (the script verifies this with `dumpbin`). Driver and console form a matched ABI pair — never mix builds.

## Run and verify

No automated tests exist in this tree. Verification is manual in a **disposable Windows test VM** (snapshot first); loading the driver on the primary host is off-limits. Guest setup: Intel VT-x/EPT exposed (`vhv.enable = "TRUE"` on VMware), guest VBS/Hyper-V off (`bcdedit /set hypervisorlaunchtype off`, Memory Integrity off), temporary F7 unsigned-driver boot. Load either via SCM (`sc.exe create Velum ...` / `sc.exe start Velum`) or service-less via `velum-console.exe load [driver-path]` (temporary registry key + `NtLoadDriver`, key deleted immediately). Run `velum-console.exe` (admin) for the dashboard, `velum-console.exe status`, `velum-console.exe remove` for the verified shutdown + unload flow (SCM stop/delete when a service exists, `NtUnloadDriver` otherwise). Closing the console is not shutdown. Full procedure: `readmes/getting-started/README.md`; detection-surface catalog: `readmes/features/stealth/README.md`.

Stealth invariants to preserve: the drain runs on a timer + system work item (never a dedicated thread); `StealthHideDriver` runs only after all fallible init; `StealthRepublishDriver` must run before `DriverUnload` is armed (NtUnloadDriver/SCM stop resolve the driver object by name); the console must detect the hypervisor through the control device, not only the SCM service; device/service names come only from `shared/stealth_names.h` derivation (no product strings in the object namespace or registry); the spoofed CPUID vendor leaves stay RIP-gated to the probe stub (`VmExitInCpuidProbe`); the CPUID control leaf answers only nonce-bearing callers (`MonitorControlNonce`, RDX challenge) and wrong-context probes always fall through to genuine values; clock compensation stays a bounded per-exit window (CPUID, intercepted FEATURE_CONTROL, injected faults) that never touches the TSC-offset field, keeps the late-read monotonicity guard, draws costs from the sampled jitter distribution, covers only rate-based clocks (the retirement counter stays native), and restores the MSR bitmap exactly (`CompensateMsrOwned`); pool tags stay unbranded; both `release` and `stealth` flavors must compile clean.

After any change: `build.bat` must pass clean (warnings are errors), and driver-behavior changes should be exercised in the VM with the affected hooks/policies.

## Code style and conventions

- English comments and documentation only.
- C11, `/W4 /WX`; the driver is freestanding (`/kernel`, no CRT). No external libraries; kernel uses WDK APIs, console uses Win32 + `advapi32`.
- Hypervisor naming: `Hv*`/`Hook*`/`Persist*` etc. function prefixes, `HV_*` macros, `PPER_CPU_DATA`-style pointer typedefs. Match the surrounding module's style.
- Per-CPU state in `PPER_CPU_DATA g_PerCpuData[]`; preallocate in the exit path — no allocation, formatting or blocking at VM-exit IRQL. Telemetry formatting runs in the deferred PASSIVE-level drain work item (`DrainWorkRoutine` in `driver.c`).
- `shared/monitor_protocol.h` is the ABI: `HV_MONITOR_VERSION` bumps on layout changes; target IDs are **append-only** (retired IDs 9 and 11 stay reserved) so saved selections keep their meaning. Bump deliberately and update the console and docs together.
- `shared/control.h`: the CPUID control leaf answers only while a console is attached; concealment must keep guest-visible CPUID/VT-x state bare-metal consistent.
- Never commit signing keys (`*.pfx`, `*.p12`, `*.key` are gitignored) or build output (`x64/`).

## Safety notes

This is a dual-use security-research tool. Driver load/unload and hook/policy changes can hang or crash the guest — VM-only testing. Preserve the read-only observation guarantees documented for telemetry (events carry decoded *inputs*, not completion results; do not present missing fields as zero).
