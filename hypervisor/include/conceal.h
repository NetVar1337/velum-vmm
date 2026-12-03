// hypervisor/include/conceal.h
#pragma once
#include <ntddk.h>

// Guest-side concealment verification. ConcealCaptureAll records the bare-metal
// CPUID baseline per core before any VMX transition; ConcealSelfCheckAll runs
// after the persistent launch, when Windows is already the guest, and verifies
// that guest-visible state still matches that baseline: CPUID equality across
// deterministic leaves (including the concealed control leaf), exact LSTAR and
// SYSENTER_EIP read-modify-write readback under CLI/STI, and TSC rate
// consistency against the leaf-15 enumeration and the interrupt clock.
// Both run at PASSIVE_LEVEL with pinned per-core affinity.
NTSTATUS ConcealCaptureAll(VOID);    // DriverEntry, before the first VMXON/launch.
NTSTATUS ConcealSelfCheckAll(VOID);  // DriverEntry, after PersistLaunchAllCores.

// Arms the permanent IA32_FEATURE_CONTROL read interception on a zeroed MSR
// bitmap (read-low half). Call once per core right after allocation; the bit
// is never cleared, unlike the TSC pair armed only while an offset is active.
VOID ConcealMsrBitmapPrepare(PVOID MsrBitmap);

// TRUE while the bare-metal baseline was taken under an outer hypervisor
// (nested VMX): leaf-1 ECX bit 31 was set before launch, and the CPUID handler
// preserves it instead of clearing, keeping leaf 1 consistent with the outer
// vendor leaves. FALSE until ConcealCaptureAll has run.
BOOLEAN ConcealOuterHypervisorVisible(VOID);

// Best-of-N bare-metal CPUID cost measured on core 0 before launch
// (~(ULONG64)0 until ConcealCaptureAll has run). The one-shot TSC compensation
// in vmexit.c answers the trapped post-CPUID timestamp read with
// entry-TSC + this cost, so a RDTSC;CPUID;RDTSC sandwich measures the native
// round trip instead of the VM-exit cost.
ULONG64 ConcealNativeCpuidCost(VOID);

// Clock capabilities for the compensation window, sampled on core 0 during
// ConcealCaptureAll (platform-wide on homogeneous cores). Bit 0: MPERF/APERF
// readable (CPUID.06H:ECX[0]); bit 1: fixed counters 1/2 present
// (CPUID.0AH:EDX[4:0] >= 3).
ULONG ConcealCompensateCaps(VOID);

// A CPUID cost drawn from the sampled native min/spread distribution, so
// compensated windows do not all report one constant. Entropy modulates the
// spread (the caller passes the current TSC). Zero until sampled.
ULONG64 ConcealCpuidCostSample(ULONG64 Entropy);
