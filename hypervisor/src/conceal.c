// hypervisor/src/conceal.c
// Guest-side concealment verification. The baseline is captured per core while
// Windows still executes natively, and re-sampled after the persistent launch,
// when this same code runs in VMX non-root: CPUID then exits to the handler
// (SDM Vol. 3C 25.1.2), while RDMSR/WRMSR/RDTSC execute natively because the
// MSR bitmap stays zero and RDTSC exiting is never requested (vmcs.c). Every
// check therefore observes exactly what a detector inside the guest observes.
#include "common.h"
#include "conceal.h"
#include "control.h"
#include "vmx.h"

// IA32_LSTAR (SDM Vol. 4, Table 2-2): per-core syscall target, not a VMCS state
// area. IA32_TSC (0x10) is the RDMSR alias of RDTSC's counter.
#define CONCEAL_MSR_LSTAR    0xC0000082u
#define CONCEAL_MSR_IA32_TSC 0x10u

// CPUID leaf 1, ECX bit 31: hypervisor present (SDM Vol. 2A, Table 3-20).
#define CONCEAL_HYPERVISOR_BIT 0x80000000ull

// Sentinel table leaves resolved to "one past the maximum" at capture time, so
// out-of-range leaf clamping is compared like any other leaf.
#define CONCEAL_LEAF_MAX_BASIC_PLUS    0xFFFFFFF1u
#define CONCEAL_LEAF_MAX_EXTENDED_PLUS 0xFFFFFFF2u

// TSC windows: two ~20 ms sleeps timed by the shared-page interrupt clock
// (KeQueryInterruptTimePrecise reads the KUSER_SHARED_DATA-backed precise
// tick). Both clocks measure the same elapsed interval, so wake-up jitter
// cancels in the ratio. Tolerances: 0.5% window-to-window agreement, 2% against
// the leaf-15 enumeration, and at most ~0.3 ms RDMSR(IA32_TSC) lag after RDTSC.
#define CONCEAL_TSC_WINDOW_100NS      (20ull * 10000ull)
#define CONCEAL_TSC_WINDOW_PPM        5000ull
#define CONCEAL_TSC_LEAF15_PPM        20000ull
#define CONCEAL_TSC_MSR_DELTA_LIMIT   1000000ull

// CPUID exit-cost telemetry: CPUID has no "do not exit" control bit, so the
// VM-exit round trip is the irreducible hypervisor residual. The best window
// of five bounds scheduler noise; the number is logged, never used to fail.
#define CONCEAL_CPUID_LOOP_WINDOWS     5u
#define CONCEAL_CPUID_LOOP_ITERATIONS  10000u

typedef struct _CONCEAL_CPUID_KEY {
    ULONG Leaf;
    ULONG Subleaf;
} CONCEAL_CPUID_KEY;

// Deterministic leaves only. Topology-dependent leaves are sampled per core and
// compared on the same core. The control leaf is sampled with a QUERY, a STOP
// and an unknown command: while concealed all three must fall through to
// genuine hardware values (persist.c), so the comparison also proves the
// concealed control channel never answers an unauthenticated guest.
static const CONCEAL_CPUID_KEY s_CpuidTable[] = {
    { 0x00000000u, 0x00000000u },
    { 0x00000001u, 0x00000000u },
    { 0x00000002u, 0x00000000u },
    { 0x00000004u, 0x00000000u }, { 0x00000004u, 0x00000001u },
    { 0x00000004u, 0x00000002u }, { 0x00000004u, 0x00000003u },
    { 0x00000006u, 0x00000000u },
    { 0x00000007u, 0x00000000u },
    { 0x0000000Au, 0x00000000u },
    { 0x0000000Bu, 0x00000000u }, { 0x0000000Bu, 0x00000001u },
    { 0x0000000Du, 0x00000000u }, { 0x0000000Du, 0x00000001u },
    { 0x0000000Du, 0x00000002u },
    { 0x00000015u, 0x00000000u }, { 0x00000016u, 0x00000000u },
    { 0x0000001Fu, 0x00000000u }, { 0x0000001Fu, 0x00000001u },
    { 0x40000000u, 0x00000000u }, { 0x40000001u, 0x00000000u },
    { 0x40000002u, 0x00000000u },
    { HV_CONTROL_LEAF, HV_CONTROL_QUERY },
    { HV_CONTROL_LEAF, HV_CONTROL_STOP },
    { HV_CONTROL_LEAF, 0x1234u },
    { 0x80000000u, 0x00000000u }, { 0x80000001u, 0x00000000u },
    { 0x80000002u, 0x00000000u }, { 0x80000003u, 0x00000000u },
    { 0x80000004u, 0x00000000u }, { 0x80000005u, 0x00000000u },
    { 0x80000006u, 0x00000000u }, { 0x80000007u, 0x00000000u },
    { 0x80000008u, 0x00000000u },
    { CONCEAL_LEAF_MAX_BASIC_PLUS,    0x00000000u },
    { CONCEAL_LEAF_MAX_EXTENDED_PLUS, 0x00000000u },
};

#define CONCEAL_CPUID_ENTRIES 36u
_Static_assert(sizeof(s_CpuidTable) / sizeof(s_CpuidTable[0]) == CONCEAL_CPUID_ENTRIES,
    "the concealment leaf table must have exactly CONCEAL_CPUID_ENTRIES rows");

typedef struct _CONCEAL_CPUID_SAMPLE {
    ULONG64 Reg[4];
} CONCEAL_CPUID_SAMPLE;

static CONCEAL_CPUID_KEY g_CpuidResolved[CONCEAL_CPUID_ENTRIES];
static CONCEAL_CPUID_SAMPLE g_ConcealBaseline[MAXIMUM_PROCESSORS][CONCEAL_CPUID_ENTRIES];
static BOOLEAN g_ConcealCaptured;
static BOOLEAN g_ConcealOuterHypervisor;
static ULONG64 g_CpuidNativeCost = ~(ULONG64)0;
// Single-shot CPUID cost distribution (min + spread) sampled on core 0. The
// compensation window answers with a value drawn from this range instead of
// one constant, so the synthesized cost carries silicon-like jitter.
static ULONG64 g_CpuidCostMin;
static ULONG64 g_CpuidCostSpread;
#define CONCEAL_JITTER_SAMPLES     64u
#define CONCEAL_JITTER_MAX_SPREAD  4000ull
// Platform clock-capability snapshot for the compensation window (vmexit.c):
// MPERF/APERF exist per CPUID.06H:ECX[0]; fixed counters 1/2 (core and
// reference cycles) exist when CPUID.0AH:EDX[4:0] reports at least three.
static BOOLEAN g_CompensateMperfAperf;
static BOOLEAN g_CompensateFixedCycles;

// TRUE when the bare-metal baseline itself was taken under an outer hypervisor
// (nested VMX): leaf-1 bit 31 was set before launch. In that environment the
// coherent story is the outer hypervisor's, so the guest must keep seeing the
// bit set rather than a vendor leaf that claims an outer VMM and a leaf-1 that
// denies it. Returns FALSE until ConcealCaptureAll has run.
BOOLEAN ConcealOuterHypervisorVisible(VOID)
{
    return g_ConcealCaptured && g_ConcealOuterHypervisor;
}

ULONG64 ConcealNativeCpuidCost(VOID)
{
    return g_CpuidNativeCost;
}

// Bit 0: MPERF/APERF readable. Bit 1: fixed counters 1/2 present. Platform
// wide (homogeneous cores); sampled on core 0 during ConcealCaptureAll.
ULONG ConcealCompensateCaps(VOID)
{
    ULONG caps = 0;
    if (g_CompensateMperfAperf) { caps |= 1u; }
    if (g_CompensateFixedCycles) { caps |= 2u; }
    return caps;
}

// A CPUID cost drawn from the sampled native distribution: min plus
// entropy-modulated spread. Zero until ConcealCaptureAll has sampled.
ULONG64 ConcealCpuidCostSample(ULONG64 Entropy)
{
    if (g_CpuidCostMin == 0 || g_CpuidCostMin == ~(ULONG64)0) { return 0; }
    return g_CpuidCostMin + (Entropy % (g_CpuidCostSpread + 1));
}

// Arms the permanent IA32_FEATURE_CONTROL read interception on a freshly
// allocated, zeroed MSR bitmap (read-low half, SDM Vol. 3C 24.6.9). Unlike the
// TSC pair, which is armed only while an offset is active, this bit is never
// cleared: the firmware VT-x-disabled story must hold for the whole session.
VOID ConcealMsrBitmapPrepare(PVOID MsrBitmap)
{
    UCHAR *bitmap = (UCHAR *)MsrBitmap;
    bitmap[MSR_IA32_FEATURE_CONTROL / 8] |=
        (UCHAR)(1u << (MSR_IA32_FEATURE_CONTROL % 8));
}

// Best-of-N windows of a tight CPUID(0) loop. Pre-emption and interrupts
// only inflate a window, so the minimum is the true per-exit cost.
static ULONG64 ConcealTimeCpuidLoop(VOID)
{
    int regs[4];
    ULONG w, i;
    ULONG64 best = ~(ULONG64)0;
    for (w = 0; w < CONCEAL_CPUID_LOOP_WINDOWS; ++w) {
        ULONG64 start, end, per;
        _mm_lfence();
        start = __rdtsc();
        for (i = 0; i < CONCEAL_CPUID_LOOP_ITERATIONS; ++i) {
            __cpuidex(regs, 0, 0);
        }
        _mm_lfence();
        end = __rdtsc();
        per = (end - start) / CONCEAL_CPUID_LOOP_ITERATIONS;
        if (per < best) { best = per; }
    }
    return best;
}

// Sample the single-shot CPUID cost distribution on the calling (core 0)
// thread. Outliers only inflate the spread; it is clamped so a noisy boot
// cannot make synthesized costs implausibly variable.
static VOID ConcealSampleCpuidJitter(VOID)
{
    int regs[4];
    ULONG64 min = ~(ULONG64)0, max = 0;
    ULONG s;
    for (s = 0; s < CONCEAL_JITTER_SAMPLES; ++s) {
        ULONG64 t0, t1;
        _mm_lfence();
        t0 = __rdtsc();
        __cpuidex(regs, 0, 0);
        _mm_lfence();
        t1 = __rdtsc();
        if (t1 > t0) {
            ULONG64 d = t1 - t0;
            if (d < min) { min = d; }
            if (d > max) { max = d; }
        }
    }
    if (min == ~(ULONG64)0 || max < min) { return; }
    g_CpuidCostMin = min;
    g_CpuidCostSpread = max - min;
    if (g_CpuidCostSpread > CONCEAL_JITTER_MAX_SPREAD) {
        g_CpuidCostSpread = CONCEAL_JITTER_MAX_SPREAD;
    }
}

static VOID ConcealSampleCore(ULONG Index)
{
    // Caller is pinned to core Index and native execution. Sample every table
    // leaf; the same leaf/subleaf is re-executed after launch.
    int regs[4];
    ULONG e, r;
    for (e = 0; e < CONCEAL_CPUID_ENTRIES; ++e) {
        __cpuidex(regs, (int)g_CpuidResolved[e].Leaf, (int)g_CpuidResolved[e].Subleaf);
        for (r = 0; r < 4; ++r) {
            g_ConcealBaseline[Index][e].Reg[r] = (ULONG64)(ULONG)regs[r];
        }
    }
}

NTSTATUS ConcealCaptureAll(VOID)
{
    GROUP_AFFINITY target = { 0 }, previous;
    int regs[4];
    ULONG maxBasic, maxExtended;
    ULONG e, i;

    if (g_CpuCount == 0 || g_CpuCount > MAXIMUM_PROCESSORS) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    // The maximum leaves are platform-wide; resolve the two out-of-range probes
    // once so every core re-executes the identical leaf.
    __cpuidex(regs, 0, 0);
    maxBasic = (ULONG)regs[0];
    __cpuidex(regs, (int)0x80000000u, 0);
    maxExtended = (ULONG)regs[0];
    __cpuidex(regs, 6, 0);
    g_CompensateMperfAperf = ((ULONG)regs[2] & 1u) != 0;
    __cpuidex(regs, 0xA, 0);
    g_CompensateFixedCycles = ((ULONG)regs[3] & 0x1Fu) >= 3u;
    for (e = 0; e < CONCEAL_CPUID_ENTRIES; ++e) {
        g_CpuidResolved[e] = s_CpuidTable[e];
        if (g_CpuidResolved[e].Leaf == CONCEAL_LEAF_MAX_BASIC_PLUS) {
            g_CpuidResolved[e].Leaf = maxBasic + 1u;
        } else if (g_CpuidResolved[e].Leaf == CONCEAL_LEAF_MAX_EXTENDED_PLUS) {
            g_CpuidResolved[e].Leaf = maxExtended + 1u;
        }
    }
    for (i = 0; i < g_CpuCount; ++i) {
        target.Mask = (KAFFINITY)1 << i;
        KeSetSystemGroupAffinityThread(&target, &previous);
        ConcealSampleCore(i);
        // Native CPUID cost on core 0 only; the post-launch check re-measures
        // the same loop as the guest and logs the irreducible exit overhead.
        if (i == 0) { g_CpuidNativeCost = ConcealTimeCpuidLoop(); ConcealSampleCpuidJitter(); }
        KeRevertToUserGroupAffinityThread(&previous);
    }
    g_ConcealCaptured = TRUE;
    // Entry 1 is leaf 1 subleaf 0; Reg[2] is ECX. An outer hypervisor sets the
    // present bit before any Velum code runs, so core 0 decides for all cores.
    g_ConcealOuterHypervisor =
        (g_ConcealBaseline[0][1].Reg[2] & CONCEAL_HYPERVISOR_BIT) != 0;
    if (g_ConcealOuterHypervisor) {
        HV_INFO("CONCEAL: baseline taken under an outer hypervisor; guest leaf-1 bit 31 stays set for consistency\n");
    }
    HV_INFO("CONCEAL: %lu core(s) baselined: %u CPUID leaves, max basic 0x%08lX, max extended 0x%08lX\n",
        g_CpuCount, (unsigned int)CONCEAL_CPUID_ENTRIES, maxBasic, maxExtended);
    return STATUS_SUCCESS;
}

// Plain equality per register. Leaf-1 ECX needs no special case: on bare metal
// the handler clears bit 31, matching a baseline of zero, and under nested VMX
// it preserves the outer hypervisor's bit, matching a baseline of one. Either
// way a mismatch means the handler deviates from the captured truth.
static BOOLEAN ConcealCompareCore(ULONG Index)
{
    int regs[4];
    ULONG e, r;

    for (e = 0; e < CONCEAL_CPUID_ENTRIES; ++e) {
        ULONG leaf = g_CpuidResolved[e].Leaf;
        ULONG subleaf = g_CpuidResolved[e].Subleaf;
        __cpuidex(regs, (int)leaf, (int)subleaf);
        for (r = 0; r < 4; ++r) {
            ULONG64 baseline = g_ConcealBaseline[Index][e].Reg[r];
            ULONG64 live = (ULONG64)(ULONG)regs[r];
            if (baseline != live) {
                HV_ERROR("CONCEAL: core %lu CPUID leaf 0x%08lX subleaf 0x%08lX register %lu differs: baseline 0x%08I64X live 0x%08I64X\n",
                    Index, leaf, subleaf, r, baseline, live);
                return FALSE;
            }
        }
    }
    return TRUE;
}

// The LSTAR/SYSENTER_EIP probe a detector uses: read, then write back a modified
// value, then read again, all under CLI/STI. The window between the modified
// write and the restore contains no syscall by this thread and no interrupt on
// this core, so a wrong LSTAR is never fetched. With the MSR bitmap clear both
// accesses execute in hardware and the readback must be exact.
static BOOLEAN ConcealRmwMsr(ULONG Index, ULONG Msr, PCSTR Name)
{
    ULONG64 original, identical, probed, restored;
    UNREFERENCED_PARAMETER(Index);  // used only in diagnostics (HV_QUIET builds)
    UNREFERENCED_PARAMETER(Name);

    original = __readmsr(Msr);
    _disable();
    __writemsr(Msr, original);
    identical = __readmsr(Msr);
    __writemsr(Msr, original ^ 1ull);
    probed = __readmsr(Msr);
    __writemsr(Msr, original);
    restored = __readmsr(Msr);
    _enable();

    if (identical != original || probed != (original ^ 1ull) || restored != original) {
        HV_ERROR("CONCEAL: core %lu %s read-modify-write under CLI/STI mismatch: original 0x%016I64X identical 0x%016I64X probed 0x%016I64X restored 0x%016I64X\n",
            Index, Name, original, identical, probed, restored);
        return FALSE;
    }
    return TRUE;
}

static BOOLEAN ConcealCheckTsc(ULONG Index)
{
    PPER_CPU_DATA cpu = g_PerCpuData[Index];
    ULONG64 enumerated = cpu->Tsc.EnumeratedTscHz;
    ULONG64 t0, t1, t2, hzA, hzB, delta;
    ULONG64 qpcStamp;
    ULONGLONG it0, it1, it2;
    LARGE_INTEGER delay;
    int regs[4];
    BOOLEAN rdtscp = FALSE;

    // Two timed windows: RDTSC deltas against the shared-page interrupt clock.
    // Wake-up latency lengthens both intervals equally, so the ratio is immune
    // to scheduler jitter; only clock skew moves it.
    delay.QuadPart = -(LONGLONG)CONCEAL_TSC_WINDOW_100NS;
    _mm_lfence(); t0 = __rdtsc(); it0 = KeQueryInterruptTimePrecise(&qpcStamp);
    (VOID)KeDelayExecutionThread(KernelMode, FALSE, &delay);
    _mm_lfence(); t1 = __rdtsc(); it1 = KeQueryInterruptTimePrecise(&qpcStamp);
    (VOID)KeDelayExecutionThread(KernelMode, FALSE, &delay);
    _mm_lfence(); t2 = __rdtsc(); it2 = KeQueryInterruptTimePrecise(&qpcStamp);
    if (t1 <= t0 || t2 <= t1 || it1 <= it0 || it2 <= it1) {
        HV_ERROR("CONCEAL: core %lu TSC or interrupt time not monotonic across windows\n", Index);
        return FALSE;
    }
    hzA = ((t1 - t0) * 10000000ull) / (ULONG64)(it1 - it0);
    hzB = ((t2 - t1) * 10000000ull) / (ULONG64)(it2 - it1);
    delta = hzA > hzB ? hzA - hzB : hzB - hzA;
    if (delta * 1000000ull > hzA * CONCEAL_TSC_WINDOW_PPM) {
        HV_ERROR("CONCEAL: core %lu TSC rate not stable across windows: %I64u Hz vs %I64u Hz\n",
            Index, hzA, hzB);
        return FALSE;
    }
    // Leaf-15 enumeration (captured at TscInitializeForCore) when the platform
    // reports one; virtualization platforms commonly leave it zero.
    if (enumerated != 0) {
        delta = hzA > enumerated ? hzA - enumerated : enumerated - hzA;
        if (delta * 1000000ull > enumerated * CONCEAL_TSC_LEAF15_PPM) {
            HV_ERROR("CONCEAL: core %lu TSC rate 0x%I64X Hz deviates from leaf-15 enumeration %I64u Hz\n",
                Index, hzA, enumerated);
            return FALSE;
        }
    }
    // RDMSR(IA32_TSC) must track RDTSC; with offset zero the MSR is not
    // intercepted (tsc.c arms only that bit), so both read the same counter.
    {
        ULONG64 rdtscValue, msrValue;
        _disable();
        _mm_lfence();
        rdtscValue = __rdtsc();
        msrValue = __readmsr(CONCEAL_MSR_IA32_TSC);
        _enable();
        if (msrValue < rdtscValue || msrValue - rdtscValue > CONCEAL_TSC_MSR_DELTA_LIMIT) {
            HV_ERROR("CONCEAL: core %lu RDMSR(IA32_TSC) 0x%016I64X disagrees with RDTSC 0x%016I64X\n",
                Index, msrValue, rdtscValue);
            return FALSE;
        }
    }
    // RDTSCP, when enumerated, is a serializing read of the same counter.
    __cpuidex(regs, (int)0x80000001u, 0);
    rdtscp = (((ULONG)regs[3] & (1u << 27)) != 0);
    if (rdtscp) {
        unsigned int aux = 0;
        ULONG64 a, b;
        _mm_lfence();
        a = __rdtsc();
        _mm_lfence();
        b = __rdtscp(&aux);
        if (b < a || b - a > CONCEAL_TSC_MSR_DELTA_LIMIT) {
            HV_ERROR("CONCEAL: core %lu RDTSCP 0x%016I64X disagrees with RDTSC 0x%016I64X\n",
                Index, b, a);
            return FALSE;
        }
    }
    HV_INFO("CONCEAL: core %lu TSC %I64u Hz stable across windows%s; leaf-15 %I64u Hz\n",
        Index, hzA, rdtscp ? " with RDTSCP" : "", enumerated);
    return TRUE;
}

// IA32_FEATURE_CONTROL must read back as the emulated firmware state: lock set,
// VMX-outside-SMX clear, everything else (including SMX) genuine. The read is
// intercepted by the bitmap armed at allocation, so it exits to the MSR
// handler instead of reaching hardware.
static BOOLEAN ConcealCheckFeatureControl(ULONG Index)
{
    PPER_CPU_DATA cpu = g_PerCpuData[Index];
    ULONG64 expected = (cpu->Capabilities.FeatureControl &
        ~(ULONG64)FEATURE_VMX_OUTSIDE_SMX) | FEATURE_LOCK;
    ULONG64 live = __readmsr(MSR_IA32_FEATURE_CONTROL);

    if (live != expected) {
        HV_ERROR("CONCEAL: core %lu FEATURE_CONTROL mismatch: expected 0x%016I64X live 0x%016I64X\n",
            Index, expected, live);
        return FALSE;
    }
    if ((live & FEATURE_LOCK) == 0 || (live & FEATURE_VMX_OUTSIDE_SMX) != 0) {
        HV_ERROR("CONCEAL: core %lu FEATURE_CONTROL not locked-off (0x%016I64X)\n",
            Index, live);
        return FALSE;
    }
    return TRUE;
}

// CR4.VMXE stickiness: bare metal honors a guest write to the bit, and the
// shadow must mirror it while the real bit stays forced on (vmexit.c). The
// probe sets the bit, reads it back, then restores the original CR4. VMXON is
// never executed, so nothing can consume the visible bit meanwhile.
static BOOLEAN ConcealCheckCr4Vmxe(ULONG Index)
{
    ULONG64 original = __readcr4();
    ULONG64 sticky, restored;
    UNREFERENCED_PARAMETER(Index);  // used only in diagnostics (HV_QUIET builds)

    __writecr4(original | CR4_VMXE);
    sticky = __readcr4();
    __writecr4(original);
    restored = __readcr4();

    if ((sticky & CR4_VMXE) == 0 || (sticky & ~CR4_VMXE) != (original & ~CR4_VMXE)) {
        HV_ERROR("CONCEAL: core %lu CR4.VMXE write not sticky: 0x%016I64X -> 0x%016I64X\n",
            Index, original, sticky);
        return FALSE;
    }
    if (restored != original) {
        HV_ERROR("CONCEAL: core %lu CR4 restore mismatch: 0x%016I64X -> 0x%016I64X\n",
            Index, original, restored);
        return FALSE;
    }
    return TRUE;
}

NTSTATUS ConcealSelfCheckAll(VOID)
{
    GROUP_AFFINITY target = { 0 }, previous;
    ULONG i;
    ULONG failures = 0;

    if (!g_ConcealCaptured) { return STATUS_INVALID_DEVICE_STATE; }
    for (i = 0; i < g_CpuCount; ++i) {
        BOOLEAN ok = TRUE;
        target.Mask = (KAFFINITY)1 << i;
        KeSetSystemGroupAffinityThread(&target, &previous);
        if (!ConcealCompareCore(i)) { ok = FALSE; }
        if (!ConcealCheckFeatureControl(i)) { ok = FALSE; }
        if (!ConcealCheckCr4Vmxe(i)) { ok = FALSE; }
        if (!ConcealRmwMsr(i, CONCEAL_MSR_LSTAR, "LSTAR")) { ok = FALSE; }
        if (!ConcealRmwMsr(i, MSR_IA32_SYSENTER_EIP, "SYSENTER_EIP")) { ok = FALSE; }
        if (!ConcealRmwMsr(i, MSR_IA32_SYSENTER_CS, "SYSENTER_CS")) { ok = FALSE; }
        if (!ConcealRmwMsr(i, MSR_IA32_SYSENTER_ESP, "SYSENTER_ESP")) { ok = FALSE; }
        if (!ConcealCheckTsc(i)) { ok = FALSE; }
        if (i == 0) {
            // Telemetry only: CPUID cost as guest minus native is the exit
            // round trip, which no control bit can remove. Logged, never a
            // failure condition. Compiled out entirely in HV_QUIET builds.
#if !defined(HV_QUIET)
            ULONG64 guestCost = ConcealTimeCpuidLoop();
            HV_INFO("CONCEAL: CPUID cost %I64u cycles native, %I64u as guest: irreducible exit overhead ~%I64u cycles\n",
                g_CpuidNativeCost, guestCost,
                guestCost > g_CpuidNativeCost ? guestCost - g_CpuidNativeCost : 0);
#endif
        }
        KeRevertToUserGroupAffinityThread(&previous);
        if (ok) {
            HV_INFO("CONCEAL: core %lu CPUID identical (%u leaves), FEATURE_CONTROL locked-off, CR4.VMXE sticky, MSR readback exact, TSC consistent\n",
                i, (unsigned int)CONCEAL_CPUID_ENTRIES);
        } else {
            ++failures;
        }
    }
    if (failures != 0) {
        HV_ERROR("CONCEAL: self-check failed on %lu of %lu core(s)\n", failures, g_CpuCount);
        return STATUS_UNSUCCESSFUL;
    }
    HV_INFO("CONCEAL: guest-visible CPUID, MSRs and TSC match bare metal on %lu core(s)\n",
        g_CpuCount);
    return STATUS_SUCCESS;
}
