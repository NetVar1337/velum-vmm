# Runtime CPUID identity rules

[Documentation index](../../README.md) | [Project](../../../README.md)


## Menu and first experiment

Dashboard **[4] CPUID** opens a draft. **[1]** toggles overrides, **[2]** edits
hypervisor vendor, **[3]** edits CPU brand, **[4]** adds/replaces a register rule,
**[5]** removes a rule, **[6]** queries live CPUID, **[7]** resets the draft, and
**[8]** applies CPUID settings on all CPUs. Back discards unapplied edits.

Enter `VelumLab` in [2], keep overrides ON, apply [8], then query [6] with leaf
`0x40000000`, subleaf `0`. Capture the applied state and returned registers.
Reset [7] and apply [8] afterwards. A query before Apply shows the old settings.

## Rule contract

There are at most 16 exact leaf/subleaf rules. A register mask selects complete
32-bit registers: EAX=1, EBX=2, ECX=4, EDX=8. Unselected registers pass through.
Editable areas are leaf 0 vendor registers, brand leaves 0x80000002..0x80000004
at subleaf 0, and hypervisor leaves 0x40000000..0x400000FF. The control leaf is
not editable. Hardware feature, topology, cache, address-width and frequency
leaves cannot be edited by this UI.

The vendor accepts 12 ASCII bytes, the brand 48; shorter input is zero-padded.
`""` writes an empty identity. Vendor register order is EBX, EDX, ECX. String
editors and raw rules use the same table, so editing a string can replace rules
for its leaves. No missing CPU instruction support is synthesized.

## Lifetime and verification

Defaults are the genuine identity: no rule overrides are configured, so every
editable leaf returns hardware values. Leaf-1 handling stays in place
independently of the rules: the hypervisor-present bit (ECX bit 31) is cleared
on bare metal, and preserved under nested VMX where an outer hypervisor set it
so the outer vendor leaves stay consistent, and the VMX capability bit (ECX
bit 5) passes through genuinely. OFF also passes the editable identity queries
through; the
difference is only whether added rules take effect. Rules configure live CPUID
identity responses. OS-cached strings may retain their earlier values.
Dashboard Diagnostics checks applied rules across CPUs; an arbitrary
single-thread query only observes its current CPU.

## Control-channel concealment

The reserved control leaf is part of the driver's CPUID ABI, but it is
concealed while no administrative console is attached: guest queries and stop
requests fall through to genuine hardware values, and no signature is
returned. Opening the console's control device unconceals the channel for that
handle's lifetime; closing the last handle restores concealment. The CPL0
commit commands used by the driver's own kernel stubs are authenticated by
entry RIP and remain serviced either way. This keeps guest-side leaf
enumeration consistent with bare metal while the console is not running.

## Concealment self-check

Startup verifies concealment with runtime evidence. Before the first VMX
transition each core captures a bare-metal baseline of 36 deterministic CPUID
leaves (identity, cache, topology, feature and extended leaves, the hypervisor
range, the control leaf under a QUERY, STOP and unknown command, and two
out-of-range probes). After the persistent launch the driver re-runs the same
leaves as the guest: every register must match the baseline, which proves
leaf-1 ECX bit 31 clear on bare metal and preserved under a nested-VMX
baseline, and the check also performs detector-style LSTAR and
SYSENTER_EIP/CS/ESP read-modify-write cycles under CLI/STI plus a TSC rate
validation (timed windows against the shared-page interrupt clock, the leaf-15
enumeration, RDMSR(IA32_TSC) and RDTSCP). The VT-x-visible story is verified
too: IA32_FEATURE_CONTROL must read back locked with VMX disabled, and a
CR4.VMXE write must be sticky and restore cleanly, matching firmware with VT-x
disabled. The one irreducible residual, the CPUID VM-exit round trip, is
logged as a measured cycle count instead of being claimed away. A nested VMX
baseline is handled by preserving the outer hypervisor's bit, not by failing.
Any real mismatch fails the driver load with a rollback.

Applied settings survive console reconnect, reset on driver reload, and are not
stored in the filter profile. CPUID Apply/Reset leaves TSC settings unchanged.
Changing VMware's boot-time `hypervisor.cpuid.v0` is a separate operation.

Implementation: [console](../../../user-mode/console/processor.c),
[rule contract](../../../shared/processor_config.h),
[CPUID handler](../../../hypervisor/src/vmexit.c),
[control gating](../../../hypervisor/src/persist.c).

## Recorded example

These captures show the physical Windows 11 test session.
See the [session manifest](../../../assets/capture-manifest.md) for environment and reproduction details.

### CPUID apply and reset

A live vendor query changes to VelumLabDemo and returns to the default identity
after Reset/Apply. The capture predates the concealment baseline: defaults now
restore the genuine identity rather than the earlier Velum vendor string. The GIF
presents the captured states in chronological order.

![CPUID apply and reset](../../../assets/demos/06-cpuid-apply-reset.gif)
