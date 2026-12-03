#pragma once
// CPUID ABI: EAX=leaf, ECX=command, RDX=challenge nonce. Stop is asynchronous;
// QUERY reports state. QUERY/STOP (and any signature answer) require RDX to
// carry the per-load nonce from IOCTL_HV_CONTROL_NONCE; without it the leaf
// falls through to genuine hardware values even while a console is attached.
// The RIP-bound kernel-stub commands (0x8000000x) need no nonce.
#define HV_CONTROL_LEAF 0x4D794856u
#define HV_CONTROL_QUERY 0u
#define HV_CONTROL_STOP 1u
#define HV_CONTROL_SIGNATURE 0x7648794Du
#define HV_STATE_STOPPED 0
#define HV_STATE_STARTING 1
#define HV_STATE_RUNNING 2
#define HV_STATE_STOP_REQUESTED 3
#define HV_STATE_STOPPING 4
#define HV_CONTROL_LEAVE_CORE 0x80000001u
#define HV_CONTROL_HOOK_COMMIT 0x80000002u
#define HV_CONTROL_HOOK_REMOVE 0x80000003u
#define HV_CONTROL_EPT_RESTORE 0x80000004u
#define HV_CONTROL_PROCESSOR_COMMIT 0x80000005u
