// hypervisor/include/persist.h
#pragma once
#include <ntddk.h>
#include "control.h"

// persistent virtualization. After PersistLaunchAllCores, Windows runs
// as the guest on every core and the VM-exit handler services every exit until
// PersistShutdownAllCores. This is the production hypervisor model (SDM Vol. 3C
// 25/27; the OS is the guest, the VMM is the host).

// Shutdown VMCALL magic. HvPersistentShutdown sets RAX to this before VMCALL;
// the handler recognizes it and VMCLEAR + VMXOFF the core (SDM Vol. 3C 25.2).
// Reads as "SHUT" (bytes S,H,U,T low-to-high); distinct from 0xDEADBEEF/0xCAFEBABE.
#define PERSIST_SHUTDOWN_MAGIC 0x54554853ull

// Global flag: 1 once the persistent launch has begun (Windows is the guest).
extern volatile LONG g_PersistActive;

// CPUID control-channel concealment. 1 while no administrative console is
// attached: the unauthenticated QUERY/STOP requests and the signature
// response fall through to genuine CPUID values, so guest code probing the
// control leaf observes bare-metal behavior. The CPL0 RIP-authenticated
// commit commands and the shutdown handshake remain serviced. The monitor
// device clears this on IRP_MJ_CREATE and restores it on the last
// IRP_MJ_CLOSE (persist.c owns the value; monitor.c toggles it).
extern volatile LONG g_ControlConcealed;

// Launch a persistent VM on every core (APs first, BSP last). Returns on the BSP
// after every core is a guest. Not re-entrant; on partial failure it shuts down
// already-launched cores and returns an error.
NTSTATUS PersistLaunchAllCores(VOID);

// Shut down the persistent VMs on every core (VMCALL shutdown protocol -> VMXOFF).
// Only valid after PersistLaunchAllCores succeeded; idempotent.
VOID PersistShutdownAllCores(VOID);

// asm entry points (src/vmx.asm).
extern ULONG HvPersistentLaunch(ULONG64 *CallerRspSave); // 0=success, else VMfail code.
extern VOID HvPersistentGuestEntry(VOID);                 // guest continuation label.
extern VOID HvPersistentShutdown(VOID);                   // VMCALLs with the magic.

NTSTATUS PersistAllocate(VOID);
VOID PersistFree(VOID);
VOID PersistPoll(VOID);
// CPUID control leaf. Returns 1 when the request was consumed (the caller
// resumes the guest), 0 when the concealed channel lets it fall through to
// generic genuine-leaf servicing. Never logs, allocates or blocks.
ULONG64 PersistHandleControl(struct _PER_CPU_DATA *Cpu);
ULONG64 PersistPrepareNative(struct _PER_CPU_DATA *Cpu);
__declspec(noreturn) VOID PersistFatal(struct _PER_CPU_DATA *Cpu, ULONG64 Reason);
VOID PersistRootNmi(VOID);
__declspec(noreturn) VOID PersistRootFault(VOID);
VOID PersistAcquire(VOID);
VOID PersistRelease(VOID);
NTSTATUS HvHookControl(ULONG Command, ULONG64 Gpa);
extern VOID HvHookCpuid(VOID);
