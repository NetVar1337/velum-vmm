// hypervisor/include/stealth.h
#pragma once
#include <ntddk.h>

// Self-hiding for the loaded driver image. StealthHideDriver runs once at the
// end of a successful DriverEntry: it unlinks the driver's loader entry from
// the loaded-module lists (so SystemModuleInformation / EnumDeviceDrivers /
// driverquery no longer report velum.sys) and removes \Driver\Velum from the
// \Driver object directory (so WinObj and object-directory walks no longer
// show it). StealthRepublishDriver restores the object-directory entry when
// shutdown completes: NtUnloadDriver and SCM stop resolve the driver by name,
// so the entry must be visible again for the unload handshake to find it.
// The module-list unlink is one-way; the loader's own unload path removes the
// entry through its saved pointers and tolerates the self-linked lists.
// Both functions run at PASSIVE_LEVEL.
NTSTATUS StealthHideDriver(PDRIVER_OBJECT DriverObject);
VOID StealthRepublishDriver(VOID);
