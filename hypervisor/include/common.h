// hypervisor/include/common.h
#pragma once
#include <ntddk.h>
#include <intrin.h>
#include "percpu.h"

// Neutral pool tags: no shared suffix or product-derived pattern that a pool
// scan could attribute to this driver family.
#define PER_CPU_TAG 'NcoP'
#define HOST_STACK_TAG 'NcoS'

// HV_QUIET (build.bat stealth) compiles out all kernel debug output; guest
// software with debug privileges can otherwise read the startup/shutdown
// narrative from the debug stream. HV_ERROR stays compiled in only for
// diagnostic builds, where failures must be attributable.
#if defined(HV_QUIET)
#define HV_ERROR(...) ((VOID)0)
#define HV_INFO(...) ((VOID)0)
#else
#define HV_ERROR(...) ((VOID)DbgPrintEx(DPFLTR_IHVDRIVER_ID, \
    DPFLTR_ERROR_LEVEL, __VA_ARGS__))
#define HV_INFO(...) ((VOID)DbgPrintEx(DPFLTR_IHVDRIVER_ID, \
    DPFLTR_INFO_LEVEL, __VA_ARGS__))
#endif

extern PPER_CPU_DATA g_PerCpuData[MAXIMUM_PROCESSORS];
extern ULONG g_CpuCount;
extern volatile LONG g_VmxFailureCount;

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD DriverUnload;
