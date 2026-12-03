#include "app.h"
#include <winternl.h>

// Not declared in winternl.h; both are exported by ntdll and usable with
// SeLoadDriverPrivilege. The service key must exist for the duration of the
// call; stealth load deletes it immediately afterwards so no SCM record and
// no persistent registry key ever describe the running driver.
__kernel_entry NTSYSCALLAPI NTSTATUS NTAPI NtLoadDriver(
    _In_ PUNICODE_STRING DriverServiceName);
__kernel_entry NTSYSCALLAPI NTSTATUS NTAPI NtUnloadDriver(
    _In_ PUNICODE_STRING DriverServiceName);

// The transient service key name derives from the machine GUID
// (shared/stealth_names.h): no "Velum" string appears in the registry, the
// object namespace (\Driver\<hex>) or the SCM database, and any later console
// process recomputes the same name for unload.
int AppStealthName(WCHAR *Out)
{
    WCHAR guid[64];
    DWORD size = sizeof(guid);
    LSTATUS error = RegGetValueW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid",
        RRF_RT_REG_SZ, NULL, guid, &size);
    if (error != ERROR_SUCCESS) { AppError("Read machine GUID", error); return 0; }
    HvStealthNameFromGuid((const unsigned short *)guid, (unsigned short *)Out);
    return 1;
}

static int EnableLoadDriverPrivilege(void)
{
    HANDLE token;
    TOKEN_PRIVILEGES privileges;
    LUID luid;
    if (!OpenProcessToken(GetCurrentProcess(),
        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        AppError("Open process token", GetLastError()); return 0;
    }
    if (!LookupPrivilegeValueW(NULL, L"SeLoadDriverPrivilege", &luid)) {
        AppError("Lookup load-driver privilege", GetLastError());
        CloseHandle(token); return 0;
    }
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Luid = luid;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges),
        NULL, NULL) || GetLastError() != ERROR_SUCCESS) {
        AppError("Enable load-driver privilege", GetLastError());
        CloseHandle(token); return 0;
    }
    CloseHandle(token);
    return 1;
}

static int CreateServiceKey(const WCHAR *Name, const WCHAR *ImagePath, HKEY *Key)
{
    WCHAR keyPath[128];
    LSTATUS error;
    if (swprintf_s(keyPath, 128, L"SYSTEM\\CurrentControlSet\\Services\\%s", Name) < 0) {
        puts("[ERROR] Service name is too long."); return 0;
    }
    error = RegCreateKeyExW(HKEY_LOCAL_MACHINE, keyPath, 0,
        NULL, REG_OPTION_NON_VOLATILE, KEY_READ | KEY_WRITE | DELETE, NULL, Key, NULL);
    if (error != ERROR_SUCCESS) { AppError("Create service key", error); return 0; }
    if (ImagePath != NULL) {
        error = RegSetValueExW(*Key, L"ImagePath", 0, REG_SZ,
            (const BYTE *)ImagePath, (DWORD)((wcslen(ImagePath) + 1) * sizeof(WCHAR)));
        if (error != ERROR_SUCCESS) {
            AppError("Write service image path", error);
            RegCloseKey(*Key); *Key = NULL; return 0;
        }
    }
    return 1;
}

static void DeleteServiceKey(const WCHAR *Name)
{
    WCHAR keyPath[128];
    LSTATUS error;
    if (swprintf_s(keyPath, 128, L"SYSTEM\\CurrentControlSet\\Services\\%s", Name) < 0) {
        return;
    }
    error = RegDeleteTreeW(HKEY_LOCAL_MACHINE, keyPath);
    if (error != ERROR_SUCCESS && error != ERROR_FILE_NOT_FOUND) {
        AppError("Delete service key", error);
    }
}

// Stealth load: the service key exists only for the NtLoadDriver call, so SCM
// never learns about the driver and the registry keeps no persistent record.
// The driver hides its module and \Driver entries itself once started.
int AppLoadStealth(const char *DriverPath)
{
    char fullPathA[MAX_PATH];
    WCHAR fullPath[MAX_PATH], imagePath[MAX_PATH + 8];
    WCHAR name[HV_STEALTH_NAME_CHARS + 1];
    WCHAR servicePath[96];
    HKEY key = NULL;
    UNICODE_STRING serviceName;
    NTSTATUS status;
    DWORD length;

    if (DriverPath == NULL) { DriverPath = "velum.sys"; }
    length = GetFullPathNameA(DriverPath, MAX_PATH, fullPathA, NULL);
    if (length == 0 || length >= MAX_PATH) {
        AppError("Resolve driver path", GetLastError()); return 1;
    }
    if (GetFileAttributesA(fullPathA) == INVALID_FILE_ATTRIBUTES) {
        AppError("Driver image not found", GetLastError()); return 1;
    }
    if (MultiByteToWideChar(CP_ACP, 0, fullPathA, -1, fullPath, MAX_PATH) == 0) {
        AppError("Convert driver path", GetLastError()); return 1;
    }
    if (swprintf_s(imagePath, MAX_PATH + 8, L"\\??\\%s", fullPath) < 0) {
        puts("[ERROR] Driver path is too long."); return 1;
    }
    if (AppServiceRunning() != 0) {
        puts("[ERROR] An SCM-registered Velum service exists; remove it first."); return 1;
    }
    if (!AppStealthName(name)) { return 1; }
    if (swprintf_s(servicePath, 96,
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s", name) < 0) {
        puts("[ERROR] Service name is too long."); return 1;
    }
    if (!EnableLoadDriverPrivilege()) { return 1; }
    if (!CreateServiceKey(name, imagePath, &key)) { return 1; }
    RtlInitUnicodeString(&serviceName, servicePath);
    status = NtLoadDriver(&serviceName);
    DeleteServiceKey(name);
    RegCloseKey(key);
    if (status == (NTSTATUS)0xC000010E) { // STATUS_IMAGE_ALREADY_LOADED
        puts("[ERROR] velum.sys is already loaded; use remove first."); return 1;
    }
    if (status < 0) {
        fprintf(stderr, "[ERROR] NtLoadDriver failed (0x%08lX). Check the F7 "
            "unsigned-driver boot session and Memory Integrity state.\n", (ULONG)status);
        return 1;
    }
    printf("[OK] velum.sys loaded from %s; service key deleted.\n", fullPathA);
    puts("[OK] No SCM record exists; use 'velum-console.exe remove' to shut down and unload.");
    return 0;
}

// Unload without SCM: recreate the bare key NtUnloadDriver resolves, then call
// it. DriverUnload is armed by the drain work item once every core reports
// stopped, so retry while that handshake completes.
static int AppUnloadStealth(void)
{
    WCHAR name[HV_STEALTH_NAME_CHARS + 1];
    WCHAR servicePath[96];
    HKEY key = NULL;
    UNICODE_STRING serviceName;
    NTSTATUS status = 0;
    ULONGLONG deadline = GetTickCount64() + 15000;

    if (!AppStealthName(name)) { return 1; }
    if (swprintf_s(servicePath, 96,
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s", name) < 0) {
        puts("[ERROR] Service name is too long."); return 1;
    }
    if (!EnableLoadDriverPrivilege()) { return 1; }
    if (!CreateServiceKey(name, NULL, &key)) { return 1; }
    RtlInitUnicodeString(&serviceName, servicePath);
    for (;;) {
        status = NtUnloadDriver(&serviceName);
        if (status >= 0) { break; }
        if (status == (NTSTATUS)0xC0000034) { // STATUS_OBJECT_NAME_NOT_FOUND
            DeleteServiceKey(name);
            RegCloseKey(key);
            puts("[OK] Velum is already removed.");
            return 0;
        }
        if (status != (NTSTATUS)0xC0000010 || // STATUS_INVALID_DEVICE_REQUEST
            GetTickCount64() >= deadline) {
            fprintf(stderr, "[ERROR] NtUnloadDriver failed (0x%08lX).\n", (ULONG)status);
            DeleteServiceKey(name);
            RegCloseKey(key);
            return 1;
        }
        Sleep(100);
    }
    DeleteServiceKey(name);
    RegCloseKey(key);
    puts("[OK] Velum unloaded; no service record remains.");
    return 0;
}

// 1 = the Velum driver service exists and is executing (any non-stopped
// state), 0 = missing or stopped (the hypervisor cannot be running),
// -1 = the state could not be determined. Used by the shutdown flow to
// distinguish an idle machine from a running-but-unreachable driver.
int AppServiceRunning(void)
{
    SC_HANDLE manager, service;
    SERVICE_STATUS_PROCESS state;
    DWORD bytes;
    int running = -1;
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!manager) { return -1; }
    service = OpenServiceW(manager, L"Velum", SERVICE_QUERY_STATUS);
    if (!service) {
        running = GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST ? 0 : -1;
        CloseServiceHandle(manager);
        return running;
    }
    if (QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (LPBYTE)&state, sizeof(state), &bytes)) {
        running = state.dwCurrentState != SERVICE_STOPPED;
    }
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return running;
}

int AppRemoveService(void)
{
    SC_HANDLE manager, service;
    SERVICE_STATUS_PROCESS state;
    SERVICE_STATUS response;
    DWORD bytes, error;
    ULONGLONG deadline = GetTickCount64() + 15000;
    int result = 1;
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!manager) { AppError("Open service manager", GetLastError()); return 1; }
    service = OpenServiceW(manager, L"Velum", SERVICE_QUERY_STATUS | SERVICE_STOP | DELETE);
    if (!service) {
        error = GetLastError();
        CloseServiceHandle(manager);
        if (error == ERROR_SERVICE_DOES_NOT_EXIST) {
            // Stealth-loaded driver: no SCM record; unload through ntdll.
            return AppUnloadStealth();
        }
        AppError("Open Velum", error); return 1;
    }
    for (;;) {
        if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (LPBYTE)&state, sizeof(state), &bytes)) {
            AppError("Query Velum", GetLastError()); goto Done;
        }
        if (state.dwServiceType != SERVICE_KERNEL_DRIVER) {
            puts("[ERROR] Velum is not a kernel-driver service; refusing to modify it."); goto Done;
        }
        if (state.dwCurrentState == SERVICE_STOPPED) { break; }
        if (GetTickCount64() >= deadline) { puts("[ERROR] Driver stop timed out; service was not deleted."); goto Done; }
        if (state.dwCurrentState != SERVICE_STOP_PENDING &&
            !ControlService(service, SERVICE_CONTROL_STOP, &response)) {
            error = GetLastError();
            // The worker enables DriverUnload shortly after all CPUs leave VMX.
            if (error != ERROR_INVALID_SERVICE_CONTROL && error != ERROR_SERVICE_CANNOT_ACCEPT_CTRL &&
                error != ERROR_SERVICE_NOT_ACTIVE) {
                AppError("Stop Velum", error); goto Done;
            }
        }
        Sleep(100);
    }
    puts("[OK] Velum stopped.");
    if (!DeleteService(service)) {
        error = GetLastError();
        if (error != ERROR_SERVICE_MARKED_FOR_DELETE) { AppError("Delete Velum", error); goto Done; }
    }
    puts("[OK] Velum marked for deletion. Removal completes after remaining service handles close.");
    result = 0;
Done:
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return result;
}
