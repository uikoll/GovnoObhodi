// C++, file: og_capture_dll.cpp, target: Windows 11 x64, MSVC (/MT /LD)
// Injected into OldRust.exe (launcher) BEFORE pressing Play. Hooks the launcher's
// cross-process memory APIs so the OldGuard native image and core blob that the
// launcher downloads and writes into RustClient.exe are saved to disk:
//   %LOCALAPPDATA%\OldGuardEmu\capture\capture.log   event lines
//   %LOCALAPPDATA%\OldGuardEmu\capture\writes.bin    raw WriteProcessMemory data
// Event format (tab-separated):
//   ALLOC   <pid> <addr> <size> <prot>
//   WRITE   <pid> <addr> <size> <bin_offset>
//   PROTECT <pid> <addr> <size> <prot>
//   THREAD  <pid> <start> <param>
// No network I/O. Creates event Local\OldGuardEmuCaptureReady when hooks are set.
#include <windows.h>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include "MinHook.h"
#include "hwid_profile.h"

static SRWLOCK g_lock = SRWLOCK_INIT;
static HANDLE g_log = INVALID_HANDLE_VALUE;
static HANDLE g_bin = INVALID_HANDLE_VALUE;
static volatile bool g_ready = false;
static HANDLE g_ready_event = nullptr;
static std::wstring g_dir;

static void append_raw(const char* line, int n) {
    if (n <= 0 || g_log == INVALID_HANDLE_VALUE) return;
    AcquireSRWLockExclusive(&g_lock);
    DWORD w = 0;
    WriteFile(g_log, line, (DWORD)n, &w, nullptr);
    ReleaseSRWLockExclusive(&g_lock);
}

static void eventf(const char* fmt, ...) {
    char buf[512];
    va_list ap; va_start(ap, fmt);
    int n = _vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    if (n > 0) append_raw(buf, n);
}

// ── hooks ──────────────────────────────────────────────────────────────────
typedef LPVOID (WINAPI* PFN_VirtualAllocEx)(HANDLE, LPVOID, SIZE_T, DWORD, DWORD);
typedef BOOL (WINAPI* PFN_WriteProcessMemory)(HANDLE, LPVOID, LPCVOID, SIZE_T, SIZE_T*);
typedef BOOL (WINAPI* PFN_VirtualProtectEx)(HANDLE, LPVOID, SIZE_T, DWORD, PDWORD);
typedef HANDLE (WINAPI* PFN_CreateRemoteThread)(HANDLE, LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
typedef HANDLE (WINAPI* PFN_CreateRemoteThreadEx)(HANDLE, LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPPROC_THREAD_ATTRIBUTE_LIST, LPDWORD);

static PFN_VirtualAllocEx o_VirtualAllocEx = nullptr;
static PFN_WriteProcessMemory o_WriteProcessMemory = nullptr;
static PFN_VirtualProtectEx o_VirtualProtectEx = nullptr;
static PFN_CreateRemoteThread o_CreateRemoteThread = nullptr;
static PFN_CreateRemoteThreadEx o_CreateRemoteThreadEx = nullptr;

static DWORD handle_pid(HANDLE h) {
    DWORD pid = (h == nullptr || h == INVALID_HANDLE_VALUE) ? 0 : GetProcessId(h);
    return pid;
}

static LPVOID WINAPI det_VirtualAllocEx(HANDLE h, LPVOID addr, SIZE_T size, DWORD type, DWORD prot) {
    LPVOID r = o_VirtualAllocEx(h, addr, size, type, prot);
    if (g_ready)
        eventf("ALLOC\t%lu\t%p\t%zu\t0x%lx\n", (unsigned long)handle_pid(h), r, (size_t)size, (unsigned long)prot);
    return r;
}

static BOOL WINAPI det_WriteProcessMemory(HANDLE h, LPVOID base, LPCVOID buf, SIZE_T size, SIZE_T* written) {
    BOOL r = o_WriteProcessMemory(h, base, buf, size, written);
    if (r && g_ready && buf && size > 0 && size <= 64ull * 1024 * 1024) {
        SIZE_T w = written ? *written : size;
        if (w > 0 && w <= size) {
            LARGE_INTEGER pos{};
            char line[192];
            int n = 0;
            AcquireSRWLockExclusive(&g_lock);
            if (g_bin != INVALID_HANDLE_VALUE) {
                SetFilePointerEx(g_bin, pos, &pos, FILE_END);
                DWORD wr = 0;
                if (!WriteFile(g_bin, buf, (DWORD)w, &wr, nullptr)) {
                    pos.QuadPart = -1;
                }
            } else pos.QuadPart = -1;
            if (g_log != INVALID_HANDLE_VALUE) {
                n = _snprintf_s(line, sizeof(line), _TRUNCATE, "WRITE\t%lu\t%p\t%zu\t%lld\n",
                                (unsigned long)handle_pid(h), base, (size_t)w, (long long)pos.QuadPart);
                if (n > 0) { DWORD wr2 = 0; WriteFile(g_log, line, (DWORD)n, &wr2, nullptr); }
            }
            ReleaseSRWLockExclusive(&g_lock);
        }
    }
    return r;
}

static BOOL WINAPI det_VirtualProtectEx(HANDLE h, LPVOID base, SIZE_T size, DWORD prot, PDWORD old) {
    BOOL r = o_VirtualProtectEx(h, base, size, prot, old);
    if (r && g_ready)
        eventf("PROTECT\t%lu\t%p\t%zu\t0x%lx\n", (unsigned long)handle_pid(h), base, (size_t)size, (unsigned long)prot);
    return r;
}

static HANDLE WINAPI det_CreateRemoteThread(HANDLE h, LPSECURITY_ATTRIBUTES sa, SIZE_T stack, LPTHREAD_START_ROUTINE start, LPVOID param, DWORD flags, LPDWORD tid) {
    HANDLE r = o_CreateRemoteThread(h, sa, stack, start, param, flags, tid);
    if (g_ready)
        eventf("THREAD\t%lu\t%p\t%p\n", (unsigned long)handle_pid(h), (void*)start, param);
    return r;
}

static HANDLE WINAPI det_CreateRemoteThreadEx(HANDLE h, LPSECURITY_ATTRIBUTES sa, SIZE_T stack, LPTHREAD_START_ROUTINE start, LPVOID param, DWORD flags, LPPROC_THREAD_ATTRIBUTE_LIST attrs, LPDWORD tid) {
    HANDLE r = o_CreateRemoteThreadEx(h, sa, stack, start, param, flags, attrs, tid);
    if (g_ready)
        eventf("THREAD\t%lu\t%p\t%p\n", (unsigned long)handle_pid(h), (void*)start, param);
    return r;
}

template <typename T>
static bool hook_one(const wchar_t* dll, const char* name, void* detour, T* orig) {
    HMODULE h = GetModuleHandleW(dll);
    if (!h) h = LoadLibraryW(dll);
    if (!h) { eventf("HOOK_FAIL\t%ls!%hs\tmodule\n", dll, name); return false; }
    FARPROC fn = GetProcAddress(h, name);
    if (!fn) { eventf("HOOK_FAIL\t%ls!%hs\texport\n", dll, name); return false; }
    MH_STATUS st = MH_CreateHook((LPVOID)fn, detour, (LPVOID*)orig);
    if (st != MH_OK) { eventf("HOOK_FAIL\t%hs\tcreate=%d\n", name, (int)st); return false; }
    st = MH_EnableHook((LPVOID)fn);
    if (st != MH_OK) { eventf("HOOK_FAIL\t%hs\tenable=%d\n", name, (int)st); return false; }
    return true;
}

template <typename T>
static bool hook_any(const wchar_t* const* dlls, int ndlls, const char* name, void* detour, T* orig) {
    for (int i = 0; i < ndlls; ++i) {
        HMODULE h = GetModuleHandleW(dlls[i]);
        if (!h) h = LoadLibraryW(dlls[i]);
        if (h && GetProcAddress(h, name)) return hook_one<T>(dlls[i], name, detour, orig);
    }
    eventf("HOOK_FAIL\t%hs\tnot_found\n", name);
    return false;
}

static DWORD WINAPI init_thread(LPVOID) {
    // capture dir: %OLDGUARD_EMU_CAPTURE% or %LOCALAPPDATA%\OldGuardEmu\capture
    wchar_t buf[1024]{};
    DWORD n = GetEnvironmentVariableW(L"OLDGUARD_EMU_CAPTURE", buf, 1024);
    if (n > 0 && n < 1024) g_dir = buf;
    else {
        n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, 1024);
        std::wstring base = (n > 0 && n < 1024) ? buf : L".";
        g_dir = base + L"\\OldGuardEmu\\capture";
    }
    og::ensure_dir(g_dir);

    g_log = CreateFileW(og::path_join(g_dir, L"capture.log").c_str(), FILE_APPEND_DATA,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    g_bin = CreateFileW(og::path_join(g_dir, L"writes.bin").c_str(), GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    eventf("CAPTURE\t%lu\t%ls\n", (unsigned long)GetCurrentProcessId(), g_dir.c_str());

    if (MH_Initialize() != MH_OK) eventf("HOOK_FAIL\tMH_Initialize\n");
    int ok = 0, fail = 0;
    const wchar_t* kdlls[] = { L"kernelbase.dll", L"kernel32.dll" };
    if (hook_any<PFN_VirtualAllocEx>(kdlls, 2, "VirtualAllocEx", (void*)det_VirtualAllocEx, &o_VirtualAllocEx)) ++ok; else ++fail;
    if (hook_any<PFN_WriteProcessMemory>(kdlls, 2, "WriteProcessMemory", (void*)det_WriteProcessMemory, &o_WriteProcessMemory)) ++ok; else ++fail;
    if (hook_any<PFN_VirtualProtectEx>(kdlls, 2, "VirtualProtectEx", (void*)det_VirtualProtectEx, &o_VirtualProtectEx)) ++ok; else ++fail;
    if (hook_any<PFN_CreateRemoteThread>(kdlls, 2, "CreateRemoteThread", (void*)det_CreateRemoteThread, &o_CreateRemoteThread)) ++ok; else ++fail;
    if (hook_any<PFN_CreateRemoteThreadEx>(kdlls, 2, "CreateRemoteThreadEx", (void*)det_CreateRemoteThreadEx, &o_CreateRemoteThreadEx)) ++ok; else ++fail;
    eventf("HOOKS\tok=%d\tfail=%d\n", ok, fail);

    g_ready = true;
    g_ready_event = CreateEventW(nullptr, TRUE, TRUE, L"Local\\OldGuardEmuCaptureReady");
    eventf("READY\tevent=%d\n", g_ready_event ? 1 : 0);
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        HANDLE t = CreateThread(nullptr, 0, init_thread, nullptr, 0, nullptr);
        if (t) CloseHandle(t);
    }
    return TRUE;
}
