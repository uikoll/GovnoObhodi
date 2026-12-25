// C++, file: og_catch.cpp, target: Windows 11 x64, console (MSVC, requireAdministrator)
// Watches for OldRust.exe (launcher) instances, injects og_capture.dll into each
// via og_inject.exe, streams captured events from capture.log.
// OldRust.dll is launched elevated (bootstrap process re-launches itself as
// administrator and exits), so this tool must be elevated too and must not stop
// when the bootstrap process exits — it keeps watching for the elevated instance.
// Capture goes to %LOCALAPPDATA%\OldGuardEmu\capture\ (capture.log + writes.bin).
#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>
#include "hwid_profile.h"

static std::wstring exe_dir() {
    wchar_t p[MAX_PATH]{}; GetModuleFileNameW(nullptr, p, MAX_PATH);
    std::wstring s = p; size_t k = s.find_last_of(L"\\/");
    return k == std::wstring::npos ? L"." : s.substr(0, k);
}

static bool is_elevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION te{}; DWORD cb = sizeof(te), ret = 0;
    BOOL ok = GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &ret);
    CloseHandle(tok);
    return ok && te.TokenIsElevated;
}

static void find_pids(const wchar_t* name, std::vector<DWORD>& out) {
    out.clear();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do { if (_wcsicmp(pe.szExeFile, name) == 0) out.push_back(pe.th32ProcessID); } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

static bool contains(const std::vector<DWORD>& v, DWORD x) {
    for (DWORD d : v) if (d == x) return true;
    return false;
}

static bool event_exists(const wchar_t* name) {
    HANDLE ev = OpenEventW(SYNCHRONIZE, FALSE, name);
    if (!ev) return false;
    CloseHandle(ev);
    return true;
}

int wmain(int, wchar_t**) {
    const std::wstring here = exe_dir();
    const std::wstring inj = og::path_join(here, L"og_inject.exe");
    const std::wstring dll = og::path_join(here, L"og_capture.dll");
    wchar_t buf[1024]{};
    DWORD n = GetEnvironmentVariableW(L"OLDGUARD_EMU_CAPTURE", buf, 1024);
    std::wstring capdir;
    if (n > 0 && n < 1024) capdir = buf;
    else {
        n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, 1024);
        capdir = std::wstring((n > 0 && n < 1024) ? buf : L".") + L"\\OldGuardEmu\\capture";
    }
    const std::wstring logpath = og::path_join(capdir, L"capture.log");

    printf("og_catch: watching for OldRust.exe (stays active across bootstrap -> elevated relaunch)\n");
    printf("capture dir: %ls\n", capdir.c_str());
    if (!is_elevated()) {
        printf("WARNING: process is NOT elevated. OldRust.exe runs as administrator, injection will fail.\n");
        printf("         Close this window and start og_catch.exe via right-click -> Run as administrator.\n");
    } else {
        printf("running elevated: OK\n");
    }
    printf("Steps: 1) if OldRust.exe is already running, leave it; otherwise start it now.\n");
    printf("       2) open launcher window, press Play.\n");
    printf("       3) when [cap] WRITE/THREAD lines appear, close game/launcher and this window.\n\n");

    std::vector<DWORD> injected;
    long long log_off = 0;
    int allocs = 0, writes = 0, threads = 0;
    std::vector<DWORD> pids;

    for (;;) {
        find_pids(L"OldRust.exe", pids);
        for (DWORD pid : pids) {
            if (contains(injected, pid)) continue;
            Sleep(350); // let the fresh process initialize
            printf("found OldRust.exe pid=%lu; injecting og_capture.dll...\n", pid);
            std::wstring cmd = L"\"" + inj + L"\" " + std::to_wstring(pid) + L" \"" + dll + L"\" --event=Local\\OldGuardEmuCaptureReady";
            STARTUPINFOW si{}; si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            DWORD rc = 999;
            if (CreateProcessW(inj.c_str(), &cmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, here.c_str(), &si, &pi)) {
                DWORD wr = WaitForSingleObject(pi.hProcess, 20000);
                if (wr == WAIT_TIMEOUT) { TerminateProcess(pi.hProcess, 998); rc = 998; }
                else GetExitCodeProcess(pi.hProcess, &rc);
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            } else {
                printf("cannot start og_inject.exe (err=%lu)\n", GetLastError());
            }
            if (rc == 0 || event_exists(L"Local\\OldGuardEmuCaptureReady")) {
                injected.push_back(pid);
                printf("capture hooks are ACTIVE in OldRust.exe pid=%lu. Press Play in the launcher.\n", pid);
            } else {
                printf("pid=%lu: inject not ready (rc=%lu) - probably bootstrap exiting, will continue watching.\n", pid, rc);
            }
        }

        // stream new capture.log content
        HANDLE hf = CreateFileW(logpath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hf != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz{};
            if (GetFileSizeEx(hf, &sz)) {
                if (sz.QuadPart < log_off) { log_off = 0; printf("--- capture.log restarted by new instance ---\n"); }
                if (sz.QuadPart > log_off) {
                    LARGE_INTEGER li{}; li.QuadPart = log_off;
                    SetFilePointerEx(hf, li, nullptr, FILE_BEGIN);
                    std::string data((size_t)(sz.QuadPart - log_off), '\0');
                    DWORD rd = 0;
                    if (ReadFile(hf, &data[0], (DWORD)data.size(), &rd, nullptr)) {
                        data.resize(rd);
                        size_t pos = 0;
                        while (pos < data.size()) {
                            size_t e = data.find('\n', pos);
                            if (e == std::string::npos) break;
                            std::string line = data.substr(pos, e - pos);
                            pos = e + 1;
                            while (!line.empty() && line.back() == '\r') line.pop_back();
                            if (!line.empty()) printf("  [cap] %s\n", line.c_str());
                            if (line.rfind("ALLOC\t", 0) == 0) ++allocs;
                            else if (line.rfind("WRITE\t", 0) == 0) ++writes;
                            else if (line.rfind("THREAD\t", 0) == 0) ++threads;
                        }
                        log_off += (long long)pos;
                        fflush(stdout);
                    }
                }
            }
            CloseHandle(hf);
        }
        Sleep(300);
    }
    return 0;
}
