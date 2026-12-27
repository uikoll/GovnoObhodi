// C++, file: main.cpp, target: Windows 10/11 x64, MSVC 14.51
// CompanyRust Antivirus - native Windows GUI scanner/cleaner for CompanyRust client,
// CompanyGuard anti-cheat, launcher traces and spy modules (PlayerHWID/FixServer/CDiscordRPC).
// Also: immunity (hosts + firewall block of magixguard/CompanyRust IPs) and background process guard.
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d2d1.h>
#include <dwrite.h>
#include <dwmapi.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <wrl/client.h>
#include <string>
#include <vector>
#include <deque>
#include <set>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <cstdarg>

#pragma comment(lib, "d2d1.lib")
#pragma comment(lib, "dwrite.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")

using Microsoft::WRL::ComPtr;

static constexpr int WND_W = 1120;
static constexpr int WND_H = 800;
static constexpr float CARD_R = 16.0f;

enum ThreatType {
    TT_PROCESS = 0, TT_SERVICE, TT_TASK, TT_FIREWALL, TT_HOSTS, TT_HOSTSBAK,
    TT_REGKEY, TT_REGVAL, TT_FILE, TT_DIR
};
static int type_rank(int t) {
    switch (t) {
    case TT_PROCESS: return 0; case TT_SERVICE: return 1; case TT_TASK: return 2;
    case TT_FIREWALL: return 3; case TT_HOSTS: return 4; case TT_HOSTSBAK: return 5;
    case TT_REGKEY: return 6; case TT_REGVAL: return 7; case TT_FILE: return 8; default: return 9;
    }
}

struct Threat {
    int type = TT_FILE;
    std::wstring name, detail, path, arg, arg2, regSub, regVal;
    HKEY hive = nullptr;
    DWORD pid = 0;
    bool fixed = false;
    std::wstring fixResult;
};

struct LogLine { std::wstring text; int kind; };
struct HitBox { int id; float x, y, w, h; };
enum HitId { H_NONE = 0, H_MIN, H_CLOSE, H_SCAN, H_FIX, H_AUTODEFEND, H_IMMUNE };

static HWND g_hwnd = nullptr;
static ComPtr<ID2D1Factory> g_d2d;
static ComPtr<ID2D1HwndRenderTarget> g_rt;
static ComPtr<ID2D1SolidColorBrush> g_brush;
static ComPtr<IDWriteFactory> g_dw;
static ComPtr<IDWriteTextFormat> F_TITLE, F_HERO, F_H2, F_BODY, F_BODY_B, F_SMALL, F_SMALL_B, F_BTN, F_BTN_S, F_CHIP, F_MONO, F_MONO_S, F_ICON, F_LOGO;

static std::vector<Threat> g_threats;
static std::vector<std::wstring> g_gameDirs;
static std::deque<LogLine> g_log;
static std::vector<HitBox> g_hits;
static int g_hot = 0;
static bool g_scanning = false;
static bool g_scanned = false;
static bool g_autodefend = false;
static bool g_immune = false;
static bool g_admin = false;
static std::wstring g_lastScanTime;
static int g_scroll = 0;
static std::set<DWORD> g_killedPids;
static ULONGLONG g_lastWatch = 0;

static void invalidate() { if (g_hwnd) InvalidateRect(g_hwnd, nullptr, FALSE); }
static void add_log(const std::wstring& s, int kind = 0);

// ---------------------------------------------------------------- text helpers
static std::wstring fmtw(const wchar_t* fmt, ...) {
    wchar_t buf[2048]{};
    va_list ap; va_start(ap, fmt);
    _vsnwprintf_s(buf, _TRUNCATE, fmt, ap);
    va_end(ap);
    return buf;
}
static std::wstring now_hms() {
    SYSTEMTIME st{}; GetLocalTime(&st);
    return fmtw(L"%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
}
static std::wstring lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}
static bool contains_ci(const std::wstring& hay, const wchar_t* needle) {
    return lower(hay).find(lower(needle)) != std::wstring::npos;
}
static bool contains_any(const std::wstring& hayLower, std::initializer_list<const wchar_t*> needles) {
    for (auto n : needles) if (hayLower.find(lower(n)) != std::wstring::npos) return true;
    return false;
}
static bool file_exists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}
static bool dir_exists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}
static std::wstring path_join(const std::wstring& a, const std::wstring& b) {
    if (a.empty()) return b;
    wchar_t last = a.back();
    return (last == L'\\' || last == L'/') ? a + b : a + L"\\" + b;
}
static std::wstring dir_of(const std::wstring& p) {
    size_t k = p.find_last_of(L"\\/");
    return k == std::wstring::npos ? L"" : p.substr(0, k);
}
static std::wstring name_of(const std::wstring& p) {
    size_t k = p.find_last_of(L"\\/");
    return k == std::wstring::npos ? p : p.substr(k + 1);
}
static std::wstring file_ext_lower(const std::wstring& n) {
    size_t k = n.find_last_of(L'.');
    return k == std::wstring::npos ? L"" : lower(n.substr(k));
}
static std::wstring get_env(const wchar_t* n) {
    wchar_t b[1024]{}; DWORD r = GetEnvironmentVariableW(n, b, 1024);
    return r ? std::wstring(b) : std::wstring();
}
static bool is_admin() {
    BOOL admin = FALSE; PSID sid = nullptr; SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0,0,0,0,0,0, &sid)) {
        CheckTokenMembership(nullptr, sid, &admin);
        FreeSid(sid);
    }
    return admin != FALSE;
}

// ---------------------------------------------------------------- fs helpers
static bool read_file_wide(const std::wstring& path, std::wstring& out) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{}; GetFileSizeEx(h, &sz);
    if (sz.QuadPart > 8 * 1024 * 1024) { CloseHandle(h); return false; }
    std::string data((size_t)sz.QuadPart, 0);
    DWORD rd = 0; ReadFile(h, &data[0], (DWORD)data.size(), &rd, nullptr); CloseHandle(h); data.resize(rd);
    if (data.size() >= 2 && (BYTE)data[0] == 0xFF && (BYTE)data[1] == 0xFE) {
        out.assign((const wchar_t*)(data.data() + 2), (data.size() - 2) / 2); return true;
    }
    if (data.size() >= 3 && (BYTE)data[0] == 0xEF && (BYTE)data[1] == 0xBB && (BYTE)data[2] == 0xBF) data.erase(0, 3);
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data.data(), (int)data.size(), nullptr, 0);
    if (n > 0) { out.resize(n); MultiByteToWideChar(CP_UTF8, 0, data.data(), (int)data.size(), &out[0], n); return true; }
    n = MultiByteToWideChar(CP_ACP, 0, data.data(), (int)data.size(), nullptr, 0);
    if (n > 0) { out.resize(n); MultiByteToWideChar(CP_ACP, 0, data.data(), (int)data.size(), &out[0], n); }
    return true;
}
static bool write_file_bytes(const std::wstring& path, const void* data, size_t n) {
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wr = 0; BOOL ok = WriteFile(h, data, (DWORD)n, &wr, nullptr); CloseHandle(h);
    return ok && wr == n;
}
static bool delete_tree(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return true;
    if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) { SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL); return DeleteFileW(path.c_str()) != 0; }
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((path + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            std::wstring child = path + L"\\" + fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) { SetFileAttributesW(child.c_str(), FILE_ATTRIBUTE_NORMAL); RemoveDirectoryW(child.c_str()); }
                else delete_tree(child);
            } else { SetFileAttributesW(child.c_str(), FILE_ATTRIBUTE_NORMAL); DeleteFileW(child.c_str()); }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    return RemoveDirectoryW(path.c_str()) != 0;
}
static DWORD run_hidden(const std::wstring& cmdline, DWORD timeout_ms = 20000) {
    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end()); buf.push_back(0);
    STARTUPINFOW si{ sizeof(si) }; PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return 0xFFFFFFFF;
    DWORD wr = WaitForSingleObject(pi.hProcess, timeout_ms);
    if (wr == WAIT_TIMEOUT) { TerminateProcess(pi.hProcess, 0xFFFFFFFE); }
    DWORD ec = 0xFFFFFFFF; GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return ec;
}

// ---------------------------------------------------------------- registry helpers
static bool reg_key_exists(HKEY hive, const std::wstring& sub) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(hive, sub.c_str(), 0, KEY_READ, &k) != ERROR_SUCCESS) return false;
    RegCloseKey(k); return true;
}
static bool reg_query_sz(HKEY hive, const std::wstring& sub, const wchar_t* value, std::wstring& out) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(hive, sub.c_str(), 0, KEY_READ, &k) != ERROR_SUCCESS) return false;
    wchar_t buf[2048]{}; DWORD cb = sizeof(buf), type = 0;
    LONG r = RegQueryValueExW(k, value, nullptr, &type, (LPBYTE)buf, &cb);
    RegCloseKey(k);
    if (r != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) return false;
    buf[2047] = 0; out = buf; return true;
}
static bool reg_enum_values_str(HKEY hive, const std::wstring& sub, std::vector<std::pair<std::wstring, std::wstring>>& out) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(hive, sub.c_str(), 0, KEY_READ, &k) != ERROR_SUCCESS) return false;
    for (DWORD i = 0;; ++i) {
        wchar_t name[512]{}; DWORD nlen = 512, type = 0, sz = 0;
        LONG r = RegEnumValueW(k, i, name, &nlen, nullptr, &type, nullptr, &sz);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) continue;
        if ((type == REG_SZ || type == REG_EXPAND_SZ) && sz > 0) {
            std::vector<BYTE> buf(sz + sizeof(wchar_t), 0);
            DWORD cb = sz; DWORD t2 = 0;
            if (RegQueryValueExW(k, name, nullptr, &t2, buf.data(), &cb) == ERROR_SUCCESS) {
                out.emplace_back(name, (const wchar_t*)buf.data());
            }
        }
    }
    RegCloseKey(k); return true;
}
static bool reg_enum_subkeys(HKEY hive, const std::wstring& sub, std::vector<std::wstring>& out) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(hive, sub.c_str(), 0, KEY_READ, &k) != ERROR_SUCCESS) return false;
    for (DWORD i = 0;; ++i) {
        wchar_t name[512]{}; DWORD len = 512;
        LONG r = RegEnumKeyExW(k, i, name, &len, nullptr, nullptr, nullptr, nullptr);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r == ERROR_SUCCESS) out.emplace_back(name);
    }
    RegCloseKey(k); return true;
}

// ---------------------------------------------------------------- scan
static void add_threat(Threat t) {
    for (auto& x : g_threats)
        if (x.type == t.type && x.path == t.path && x.arg == t.arg && x.regVal == t.regVal && x.pid == t.pid) return;
    g_threats.push_back(std::move(t));
}

static bool is_game_dir(const std::wstring& dir) {
    if (dir_exists(path_join(dir, L"RustClient_Data\\CompanyNative"))) return true;
    if (file_exists(path_join(dir, L"RustClient_Data\\Plugins\\x86_64\\CompanyNetworkClient.cfg"))) return true;
    if (file_exists(path_join(dir, L"BepInEx\\plugins\\COMPANY.dll"))) return true;
    return false;
}
static bool in_game_dirs(const std::wstring& pathLower) {
    for (auto& g : g_gameDirs) if (pathLower.find(lower(g)) != std::wstring::npos) return true;
    return false;
}
static bool skip_walk_dir(const std::wstring& n) {
    static const wchar_t* k[] = { L"windows", L"users", L"$recycle.bin", L"system volume information", L"perflogs", L"msocache",
        L"recovery", L"documents and settings", L"config.msi", L"node_modules", L".git", L"appdata", L"application data",
        L"local settings", L"program files", L"program files (x86)", L"programdata", L"windowsapps", L"$windows.~bt", L"$windows.~ws" };
    std::wstring l = lower(n);
    for (auto s : k) if (l == s) return true;
    return false;
}
static void scan_dir_tree(const std::wstring& dir, int depth, std::vector<std::wstring>& visited) {
    if (dir.empty()) return;
    std::wstring dl = lower(dir);
    for (auto& v : visited) if (v == dl) return;
    visited.push_back(dl);

    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(path_join(dir, L"*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    std::vector<std::wstring> subdirs;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        std::wstring full = path_join(dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            if (skip_walk_dir(fd.cFileName)) continue;
            if (is_game_dir(full)) {
                Threat t; t.type = TT_DIR; t.name = L"CompanyRust — игровой клиент с античитом";
                t.detail = full + L"  (RustClient_Data\\CompanyNative / CompanyGuard)"; t.path = full;
                add_threat(t); g_gameDirs.push_back(full);
                continue;
            }
            if (depth > 0) subdirs.push_back(full);
        } else {
            std::wstring nl = lower(fd.cFileName);
            if (nl.find(L"companyrustantivirus") != std::wstring::npos || nl.find(L"cg_av") != std::wstring::npos) continue;
            std::wstring ext = file_ext_lower(fd.cFileName);
            if (nl == L"playerhwid.exe" || nl == L"fixserver.exe" || nl == L"cdiscordrpc.exe") {
                Threat t; t.type = TT_FILE;
                if (nl == L"playerhwid.exe") t.name = L"PlayerHWID.exe — стилер / сборщик HWID";
                else if (nl == L"fixserver.exe") t.name = L"FixServer.exe — модуль подмены сервера";
                else t.name = L"CDiscordRPC.exe — модуль CompanyRust";
                t.detail = full; t.path = full; add_threat(t);
            } else if (contains_any(nl, { L"companyrust", L"company_rust", L"companylauncher", L"company launcher", L"oldrust" }) &&
                       (ext == L".exe" || ext == L".rar" || ext == L".zip" || ext == L".7z" || ext == L".msi")) {
                Threat t; t.type = TT_FILE; t.name = L"Установщик / лаунчер CompanyRust";
                t.detail = full; t.path = full; add_threat(t);
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    for (auto& sd : subdirs) scan_dir_tree(sd, depth - 1, visited);
}

// ---------------------------------------------------------------- registry / hosts / firewall / tasks / processes scan
static void check_run_key(HKEY hive, const wchar_t* sub) {
    std::vector<std::pair<std::wstring, std::wstring>> vals;
    if (!reg_enum_values_str(hive, sub, vals)) return;
    for (auto& kv : vals) {
        std::wstring hay = lower(kv.first + L" " + kv.second);
        if (contains_any(hay, { L"companyrust", L"company_rust", L"companylauncher", L"company launcher", L"oldrust", L"playerhwid", L"fixserver", L"cdiscordrpc" })) {
            Threat t; t.type = TT_REGVAL; t.name = L"Автозапуск: " + kv.first;
            t.detail = kv.second; t.hive = hive; t.regSub = sub; t.regVal = kv.first;
            t.path = std::wstring(sub) + L"\\" + kv.first; add_threat(t);
        }
    }
}
static void check_uninstall_key(HKEY hive, const wchar_t* base) {
    std::vector<std::wstring> subs;
    if (!reg_enum_subkeys(hive, base, subs)) return;
    for (auto& s : subs) {
        std::wstring sub = std::wstring(base) + L"\\" + s, dn;
        if (!reg_query_sz(hive, sub, L"DisplayName", dn)) continue;
        if (contains_any(lower(dn), { L"companyrust", L"company rust", L"companylauncher", L"company launcher", L"oldrust" })) {
            Threat t; t.type = TT_REGKEY; t.name = L"Запись удаления: " + dn;
            t.detail = L"HKEY_" + std::wstring(hive == HKEY_LOCAL_MACHINE ? L"LM" : L"CU") + L"\\" + sub;
            t.hive = hive; t.regSub = sub; t.path = sub; add_threat(t);
        }
    }
}
static void check_exclusions(HKEY hive, const wchar_t* sub) {
    std::vector<std::pair<std::wstring, std::wstring>> vals;
    if (!reg_enum_values_str(hive, sub, vals)) return;
    for (auto& kv : vals) {
        std::wstring low = lower(kv.first);
        if (contains_any(low, { L"companyrust", L"company_rust", L"companylauncher", L"oldrust" }) || in_game_dirs(low)) {
            Threat t; t.type = TT_REGVAL; t.name = L"Исключение Defender: " + kv.first;
            t.detail = std::wstring(sub); t.hive = hive; t.regSub = sub; t.regVal = kv.first;
            t.path = std::wstring(sub) + L"\\" + kv.first; add_threat(t);
        }
    }
}
static void scan_registry() {
    check_run_key(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    check_run_key(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce");
    check_run_key(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    check_run_key(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce");
    check_run_key(HKEY_LOCAL_MACHINE, L"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run");
    check_uninstall_key(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall");
    check_uninstall_key(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall");
    check_uninstall_key(HKEY_LOCAL_MACHINE, L"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall");
    const wchar_t* launcherKeys[] = { L"Software\\CompanyLauncher", L"Software\\WOW6432Node\\CompanyLauncher" };
    for (auto k : launcherKeys) {
        if (reg_key_exists(HKEY_LOCAL_MACHINE, k)) {
            Threat t; t.type = TT_REGKEY; t.name = L"Ключ реестра CompanyLauncher";
            t.detail = L"HKLM\\" + std::wstring(k); t.hive = HKEY_LOCAL_MACHINE; t.regSub = k; t.path = k; add_threat(t);
        }
    }
    if (reg_key_exists(HKEY_CURRENT_USER, L"Software\\CompanyLauncher")) {
        Threat t; t.type = TT_REGKEY; t.name = L"Ключ реестра CompanyLauncher";
        t.detail = L"HKCU\\Software\\CompanyLauncher"; t.hive = HKEY_CURRENT_USER; t.regSub = L"Software\\CompanyLauncher";
        t.path = t.regSub; add_threat(t);
    }
    const wchar_t* excl[] = {
        L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths",
        L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes",
        L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths",
        L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Processes"
    };
    for (auto e : excl) check_exclusions(HKEY_LOCAL_MACHINE, e);
    const wchar_t* wer[] = {
        L"SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps\\RustClient.exe",
        L"SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps\\Updater.exe"
    };
    for (auto w : wer) {
        if (reg_key_exists(HKEY_LOCAL_MACHINE, w)) {
            Threat t; t.type = TT_REGKEY; t.name = L"WER LocalDumps: " + name_of(w);
            t.detail = L"HKLM\\" + std::wstring(w) + L" (дампы памяти игры)"; t.hive = HKEY_LOCAL_MACHINE; t.regSub = w; t.path = w; add_threat(t);
        }
    }
}

static std::wstring fw_token(const std::wstring& data, const wchar_t* key) {
    std::wstring lkey = lower(key);
    size_t p = 0;
    while (p <= data.size()) {
        size_t e = data.find(L'|', p); if (e == std::wstring::npos) e = data.size();
        std::wstring tok = data.substr(p, e - p);
        if (lower(tok).rfind(lkey, 0) == 0) return tok.substr(lkey.size());
        if (e == data.size()) break;
        p = e + 1;
    }
    return L"";
}
static void scan_firewall() {
    const wchar_t* sub = L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
    std::vector<std::pair<std::wstring, std::wstring>> vals;
    if (!reg_enum_values_str(HKEY_LOCAL_MACHINE, sub, vals)) return;
    for (auto& kv : vals) {
        std::wstring data = kv.second, low = lower(data);
        std::wstring ruleName = fw_token(data, L"Name="), app = fw_token(data, L"App=");
        bool hit = contains_any(low, { L"companyrust", L"company_rust", L"companylauncher", L"company launcher", L"company rust", L"oldrust" }) || in_game_dirs(lower(app));
        if (!hit) continue;
        Threat t; t.type = TT_FIREWALL;
        t.name = L"Правило брандмауэра: " + (ruleName.empty() ? kv.first : ruleName);
        t.detail = app.empty() ? data.substr(0, 120) : (L"app: " + app);
        t.arg = ruleName; t.arg2 = kv.first; t.path = std::wstring(sub) + L"\\" + kv.first; add_threat(t);
    }
}

static void scan_services() {
    const wchar_t* base = L"SYSTEM\\CurrentControlSet\\Services";
    std::vector<std::wstring> subs;
    if (!reg_enum_subkeys(HKEY_LOCAL_MACHINE, base, subs)) return;
    for (auto& s : subs) {
        std::wstring img;
        if (!reg_query_sz(HKEY_LOCAL_MACHINE, std::wstring(base) + L"\\" + s, L"ImagePath", img)) continue;
        std::wstring low = lower(s + L" " + img);
        if (contains_any(low, { L"companyrust", L"company_rust", L"companylauncher", L"company launcher", L"oldrust", L"playerhwid", L"fixserver" }) || in_game_dirs(lower(img))) {
            Threat t; t.type = TT_SERVICE; t.name = L"Служба: " + s; t.detail = img; t.arg = s;
            t.path = std::wstring(base) + L"\\" + s; add_threat(t);
        }
    }
}

static void scan_tasks_dir(const std::wstring& dir, const std::wstring& rel, int depth) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(path_join(dir, L"*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    std::vector<std::wstring> subs;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        std::wstring full = path_join(dir, fd.cFileName);
        std::wstring r = rel.empty() ? std::wstring(fd.cFileName) : rel + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (depth > 0 && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) scan_tasks_dir(full, r, depth - 1);
        } else {
            std::wstring content;
            read_file_wide(full, content);
            std::wstring hay = lower(r + L" " + content);
            if (contains_any(hay, { L"companyrust", L"company_rust", L"companylauncher", L"company launcher", L"oldrust", L"playerhwid", L"fixserver", L"cdiscordrpc" })) {
                Threat t; t.type = TT_TASK; t.name = L"Задача: " + r; t.detail = full;
                t.arg = L"\\" + r; t.path = full; add_threat(t);
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}
static void scan_tasks() {
    wchar_t sys[MAX_PATH]{}; GetSystemDirectoryW(sys, MAX_PATH);
    scan_tasks_dir(std::wstring(sys) + L"\\Tasks", L"", 2);
}

static std::wstring hosts_path() {
    wchar_t sys[MAX_PATH]{}; GetSystemDirectoryW(sys, MAX_PATH);
    return std::wstring(sys) + L"\\drivers\\etc\\hosts";
}
static bool hosts_line_bad(const std::wstring& line) {
    std::wstring l = lower(line);
    size_t p = l.find_first_not_of(L" \t"); if (p == std::wstring::npos || l[p] == L'#') return false;
    return contains_any(l, { L"magixguard", L"companyrust", L"company_rust", L"companylauncher", L"company launcher", L"oldrust",
                             L"80.242.59.205", L"45.15.185.17", L"45.88.176.32", L"147.45.73.11" });
}
static void scan_hosts() {
    std::wstring hp = hosts_path(), txt;
    if (read_file_wide(hp, txt)) {
        size_t p = 0; bool bad = false;
        while (p <= txt.size()) {
            size_t e = txt.find(L'\n', p); if (e == std::wstring::npos) e = txt.size();
            if (hosts_line_bad(txt.substr(p, e - p))) { bad = true; break; }
            if (e == txt.size()) break; p = e + 1;
        }
        if (bad) { Threat t; t.type = TT_HOSTS; t.name = L"Подменённые записи hosts"; t.detail = hp + L" (домены/IP CompanyRust)"; t.path = hp; add_threat(t); }
    }
    std::wstring bak = path_join(dir_of(hp), L"hosts.companylauncher.bak");
    if (file_exists(bak)) { Threat t; t.type = TT_HOSTSBAK; t.name = L"Бэкап hosts от CompanyLauncher"; t.detail = bak; t.path = bak; add_threat(t); }
}

static std::wstring get_process_path(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return L"";
    wchar_t buf[MAX_PATH * 2]{}; DWORD sz = MAX_PATH * 2;
    std::wstring out;
    if (QueryFullProcessImageNameW(h, 0, buf, &sz) && sz) out = buf;
    CloseHandle(h); return out;
}
static bool proc_is_threat(const std::wstring& nameLower, const std::wstring& path, std::wstring& why) {
    if (nameLower == L"playerhwid.exe" || nameLower == L"fixserver.exe" || nameLower == L"cdiscordrpc.exe") {
        why = L"шпионский / вспомогательный модуль CompanyRust"; return true;
    }
    if (nameLower == L"oldrust.exe") { why = L"лаунчер OldRust"; return true; }
    std::wstring pl = lower(path);
    if (nameLower == L"rustclient.exe") {
        if (contains_any(pl, { L"companyrust", L"company_rust", L"oldrust" }) || in_game_dirs(pl)) { why = L"RustClient под управлением CompanyGuard"; return true; }
        std::wstring d = dir_of(path);
        if (!d.empty() && is_game_dir(d)) { why = L"RustClient из папки CompanyRust"; return true; }
    }
    if (nameLower == L"updater.exe") {
        if (contains_any(pl, { L"companyrust", L"company_rust", L"companylauncher", L"company launcher", L"oldrust" })) { why = L"монитор / лаунчер CompanyRust"; return true; }
        std::wstring d = dir_of(path);
        if (!d.empty() && is_game_dir(d)) { why = L"Updater из папки CompanyRust"; return true; }
    }
    return false;
}
static void scan_processes() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe{ sizeof(pe) };
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0 || pe.th32ProcessID == 4 || pe.th32ProcessID == GetCurrentProcessId()) continue;
            std::wstring nm = lower(pe.szExeFile);
            if (nm != L"rustclient.exe" && nm != L"updater.exe" && nm != L"playerhwid.exe" && nm != L"fixserver.exe" && nm != L"cdiscordrpc.exe" && nm != L"oldrust.exe") continue;
            std::wstring path = get_process_path(pe.th32ProcessID), why;
            if (!proc_is_threat(nm, path, why)) continue;
            Threat t; t.type = TT_PROCESS; t.name = L"Процесс: " + std::wstring(pe.szExeFile);
            t.detail = path + L" · " + why + fmtw(L" (PID %lu)", pe.th32ProcessID); t.pid = pe.th32ProcessID; t.path = path; add_threat(t);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

// ---------------------------------------------------------------- auto-defense
static void watchdog_tick() {
    if (!g_autodefend || g_scanning) return;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe{ sizeof(pe) };
    if (Process32FirstW(snap, &pe)) {
        do {
            DWORD pid = pe.th32ProcessID;
            if (pid == 0 || pid == 4 || pid == GetCurrentProcessId()) continue;
            std::wstring nm = lower(pe.szExeFile);
            if (nm != L"rustclient.exe" && nm != L"updater.exe" && nm != L"playerhwid.exe" && nm != L"fixserver.exe" && nm != L"cdiscordrpc.exe" && nm != L"oldrust.exe") continue;
            std::wstring path = get_process_path(pid), why;
            if (!proc_is_threat(nm, path, why)) continue;
            HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
            if (h) {
                if (TerminateProcess(h, 1)) {
                    if (g_killedPids.insert(pid).second) add_log(fmtw(L"Автозащита: завершён %s (PID %lu) — %s", pe.szExeFile, pid, why.c_str()), 1);
                }
                CloseHandle(h);
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

// ---------------------------------------------------------------- scan orchestration
static void run_scan() {
    if (g_scanning) return;
    g_scanning = true; g_scanned = false; g_scroll = 0;
    invalidate(); UpdateWindow(g_hwnd);
    ULONGLONG t0 = GetTickCount64();
    g_threats.clear(); g_gameDirs.clear();
    std::vector<std::wstring> visited;
    std::wstring up = get_env(L"USERPROFILE"), lad = get_env(L"LOCALAPPDATA"), ad = get_env(L"APPDATA");
    std::wstring pd = get_env(L"ProgramData"), pf = get_env(L"ProgramFiles"), pf86 = get_env(L"ProgramFiles(x86)");
    scan_dir_tree(path_join(up, L"Desktop"), 3, visited);
    scan_dir_tree(path_join(up, L"Downloads"), 2, visited);
    scan_dir_tree(path_join(up, L"Documents"), 2, visited);
    scan_dir_tree(up, 1, visited);
    scan_dir_tree(path_join(lad, L"Programs"), 2, visited);
    scan_dir_tree(pd, 1, visited);
    scan_dir_tree(L"C:\\", 1, visited);
    scan_dir_tree(pf, 1, visited);
    scan_dir_tree(pf86, 1, visited);
    wchar_t drives[512]{}; DWORD dn = GetLogicalDriveStringsW(511, drives);
    for (wchar_t* d = drives; d < drives + dn && *d; d += wcslen(d) + 1) {
        if (towupper(d[0]) == L'C') continue;
        if (GetDriveTypeW(d) == DRIVE_FIXED) { std::wstring r = d; scan_dir_tree(r, 1, visited); }
    }
    struct KnownDir { std::wstring path, label; };
    std::vector<KnownDir> known = {
        { path_join(lad, L"CompanyNative"), L"Кэш и данные CompanyGuard" },
        { path_join(lad, L"CompanyRust"), L"Данные CompanyRust" },
        { path_join(lad, L"CompanyLauncher"), L"Данные CompanyLauncher" },
        { path_join(lad, L"Programs\\CompanyLauncher"), L"CompanyLauncher" },
        { path_join(lad, L"Programs\\CompanyRust"), L"CompanyRust" },
        { path_join(ad, L"com.setfps.company-rust-launcher"), L"Профиль старого лаунчера CompanyRust" },
        { path_join(lad, L"com.setfps.company-rust-launcher"), L"Профиль старого лаунчера CompanyRust" },
        { path_join(pd, L"CompanyLauncher"), L"CompanyLauncher (ProgramData)" },
        { path_join(pd, L"CompanyRust"), L"CompanyRust (ProgramData)" },
        { path_join(pf, L"CompanyLauncher"), L"CompanyLauncher (Program Files)" },
        { path_join(pf, L"CompanyRust"), L"CompanyRust (Program Files)" }
    };
    for (auto& k : known) {
        if (dir_exists(k.path)) {
            bool already = false; for (auto& gd : g_gameDirs) if (_wcsicmp(gd.c_str(), k.path.c_str()) == 0) already = true;
            if (!already) {
                Threat t; t.type = TT_DIR; t.name = L"CompanyRust: " + k.label; t.detail = k.path; t.path = k.path; add_threat(t);
            }
        }
    }
    scan_registry();
    scan_hosts();
    scan_firewall();
    scan_services();
    scan_tasks();
    scan_processes();
    std::stable_sort(g_threats.begin(), g_threats.end(), [](const Threat& a, const Threat& b) {
        int ra = type_rank(a.type), rb = type_rank(b.type);
        if (ra != rb) return ra < rb;
        return lower(a.name) < lower(b.name);
    });
    g_scanning = false; g_scanned = true; g_lastScanTime = now_hms();
    ULONGLONG ms = GetTickCount64() - t0;
    if (g_threats.empty()) add_log(fmtw(L"Проверка завершена за %llu мс: угроз не обнаружено", (unsigned long long)ms), 1);
    else add_log(fmtw(L"Проверка завершена за %llu мс: найдено угроз — %zu", (unsigned long long)ms, g_threats.size()), 2);
    invalidate();
}

// ---------------------------------------------------------------- remediation
static bool hosts_apply_block(bool enable) {
    std::wstring hp = hosts_path(), txt;
    read_file_wide(hp, txt);
    std::vector<std::wstring> lines;
    size_t p = 0;
    while (p <= txt.size()) {
        size_t e = txt.find(L'\n', p); if (e == std::wstring::npos) e = txt.size();
        std::wstring ln = txt.substr(p, e - p); if (!ln.empty() && ln.back() == L'\r') ln.pop_back();
        lines.push_back(ln);
        if (e == txt.size()) break; p = e + 1;
    }
    std::vector<std::wstring> out; bool inb = false;
    for (auto& ln : lines) {
        std::wstring l = lower(ln);
        if (l.find(L"# >>> companyrust antivirus block >>>") != std::wstring::npos) { inb = true; continue; }
        if (l.find(L"# <<< companyrust antivirus block <<<") != std::wstring::npos) { inb = false; continue; }
        if (inb) continue;
        out.push_back(ln);
    }
    while (!out.empty() && out.back().empty()) out.pop_back();
    if (enable) {
        out.push_back(L"");
        out.push_back(L"# >>> CompanyRust Antivirus block >>>");
        static const wchar_t* dom[] = {
            L"magixguard.com", L"magixguard.ru", L"cdn1.magixguard.com", L"cdn2.magixguard.com", L"cdn3.magixguard.com",
            L"cnd1.magixguard.ru", L"cnd2.magixguard.ru", L"cnd3.magixguard.ru",
            L"net1.magixguard.com", L"net2.magixguard.com", L"net3.magixguard.com",
            L"net1.magixguard.ru", L"net2.magixguard.ru", L"net3.magixguard.ru",
            L"api.magixguard.com", L"api.magixguard.ru"
        };
        for (auto d : dom) out.push_back(std::wstring(L"0.0.0.0 ") + d);
        out.push_back(L"# <<< CompanyRust Antivirus block <<<");
    }
    std::wstring text;
    for (auto& ln : out) { text += ln; text += L"\r\n"; }
    std::string narrow;
    for (wchar_t c : text) narrow.push_back(c < 128 ? (char)c : '?');
    return write_file_bytes(hp, narrow.data(), narrow.size());
}
static bool hosts_has_block() {
    std::wstring txt;
    if (!read_file_wide(hosts_path(), txt)) return false;
    return lower(txt).find(L"# >>> companyrust antivirus block >>>") != std::wstring::npos;
}
static void set_immune(bool on) {
    if (!g_admin) { add_log(L"Иммунитет: нужны права администратора — перезапустите программу от имени администратора", 3); return; }
    bool hok = hosts_apply_block(on);
    if (on) {
        run_hidden(L"netsh advfirewall firewall delete rule name=\"CompanyRust Antivirus Block\"");
        DWORD ec = run_hidden(L"netsh advfirewall firewall add rule name=\"CompanyRust Antivirus Block\" dir=out action=block remoteip=80.242.59.205,45.15.185.17,45.88.176.32,147.45.73.11 enable=yes");
        if (ec != 0) add_log(fmtw(L"Брандмауэр: не удалось добавить правило (код %lu)", ec), 2);
    } else {
        run_hidden(L"netsh advfirewall firewall delete rule name=\"CompanyRust Antivirus Block\"");
    }
    g_immune = hosts_has_block();
    if (!hok) add_log(L"Не удалось изменить hosts (нет прав администратора?)", 3);
    add_log(g_immune ? L"Иммунитет включён: hosts-блок magixguard + правило брандмауэра на IP серверов" : L"Иммунитет выключен", g_immune ? 1 : 0);
    invalidate();
}

static bool fix_threat(Threat& t) {
    switch (t.type) {
    case TT_PROCESS: {
        HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, t.pid);
        if (!h) return false;
        BOOL ok = TerminateProcess(h, 1);
        if (ok) WaitForSingleObject(h, 1500);
        CloseHandle(h);
        return ok != FALSE;
    }
    case TT_SERVICE: {
        run_hidden(L"sc stop \"" + t.arg + L"\"", 10000);
        DWORD ec = run_hidden(L"sc delete \"" + t.arg + L"\"", 10000);
        return ec == 0 || ec == 1060;
    }
    case TT_TASK: {
        DWORD ec = run_hidden(L"schtasks /delete /tn \"" + t.arg + L"\" /f", 15000);
        delete_tree(t.path);
        return ec == 0 || !file_exists(t.path);
    }
    case TT_FIREWALL: {
        bool ok = false;
        if (!t.arg.empty()) {
            DWORD ec = run_hidden(L"netsh advfirewall firewall delete rule name=\"" + t.arg + L"\"", 15000);
            if (ec == 0) ok = true;
        }
        HKEY k = nullptr;
        std::wstring sub = L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) {
            if (RegDeleteValueW(k, t.arg2.c_str()) == ERROR_SUCCESS) ok = true;
            RegCloseKey(k);
        }
        return ok;
    }
    case TT_HOSTS:
        return hosts_apply_block(false);
    case TT_HOSTSBAK: {
        std::wstring hp = hosts_path();
        if (file_exists(t.path)) {
            SetFileAttributesW(hp.c_str(), FILE_ATTRIBUTE_NORMAL);
            CopyFileW(t.path.c_str(), hp.c_str(), FALSE);
            SetFileAttributesW(t.path.c_str(), FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(t.path.c_str());
        }
        return !file_exists(t.path);
    }
    case TT_REGKEY:
        return RegDeleteTreeW(t.hive, t.regSub.c_str()) == ERROR_SUCCESS;
    case TT_REGVAL: {
        HKEY k = nullptr;
        if (RegOpenKeyExW(t.hive, t.regSub.c_str(), 0, KEY_SET_VALUE, &k) != ERROR_SUCCESS) return false;
        LONG r = RegDeleteValueW(k, t.regVal.c_str());
        RegCloseKey(k);
        return r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND;
    }
    case TT_FILE:
    case TT_DIR:
        return delete_tree(t.path);
    default: return false;
    }
}
static void fix_all() {
    if (g_scanning) return;
    int unfixed = 0; for (auto& t : g_threats) if (!t.fixed) unfixed++;
    if (!unfixed) { add_log(L"Лечить нечего: угроз нет", 0); return; }
    std::vector<int> order;
    for (int i = 0; i < (int)g_threats.size(); ++i) if (!g_threats[i].fixed) order.push_back(i);
    std::stable_sort(order.begin(), order.end(), [](int a, int b) { return type_rank(g_threats[a].type) < type_rank(g_threats[b].type); });
    int okc = 0, failc = 0;
    for (int idx : order) {
        Threat& t = g_threats[idx];
        bool ok = fix_threat(t);
        t.fixed = ok;
        if (ok) { okc++; add_log(L"Обезврежено: " + t.name, 1); }
        else { failc++; add_log(L"Не удалось: " + t.name + L" (нужны права администратора или объект защищён)", 3); }
    }
    add_log(fmtw(L"Итог: обезврежено %d, ошибок %d", okc, failc), failc ? 2 : 1);
    invalidate();
}

// ---------------------------------------------------------------- D2D UI
static D2D1_COLOR_F C(uint32_t rgb, float a = 1.0f) {
    return D2D1::ColorF(((rgb >> 16) & 0xFF) / 255.0f, ((rgb >> 8) & 0xFF) / 255.0f, (rgb & 0xFF) / 255.0f, a);
}
static const uint32_t COL_TEXT = 0xF1F6FF, COL_SUB = 0xA9B7D4, COL_MUTED = 0x7384A6;
static const uint32_t COL_ACCENT = 0x4FB8FF, COL_GOOD = 0x4ADE9E, COL_WARN = 0xFFB454, COL_BAD = 0xFF5C7A;

static D2D1_ROUNDED_RECT rr(float x, float y, float w, float h, float r) {
    return D2D1::RoundedRect(D2D1::RectF(x, y, x + w, y + h), r, r);
}
static void release_device_res() { g_brush.Reset(); g_rt.Reset(); }
static void create_formats() {
    auto mk = [&](ComPtr<IDWriteTextFormat>& f, const wchar_t* fam, DWRITE_FONT_WEIGHT w, float size,
                  DWRITE_TEXT_ALIGNMENT ta = DWRITE_TEXT_ALIGNMENT_LEADING,
                  DWRITE_PARAGRAPH_ALIGNMENT pa = DWRITE_PARAGRAPH_ALIGNMENT_NEAR) {
        g_dw->CreateTextFormat(fam, nullptr, w, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, size, L"ru-ru", &f);
        if (f) { f->SetTextAlignment(ta); f->SetParagraphAlignment(pa); }
    };
    mk(F_TITLE, L"Segoe UI", DWRITE_FONT_WEIGHT_BOLD, 27.0f);
    mk(F_HERO, L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 19.0f);
    mk(F_H2, L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 16.5f);
    mk(F_BODY, L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, 13.2f);
    mk(F_BODY_B, L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 13.2f);
    mk(F_SMALL, L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, 11.4f);
    mk(F_SMALL_B, L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 11.4f);
    mk(F_BTN, L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 13.2f, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    mk(F_BTN_S, L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 12.0f, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    mk(F_CHIP, L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 10.5f);
    mk(F_MONO, L"Consolas", DWRITE_FONT_WEIGHT_NORMAL, 11.4f);
    mk(F_MONO_S, L"Consolas", DWRITE_FONT_WEIGHT_NORMAL, 10.3f);
    mk(F_ICON, L"Segoe MDL2 Assets", DWRITE_FONT_WEIGHT_NORMAL, 13.0f, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    mk(F_LOGO, L"Segoe UI", DWRITE_FONT_WEIGHT_BOLD, 11.0f, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
}
static bool ensure_rt() {
    if (g_rt) return true;
    if (!g_d2d || !g_hwnd) return false;
    RECT rc{}; GetClientRect(g_hwnd, &rc);
    D2D1_SIZE_U sz = D2D1::SizeU(std::max(1L, rc.right - rc.left), std::max(1L, rc.bottom - rc.top));
    D2D1_RENDER_TARGET_PROPERTIES rtp = D2D1::RenderTargetProperties(
        D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE),
        96.0f, 96.0f, D2D1_RENDER_TARGET_USAGE_NONE, D2D1_FEATURE_LEVEL_DEFAULT);
    HRESULT hr = g_d2d->CreateHwndRenderTarget(rtp, D2D1::HwndRenderTargetProperties(g_hwnd, sz), &g_rt);
    if (FAILED(hr)) return false;
    g_rt->SetDpi(96.0f, 96.0f);
    g_rt->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
    g_rt->CreateSolidColorBrush(D2D1::ColorF(D2D1::ColorF::White), &g_brush);
    return true;
}
static void fill_rr(float x, float y, float w, float h, float r, const D2D1_COLOR_F& c) {
    g_brush->SetColor(c); g_rt->FillRoundedRectangle(rr(x, y, w, h, r), g_brush.Get());
}
static void stroke_rr(float x, float y, float w, float h, float r, const D2D1_COLOR_F& c, float sw = 1.0f) {
    g_brush->SetColor(c); g_rt->DrawRoundedRectangle(rr(x, y, w, h, r), g_brush.Get(), sw);
}
static void fill_circle(float cx, float cy, float rad, const D2D1_COLOR_F& c) {
    g_brush->SetColor(c); g_rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), rad, rad), g_brush.Get());
}
static void line(float x1, float y1, float x2, float y2, const D2D1_COLOR_F& c, float sw = 1.0f) {
    g_brush->SetColor(c); g_rt->DrawLine(D2D1::Point2F(x1, y1), D2D1::Point2F(x2, y2), g_brush.Get(), sw);
}
static void text_draw(IDWriteTextFormat* f, const std::wstring& s, float x, float y, float w, float h, const D2D1_COLOR_F& c, bool ellipsis = false) {
    if (!f) return;
    g_brush->SetColor(c);
    if (!ellipsis) {
        g_rt->DrawTextW(s.c_str(), (UINT32)s.size(), f, D2D1::RectF(x, y, x + w, y + h), g_brush.Get(), D2D1_DRAW_TEXT_OPTIONS_CLIP);
    } else {
        ComPtr<IDWriteTextLayout> lay;
        if (SUCCEEDED(g_dw->CreateTextLayout(s.c_str(), (UINT32)s.size(), f, w, h, &lay))) {
            lay->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
            DWRITE_TRIMMING tr{ DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
            ComPtr<IDWriteInlineObject> sign;
            g_dw->CreateEllipsisTrimmingSign(lay.Get(), &sign);
            lay->SetTrimming(&tr, sign.Get());
            g_rt->DrawTextLayout(D2D1::Point2F(x, y), lay.Get(), g_brush.Get(), D2D1_DRAW_TEXT_OPTIONS_CLIP);
        }
    }
}
static void text_draw(const ComPtr<IDWriteTextFormat>& f, const std::wstring& s, float x, float y, float w, float h, const D2D1_COLOR_F& c, bool ellipsis = false) {
    text_draw(f.Get(), s, x, y, w, h, c, ellipsis);
}
static void add_hit(int id, float x, float y, float w, float h) { g_hits.push_back(HitBox{ id, x, y, w, h }); }
static int hit_at(float mx, float my) {
    for (auto it = g_hits.rbegin(); it != g_hits.rend(); ++it)
        if (mx >= it->x && mx <= it->x + it->w && my >= it->y && my <= it->y + it->h) return it->id;
    return H_NONE;
}
static void draw_shield(float cx, float cy, float s, const D2D1_COLOR_F& col, bool check) {
    ComPtr<ID2D1PathGeometry> pg;
    if (FAILED(g_d2d->CreatePathGeometry(&pg))) return;
    ComPtr<ID2D1GeometrySink> sink;
    if (FAILED(pg->Open(&sink))) return;
    sink->BeginFigure(D2D1::Point2F(cx, cy - 22 * s), D2D1_FIGURE_BEGIN_FILLED);
    sink->AddLine(D2D1::Point2F(cx + 19 * s, cy - 15 * s));
    sink->AddLine(D2D1::Point2F(cx + 19 * s, cy + 2 * s));
    sink->AddLine(D2D1::Point2F(cx + 11 * s, cy + 14 * s));
    sink->AddLine(D2D1::Point2F(cx, cy + 22 * s));
    sink->AddLine(D2D1::Point2F(cx - 11 * s, cy + 14 * s));
    sink->AddLine(D2D1::Point2F(cx - 19 * s, cy + 2 * s));
    sink->AddLine(D2D1::Point2F(cx - 19 * s, cy - 15 * s));
    sink->EndFigure(D2D1_FIGURE_END_CLOSED);
    sink->Close();
    g_brush->SetColor(col);
    g_rt->FillGeometry(pg.Get(), g_brush.Get());
    D2D1_COLOR_F dark = C(0x08101E);
    if (check) {
        line(cx - 8 * s, cy + 0 * s, cx - 2 * s, cy + 6 * s, dark, 3.0f * s);
        line(cx - 2 * s, cy + 6 * s, cx + 9 * s, cy - 7 * s, dark, 3.0f * s);
    } else {
        fill_rr(cx - 2.5f * s, cy - 9 * s, 5 * s, 12 * s, 2.5f * s, dark);
        fill_circle(cx, cy + 8 * s, 2.6f * s, dark);
    }
}
static const wchar_t* type_label(int t) {
    switch (t) {
    case TT_PROCESS: return L"процесс"; case TT_SERVICE: return L"служба"; case TT_TASK: return L"задача";
    case TT_FIREWALL: return L"брандмауэр"; case TT_HOSTS: return L"hosts"; case TT_HOSTSBAK: return L"hosts";
    case TT_REGKEY: return L"реестр"; case TT_REGVAL: return L"реестр"; case TT_FILE: return L"файл"; default: return L"папка";
    }
}

static void paint_ui() {
    if (!ensure_rt()) return;
    auto* rt = g_rt.Get();
    rt->BeginDraw();
    rt->SetTransform(D2D1::Matrix3x2F::Identity());
    g_hits.clear();

    D2D1_GRADIENT_STOP stops[3] = { { 0.0f, C(0x070D18) }, { 0.55f, C(0x0B1424) }, { 1.0f, C(0x101A30) } };
    ComPtr<ID2D1GradientStopCollection> sc; g_rt->CreateGradientStopCollection(stops, 3, &sc);
    ComPtr<ID2D1LinearGradientBrush> bg;
    g_rt->CreateLinearGradientBrush(D2D1::LinearGradientBrushProperties(D2D1::Point2F(0, 0), D2D1::Point2F(WND_W, WND_H)), sc.Get(), &bg);
    rt->FillRectangle(D2D1::RectF(0, 0, (float)WND_W, (float)WND_H), bg.Get());
    {
        D2D1_GRADIENT_STOP gs[2] = { { 0.0f, C(0x4FB8FF, 0.15f) }, { 1.0f, C(0x4FB8FF, 0.0f) } };
        ComPtr<ID2D1GradientStopCollection> gsc; g_rt->CreateGradientStopCollection(gs, 2, &gsc);
        ComPtr<ID2D1RadialGradientBrush> rb;
        g_rt->CreateRadialGradientBrush(D2D1::RadialGradientBrushProperties(D2D1::Point2F(1040, 20), D2D1::Point2F(0, 0), 360, 360), gsc.Get(), &rb);
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(1040, 20), 360, 360), rb.Get());
        D2D1_GRADIENT_STOP gs2[2] = { { 0.0f, C(0xFF5C7A, 0.08f) }, { 1.0f, C(0xFF5C7A, 0.0f) } };
        ComPtr<ID2D1GradientStopCollection> gsc2; g_rt->CreateGradientStopCollection(gs2, 2, &gsc2);
        ComPtr<ID2D1RadialGradientBrush> rb2;
        g_rt->CreateRadialGradientBrush(D2D1::RadialGradientBrushProperties(D2D1::Point2F(60, 790), D2D1::Point2F(0, 0), 400, 400), gsc2.Get(), &rb2);
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(60, 790), 400, 400), rb2.Get());
    }

    const D2D1_COLOR_F cardFill = C(0x0E1829, 0.93f), cardBorder = C(0x243553, 0.95f);
    // title bar
    line(0, 46, WND_W, 46, C(0x1B2942));
    {
        D2D1_GRADIENT_STOP ls[2] = { { 0, C(0x4FB8FF) }, { 1, C(0x4D7DFF) } };
        ComPtr<ID2D1GradientStopCollection> lsc; g_rt->CreateGradientStopCollection(ls, 2, &lsc);
        ComPtr<ID2D1LinearGradientBrush> lb;
        g_rt->CreateLinearGradientBrush(D2D1::LinearGradientBrushProperties(D2D1::Point2F(18, 10), D2D1::Point2F(44, 36)), lsc.Get(), &lb);
        rt->FillRoundedRectangle(rr(18, 10, 26, 26, 7), lb.Get());
        text_draw(F_LOGO, L"AV", 18, 10, 26, 26, C(0x051324));
    }
    text_draw(F_BODY_B, L"CompanyRust Antivirus", 54, 12, 260, 22, C(COL_TEXT));
    text_draw(F_SMALL, L"v1.0", 262, 15, 80, 18, C(COL_MUTED));
    {
        bool hotMin = (g_hot == H_MIN), hotClose = (g_hot == H_CLOSE);
        if (hotMin) fill_rr(1024, 0, 46, 46, 0, C(0xFFFFFF, 0.08f));
        if (hotClose) fill_rr(1074, 0, 46, 46, 0, C(0xE81123));
        text_draw(F_ICON, L"\uE921", 1024, 0, 46, 46, C(COL_SUB));
        text_draw(F_ICON, L"\uE8BB", 1074, 0, 46, 46, hotClose ? C(0xFFFFFF) : C(COL_SUB));
        add_hit(H_MIN, 1022, 0, 48, 44);
        add_hit(H_CLOSE, 1074, 0, 46, 44);
    }

    int total = (int)g_threats.size();
    int unfixed = 0, fixedc = 0;
    for (auto& t : g_threats) if (t.fixed) fixedc++; else unfixed++;

    // hero
    bool clean = g_scanned && unfixed == 0;
    D2D1_COLOR_F shieldCol = unfixed > 0 ? C(COL_BAD) : (clean ? C(COL_GOOD) : C(COL_ACCENT));
    draw_shield(64, 86, 0.9f, shieldCol, clean);
    text_draw(F_TITLE, L"CompanyRust Antivirus", 100, 60, 640, 38, C(COL_TEXT));
    text_draw(F_SMALL, L"Защита от античита, шпионских модулей и следов CompanyRust", 102, 98, 700, 18, C(COL_SUB));
    // status pill
    {
        float px = 830, py = 68, pw = 256, ph = 36;
        D2D1_COLOR_F fill = C(0x2A3245, 0.6f), border = C(0x3A4560, 0.7f), dotc = C(0x8291AD);
        std::wstring txt = L"ЗАЩИТА ВЫКЛЮЧЕНА";
        if (g_scanning) { fill = C(0x4FB8FF, 0.10f); border = C(0x4FB8FF, 0.4f); dotc = C(COL_ACCENT); txt = L"ПРОВЕРКА…"; }
        else if (unfixed > 0) { fill = C(0xFF5C7A, 0.10f); border = C(0xFF5C7A, 0.42f); dotc = C(COL_BAD); txt = L"ОБНАРУЖЕНЫ УГРОЗЫ"; }
        else if (g_autodefend || g_immune) { fill = C(0x4ADE9E, 0.10f); border = C(0x4ADE9E, 0.38f); dotc = C(COL_GOOD); txt = L"ЗАЩИТА АКТИВНА"; }
        fill_rr(px, py, pw, ph, 18, fill); stroke_rr(px, py, pw, ph, 18, border);
        fill_circle(px + 20, py + ph / 2, 4.5f, dotc);
        text_draw(F_BTN_S, txt, px + 30, py, pw - 40, ph, C(0xEAF2FF));
    }

    // left card: scan
    {
        float cx = 32, cy = 134, cw = 650, ch = 208;
        fill_rr(cx, cy, cw, ch, CARD_R, cardFill); stroke_rr(cx, cy, cw, ch, CARD_R, cardBorder);
        text_draw(F_H2, L"Проверка системы", cx + 24, cy + 16, 300, 24, C(COL_TEXT));
        std::wstring big; D2D1_COLOR_F bc = C(COL_SUB);
        if (g_scanning) { big = L"Идёт проверка…"; bc = C(COL_ACCENT); }
        else if (!g_scanned) { big = L"Система не проверена"; bc = C(0xD9E4FA); }
        else if (unfixed > 0) { big = fmtw(L"Обнаружено угроз: %d", unfixed); bc = C(COL_BAD); }
        else if (total > 0) { big = fmtw(L"Все угрозы обезврежены (%d)", fixedc); bc = C(COL_GOOD); }
        else { big = L"Угроз не найдено"; bc = C(COL_GOOD); }
        text_draw(F_HERO, big, cx + 24, cy + 52, cw - 48, 30, bc);
        std::wstring sub = g_scanning ? L"Сканирую файлы, реестр, службы, задачи, hosts и брандмауэр…"
                                      : (g_lastScanTime.empty() ? L"Запустите проверку, чтобы найти следы CompanyRust и CompanyGuard."
                                                                : L"Последняя проверка: " + g_lastScanTime + L" · проверено разделов и мест: 12");
        text_draw(F_SMALL, sub, cx + 24, cy + 88, cw - 48, 18, C(COL_SUB));
        // buttons
        {
            bool hs = (g_hot == H_SCAN);
            float bx = cx + 24, by = cy + 126, bw = 210, bh = 46;
            fill_rr(bx, by, bw, bh, 12, hs ? C(0x7CCBFF) : C(0x4FB8FF));
            text_draw(F_ICON, L"\uE721", bx + 14, by, 22, bh, C(0x05192B));
            text_draw(F_BTN, L"Сканировать ПК", bx + 28, by, bw - 34, bh, C(0x05192B));
            add_hit(H_SCAN, bx, by, bw, bh);

            bool hf = (g_hot == H_FIX);
            float fx = cx + 248, fw = 210;
            if (unfixed > 0) fill_rr(fx, by, fw, bh, 12, hf ? C(0xFF8298) : C(0xFF5C7A));
            else { fill_rr(fx, by, fw, bh, 12, C(0x1A253A)); stroke_rr(fx, by, fw, bh, 12, C(0x33415F)); }
            text_draw(F_ICON, L"\uE74D", fx + 14, by, 22, bh, unfixed > 0 ? C(0x2A0610) : C(COL_MUTED));
            text_draw(F_BTN, unfixed > 0 ? fmtw(L"Обезвредить (%d)", unfixed) : L"Обезвредить", fx + 28, by, fw - 34, bh,
                      unfixed > 0 ? C(0x2A0610) : C(COL_MUTED));
            add_hit(H_FIX, fx, by, fw, bh);
        }
        if (g_scanned && total > 0) {
            text_draw(F_SMALL, fmtw(L"Найдено: %d", total), cx + 486, cy + 134, 140, 18, C(COL_SUB));
            text_draw(F_SMALL, fmtw(L"Обезврежено: %d", fixedc), cx + 486, cy + 154, 150, 18, fixedc ? C(COL_GOOD) : C(COL_SUB));
        }
        text_draw(F_SMALL, L"Ищет: CompanyRust, CompanyGuard, PlayerHWID, Updater, CompanyLauncher, BepInEx, реестр, hosts, брандмауэр.", cx + 24, cy + 182, cw - 48, 16, C(COL_MUTED));
    }

    // right card: protection
    {
        float cx = 698, cy = 134, cw = 390, ch = 208;
        fill_rr(cx, cy, cw, ch, CARD_R, cardFill); stroke_rr(cx, cy, cw, ch, CARD_R, cardBorder);
        text_draw(F_H2, L"Защита", cx + 24, cy + 16, 200, 24, C(COL_TEXT));

        auto toggle_row = [&](float y, int id, const wchar_t* label, const wchar_t* desc, bool on) {
            bool hov = (g_hot == id);
            if (hov) fill_rr(cx + 12, y - 4, cw - 24, 44, 10, C(0xFFFFFF, 0.03f));
            text_draw(F_BODY_B, label, cx + 24, y, 250, 20, C(COL_TEXT));
            text_draw(F_SMALL, desc, cx + 24, y + 19, 290, 16, C(COL_MUTED));
            float tx = cx + cw - 24 - 46, ty = y + 2;
            fill_rr(tx, ty, 46, 24, 12, on ? C(0x2FBF9F) : C(0x2A3450));
            fill_circle(on ? (tx + 34) : (tx + 12), ty + 12, 9, C(0xFFFFFF));
            add_hit(id, cx + 12, y - 4, cw - 24, 44);
        };
        toggle_row(cy + 56, H_AUTODEFEND, L"Автозащита", L"завершает процессы CompanyRust в фоне", g_autodefend);
        toggle_row(cy + 106, H_IMMUNE, L"Иммунитет", L"hosts + брандмауэр: блок magixguard и IP серверов", g_immune);
        text_draw(F_SMALL, g_admin ? L"Права администратора: есть — доступны HKLM, hosts, брандмауэр."
                                   : L"Запущено без администратора: системные ключи, hosts и правила могут не удалиться.",
                  cx + 24, cy + 166, cw - 48, 32, g_admin ? C(COL_MUTED) : C(COL_WARN));
    }

    // threats card
    {
        float cx = 32, cy = 354, cw = 1056, ch = 284;
        fill_rr(cx, cy, cw, ch, CARD_R, cardFill); stroke_rr(cx, cy, cw, ch, CARD_R, cardBorder);
        text_draw(F_H2, L"Обнаруженные угрозы", cx + 24, cy + 14, 300, 24, C(COL_TEXT));
        text_draw(F_SMALL, fmtw(L"Найдено: %d · обезврежено: %d", total, fixedc), cx + 800, cy + 18, 232, 18, C(COL_SUB));
        if (total == 0) {
            if (g_scanning) text_draw(F_BODY, L"Сканирование…", cx + 24, cy + 120, cw - 48, 22, C(COL_ACCENT));
            else if (!g_scanned) text_draw(F_BODY, L"Нажмите «Сканировать ПК», чтобы начать проверку.", cx + 24, cy + 120, cw - 48, 22, C(COL_SUB));
            else text_draw(F_BODY, L"Угроз не обнаружено — следов CompanyRust на этом ПК нет.", cx + 24, cy + 120, cw - 48, 22, C(COL_GOOD));
        } else {
            const int visible = 5, rowH = 42, top = (int)cy + 50;
            int maxScroll = std::max(0, total - visible);
            if (g_scroll > maxScroll) g_scroll = maxScroll;
            for (int i = g_scroll, row = 0; i < total && row < visible; ++i, ++row) {
                auto& t = g_threats[i];
                float y = (float)(top + row * rowH);
                fill_rr(cx + 16, y, cw - 32, 38, 9, C(0x0B1526, 0.75f));
                stroke_rr(cx + 16, y, cw - 32, 38, 9, C(0x1D2C47));
                fill_circle(cx + 34, y + 19, 4.5f, t.fixed ? C(COL_GOOD) : C(COL_BAD));
                text_draw(F_BODY_B, t.name, cx + 46, y + 4, 560, 18, t.fixed ? C(COL_SUB) : C(0xEAF2FF), true);
                text_draw(F_MONO_S, t.detail, cx + 46, y + 21, 760, 15, C(COL_MUTED), true);
                text_draw(F_SMALL_B, t.fixed ? L"обезврежено" : type_label(t.type), cx + 900, y + 10, 140, 18,
                          t.fixed ? C(COL_GOOD) : C(COL_BAD));
            }
            if (total > visible) {
                float trackX = cx + cw - 14, trackY = (float)top, trackH = rowH * visible - 4;
                fill_rr(trackX, trackY, 5, trackH, 2.5f, C(0x1A2740));
                float thumbH = std::max(22.0f, trackH * visible / total);
                float thumbY = trackY + (trackH - thumbH) * g_scroll / maxScroll;
                fill_rr(trackX, thumbY, 5, thumbH, 2.5f, C(COL_ACCENT, 0.85f));
            }
        }
    }

    // log card
    {
        float cx = 32, cy = 650, cw = 1056, ch = 126;
        fill_rr(cx, cy, cw, ch, CARD_R, cardFill); stroke_rr(cx, cy, cw, ch, CARD_R, cardBorder);
        text_draw(F_H2, L"Журнал", cx + 24, cy + 10, 200, 24, C(COL_TEXT));
        text_draw(F_MONO_S, L"%LOCALAPPDATA%\\CompanyRustAntivirus", cx + 760, cy + 14, 280, 18, C(COL_MUTED));
        line(cx + 24, cy + 40, cx + cw - 24, cy + 40, C(0x1B2942));
        int start = (int)g_log.size() - 4; if (start < 0) start = 0;
        float y = cy + 48;
        for (int i = start; i < (int)g_log.size(); ++i) {
            auto& l = g_log[i];
            D2D1_COLOR_F col = C(0xB9C8E6);
            if (l.kind == 1) col = C(0x78EAC6); else if (l.kind == 2) col = C(0xFFC46B); else if (l.kind == 3) col = C(0xFF8A95);
            text_draw(F_MONO, l.text, cx + 24, y, cw - 48, 18, col, true);
            y += 19;
        }
    }

    HRESULT hr = rt->EndDraw();
    if (hr == D2DERR_RECREATE_TARGET) release_device_res();
}

// ---------------------------------------------------------------- actions/window
static void add_log(const std::wstring& text, int kind) {
    g_log.push_back(LogLine{ L"[" + now_hms() + L"] " + text, kind });
    if (g_log.size() > 400) g_log.pop_front();
    invalidate();
}

static void on_click(int id) {
    switch (id) {
    case H_CLOSE: PostMessageW(g_hwnd, WM_CLOSE, 0, 0); break;
    case H_MIN: ShowWindow(g_hwnd, SW_MINIMIZE); break;
    case H_SCAN: run_scan(); break;
    case H_FIX: fix_all(); break;
    case H_AUTODEFEND:
        g_autodefend = !g_autodefend;
        add_log(g_autodefend ? L"Автозащита включена: процессы CompanyRust будут завершаться" : L"Автозащита выключена", g_autodefend ? 1 : 0);
        break;
    case H_IMMUNE: set_immune(!g_immune); break;
    default: break;
    }
    invalidate();
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: { PAINTSTRUCT ps; BeginPaint(hwnd, &ps); paint_ui(); EndPaint(hwnd, &ps); return 0; }
    case WM_TIMER:
        if (wp == 1) { watchdog_tick(); invalidate(); }
        return 0;
    case WM_APP + 1:
        run_scan();
        return 0;
    case WM_MOUSEMOVE: {
        float x = (float)(short)LOWORD(lp), y = (float)(short)HIWORD(lp);
        int h = hit_at(x, y);
        if (h != g_hot) { g_hot = h; invalidate(); }
        TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
        TrackMouseEvent(&tme);
        return 0;
    }
    case WM_MOUSELEAVE:
        if (g_hot) { g_hot = 0; invalidate(); }
        return 0;
    case WM_MOUSEWHEEL: {
        POINT pt{ (short)LOWORD(lp), (short)HIWORD(lp) };
        ScreenToClient(hwnd, &pt);
        int total = (int)g_threats.size();
        if (pt.y >= 404 && pt.y <= 634 && total > 5) {
            int delta = GET_WHEEL_DELTA_WPARAM(wp);
            g_scroll -= (delta > 0 ? 1 : -1);
            if (g_scroll < 0) g_scroll = 0;
            int mx = total - 5; if (g_scroll > mx) g_scroll = mx;
            invalidate();
        }
        return 0;
    }
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) {
            POINT pt; GetCursorPos(&pt); ScreenToClient(hwnd, &pt);
            int h = hit_at((float)pt.x, (float)pt.y);
            if (h != H_NONE) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return TRUE; }
            SetCursor(LoadCursorW(nullptr, IDC_ARROW)); return TRUE;
        }
        break;
    case WM_LBUTTONDOWN: {
        float x = (float)(short)LOWORD(lp), y = (float)(short)HIWORD(lp);
        int h = hit_at(x, y);
        if (h != H_NONE) { on_click(h); return 0; }
        break;
    }
    case WM_NCHITTEST: {
        POINT pt{ (short)LOWORD(lp), (short)HIWORD(lp) };
        ScreenToClient(hwnd, &pt);
        if (pt.y >= 0 && pt.y < 46 && pt.x < 1022) return HTCAPTION;
        return HTCLIENT;
    }
    case WM_KEYDOWN:
        if (wp == VK_F5) run_scan();
        else if (wp == VK_ESCAPE) PostMessageW(hwnd, WM_CLOSE, 0, 0);
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, 1); PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int APIENTRY wWinMain(HINSTANCE hi, HINSTANCE, LPWSTR, int) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    g_d2d.Attach(([&]() { ID2D1Factory* f = nullptr; D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &f); return f; })());
    IDWriteFactory* dwf = nullptr;
    if (SUCCEEDED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), (IUnknown**)&dwf))) g_dw.Attach(dwf);
    create_formats();

    g_admin = is_admin();
    g_immune = hosts_has_block();

    WNDCLASSEXW wc{}; wc.cbSize = sizeof(wc); wc.lpfnWndProc = wnd_proc; wc.hInstance = hi;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW); wc.lpszClassName = L"CompanyRustAvWnd";
    wc.hIcon = LoadIconW(nullptr, IDI_SHIELD); wc.style = CS_HREDRAW | CS_VREDRAW;
    RegisterClassExW(&wc);

    RECT work{}; SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int sx = work.left, sy = work.top, sw = work.right - work.left, sh = work.bottom - work.top;
    int x = sx + (sw - WND_W) / 2, y = sy + (sh - WND_H) / 2;
    g_hwnd = CreateWindowExW(WS_EX_APPWINDOW, L"CompanyRustAvWnd", L"CompanyRust Antivirus", WS_POPUP | WS_MINIMIZEBOX | WS_SYSMENU,
                             x, y, WND_W, WND_H, nullptr, nullptr, hi, nullptr);
    if (!g_hwnd) return 1;
    HRGN rgn = CreateRoundRectRgn(0, 0, WND_W + 1, WND_H + 1, 22, 22);
    SetWindowRgn(g_hwnd, rgn, TRUE);
    ShowWindow(g_hwnd, SW_SHOW);
    UpdateWindow(g_hwnd);
    SetTimer(g_hwnd, 1, 500, nullptr);

    add_log(L"CompanyRust Antivirus запущен", 1);
    if (g_admin) add_log(L"Права администратора: есть", 0);
    else add_log(L"Права администратора: нет — системные ключи, hosts и брандмауэр могут не удалиться", 2);
    add_log(g_immune ? L"Иммунитет: включён" : L"Иммунитет: выключен", g_immune ? 1 : 0);
    PostMessageW(g_hwnd, WM_APP + 1, 0, 0);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    return 0;
}
