// C++, file: emulator_gui.cpp, target: Windows 11 x64, built as OldGuardEmu.exe
// OldGuard emulator GUI for OldRust: shows emulator state, what it does, real vs
// spoofed HWID, launches RustClient.exe without OldRust.exe, manual-maps
// hwid_spoof.dll (og_inject.exe) into the suspended game process, controls
// the local mock backend server.
#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <wrl/client.h>
using Microsoft::WRL::ComPtr;
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <cstdint>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>
#include "hwid_profile.h"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

static HWND g_hwnd = nullptr, g_status = nullptr, g_hwid = nullptr, g_log = nullptr;
static std::wstring g_dir, g_game_dir, g_profile_path, g_ini_dir, g_logbuf, g_settings_path;
static og::HwidProfile g_prof;
static PROCESS_INFORMATION g_mock{};
static bool g_mock_started = false;
static PROCESS_INFORMATION g_fake_parent{};
static bool g_fake_parent_started = false;
static DWORD g_fake_parent_pid = 0;

struct RealHwid {
    std::wstring machine_guid, volume_serial, smbios_uuid, mac, computer;
    std::wstring sys_serial, board_serial, chassis_serial, hw_profile_guid;
};
static RealHwid g_real;

static const wchar_t* kWndClass = L"OldGuardEmuWnd";
static const int kTimerId = 1;
static void refresh_status();

static bool file_exists(const std::wstring& p) {
    return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
}

static std::wstring find_oldrust_exe() {
    std::wstring res;
    HKEY h{};
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\oldrust\\shell\\open\\command", 0, KEY_READ, &h) == ERROR_SUCCESS) {
        wchar_t buf[1024]{}; DWORD cb = sizeof(buf), type = 0;
        if (RegQueryValueExW(h, nullptr, nullptr, &type, (LPBYTE)buf, &cb) == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
            std::wstring s = buf;
            if (!s.empty() && s[0] == L'"') { size_t e = s.find(L'"', 1); if (e != std::wstring::npos) res = s.substr(1, e - 1); }
            else { size_t e = s.find(L' '); res = s.substr(0, e); }
        }
        RegCloseKey(h);
    }
    if (!res.empty() && file_exists(res)) return res;
    wchar_t prof[MAX_PATH]{};
    GetEnvironmentVariableW(L"USERPROFILE", prof, MAX_PATH);
    for (const std::wstring& cand : { og::path_join(prof, L"Downloads\\OldRust.exe"), std::wstring(L"C:\\Users\\user\\Downloads\\OldRust.exe") })
        if (file_exists(cand)) return cand;
    return L"";
}

static bool create_game_suspended_with_parent(const std::wstring& exe, const std::wstring& cmdline, const std::wstring& cwd, HANDLE hParent, PROCESS_INFORMATION& pi) {
    STARTUPINFOEXW sx{};
    sx.StartupInfo.cb = sizeof(sx);
    SIZE_T attr_size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
    if (!attr_size) return false;
    std::vector<uint8_t> attrs(attr_size);
    if (!InitializeProcThreadAttributeList((LPPROC_THREAD_ATTRIBUTE_LIST)attrs.data(), 1, 0, &attr_size)) return false;
    bool ok = false;
    if (UpdateProcThreadAttribute((LPPROC_THREAD_ATTRIBUTE_LIST)attrs.data(), 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &hParent, sizeof(hParent), nullptr, nullptr)) {
        sx.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)attrs.data();
        std::wstring cmd = cmdline;
        ok = CreateProcessW(exe.c_str(), &cmd[0], nullptr, nullptr, FALSE, CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT, nullptr, cwd.c_str(), &sx.StartupInfo, &pi) != FALSE;
    }
    DeleteProcThreadAttributeList((LPPROC_THREAD_ATTRIBUTE_LIST)attrs.data());
    return ok;
}

static void stop_fake_parent() {
    if (!g_fake_parent_started) return;
    if (g_fake_parent.hProcess) TerminateProcess(g_fake_parent.hProcess, 0);
    if (g_fake_parent.hThread) CloseHandle(g_fake_parent.hThread);
    if (g_fake_parent.hProcess) CloseHandle(g_fake_parent.hProcess);
    g_fake_parent = {};
    g_fake_parent_started = false;
    g_fake_parent_pid = 0;
}

static std::wstring pad_col(std::wstring v, size_t n) {
    if (v.size() >= n) { v.resize(n); return v; }
    v.append(n - v.size(), L' ');
    return v;
}

static void append_log(const wchar_t* fmt, ...) {
    wchar_t buf[1024]{};
    va_list ap; va_start(ap, fmt);
    _vsnwprintf_s(buf, _TRUNCATE, fmt, ap);
    va_end(ap);
    SYSTEMTIME st{}; GetLocalTime(&st);
    wchar_t line[1200]{};
    swprintf_s(line, L"[%02d:%02d:%02d] %s\r\n", st.wHour, st.wMinute, st.wSecond, buf);
    g_logbuf += line;
    if (g_logbuf.size() > 60000) g_logbuf.erase(0, 20000);
    if (g_log) {
        SetWindowTextW(g_log, g_logbuf.c_str());
        SendMessageW(g_log, EM_LINESCROLL, 0, 0x7FFF);
    }
}

static std::wstring read_text(const std::wstring& path) {
    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) return L"";
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n <= 0 || n > 4 * 1024 * 1024) { fclose(f); return L""; }
    std::string bytes((size_t)n, '\0');
    size_t rd = fread(&bytes[0], 1, (size_t)n, f);
    fclose(f);
    bytes.resize(rd);
    // logs are ASCII/ANSI; tolerate UTF-8 too
    int wn = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), (int)bytes.size(), nullptr, 0);
    UINT cp = wn > 0 ? CP_UTF8 : CP_ACP;
    if (wn <= 0) wn = MultiByteToWideChar(cp, 0, bytes.data(), (int)bytes.size(), nullptr, 0);
    if (wn <= 0) return L"";
    std::wstring out((size_t)wn, L'\0');
    MultiByteToWideChar(cp, 0, bytes.data(), (int)bytes.size(), &out[0], wn);
    return out;
}

static std::wstring detect_game_dir() {
    wchar_t appdata[1024]{};
    GetEnvironmentVariableW(L"APPDATA", appdata, 1024);
    const std::wstring p = og::path_join(appdata, L"com.oldproject.oldrust-launcher\\game-directory.json");
    const std::wstring s = read_text(p);
    const size_t k = s.find(L"\"gameDirectory\"");
    if (k != std::wstring::npos) {
        const size_t colon = s.find(L':', k);
        const size_t a = s.find(L'"', colon == std::wstring::npos ? k : colon + 1);
        if (a != std::wstring::npos) {
            const size_t b = s.find(L'"', a + 1);
            if (b != std::wstring::npos) {
                const std::wstring raw = s.substr(a + 1, b - a - 1);
                std::wstring un;
                for (size_t i = 0; i < raw.size(); ++i) {
                    if (raw[i] == L'\\' && i + 1 < raw.size()) {
                        const wchar_t nx = raw[i + 1];
                        if (nx == L'\\' || nx == L'"' || nx == L'/') { un += nx; ++i; continue; }
                    }
                    un += raw[i];
                }
                if (!un.empty()) return un;
            }
        }
    }
    return L"C:\\Users\\user\\Documents\\old\\OldRust";
}

static std::wstring load_saved_game_dir() {
    if (g_settings_path.empty()) return L"";
    wchar_t buf[1024]{};
    GetPrivateProfileStringW(L"emulator", L"game_dir", L"", buf, 1023, g_settings_path.c_str());
    return buf;
}

static void save_game_dir(const std::wstring& dir) {
    if (g_settings_path.empty()) return;
    WritePrivateProfileStringW(L"emulator", L"game_dir", dir.c_str(), g_settings_path.c_str());
}

static std::wstring game_dir_of_process(DWORD pid) {
    if (!pid) return L"";
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return L"";
    wchar_t img[MAX_PATH]{}; DWORD sz = MAX_PATH;
    std::wstring dir;
    if (QueryFullProcessImageNameW(hp, 0, img, &sz) && sz) {
        dir = img; size_t k = dir.find_last_of(L"\\/");
        if (k != std::wstring::npos) dir.resize(k);
    }
    CloseHandle(hp);
    return dir;
}

static void pick_game_folder() {
    ComPtr<IFileOpenDialog> dlg;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) {
        append_log(L"Не удалось открыть диалог выбора папки.");
        return;
    }
    DWORD opts = 0;
    if (SUCCEEDED(dlg->GetOptions(&opts))) dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    dlg->SetTitle(L"Выберите папку с RustClient.exe (OldRust)");
    if (FAILED(dlg->Show(g_hwnd))) return;
    ComPtr<IShellItem> item;
    if (FAILED(dlg->GetResult(&item))) return;
    PWSTR p = nullptr;
    if (FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &p)) || !p) return;
    std::wstring dir = p;
    CoTaskMemFree(p);
    for (auto& c : dir) if (c == L'/') c = L'\\';
    while (dir.size() > 3 && (dir.back() == L'\\' || dir.back() == L'/')) dir.pop_back();
    if (!file_exists(og::path_join(dir, L"RustClient.exe"))) {
        append_log(L"В выбранной папке нет RustClient.exe — папка не изменена: %s", dir.c_str());
        return;
    }
    g_game_dir = dir;
    save_game_dir(dir);
    append_log(L"Папка игры: %s", g_game_dir.c_str());
    refresh_status();
}

static DWORD find_game_pid() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"RustClient.exe") == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static bool hwid_event_active() {
    HANDLE ev = OpenEventW(SYNCHRONIZE, FALSE, L"Local\\OldGuardEmuHwidReady");
    if (!ev) return false;
    CloseHandle(ev);
    return true;
}

// ── real HWID (for comparison in the GUI) ──────────────────────────────────
static std::wstring reg_get_sz(const wchar_t* sub, const wchar_t* name) {
    wchar_t buf[512]{}; DWORD cb = sizeof(buf), type = 0;
    LONG r = RegGetValueW(HKEY_LOCAL_MACHINE, sub, name, RRF_RT_REG_SZ, &type, buf, &cb);
    return r == ERROR_SUCCESS ? std::wstring(buf) : std::wstring();
}
static std::wstring mac_colon(const uint8_t* m, size_t n) {
    wchar_t b[64]{}; size_t p = 0;
    for (size_t i = 0; i < n && p + 4 < 64; ++i) p += swprintf_s(b + p, 64 - p, L"%02X%s", m[i], i + 1 < n ? L":" : L"");
    return b;
}
static std::wstring smbios_str(const uint8_t* fmt, size_t fl, size_t foff, const std::vector<std::string>& strs) {
    if (foff >= fl) return L"";
    uint8_t idx = fmt[foff];
    if (idx < 1 || idx > strs.size()) return L"";
    std::wstring w;
    for (unsigned char c : strs[idx - 1]) w.push_back((wchar_t)c);
    return w;
}
static void parse_real_smbios(RealHwid& r) {
    UINT need = GetSystemFirmwareTable(0x52534D42u, 0, nullptr, 0);
    if (!need || need > 16u * 1024 * 1024) return;
    std::vector<uint8_t> raw(need);
    UINT got = GetSystemFirmwareTable(0x52534D42u, 0, raw.data(), need);
    if (got < 8 || got > need) return;
    raw.resize(got);
    uint32_t tlen = (uint32_t)raw[4] | ((uint32_t)raw[5] << 8) | ((uint32_t)raw[6] << 16) | ((uint32_t)raw[7] << 24);
    if (8 + (size_t)tlen > raw.size()) tlen = (uint32_t)(raw.size() - 8);
    const uint8_t* t = raw.data() + 8;
    size_t pos = 0;
    while (pos + 4 <= tlen) {
        uint8_t type = t[pos], len = t[pos + 1];
        if (type == 0 && len == 0) break;
        if (len < 4 || pos + len > tlen) break;
        const uint8_t* fmt = t + pos + 4; size_t fl = len - 4;
        size_t p = pos + len; std::vector<std::string> strs; std::string cur; bool closed = false;
        while (p < tlen) {
            uint8_t c = t[p++];
            if (!c) { if (cur.empty()) { closed = true; break; } strs.push_back(cur); cur.clear(); }
            else cur.push_back((char)c);
        }
        if (!closed) break;
        if (type == 1) {
            if (fl >= 20) { uint8_t u[16]; memcpy(u, fmt + 4, 16); r.smbios_uuid = og::smbios_bytes_to_text(u); }
            r.sys_serial = smbios_str(fmt, fl, 0x07 - 4, strs);
        } else if (type == 2) r.board_serial = smbios_str(fmt, fl, 0x07 - 4, strs);
        else if (type == 3) r.chassis_serial = smbios_str(fmt, fl, 0x07 - 4, strs);
        pos = p;
        if (type == 127) break;
    }
}
static void read_real_hwid(RealHwid& r) {
    r.machine_guid = reg_get_sz(L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid");
    DWORD serial = 0;
    if (GetVolumeInformationW(L"C:\\", nullptr, 0, &serial, nullptr, nullptr, nullptr, 0)) {
        wchar_t b[16]{}; swprintf_s(b, L"%08X", serial); r.volume_serial = b;
    }
    wchar_t cn[256]{}; DWORD csz = 256;
    if (GetComputerNameW(cn, &csz)) r.computer = cn;
    HW_PROFILE_INFOW hpi{};
    if (GetCurrentHwProfileW(&hpi)) r.hw_profile_guid = hpi.szHwProfileGuid;
    ULONG sz = 0; GetAdaptersInfo(nullptr, &sz);
    if (sz) {
        std::vector<uint8_t> b(sz); auto* p = (PIP_ADAPTER_INFO)b.data();
        if (GetAdaptersInfo(p, &sz) == NO_ERROR) {
            for (auto* a = p; a; a = a->Next) if (a->AddressLength >= 6) { r.mac = mac_colon(a->Address, 6); break; }
        }
    }
    parse_real_smbios(r);
}

// ── views ──────────────────────────────────────────────────────────────────
static void refresh_profile_views() {
    if (!g_hwid) return;
    std::wstring s;
    auto row = [&](const wchar_t* label, const std::wstring& real, const std::wstring& fake) {
        s += pad_col(label, 15);
        s += pad_col(real.empty() ? L"—" : real, 39);
        s += pad_col(fake, 39) + L"\r\n";
    };
    s += pad_col(L"", 15) + pad_col(L"РЕАЛЬНЫЙ (этот ПК)", 39) + L"ПОДМЕНЁННЫЙ (в игре)\r\n";
    s += pad_col(L"", 15) + std::wstring(78, L'-') + L"\r\n";
    row(L"MachineGuid", g_real.machine_guid, g_prof.machine_guid);
    row(L"Volume serial", g_real.volume_serial, g_prof.volume_serial);
    row(L"SMBIOS UUID", g_real.smbios_uuid, g_prof.smbios_uuid);
    row(L"System serial", g_real.sys_serial, g_prof.system_serial);
    row(L"Board serial", g_real.board_serial, g_prof.board_serial);
    row(L"Chassis serial", g_real.chassis_serial, g_prof.chassis_serial);
    row(L"CPU serial", L"—", g_prof.cpu_serial);
    row(L"RAM serial", L"—", g_prof.ram_serial);
    row(L"Disk serial", L"—", g_prof.disk_serial);
    row(L"MAC", g_real.mac, mac_colon(g_prof.mac_bytes, 6));
    row(L"Computer name", g_real.computer, g_prof.computer_name);
    row(L"HwProfileGuid", g_real.hw_profile_guid, g_prof.hw_profile_guid);
    s += L"\r\nОдин профиль = один стабильный «чистый» ПК. Забанят его — жми «Новый HWID» (применится со следующего запуска игры).\r\n";
    s += L"CPU/RAM/Disk serial в GUI не читаются (реальные), но в процессе игры подменяются: DeviceIoControl / SMBIOS Type 17.\r\n";
    SetWindowTextW(g_hwid, s.c_str());
}

static std::wstring status_text() {
    const DWORD pid = find_game_pid();
    const bool alive = pid != 0;
    const bool hook = alive && hwid_event_active();
    const bool exe_ok = file_exists(og::path_join(g_game_dir, L"RustClient.exe"));
    const bool dll_ok = file_exists(og::path_join(g_dir, L"hwid_spoof.dll"));
    const bool inj_ok = file_exists(og::path_join(g_dir, L"og_inject.exe"));
    const bool stub_ok = file_exists(og::path_join(g_dir, L"oldguard_stub.dll"));
    const bool mock_alive = g_mock_started && g_mock.hProcess && WaitForSingleObject(g_mock.hProcess, 0) == WAIT_TIMEOUT;

    std::wstring s;
    s += L"=== ЭМУЛЯТОР OLDGUARD (OldRust) ===\r\n";
    s += L"Что делает эмулятор:\r\n";
    s += L" · Не запускает OldRust.exe-лаунчер (OAuth, серверная сессия, скачивание core не нужны), но стартует\r\n";
    s += L"   скрытую suspended-копию подписанного OldRust.exe как родителя — OldGuard проверяет издателя родителя.\r\n";
    s += L" · Маппит в RustClient.exe hwid_spoof.dll (manual map) и настоящий OldGuard (native + core, InitFromBytes):\r\n";
    s += L"   античит реально стартует и коннектится к anticheat.olddeveloper.app, но видит подменённый HWID.\r\n";
    s += L" · oldguard_stub.dll + mock_server.py остаются запасным протокольным эмулятором.\r\n";
    s += L" · Обход бана по устройству: в игру/античит уходит подменённый HWID, реальный отпечаток не попадает.\r\n";
    s += L"   (аккаунт и IP не подменяются — только отпечаток железа; если бан по аккаунту/IP, это не поможет)\r\n";
    s += L"\r\n=== СОСТОЯНИЕ ===\r\n";

    s += L"Игра:            " + g_game_dir + L"\\RustClient.exe — " + (exe_ok ? L"найден" : L"НЕ НАЙДЕН") + L"\r\n";
    s += L"Процесс игры:    " + (alive ? (L"работает, PID " + std::to_wstring(pid)) : std::wstring(L"не запущен")) + L"\r\n";
    s += L"Инъектор:        og_inject.exe — " + std::wstring(inj_ok ? L"найден" : L"НЕ НАЙДЕН") + L"; hwid_spoof.dll — " + (dll_ok ? L"найдена" : L"НЕ НАЙДЕНА") + L"\r\n";
    s += L"Хук HWID:        " + (hook ? std::wstring(L"АКТИВЕН (подменённый HWID в процессе; модуль скрыт от списка модулей)")
                                 : (alive ? std::wstring(L"процесс есть, но хук НЕ активен — перезапусти игру кнопкой")
                                          : std::wstring(L"не активен (игра не запущена)"))) + L"\r\n";
    s += L"OldGuard stub:   " + std::wstring(stub_ok ? L"найден (не используется — лаунчер обойдён)" : L"нет") + L"\r\n";
    {
        const bool og_ready = file_exists(og::path_join(g_dir, L"og_bridge.exe")) &&
                              file_exists(og::path_join(g_dir, L"oldguard_native.bin")) &&
                              file_exists(og::path_join(g_dir, L"oldguard_core.dll")) &&
                              file_exists(og::path_join(g_dir, L"oldguard_loader.bin"));
        s += L"OldGuard real:   " + std::wstring(og_ready ? L"готов (native+core, InitFromBytes при запуске)" : L"нет файлов oldguard_* — будет [3.2]") + L"\r\n";
    }
    s += L"OldGuard parent: " + (g_fake_parent_started ? (L"скрытый подписанный OldRust.exe (PID " + std::to_wstring(g_fake_parent_pid) + L")") : std::wstring(L"нет (запускается при старте игры)")) + L"\r\n";
    s += L"Mock-сервер:     " + (mock_alive ? (L"работает — http://127.0.0.1:8787 (PID " + std::to_wstring(g_mock.dwProcessId) + L")")
                                           : std::wstring(L"остановлен")) + L"\r\n";
    s += L"Профиль HWID:    " + g_profile_path + L"\r\n";
    s += L"Лог хука:        " + og::path_join(g_ini_dir, L"hwid_spoof.log") + L"\r\n";
    return s;
}

static void refresh_status() {
    if (!g_status) return;
    if (g_fake_parent_started && find_game_pid() == 0) stop_fake_parent();
    SetWindowTextW(g_status, status_text().c_str());
}

static void dump_log_file(const std::wstring& path, const wchar_t* tag, size_t max_lines = 18) {
    std::wstring t = read_text(path);
    if (t.empty()) return;
    std::vector<std::wstring> lines;
    size_t start = 0;
    while (start < t.size()) {
        size_t e = t.find_first_of(L"\r\n", start);
        if (e == std::wstring::npos) e = t.size();
        std::wstring ln = t.substr(start, e - start);
        if (!ln.empty()) lines.push_back(ln);
        start = e;
        while (start < t.size() && (t[start] == L'\r' || t[start] == L'\n')) ++start;
    }
    size_t from = lines.size() > max_lines ? lines.size() - max_lines : 0;
    for (size_t i = from; i < lines.size(); ++i) append_log(L"[%s] %s", tag, lines[i].c_str());
}

// ── actions ────────────────────────────────────────────────────────────────
static void new_hwid() {
    og::generate_profile(g_prof);
    if (!og::write_profile(g_profile_path, g_prof)) { append_log(L"Не удалось записать профиль: %s", g_profile_path.c_str()); return; }
    refresh_profile_views();
    append_log(L"Сгенерирован новый чистый HWID (MachineGuid %s, serial %s).", g_prof.machine_guid.c_str(), g_prof.volume_serial.c_str());
    if (find_game_pid()) append_log(L"Игра запущена — новый профиль применится при следующем запуске.");
}

static void launch_game() {
    const DWORD existing = find_game_pid();
    if (existing) { append_log(L"RustClient.exe уже запущен (PID %lu) — сначала останови.", existing); return; }
    const std::wstring exe = og::path_join(g_game_dir, L"RustClient.exe");
    const std::wstring dll = og::path_join(g_dir, L"hwid_spoof.dll");
    const std::wstring inj = og::path_join(g_dir, L"og_inject.exe");
    if (!file_exists(exe)) { append_log(L"RustClient.exe не найден: %s", exe.c_str()); return; }
    if (!file_exists(dll)) { append_log(L"hwid_spoof.dll не найден рядом с эмулятором: %s", dll.c_str()); return; }
    if (!file_exists(inj)) { append_log(L"og_inject.exe не найден рядом с эмулятором: %s", inj.c_str()); return; }

    { bool created = false; og::load_or_create(g_profile_path, g_prof, &created); refresh_profile_views(); }

    // OldGuard Core checks its parent process: path + Authenticode publisher
    // certificate must be the signed OldRust.exe. Start a hidden suspended copy
    // of the signed launcher and create RustClient.exe with it as the parent
    // (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS).
    stop_fake_parent();
    const std::wstring launcher = find_oldrust_exe();
    if (launcher.empty()) {
        append_log(L"OldRust.exe (лаунчер) не найден — он нужен как подписанный родитель для OldGuard. Положи OldRust.exe в Downloads.");
        return;
    }
    {
        std::wstring pcmd = L"\"" + launcher + L"\"";
        STARTUPINFOW psi{}; psi.cb = sizeof(psi);
        PROCESS_INFORMATION ppi{};
        const std::wstring pdir = og::path_dir(launcher);
        if (!CreateProcessW(launcher.c_str(), &pcmd[0], nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, pdir.c_str(), &psi, &ppi)) {
            append_log(L"Не удалось запустить скрытый OldRust.exe (родитель): ошибка %lu", GetLastError());
            return;
        }
        g_fake_parent = ppi; g_fake_parent_started = true; g_fake_parent_pid = ppi.dwProcessId;
    }
    HANDLE hParent = OpenProcess(PROCESS_CREATE_PROCESS | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, g_fake_parent_pid);
    if (!hParent) {
        append_log(L"OpenProcess(OldRust.exe parent) ошибка %lu — попробуй запустить эмулятор от администратора.", GetLastError());
        stop_fake_parent();
        return;
    }
    std::wstring cmd = L"\"" + exe + L"\"";
    PROCESS_INFORMATION pi{};
    const bool created = create_game_suspended_with_parent(exe, cmd, g_game_dir, hParent, pi);
    CloseHandle(hParent);
    if (!created) {
        append_log(L"CreateProcess(RustClient.exe, parent=OldRust.exe) ошибка %lu", GetLastError());
        stop_fake_parent();
        return;
    }
    append_log(L"Родитель OldGuard: скрытый подписанный OldRust.exe (PID %lu, suspended).", g_fake_parent_pid);
    append_log(L"RustClient.exe создан (PID %lu, главный поток приостановлен) — лаунчер/OldGuard не участвуют.", pi.dwProcessId);

    std::wstring icmd = L"\"" + inj + L"\" " + std::to_wstring(pi.dwProcessId) + L" \"" + dll + L"\"";
    STARTUPINFOW isi{}; isi.cb = sizeof(isi);
    PROCESS_INFORMATION ipi{};
    DWORD exit_code = 999;
    if (!CreateProcessW(inj.c_str(), &icmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, g_dir.c_str(), &isi, &ipi)) {
        append_log(L"Не удалось запустить og_inject.exe: ошибка %lu", GetLastError());
    } else {
        DWORD wr = WaitForSingleObject(ipi.hProcess, 20000);
        if (wr == WAIT_TIMEOUT) { TerminateProcess(ipi.hProcess, 998); exit_code = 998; append_log(L"og_inject.exe: таймаут 20с."); }
        else GetExitCodeProcess(ipi.hProcess, &exit_code);
        CloseHandle(ipi.hThread); CloseHandle(ipi.hProcess);
    }
    dump_log_file(og::path_join(g_ini_dir, L"og_inject.log"), L"inject");

    if (exit_code == 0) {
        ResumeThread(pi.hThread);
        append_log(L"hwid_spoof.dll замаплен в процесс до старта игры; поток возобновлён — HWID подменён.");

        // Real OldGuard native+core (captured payloads): InitFromBytes(core) in game process.
        const std::wstring br = og::path_join(g_dir, L"og_bridge.exe");
        const std::wstring bn = og::path_join(g_dir, L"oldguard_native.bin");
        const std::wstring bc = og::path_join(g_dir, L"oldguard_core.dll");
        const std::wstring bl = og::path_join(g_dir, L"oldguard_loader.bin");
        if (file_exists(br) && file_exists(bn) && file_exists(bc) && file_exists(bl)) {
            append_log(L"Запускаю настоящий OldGuard: InitFromBytes(core) в RustClient.exe...");
            std::wstring bcmd = L"\"" + br + L"\" " + std::to_wstring(pi.dwProcessId) + L" \"" + bn + L"\" \"" + bc + L"\" \"" + bl + L"\"";
            STARTUPINFOW bsi{}; bsi.cb = sizeof(bsi);
            PROCESS_INFORMATION bpi{};
            if (CreateProcessW(br.c_str(), &bcmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, g_dir.c_str(), &bsi, &bpi)) {
                DWORD bw = WaitForSingleObject(bpi.hProcess, 60000);
                DWORD brc = 999;
                if (bw == WAIT_TIMEOUT) { TerminateProcess(bpi.hProcess, 998); brc = 998; append_log(L"og_bridge.exe: таймаут 60с."); }
                else GetExitCodeProcess(bpi.hProcess, &brc);
                CloseHandle(bpi.hThread); CloseHandle(bpi.hProcess);
                dump_log_file(og::path_join(g_ini_dir, L"og_bridge.log"), L"bridge", 14);
                if (brc == 0) append_log(L"OldGuard native+core: InitFromBytes = 0 (OK) — античит запущен в игре.");
                else append_log(L"OldGuard native+core: InitFromBytes НЕ запустился (код %lu) — сервер, скорее всего, кинет [3.2].", brc);
            } else append_log(L"Не удалось запустить og_bridge.exe: ошибка %lu", GetLastError());
        } else {
            append_log(L"Файлы OldGuard (oldguard_native.bin / oldguard_core.dll / oldguard_loader.bin) не найдены — иду без настоящего античита.");
        }
    } else {
        TerminateProcess(pi.hProcess, 1);
        append_log(L"Инъекция не удалась (код %lu) — игра остановлена до старта; реальный HWID в игру не попал.", exit_code);
        stop_fake_parent();
    }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    dump_log_file(og::path_join(g_ini_dir, L"hwid_spoof.log"), L"hwid");
    refresh_status();
}

static void stop_game() {
    const DWORD pid = find_game_pid();
    if (!pid) { append_log(L"Игра не запущена."); return; }
    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (h) { TerminateProcess(h, 0); CloseHandle(h); append_log(L"RustClient.exe (PID %lu) остановлен.", pid); }
    else append_log(L"Не удалось открыть процесс %lu (ошибка %lu).", pid, GetLastError());
    stop_fake_parent();
    refresh_status();
}

static void toggle_mock() {
    const bool alive = g_mock_started && g_mock.hProcess && WaitForSingleObject(g_mock.hProcess, 0) == WAIT_TIMEOUT;
    if (alive) {
        TerminateProcess(g_mock.hProcess, 0);
        CloseHandle(g_mock.hProcess); CloseHandle(g_mock.hThread);
        g_mock = {}; g_mock_started = false;
        append_log(L"Mock-сервер OldGuard остановлен.");
        refresh_status();
        return;
    }
    const std::wstring script = og::path_join(g_dir, L"mock_server.py");
    if (!file_exists(script)) { append_log(L"mock_server.py не найден: %s", script.c_str()); return; }
    std::wstring cmd = L"python \"" + script + L"\" --port 8787";
    STARTUPINFOW si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, g_dir.c_str(), &si, &pi)) {
        append_log(L"Не удалось запустить mock_server.py (python в PATH?): ошибка %lu", GetLastError());
        return;
    }
    g_mock = pi; g_mock_started = true;
    append_log(L"Mock-сервер OldGuard запущен: http://127.0.0.1:8787 (PID %lu).", pi.dwProcessId);
    refresh_status();
}

static void open_folder() {
    ShellExecuteW(nullptr, L"open", g_dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

// ── window ─────────────────────────────────────────────────────────────────
static LRESULT CALLBACK wnd_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g_hwnd = h;
        HFONT ui = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        HFONT mono = CreateFontW(-15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                 OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                 FIXED_PITCH | FF_MODERN, L"Consolas");
        auto mk = [&](const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int hh, int id, HFONT f) {
            HWND c = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, x, y, w, hh, h, (HMENU)(INT_PTR)id, nullptr, nullptr);
            if (f) SendMessageW(c, WM_SETFONT, (WPARAM)f, TRUE);
            return c;
        };
        mk(L"STATIC", L"OldGuard Emulator — OldRust: эмуляция античита, обход бана по HWID", SS_LEFT, 12, 10, 960, 20, 100, ui);
        g_status = mk(L"EDIT", L"", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_BORDER, 12, 34, 960, 178, 101, mono);
        mk(L"STATIC", L"HWID: реальный (этот ПК) → подменённый (уходит в игру):", SS_LEFT, 12, 218, 960, 18, 102, ui);
        g_hwid = mk(L"EDIT", L"", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_BORDER, 12, 238, 960, 206, 103, mono);
        mk(L"BUTTON", L"Запустить игру (обход + HWID)", BS_PUSHBUTTON, 12, 454, 214, 30, 201, ui);
        mk(L"BUTTON", L"Остановить игру", BS_PUSHBUTTON, 232, 454, 112, 30, 202, ui);
        mk(L"BUTTON", L"Новый HWID", BS_PUSHBUTTON, 350, 454, 108, 30, 203, ui);
        mk(L"BUTTON", L"Mock-сервер", BS_PUSHBUTTON, 464, 454, 108, 30, 204, ui);
        mk(L"BUTTON", L"Открыть папку", BS_PUSHBUTTON, 578, 454, 108, 30, 205, ui);
        mk(L"BUTTON", L"Папка игры…", BS_PUSHBUTTON, 692, 454, 140, 30, 206, ui);
        mk(L"STATIC", L"Журнал эмулятора:", SS_LEFT, 12, 492, 960, 18, 104, ui);
        g_log = mk(L"EDIT", L"", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_BORDER, 12, 512, 960, 178, 105, mono);
        SetTimer(h, kTimerId, 500, nullptr);

        append_log(L"Эмулятор OldGuard запущен. Папка: %s", g_dir.c_str());
        append_log(L"Игра: %s", g_game_dir.c_str());
        append_log(L"Профиль HWID: %s", g_profile_path.c_str());
        append_log(L"Режим: RustClient.exe запускается напрямую (OldRust.exe/OldGuard не участвуют), hwid_spoof.dll маппится manual map до старта игры.");
        refresh_profile_views();
        refresh_status();
        return 0;
    }
    case WM_TIMER:
        if (wp == kTimerId) refresh_status();
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case 201: launch_game(); break;
        case 202: stop_game(); break;
        case 203: new_hwid(); break;
        case 204: toggle_mock(); break;
        case 205: open_folder(); break;
        case 206: pick_game_folder(); break;
        }
        return 0;
    case WM_DESTROY:
        KillTimer(h, kTimerId);
        stop_fake_parent();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static std::wstring exe_dir() {
    wchar_t p[MAX_PATH]{}; GetModuleFileNameW(nullptr, p, MAX_PATH);
    std::wstring s = p; size_t k = s.find_last_of(L"\\/");
    return k == std::wstring::npos ? L"." : s.substr(0, k);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int show) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    g_dir = exe_dir();
    g_profile_path = og::default_profile_path();
    g_ini_dir = og::path_dir(g_profile_path);
    og::ensure_dir(g_ini_dir);
    g_settings_path = og::path_join(g_ini_dir, L"settings.ini");
    {
        const std::wstring prank_src = og::path_join(g_dir, L"prank_screen.bmp");
        const std::wstring prank_dst = og::path_join(g_ini_dir, L"prank_screen.bmp");
        if (file_exists(prank_src) && !file_exists(prank_dst)) CopyFileW(prank_src.c_str(), prank_dst.c_str(), FALSE);
    }
    {
        const std::wstring saved = load_saved_game_dir();
        if (!saved.empty() && file_exists(og::path_join(saved, L"RustClient.exe"))) g_game_dir = saved;
        else g_game_dir = detect_game_dir();
        const std::wstring proc_dir = game_dir_of_process(find_game_pid());
        if (!proc_dir.empty() && file_exists(og::path_join(proc_dir, L"RustClient.exe"))) {
            if (_wcsicmp(proc_dir.c_str(), g_game_dir.c_str()) != 0) {
                g_game_dir = proc_dir;
                save_game_dir(proc_dir);
            }
        }
    }
    { bool created = false; og::load_or_create(g_profile_path, g_prof, &created); }
    read_real_hwid(g_real);

    WNDCLASSW wc{}; wc.lpfnWndProc = wnd_proc; wc.hInstance = inst; wc.lpszClassName = kWndClass;
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, kWndClass, L"OldGuard Emulator — OldRust", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                             CW_USEDEFAULT, CW_USEDEFAULT, 1000, 750, nullptr, nullptr, inst, nullptr);
    ShowWindow(h, show);
    UpdateWindow(h);
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    return 0;
}
