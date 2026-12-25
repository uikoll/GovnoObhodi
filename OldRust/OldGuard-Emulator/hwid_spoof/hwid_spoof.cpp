// C++, file: hwid_spoof.cpp, target: Windows 11 x64, MSVC (/MT /LD)
// OldGuard emulator HWID spoof layer. Mapped into RustClient.exe (manual map) so it
// never appears in the PEB module list. It overrides the process-side hardware
// identity surface with a clean profile from hwid_profile.ini:
//   registry  : MachineGuid / HwProfileGuid / MachineId / *SerialNumber values
//   ntdll     : NtQueryValueKey (direct, non-Reg* callers)
//   volume    : GetVolumeInformationW / GetVolumeInformationByHandleW
//   firmware  : GetSystemFirmwareTable('RSMB') - real table patched in place:
//               Type 1 UUID + serial, Type 2/3/4 serials, Type 17 RAM serials
//   machine   : GetComputerNameW / GetComputerNameExW / GetCurrentHwProfileW
//   network   : GetAdaptersInfo / GetAdaptersAddresses / GetIfTable / GetIfEntry
//   storage   : DeviceIoControl(IOCTL_STORAGE_QUERY_PROPERTY -> serial number)
// No network I/O, no telemetry. Log: hwid_spoof.log next to the profile.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <iphlpapi.h>
#include <cstdint>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <intrin.h>
#include <string>
#include <vector>
#include "MinHook.h"
#include "hwid_profile.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "iphlpapi.lib")

using og::HwidProfile;

static HwidProfile g_prof;
static volatile bool g_ready = false;
static std::wstring g_profile_path;
static std::wstring g_log_path;
static std::vector<uint8_t> g_smbios;   // patched RawSMBIOSData (header + table)
static HANDLE g_ready_event = nullptr;
static HBITMAP g_prank_bmp = nullptr;
static HDC g_prank_dc = nullptr;
static int g_prank_w = 0, g_prank_h = 0;
static SRWLOCK g_prank_lock = SRWLOCK_INIT;

// ── logging ────────────────────────────────────────────────────────────────
static void log_line(const char* fmt, ...) {
    if (g_log_path.empty()) return;
    char buf[1024];
    SYSTEMTIME st{}; GetLocalTime(&st);
    int pre = _snprintf_s(buf, sizeof(buf), _TRUNCATE, "[%02d:%02d:%02d] ", st.wHour, st.wMinute, st.wSecond);
    if (pre < 0) pre = 0;
    va_list ap; va_start(ap, fmt);
    int n = _vsnprintf_s(buf + pre, sizeof(buf) - (size_t)pre, _TRUNCATE, fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    int total = pre + n;
    if (total > (int)sizeof(buf) - 2) total = (int)sizeof(buf) - 2;
    buf[total++] = '\r'; buf[total++] = '\n';
    HANDLE h = CreateFileW(g_log_path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(h, buf, (DWORD)total, &w, nullptr); CloseHandle(h); }
}

// ── SMBIOS (RSMB) parse / patch / rebuild ──────────────────────────────────
struct SmbStruct { uint8_t type = 0; uint16_t handle = 0; std::vector<uint8_t> fmt; std::vector<std::string> strings; };

static bool parse_smbios(const uint8_t* t, size_t n, std::vector<SmbStruct>& out) {
    size_t pos = 0;
    while (pos + 4 <= n) {
        uint8_t type = t[pos], len = t[pos + 1];
        if (type == 0 && len == 0) break; // trailing zero padding
        if (len < 4 || pos + len > n) return false;
        SmbStruct s;
        s.type = type;
        s.handle = (uint16_t)(t[pos + 2] | ((uint16_t)t[pos + 3] << 8));
        s.fmt.assign(t + pos + 4, t + pos + len);
        size_t p = pos + len;
        std::string cur;
        bool closed = false;
        while (p < n) {
            uint8_t c = t[p++];
            if (c == 0) {
                if (cur.empty()) { closed = true; break; }
                s.strings.push_back(cur);
                cur.clear();
            } else cur.push_back((char)c);
        }
        if (!closed) return false;
        out.push_back(std::move(s));
        pos = p;
        if (type == 127) break;
    }
    return !out.empty();
}

static void set_smbios_string(SmbStruct& s, size_t struct_off, const std::string& value) {
    if (struct_off < 4) return;
    size_t fi = struct_off - 4;
    if (fi >= s.fmt.size()) return;
    uint8_t idx = s.fmt[fi];
    if (idx >= 1 && idx <= s.strings.size()) s.strings[idx - 1] = value;
    else if (s.strings.size() < 250) { s.strings.push_back(value); s.fmt[fi] = (uint8_t)s.strings.size(); }
}

static std::string narrow_ascii(const std::wstring& w) {
    std::string s; s.reserve(w.size());
    for (wchar_t c : w) s.push_back((c > 0 && c < 128) ? (char)c : '?');
    return s;
}

static std::vector<uint8_t> rebuild_smbios(const std::vector<SmbStruct>& v, const uint8_t hdr[4]) {
    std::vector<uint8_t> t;
    for (const auto& s : v) {
        size_t len = 4 + s.fmt.size();
        if (len > 255) continue;
        t.push_back(s.type);
        t.push_back((uint8_t)len);
        t.push_back((uint8_t)(s.handle & 0xFF));
        t.push_back((uint8_t)(s.handle >> 8));
        t.insert(t.end(), s.fmt.begin(), s.fmt.end());
        if (s.strings.empty()) t.push_back(0);
        else {
            for (const auto& str : s.strings) {
                for (unsigned char c : str) t.push_back(c);
                t.push_back(0);
            }
            t.push_back(0);
        }
    }
    std::vector<uint8_t> out;
    out.reserve(8 + t.size());
    out.push_back(hdr[0]); out.push_back(hdr[1]); out.push_back(hdr[2]); out.push_back(hdr[3]);
    uint32_t len = (uint32_t)t.size();
    out.push_back((uint8_t)(len & 0xFF)); out.push_back((uint8_t)((len >> 8) & 0xFF));
    out.push_back((uint8_t)((len >> 16) & 0xFF)); out.push_back((uint8_t)((len >> 24) & 0xFF));
    out.insert(out.end(), t.begin(), t.end());
    return out;
}

static void build_smbios() {
    g_smbios.clear();
    // Call the real API: hooks are not installed yet.
    UINT need = GetSystemFirmwareTable(0x52534D42u /* 'RSMB' */, 0, nullptr, 0);
    if (need < 8 || need > 16u * 1024 * 1024) { log_line("RSMB size query failed: %u", need); return; }
    std::vector<uint8_t> raw(need);
    UINT got = GetSystemFirmwareTable(0x52534D42u, 0, raw.data(), need);
    if (got < 8 || got > need) { log_line("RSMB read failed: %u", got); return; }
    raw.resize(got);
    uint32_t tlen = (uint32_t)raw[4] | ((uint32_t)raw[5] << 8) | ((uint32_t)raw[6] << 16) | ((uint32_t)raw[7] << 24);
    if (8 + (size_t)tlen > raw.size()) tlen = (uint32_t)(raw.size() - 8);
    if (tlen < 4) return;

    std::vector<SmbStruct> v;
    if (!parse_smbios(raw.data() + 8, tlen, v)) { log_line("SMBIOS parse failed (%u bytes) - passthrough", tlen); return; }

    int uuid_ok = 0;
    for (auto& s : v) {
        switch (s.type) {
        case 1: // System Information: UUID @0x08 (16 raw bytes), Serial @0x07
            if (s.fmt.size() >= 20) { memcpy(s.fmt.data() + 4, g_prof.smbios_uuid_bytes, 16); uuid_ok = 1; }
            set_smbios_string(s, 0x07, narrow_ascii(g_prof.system_serial));
            break;
        case 2: // Baseboard: Serial @0x07
            set_smbios_string(s, 0x07, narrow_ascii(g_prof.board_serial));
            break;
        case 3: // Chassis: Serial @0x07
            set_smbios_string(s, 0x07, narrow_ascii(g_prof.chassis_serial));
            break;
        case 4: // Processor: Serial @0x20
            set_smbios_string(s, 0x20, narrow_ascii(g_prof.cpu_serial));
            break;
        case 17: // Memory Device: Serial Number @0x18
            set_smbios_string(s, 0x18, narrow_ascii(g_prof.ram_serial));
            break;
        default: break;
        }
    }
    g_smbios = rebuild_smbios(v, raw.data());
    log_line("smbios patched: structs=%zu uuid=%d out=%zu", v.size(), uuid_ok, g_smbios.size());
}

// ── registry value spoof ───────────────────────────────────────────────────
static bool fake_reg_value(const wchar_t* name, std::wstring& out) {
    if (!g_ready || !name || !*name) return false;
    if (!_wcsicmp(name, L"MachineGuid")) { out = g_prof.machine_guid; return true; }
    if (!_wcsicmp(name, L"HwProfileGuid")) { out = g_prof.hw_profile_guid; return true; }
    if (!_wcsicmp(name, L"MachineId")) { out = g_prof.hw_profile_guid; return true; }
    if (!_wcsicmp(name, L"SystemSerialNumber")) { out = g_prof.system_serial; return true; }
    if (!_wcsicmp(name, L"BaseBoardSerialNumber")) { out = g_prof.board_serial; return true; }
    if (!_wcsicmp(name, L"ChassisSerialNumber")) { out = g_prof.chassis_serial; return true; }
    return false;
}

static LONG serve_sz(const std::wstring& val, LPDWORD type, LPBYTE data, LPDWORD cb) {
    const DWORD bytes = (DWORD)((val.size() + 1) * sizeof(wchar_t));
    if (type) *type = REG_SZ;
    if (!cb) return ERROR_SUCCESS;
    if (!data) { *cb = bytes; return ERROR_SUCCESS; }
    if (*cb < bytes) { *cb = bytes; return ERROR_MORE_DATA; }
    memcpy(data, val.c_str(), bytes);
    *cb = bytes;
    return ERROR_SUCCESS;
}

typedef LONG (WINAPI* PFN_RegQueryValueExW)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LONG (WINAPI* PFN_RegGetValueW)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD);
static PFN_RegQueryValueExW o_RegQueryValueExW = nullptr;
static PFN_RegGetValueW o_RegGetValueW = nullptr;

static LONG WINAPI det_RegQueryValueExW(HKEY hKey, LPCWSTR name, LPDWORD reserved, LPDWORD type, LPBYTE data, LPDWORD cb) {
    std::wstring val;
    if (fake_reg_value(name, val)) return serve_sz(val, type, data, cb);
    return o_RegQueryValueExW(hKey, name, reserved, type, data, cb);
}
static LONG WINAPI det_RegGetValueW(HKEY hKey, LPCWSTR subKey, LPCWSTR value, DWORD flags, LPDWORD type, PVOID data, LPDWORD cb) {
    std::wstring val;
    if (fake_reg_value(value, val)) return serve_sz(val, type, (LPBYTE)data, cb);
    return o_RegGetValueW(hKey, subKey, value, flags, type, data, cb);
}

// ntdll!NtQueryValueKey, class KeyValuePartialInformation (2)
struct UStringLike { USHORT Length; USHORT MaximumLength; PWSTR Buffer; };
typedef LONG (NTAPI* PFN_NtQueryValueKey)(HANDLE, const UStringLike*, ULONG, PVOID, ULONG, PULONG);
static PFN_NtQueryValueKey o_NtQueryValueKey = nullptr;

static LONG NTAPI det_NtQueryValueKey(HANDLE hKey, const UStringLike* name, ULONG cls, PVOID info, ULONG len, PULONG retlen) {
    if (g_ready && name && name->Buffer && name->Length >= sizeof(wchar_t) && cls == 2) {
        std::wstring vn(name->Buffer, name->Length / sizeof(wchar_t));
        size_t e = vn.find_last_not_of(L'\0');
        if (e == std::wstring::npos) vn.clear(); else vn.resize(e + 1);
        std::wstring val;
        if (fake_reg_value(vn.c_str(), val)) {
            const DWORD data_bytes = (DWORD)((val.size() + 1) * sizeof(wchar_t));
            const DWORD need = 12 + data_bytes;
            if (retlen) *retlen = need;
            if (!info || len < 12) return (LONG)0xC0000023L; // STATUS_BUFFER_TOO_SMALL
            uint8_t* p = (uint8_t*)info;
            *(uint32_t*)(p + 0) = 0;          // TitleIndex
            *(uint32_t*)(p + 4) = REG_SZ;     // Type
            *(uint32_t*)(p + 8) = data_bytes; // DataLength
            DWORD copy = len - 12; if (copy > data_bytes) copy = data_bytes;
            memcpy(p + 12, val.c_str(), copy);
            return (copy < data_bytes || len < need) ? (LONG)0x80000005L /* STATUS_BUFFER_OVERFLOW */ : 0;
        }
    }
    return o_NtQueryValueKey(hKey, name, cls, info, len, retlen);
}

// ── machine identity ───────────────────────────────────────────────────────
typedef BOOL (WINAPI* PFN_GetComputerNameW)(LPWSTR, LPDWORD);
typedef BOOL (WINAPI* PFN_GetComputerNameExW)(COMPUTER_NAME_FORMAT, LPWSTR, LPDWORD);
typedef BOOL (WINAPI* PFN_GetCurrentHwProfileW)(LPHW_PROFILE_INFOW);
static PFN_GetComputerNameW o_GetComputerNameW = nullptr;
static PFN_GetComputerNameExW o_GetComputerNameExW = nullptr;
static PFN_GetCurrentHwProfileW o_GetCurrentHwProfileW = nullptr;

static BOOL WINAPI det_GetComputerNameW(LPWSTR buf, LPDWORD size) {
    if (g_ready && size) {
        const DWORD need = (DWORD)g_prof.computer_name.size() + 1;
        if (!buf || *size < need) { *size = need; SetLastError(ERROR_MORE_DATA); return FALSE; }
        memcpy(buf, g_prof.computer_name.c_str(), need * sizeof(wchar_t));
        *size = (DWORD)g_prof.computer_name.size();
        return TRUE;
    }
    return o_GetComputerNameW(buf, size);
}
static BOOL WINAPI det_GetComputerNameExW(COMPUTER_NAME_FORMAT fmt, LPWSTR buf, LPDWORD size) {
    if (g_ready && size) {
        const std::wstring v = (fmt == ComputerNameDnsDomain || fmt == ComputerNamePhysicalDnsDomain) ? std::wstring(L"WORKGROUP") : g_prof.computer_name;
        const DWORD need = (DWORD)v.size() + 1;
        if (!buf || *size < need) { *size = need; SetLastError(ERROR_MORE_DATA); return FALSE; }
        memcpy(buf, v.c_str(), need * sizeof(wchar_t));
        *size = (DWORD)v.size();
        return TRUE;
    }
    return o_GetComputerNameExW(fmt, buf, size);
}
static BOOL WINAPI det_GetCurrentHwProfileW(LPHW_PROFILE_INFOW info) {
    BOOL r = o_GetCurrentHwProfileW(info);
    if (r && g_ready && info) {
        wcsncpy_s(info->szHwProfileGuid, 39, g_prof.hw_profile_guid.c_str(), _TRUNCATE);
        wcsncpy_s(info->szHwProfileName, MAX_PATH, g_prof.computer_name.c_str(), _TRUNCATE);
    }
    return r;
}

// ── volume serial ──────────────────────────────────────────────────────────
typedef BOOL (WINAPI* PFN_GetVolumeInformationW)(LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
typedef BOOL (WINAPI* PFN_GetVolumeInformationByHandleW)(HANDLE, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
static PFN_GetVolumeInformationW o_GetVolumeInformationW = nullptr;
static PFN_GetVolumeInformationByHandleW o_GetVolumeInformationByHandleW = nullptr;

static BOOL WINAPI det_GetVolumeInformationW(LPCWSTR root, LPWSTR volName, DWORD volNameSize, LPDWORD serial, LPDWORD maxComp, LPDWORD flags, LPWSTR fsName, DWORD fsNameSize) {
    BOOL r = o_GetVolumeInformationW(root, volName, volNameSize, serial, maxComp, flags, fsName, fsNameSize);
    if (r && g_ready && serial) *serial = g_prof.volume_serial_u32;
    return r;
}
static BOOL WINAPI det_GetVolumeInformationByHandleW(HANDLE h, LPWSTR volName, DWORD volNameSize, LPDWORD serial, LPDWORD maxComp, LPDWORD flags, LPWSTR fsName, DWORD fsNameSize) {
    BOOL r = o_GetVolumeInformationByHandleW(h, volName, volNameSize, serial, maxComp, flags, fsName, fsNameSize);
    if (r && g_ready && serial) *serial = g_prof.volume_serial_u32;
    return r;
}

// ── RAW SMBIOS table ───────────────────────────────────────────────────────
typedef UINT (WINAPI* PFN_GetSystemFirmwareTable)(DWORD, DWORD, PVOID, DWORD);
static PFN_GetSystemFirmwareTable o_GetSystemFirmwareTable = nullptr;

static UINT WINAPI det_GetSystemFirmwareTable(DWORD sig, DWORD table_id, PVOID buf, DWORD size) {
    if (g_ready && !g_smbios.empty() && sig == 0x52534D42u /* 'RSMB' */) {
        const UINT total = (UINT)g_smbios.size();
        if (!buf || size < total) return total;
        memcpy(buf, g_smbios.data(), total);
        return total;
    }
    return o_GetSystemFirmwareTable(sig, table_id, buf, size);
}

// ── network adapters (MAC) ─────────────────────────────────────────────────
typedef DWORD (WINAPI* PFN_GetAdaptersInfo)(PIP_ADAPTER_INFO, PULONG);
typedef ULONG (WINAPI* PFN_GetAdaptersAddresses)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);
typedef DWORD (WINAPI* PFN_GetIfTable)(PMIB_IFTABLE, PULONG, BOOL);
typedef DWORD (WINAPI* PFN_GetIfEntry)(PMIB_IFROW);
static PFN_GetAdaptersInfo o_GetAdaptersInfo = nullptr;
static PFN_GetAdaptersAddresses o_GetAdaptersAddresses = nullptr;
static PFN_GetIfTable o_GetIfTable = nullptr;
static PFN_GetIfEntry o_GetIfEntry = nullptr;

static void patch_adapter_info(PIP_ADAPTER_INFO p) {
    for (; p; p = p->Next) {
        memset(p->Address, 0, sizeof(p->Address));
        memcpy(p->Address, g_prof.mac_bytes, 6);
        p->AddressLength = 6;
    }
}
static void patch_addrs(PIP_ADAPTER_ADDRESSES p) {
    for (; p; p = p->Next) {
        memset(p->PhysicalAddress, 0, sizeof(p->PhysicalAddress));
        memcpy(p->PhysicalAddress, g_prof.mac_bytes, 6);
        p->PhysicalAddressLength = 6;
    }
}
static void patch_if_row(PMIB_IFROW r) {
    if (!r || r->dwType == IF_TYPE_SOFTWARE_LOOPBACK || r->dwPhysAddrLen == 0) return;
    memset(r->bPhysAddr, 0, MAXLEN_PHYSADDR);
    memcpy(r->bPhysAddr, g_prof.mac_bytes, 6);
    r->dwPhysAddrLen = 6;
}
static DWORD WINAPI det_GetAdaptersInfo(PIP_ADAPTER_INFO p, PULONG sz) {
    DWORD r = o_GetAdaptersInfo(p, sz);
    if (r == NO_ERROR && g_ready) patch_adapter_info(p);
    return r;
}
static ULONG WINAPI det_GetAdaptersAddresses(ULONG fam, ULONG flags, PVOID res, PIP_ADAPTER_ADDRESSES p, PULONG sz) {
    ULONG r = o_GetAdaptersAddresses(fam, flags, res, p, sz);
    if (r == NO_ERROR && g_ready) patch_addrs(p);
    return r;
}
static DWORD WINAPI det_GetIfTable(PMIB_IFTABLE t, PULONG sz, BOOL order) {
    DWORD r = o_GetIfTable(t, sz, order);
    if (r == NO_ERROR && g_ready && t) {
        for (DWORD i = 0; i < t->dwNumEntries; ++i) patch_if_row(&t->table[i]);
    }
    return r;
}
static DWORD WINAPI det_GetIfEntry(PMIB_IFROW row) {
    DWORD r = o_GetIfEntry(row);
    if (r == NO_ERROR && g_ready) patch_if_row(row);
    return r;
}

// ── storage serial (DeviceIoControl) ───────────────────────────────────────
typedef BOOL (WINAPI* PFN_DeviceIoControl)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
static PFN_DeviceIoControl o_DeviceIoControl = nullptr;

static void patch_storage_descriptor(PVOID out, DWORD out_size, LPDWORD returned) {
    if (!out || out_size < 36) return;
    auto* d = (STORAGE_DEVICE_DESCRIPTOR*)out;
    if (d->Size < 36 || d->Size > out_size) return;
    if (!d->SerialNumberOffset || d->SerialNumberOffset >= d->Size) return;

    char* orig = (char*)out + d->SerialNumberOffset;
    const DWORD maxlen = d->Size - d->SerialNumberOffset;
    const size_t olen = strnlen(orig, maxlen);

    char fake[96];
    int n = WideCharToMultiByte(CP_ACP, 0, g_prof.disk_serial.c_str(), (int)g_prof.disk_serial.size(),
                                fake, (int)sizeof(fake) - 1, nullptr, nullptr);
    if (n <= 0) return;
    fake[n] = 0;
    const size_t flen = (size_t)n;

    if (flen <= olen) {
        memcpy(orig, fake, flen);
        if (olen > flen) memset(orig + flen, 0, olen - flen);
        return;
    }
    // Does not fit into the original slot: zero it and append a new string at the end
    // of the descriptor data, then repoint SerialNumberOffset / Size.
    memset(orig, 0, olen);
    const DWORD pos = (d->Size + 3u) & ~3u;
    if (pos + flen + 1 > out_size) return;
    memcpy((char*)out + pos, fake, flen + 1);
    d->SerialNumberOffset = pos;
    d->Size = pos + (DWORD)flen + 1;
    if (returned && *returned < d->Size) *returned = d->Size;
}

static BOOL WINAPI det_DeviceIoControl(HANDLE h, DWORD code, LPVOID inBuf, DWORD inSize, LPVOID outBuf, DWORD outSize, LPDWORD ret, LPOVERLAPPED ov) {
    BOOL r = o_DeviceIoControl(h, code, inBuf, inSize, outBuf, outSize, ret, ov);
    if (r && g_ready && !ov && code == IOCTL_STORAGE_QUERY_PROPERTY && outBuf && inBuf && inSize >= 8) {
        const auto* q = (const STORAGE_PROPERTY_QUERY*)inBuf;
        if (q->PropertyId == StorageDeviceProperty)
            patch_storage_descriptor(outBuf, outSize, ret);
    }
    return r;
}

// ── GDI screen capture (BitBlt / StretchBlt) ───────────────────────────────
typedef BOOL (WINAPI* PFN_BitBlt)(HDC, int, int, int, int, HDC, int, int, DWORD);
typedef BOOL (WINAPI* PFN_StretchBlt)(HDC, int, int, int, int, HDC, int, int, int, int, DWORD);
static PFN_BitBlt o_BitBlt = nullptr;
static PFN_StretchBlt o_StretchBlt = nullptr;
static volatile LONG g_blocked_captures = 0;

static bool is_display_dc(HDC hdc) {
    // Display and window DCs map to a window (desktop or owner); memory DCs do not.
    return hdc && WindowFromDC(hdc) != nullptr;
}

static void log_capture_attempt(const char* api, int w, int h, DWORD rop, void* caller) {
    const LONG n = InterlockedIncrement(&g_blocked_captures);
    if (n > 64) return; // cap log spam
    HMODULE mod = nullptr;
    wchar_t path[MAX_PATH]{};
    const wchar_t* base = L"unbacked/private";
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)caller, &mod) && mod) {
        if (GetModuleFileNameW(mod, path, MAX_PATH)) {
            const wchar_t* slash = wcsrchr(path, L'\\');
            base = slash ? slash + 1 : path;
        }
    }
    log_line("%s from display DC replaced with prank screenshot #%ld: %dx%d rop=0x%lx caller=%p (%ls)", api, n, w, h, (unsigned long)rop, caller, base);
}

static void load_prank_image() {
    const std::wstring path = og::path_join(og::path_dir(g_profile_path), L"prank_screen.bmp");
    HBITMAP bmp = (HBITMAP)LoadImageW(nullptr, path.c_str(), IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION);
    if (!bmp) { log_line("prank image not loaded (%ls err=%lu) - fallback black", path.c_str(), GetLastError()); return; }
    BITMAP bm{};
    if (!GetObjectW(bmp, sizeof(bm), &bm) || bm.bmWidth <= 0 || bm.bmHeight <= 0) { DeleteObject(bmp); log_line("prank image bad bitmap"); return; }
    HDC sdc = GetDC(nullptr);
    HDC mdc = CreateCompatibleDC(sdc);
    if (sdc) ReleaseDC(nullptr, sdc);
    if (!mdc) { DeleteObject(bmp); log_line("prank image CreateCompatibleDC failed"); return; }
    SelectObject(mdc, bmp);
    g_prank_bmp = bmp; g_prank_dc = mdc; g_prank_w = bm.bmWidth; g_prank_h = bm.bmHeight;
    log_line("prank image loaded: %ls (%dx%d)", path.c_str(), g_prank_w, g_prank_h);
}

static BOOL prank_blit(HDC dest, int x, int y, int w, int h, int xs, int ys) {
    if (g_prank_dc && g_prank_w > 0 && g_prank_h > 0) {
        BOOL ok;
        AcquireSRWLockExclusive(&g_prank_lock);
        if (w > 0 && h > 0 && xs >= 0 && ys >= 0 && xs + w <= g_prank_w && ys + h <= g_prank_h)
            ok = o_BitBlt(dest, x, y, w, h, g_prank_dc, xs, ys, SRCCOPY);
        else
            ok = o_StretchBlt(dest, x, y, w, h, g_prank_dc, 0, 0, g_prank_w, g_prank_h, SRCCOPY);
        ReleaseSRWLockExclusive(&g_prank_lock);
        if (ok) return TRUE;
    }
    return PatBlt(dest, x, y, w, h, BLACKNESS);
}

static BOOL WINAPI det_BitBlt(HDC dest, int x, int y, int w, int h, HDC src, int xs, int ys, DWORD rop) {
    if (g_ready && is_display_dc(src)) {
        log_capture_attempt("BitBlt", w, h, rop, _ReturnAddress());
        // Return the prank screenshot instead of the desktop.
        return prank_blit(dest, x, y, w, h, xs, ys);
    }
    return o_BitBlt(dest, x, y, w, h, src, xs, ys, rop);
}

static BOOL WINAPI det_StretchBlt(HDC dest, int x, int y, int w, int h, HDC src, int xs, int ys, int sw, int sh, DWORD rop) {
    if (g_ready && is_display_dc(src)) {
        log_capture_attempt("StretchBlt", w, h, rop, _ReturnAddress());
        return prank_blit(dest, x, y, w, h, xs, ys);
    }
    return o_StretchBlt(dest, x, y, w, h, src, xs, ys, sw, sh, rop);
}

// ── hook installation ──────────────────────────────────────────────────────
template <typename T>
static bool hook_api(const wchar_t* dll, const char* name, void* detour, T* orig) {
    HMODULE h = GetModuleHandleW(dll);
    if (!h) h = LoadLibraryW(dll);
    if (!h) { log_line("hook %ls!%hs: module not found (%lu)", dll, name, GetLastError()); return false; }
    FARPROC fn = GetProcAddress(h, name);
    if (!fn) { log_line("hook %ls!%hs: export not found", dll, name); return false; }
    MH_STATUS st = MH_CreateHook((LPVOID)fn, detour, (LPVOID*)orig);
    if (st != MH_OK) { log_line("hook %hs: MH_CreateHook=%d", name, (int)st); return false; }
    st = MH_EnableHook((LPVOID)fn);
    if (st != MH_OK) { log_line("hook %hs: MH_EnableHook=%d", name, (int)st); return false; }
    return true;
}

static void install_hooks() {
    MH_STATUS init = MH_Initialize();
    if (init != MH_OK) { log_line("MH_Initialize failed: %d", (int)init); return; }
    int ok = 0, fail = 0;
#define TRY_HOOK(T, dll, name, det, orig) \
    do { if (hook_api<T>(dll, name, (void*)(det), &(orig))) ++ok; else ++fail; } while (0)

    TRY_HOOK(PFN_RegQueryValueExW, L"advapi32.dll", "RegQueryValueExW", det_RegQueryValueExW, o_RegQueryValueExW);
    TRY_HOOK(PFN_RegGetValueW, L"advapi32.dll", "RegGetValueW", det_RegGetValueW, o_RegGetValueW);
    TRY_HOOK(PFN_NtQueryValueKey, L"ntdll.dll", "NtQueryValueKey", det_NtQueryValueKey, o_NtQueryValueKey);
    TRY_HOOK(PFN_GetComputerNameW, L"kernel32.dll", "GetComputerNameW", det_GetComputerNameW, o_GetComputerNameW);
    TRY_HOOK(PFN_GetComputerNameExW, L"kernelbase.dll", "GetComputerNameExW", det_GetComputerNameExW, o_GetComputerNameExW);
    TRY_HOOK(PFN_GetCurrentHwProfileW, L"advapi32.dll", "GetCurrentHwProfileW", det_GetCurrentHwProfileW, o_GetCurrentHwProfileW);
    TRY_HOOK(PFN_GetVolumeInformationW, L"kernelbase.dll", "GetVolumeInformationW", det_GetVolumeInformationW, o_GetVolumeInformationW);
    TRY_HOOK(PFN_GetVolumeInformationByHandleW, L"kernelbase.dll", "GetVolumeInformationByHandleW", det_GetVolumeInformationByHandleW, o_GetVolumeInformationByHandleW);
    TRY_HOOK(PFN_GetSystemFirmwareTable, L"kernelbase.dll", "GetSystemFirmwareTable", det_GetSystemFirmwareTable, o_GetSystemFirmwareTable);
    TRY_HOOK(PFN_DeviceIoControl, L"kernelbase.dll", "DeviceIoControl", det_DeviceIoControl, o_DeviceIoControl);
    TRY_HOOK(PFN_GetAdaptersInfo, L"iphlpapi.dll", "GetAdaptersInfo", det_GetAdaptersInfo, o_GetAdaptersInfo);
    TRY_HOOK(PFN_GetAdaptersAddresses, L"iphlpapi.dll", "GetAdaptersAddresses", det_GetAdaptersAddresses, o_GetAdaptersAddresses);
    TRY_HOOK(PFN_GetIfTable, L"iphlpapi.dll", "GetIfTable", det_GetIfTable, o_GetIfTable);
    TRY_HOOK(PFN_GetIfEntry, L"iphlpapi.dll", "GetIfEntry", det_GetIfEntry, o_GetIfEntry);
    TRY_HOOK(PFN_BitBlt, L"gdi32.dll", "BitBlt", det_BitBlt, o_BitBlt);
    TRY_HOOK(PFN_StretchBlt, L"gdi32.dll", "StretchBlt", det_StretchBlt, o_StretchBlt);
#undef TRY_HOOK
    log_line("hooks installed: ok=%d fail=%d", ok, fail);
}

// ── entry ──────────────────────────────────────────────────────────────────
static DWORD WINAPI init_thread(LPVOID) {
    g_profile_path = og::default_profile_path();
    const std::wstring dir = og::path_dir(g_profile_path);
    og::ensure_dir(dir);
    g_log_path = og::path_join(dir, L"hwid_spoof.log");
    HANDLE lf = CreateFileW(g_log_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (lf != INVALID_HANDLE_VALUE) CloseHandle(lf);

    bool created = false;
    bool ok = og::load_or_create(g_profile_path, g_prof, &created);
    log_line("profile=%ls (%ls) ok=%d", g_profile_path.c_str(), created ? L"generated" : L"loaded", (int)ok);
    if (!ok) log_line("profile load/create FAILED");

    build_smbios();
    load_prank_image();
    install_hooks();

    g_ready = true;
    g_ready_event = CreateEventW(nullptr, TRUE, TRUE, L"Local\\OldGuardEmuHwidReady");
    log_line("ready: MachineGuid=%ls", g_prof.machine_guid.c_str());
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
