#pragma once
// hwid_profile.h — shared HWID profile model + INI storage for the OldGuard emulator.
// Used by both OldGuardEmu.exe (GUI) and hwid_spoof.dll (in-process hook).
// A profile is a clean (spoofed) fingerprint: MachineGuid, SMBIOS UUID/serials,
// volume serial, MAC, computer name, disk/RAM/CPU serials.
#include <windows.h>
#include <bcrypt.h>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <string>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

namespace og {

inline std::wstring hex_str(const uint8_t* p, size_t n, bool upper) {
    static const wchar_t* U = L"0123456789ABCDEF";
    static const wchar_t* L = L"0123456789abcdef";
    const wchar_t* d = upper ? U : L;
    std::wstring s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) { s.push_back(d[p[i] >> 4]); s.push_back(d[p[i] & 0x0F]); }
    return s;
}

inline void rand_bytes(uint8_t* p, size_t n) {
    if (BCryptGenRandom(nullptr, p, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) return;
    LARGE_INTEGER li{}; QueryPerformanceCounter(&li);
    uint64_t x = (uint64_t)li.QuadPart ^ ((uint64_t)GetTickCount64() << 21) ^
                 ((uint64_t)GetCurrentProcessId() << 48) ^ 0x9E3779B97F4A7C15ull;
    for (size_t i = 0; i < n; ++i) {
        x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
        p[i] = (uint8_t)((x * 0x2545F4914F6CDD1Dull) >> 56);
    }
}

inline std::wstring uuid_text(const uint8_t b[16], bool upper) {
    return hex_str(b, 4, upper) + L"-" + hex_str(b + 4, 2, upper) + L"-" +
           hex_str(b + 6, 2, upper) + L"-" + hex_str(b + 8, 2, upper) + L"-" +
           hex_str(b + 10, 6, upper);
}

inline std::wstring gen_guid(bool upper, bool version4) {
    uint8_t b[16]; rand_bytes(b, 16);
    if (version4) { b[6] = (uint8_t)((b[6] & 0x0F) | 0x40); b[8] = (uint8_t)((b[8] & 0x3F) | 0x80); }
    return uuid_text(b, upper);
}

// SMBIOS stores UUID fields 1..3 little-endian; this converts raw table bytes to the
// usual textual form (same string Windows/WMI shows for a real machine).
inline std::wstring smbios_bytes_to_text(const uint8_t raw[16]) {
    uint8_t t[16] = { raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6],
                      raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15] };
    return uuid_text(t, false);
}

inline void smbios_text_to_bytes(const std::wstring& text, uint8_t raw[16]) {
    uint8_t t[16]{};
    memset(t, 0, sizeof(t));
    size_t k = 0;
    for (wchar_t c : text) {
        int v = -1;
        if (c >= L'0' && c <= L'9') v = c - L'0';
        else if (c >= L'a' && c <= L'f') v = c - L'a' + 10;
        else if (c >= L'A' && c <= L'F') v = c - L'A' + 10;
        if (v < 0) continue;
        if ((k & 1) == 0) { if (k / 2 < 16) t[k / 2] = (uint8_t)(v << 4); }
        else { if (k / 2 < 16) t[k / 2] |= (uint8_t)v; }
        if (++k >= 32) break;
    }
    raw[0] = t[3]; raw[1] = t[2]; raw[2] = t[1]; raw[3] = t[0];
    raw[4] = t[5]; raw[5] = t[4];
    raw[6] = t[7]; raw[7] = t[6];
    memcpy(raw + 8, t + 8, 8);
}

inline std::wstring gen_smbios_uuid_text() {
    uint8_t raw[16]; rand_bytes(raw, 16);
    raw[7] = (uint8_t)((raw[7] & 0x0F) | 0x40);   // text byte 6 high nibble = version 4
    raw[8] = (uint8_t)((raw[8] & 0x3F) | 0x80);   // text byte 8 variant
    return smbios_bytes_to_text(raw);
}

inline std::wstring gen_serial(size_t len) {
    static const char A[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    if (len > 64) len = 64;
    uint8_t r[64]; rand_bytes(r, len);
    std::wstring s; s.reserve(len);
    for (size_t i = 0; i < len; ++i) s.push_back((wchar_t)A[r[i] % (sizeof(A) - 1)]);
    return s;
}

struct HwidProfile {
    std::wstring machine_guid;      // lowercase 8-4-4-4-12
    std::wstring hw_profile_guid;   // {8-4-4-4-12}
    std::wstring volume_serial;     // 8 uppercase hex
    std::wstring smbios_uuid;       // lowercase 8-4-4-4-12 (display form)
    std::wstring system_serial;
    std::wstring board_serial;
    std::wstring chassis_serial;
    std::wstring cpu_serial;
    std::wstring ram_serial;
    std::wstring disk_serial;
    std::wstring computer_name;
    std::wstring mac_address;       // 12 uppercase hex

    uint32_t volume_serial_u32 = 0;
    uint8_t smbios_uuid_bytes[16]{};
    uint8_t mac_bytes[6]{};

    void derive() {
        volume_serial_u32 = (uint32_t)wcstoul(volume_serial.c_str(), nullptr, 16);
        smbios_text_to_bytes(smbios_uuid, smbios_uuid_bytes);
        memset(mac_bytes, 0, sizeof(mac_bytes));
        size_t k = 0;
        for (wchar_t c : mac_address) {
            int v = -1;
            if (c >= L'0' && c <= L'9') v = c - L'0';
            else if (c >= L'a' && c <= L'f') v = c - L'a' + 10;
            else if (c >= L'A' && c <= L'F') v = c - L'A' + 10;
            if (v < 0) continue;
            if ((k & 1) == 0) { if (k / 2 < 6) mac_bytes[k / 2] = (uint8_t)(v << 4); }
            else { if (k / 2 < 6) mac_bytes[k / 2] |= (uint8_t)v; }
            if (++k >= 12) break;
        }
    }
};

inline void generate_profile(HwidProfile& p) {
    p.machine_guid = gen_guid(false, true);
    p.hw_profile_guid = L"{" + gen_guid(false, true) + L"}";
    {
        uint8_t v[4]; rand_bytes(v, 4);
        uint32_t s = (uint32_t)v[0] | ((uint32_t)v[1] << 8) | ((uint32_t)v[2] << 16) | ((uint32_t)v[3] << 24);
        if (!s) s = 0x5A3C7E19u;
        wchar_t buf[16]{}; swprintf_s(buf, L"%08X", s);
        p.volume_serial = buf;
    }
    p.smbios_uuid = gen_smbios_uuid_text();
    p.system_serial = gen_serial(10);
    p.board_serial = gen_serial(10);
    p.chassis_serial = gen_serial(10);
    p.cpu_serial = gen_serial(10);
    p.ram_serial = gen_serial(8);
    p.disk_serial = gen_serial(12);
    p.computer_name = L"DESKTOP-" + gen_serial(7);
    {
        uint8_t m[6]; rand_bytes(m, 6);
        m[0] = (uint8_t)((m[0] & 0xFC) | 0x02); // locally administered, unicast
        p.mac_address = hex_str(m, 6, true);
    }
    p.derive();
}

inline std::wstring default_profile_path() {
    wchar_t buf[1024]{};
    DWORD n = GetEnvironmentVariableW(L"COMPANY_EMU_HWID_PROFILE", buf, 1024);
    if (n > 0 && n < 1024) return buf;
    n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, 1024);
    std::wstring base = (n > 0 && n < 1024) ? buf : L".";
    return base + L"\\CompanyEmu\\hwid_profile.ini";
}
inline std::wstring path_dir(const std::wstring& path) {
    size_t k = path.find_last_of(L"\\/");
    return k == std::wstring::npos ? L"." : path.substr(0, k);
}
inline std::wstring path_join(const std::wstring& a, const std::wstring& b) {
    if (a.empty()) return b;
    wchar_t last = a.back();
    return (last == L'\\' || last == L'/') ? a + b : a + L"\\" + b;
}
inline void ensure_dir(const std::wstring& dir) {
    std::wstring cur;
    for (size_t i = 0; i < dir.size(); ++i) {
        cur.push_back(dir[i]);
        if (dir[i] == L'\\' || dir[i] == L'/') {
            if (cur.size() > 3) CreateDirectoryW(cur.c_str(), nullptr);
        }
    }
    if (cur.size() > 3) CreateDirectoryW(cur.c_str(), nullptr);
}

inline std::wstring ini_get(const std::wstring& path, const wchar_t* key) {
    wchar_t buf[1024]{};
    GetPrivateProfileStringW(L"hwid", key, L"", buf, 1024, path.c_str());
    return buf;
}
inline void ini_set(const std::wstring& path, const wchar_t* key, const std::wstring& val) {
    WritePrivateProfileStringW(L"hwid", key, val.c_str(), path.c_str());
}

inline bool write_profile(const std::wstring& path, const HwidProfile& p) {
    ensure_dir(path_dir(path));
    DeleteFileW(path.c_str());
    ini_set(path, L"schema", L"2");
    ini_set(path, L"machine_guid", p.machine_guid);
    ini_set(path, L"hw_profile_guid", p.hw_profile_guid);
    ini_set(path, L"volume_serial", p.volume_serial);
    ini_set(path, L"smbios_uuid", p.smbios_uuid);
    ini_set(path, L"system_serial", p.system_serial);
    ini_set(path, L"board_serial", p.board_serial);
    ini_set(path, L"chassis_serial", p.chassis_serial);
    ini_set(path, L"cpu_serial", p.cpu_serial);
    ini_set(path, L"ram_serial", p.ram_serial);
    ini_set(path, L"disk_serial", p.disk_serial);
    ini_set(path, L"computer_name", p.computer_name);
    ini_set(path, L"mac_address", p.mac_address);
    WritePrivateProfileStringW(nullptr, nullptr, nullptr, path.c_str());
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

inline bool read_profile(const std::wstring& path, HwidProfile& p) {
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) return false;
    if (ini_get(path, L"schema") != L"2") return false;
    p.machine_guid = ini_get(path, L"machine_guid");
    p.hw_profile_guid = ini_get(path, L"hw_profile_guid");
    p.volume_serial = ini_get(path, L"volume_serial");
    p.smbios_uuid = ini_get(path, L"smbios_uuid");
    p.system_serial = ini_get(path, L"system_serial");
    p.board_serial = ini_get(path, L"board_serial");
    p.chassis_serial = ini_get(path, L"chassis_serial");
    p.cpu_serial = ini_get(path, L"cpu_serial");
    p.ram_serial = ini_get(path, L"ram_serial");
    p.disk_serial = ini_get(path, L"disk_serial");
    p.computer_name = ini_get(path, L"computer_name");
    p.mac_address = ini_get(path, L"mac_address");
    if (p.machine_guid.empty() || p.volume_serial.empty() || p.smbios_uuid.empty() ||
        p.mac_address.empty() || p.computer_name.empty()) return false;
    p.derive();
    return p.volume_serial_u32 != 0;
}

inline bool load_or_create(const std::wstring& path, HwidProfile& p, bool* created = nullptr) {
    if (read_profile(path, p)) { if (created) *created = false; return true; }
    generate_profile(p);
    bool ok = write_profile(path, p);
    if (created) *created = true;
    return ok;
}

} // namespace og
