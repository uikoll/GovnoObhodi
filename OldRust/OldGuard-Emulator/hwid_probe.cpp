// C++, file: hwid_probe.cpp, target: Windows 11 x64, console
// Diagnostic helper: prints the hardware identity a process sees through the APIs
// the OldGuard emulator hooks. Use after mapping hwid_spoof.dll to verify spoofing.
// Usage: hwid_probe.exe [--delay ms]
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <iphlpapi.h>
#include <winternl.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>
#include "hwid_profile.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

static std::wstring reg_val(const wchar_t* sub, const wchar_t* name) {
    wchar_t buf[512]{}; DWORD cb = sizeof(buf), type = 0;
    LONG r = RegGetValueW(HKEY_LOCAL_MACHINE, sub, name, RRF_RT_REG_SZ, &type, buf, &cb);
    return r == ERROR_SUCCESS ? std::wstring(buf) : std::wstring(L"<err>");
}
static std::wstring reg_query(const wchar_t* sub, const wchar_t* name) {
    HKEY h{};
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &h) != ERROR_SUCCESS) return L"<open err>";
    wchar_t buf[512]{}; DWORD cb = sizeof(buf), type = 0;
    LONG r = RegQueryValueExW(h, name, nullptr, &type, (LPBYTE)buf, &cb);
    RegCloseKey(h);
    return r == ERROR_SUCCESS ? std::wstring(buf) : std::wstring(L"<err>");
}
struct US { USHORT Length; USHORT MaximumLength; PWSTR Buffer; };
typedef LONG (NTAPI* PFN_NtOpenKey)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef LONG (NTAPI* PFN_NtQueryValueKey)(HANDLE, const US*, ULONG, PVOID, ULONG, PULONG);
static std::wstring nt_query(const wchar_t* path, const wchar_t* valuename) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto pOpen = (PFN_NtOpenKey)GetProcAddress(ntdll, "NtOpenKey");
    auto pQuery = (PFN_NtQueryValueKey)GetProcAddress(ntdll, "NtQueryValueKey");
    auto pRtlInit = (void (NTAPI*)(PUNICODE_STRING, PCWSTR))GetProcAddress(ntdll, "RtlInitUnicodeString");
    if (!pOpen || !pQuery || !pRtlInit) return L"<ntdll err>";
    UNICODE_STRING us{}; pRtlInit(&us, path);
    OBJECT_ATTRIBUTES oa{}; oa.Length = sizeof(oa); oa.ObjectName = &us; oa.Attributes = OBJ_CASE_INSENSITIVE;
    HANDLE hk = nullptr;
    LONG st = pOpen(&hk, KEY_READ, &oa);
    if (st != 0) return L"<NtOpenKey err>";
    UNICODE_STRING vn{}; pRtlInit(&vn, valuename);
    BYTE buf[1024]{}; ULONG ret = 0;
    st = pQuery(hk, (const US*)&vn, 2 /*KeyValuePartialInformation*/, buf, sizeof(buf), &ret);
    CloseHandle(hk);
    if (st != 0) return L"<NtQueryValueKey err>";
    return std::wstring((const wchar_t*)(buf + 12));
}
static std::wstring mac_text(const uint8_t* m, size_t n) {
    wchar_t b[64]{}; size_t p = 0;
    for (size_t i = 0; i < n && p + 4 < 64; ++i) p += swprintf_s(b + p, 64 - p, L"%02X%s", m[i], i + 1 < n ? L":" : L"");
    return b;
}
static std::wstring smbios_serial(const uint8_t* t, size_t n, int want_type, size_t serial_off) {
    size_t pos = 0;
    while (pos + 4 <= n) {
        uint8_t type = t[pos], len = t[pos + 1];
        if (type == 0 && len == 0) break;
        if (len < 4 || pos + len > n) break;
        const uint8_t* fmt = t + pos + 4; size_t fl = len - 4;
        size_t p = pos + len; std::vector<std::string> strs; std::string cur; bool closed = false;
        while (p < n) {
            uint8_t c = t[p++];
            if (!c) { if (cur.empty()) { closed = true; break; } strs.push_back(cur); cur.clear(); }
            else cur.push_back((char)c);
        }
        if (!closed) break;
        if (type == want_type && serial_off - 4 < fl) {
            uint8_t idx = fmt[serial_off - 4];
            if (idx >= 1 && idx <= strs.size()) { std::wstring w; for (char c : strs[idx - 1]) w.push_back((wchar_t)(unsigned char)c); return w; }
            return L"<none>";
        }
        pos = p;
        if (type == 127) break;
    }
    return L"<no struct>";
}
static void print_smbios() {
    UINT need = GetSystemFirmwareTable(0x52534D42u, 0, nullptr, 0);
    if (!need) { wprintf(L"SMBIOS: unavailable (size=0)\n"); return; }
    std::vector<uint8_t> raw(need);
    UINT got = GetSystemFirmwareTable(0x52534D42u, 0, raw.data(), need);
    if (got < 8) { wprintf(L"SMBIOS: read error\n"); return; }
    raw.resize(got);
    uint32_t tlen = (uint32_t)raw[4] | ((uint32_t)raw[5] << 8) | ((uint32_t)raw[6] << 16) | ((uint32_t)raw[7] << 24);
    if (8 + (size_t)tlen > raw.size()) tlen = (uint32_t)raw.size() - 8;
    const uint8_t* t = raw.data() + 8;
    // UUID from type 1 offset 0x08
    std::wstring uuid = L"<none>";
    size_t pos = 0;
    std::string cur; bool closed = false;
        while (pos + 4 <= tlen) {
            uint8_t type = t[pos], len = t[pos + 1];
            if (type == 0 && len == 0) break;
            if (len < 4 || pos + len > tlen) break;
            if (type == 1 && len - 4 >= 20) { uint8_t u[16]; memcpy(u, t + pos + 8, 16); uuid = og::smbios_bytes_to_text(u); }
            size_t p = pos + len;
            cur.clear(); closed = false;
            while (p < tlen) {
                uint8_t c = t[p++];
                if (!c) { if (cur.empty()) { closed = true; break; } cur.clear(); }
                else cur.push_back((char)c);
            }
            if (!closed) break;
            pos = p;
            if (type == 127) break;
        }
    wprintf(L"SMBIOS: size=%u UUID=%ls SysSerial=%ls BoardSerial=%ls ChassisSerial=%ls\n",
            got, uuid.c_str(),
            smbios_serial(t, tlen, 1, 0x07).c_str(),
            smbios_serial(t, tlen, 2, 0x07).c_str(),
            smbios_serial(t, tlen, 3, 0x07).c_str());
}

int wmain(int argc, wchar_t** argv) {
    DWORD delay = 0;
    for (int i = 1; i + 1 < argc; ++i) if (!_wcsicmp(argv[i], L"--delay")) delay = wcstoul(argv[i + 1], nullptr, 10);
    if (delay) Sleep(delay);

    const wchar_t* crypto_key = L"SOFTWARE\\Microsoft\\Cryptography";
    wprintf(L"MachineGuid (RegGetValueW):    %ls\n", reg_val(crypto_key, L"MachineGuid").c_str());
    wprintf(L"MachineGuid (RegQueryValueExW):%ls\n", reg_query(crypto_key, L"MachineGuid").c_str());
    wprintf(L"MachineGuid (NtQueryValueKey): %ls\n", nt_query(L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid").c_str());

    DWORD serial = 0;
    if (GetVolumeInformationW(L"C:\\", nullptr, 0, &serial, nullptr, nullptr, nullptr, 0))
        wprintf(L"Volume serial:                 %08X\n", serial);
    else wprintf(L"Volume serial:                 <err %lu>\n", GetLastError());

    wchar_t cname[256]{}; DWORD csz = 256;
    if (GetComputerNameW(cname, &csz)) wprintf(L"ComputerName:                  %ls\n", cname);
    HW_PROFILE_INFOW hpi{};
    if (GetCurrentHwProfileW(&hpi)) wprintf(L"HwProfileGuid:                 %ls (%ls)\n", hpi.szHwProfileGuid, hpi.szHwProfileName);

    print_smbios();

    ULONG sz = 0; GetAdaptersInfo(nullptr, &sz);
    if (sz) {
        std::vector<uint8_t> b(sz); auto* p = (PIP_ADAPTER_INFO)b.data();
        if (GetAdaptersInfo(p, &sz) == NO_ERROR) {
            bool done = false;
            for (auto* a = p; a && !done; a = a->Next) if (a->AddressLength >= 6) {
                wprintf(L"MAC (GetAdaptersInfo):         %ls\n", mac_text(a->Address, 6).c_str()); done = true;
            }
            if (!done) wprintf(L"MAC (GetAdaptersInfo):         <no adapter>\n");
        }
    }
    ULONG asz = 0; GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, nullptr, &asz);
    if (asz) {
        std::vector<uint8_t> b(asz); auto* p = (PIP_ADAPTER_ADDRESSES)b.data();
        if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, p, &asz) == NO_ERROR) {
            bool done = false;
            for (auto* a = p; a && !done; a = a->Next) if (a->PhysicalAddressLength >= 6) {
                wprintf(L"MAC (GetAdaptersAddresses):    %ls\n", mac_text(a->PhysicalAddress, 6).c_str()); done = true;
            }
            if (!done) wprintf(L"MAC (GetAdaptersAddresses):    <no adapter>\n");
        }
    }

    HANDLE hv = CreateFileW(L"\\\\.\\C:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hv == INVALID_HANDLE_VALUE) hv = CreateFileW(L"\\\\.\\C:", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hv != INVALID_HANDLE_VALUE) {
        STORAGE_PROPERTY_QUERY q{}; q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
        uint8_t out[1024]{};
        DWORD ret = 0;
        BOOL ok = DeviceIoControl(hv, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), out, sizeof(out), &ret, nullptr);
        if (ok) {
            auto* d = (STORAGE_DEVICE_DESCRIPTOR*)out;
            if (d->SerialNumberOffset && d->SerialNumberOffset < sizeof(out))
                wprintf(L"Disk serial (DeviceIoControl): %hs (Size=%lu Off=%lu Ret=%lu)\n", (char*)out + d->SerialNumberOffset, d->Size, d->SerialNumberOffset, ret);
            else wprintf(L"Disk serial (DeviceIoControl): <none in descriptor>\n");
        } else wprintf(L"Disk serial (DeviceIoControl): <ioctl err %lu>\n", GetLastError());
        CloseHandle(hv);
    } else wprintf(L"Disk serial (DeviceIoControl): <open err %lu>\n", GetLastError());

    {
        // GDI screen-capture path: source is the display DC (GetDC(NULL)).
        HDC scr = GetDC(nullptr);
        HDC mem = CreateCompatibleDC(scr);
        const int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
        HBITMAP bmp = CreateCompatibleBitmap(scr, 64, 64);
        HGDIOBJ old = SelectObject(mem, bmp);
        BOOL ok1 = BitBlt(mem, 0, 0, 64, 64, scr, 0, 0, SRCCOPY);
        int nb1 = 0; COLORREF c1 = 0;
        for (int j = 0; j < 3; ++j) for (int i = 0; i < 3; ++i) { c1 = GetPixel(mem, 8 + i * 20, 8 + j * 20); if (c1 != 0) ++nb1; }
        BOOL ok2 = StretchBlt(mem, 0, 0, 64, 64, scr, 0, 0, sw, sh, SRCCOPY);
        int nb2 = 0; COLORREF c2 = 0;
        for (int j = 0; j < 3; ++j) for (int i = 0; i < 3; ++i) { c2 = GetPixel(mem, 8 + i * 20, 8 + j * 20); if (c2 != 0) ++nb2; }
        wprintf(L"GDI capture: BitBlt ok=%d nonblack=%d/9 (last=%06X); StretchBlt ok=%d nonblack=%d/9 (last=%06X)\n",
                ok1, nb1, (unsigned)c1, ok2, nb2, (unsigned)c2);
        SelectObject(mem, old); DeleteObject(bmp); DeleteDC(mem); ReleaseDC(nullptr, scr);
    }
    return 0;
}
