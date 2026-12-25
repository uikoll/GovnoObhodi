// C++, file: og_bridge.cpp, target: Windows 11 x64, console (MSVC)
// Loads the captured real OldGuard payload into a running game process, the
// same way OldRust.exe does:
//   1. resolves the native image's imports from the captured loader descriptors
//      (oldguard_loader.bin: LoadLibrary/GetProcAddress table) and rebases the
//      single DIR64 relocation;
//   2. maps the native image (OldGuard.Bridge.dll) into the target process and
//      registers its x64 exception directory (RtlAddFunctionTable, 50 entries);
//   3. writes OldGuard.core.dll bytes and calls InitFromBytes(core_ptr, core_len);
//   4. on failure calls GetLastErrorMessageW and prints the message.
// Usage: og_bridge.exe <pid> <oldguard_native.bin> <oldguard_core.dll> <oldguard_loader.bin>
// Exit: 0 = InitFromBytes returned 0, 2 = non-zero HRESULT, 3 = setup/alloc fail.
#include <windows.h>
#include <tlhelp32.h>
#include <cstdint>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>
#include "hwid_profile.h"

static const uint64_t kOrigBase = 0x2284DE6F000ull;
static const DWORD kImgSize = 0x15000;
static const DWORD kRelocRva = 0x14000, kRelocSize = 0x200;
static const DWORD kInitRva = 0x4630;   // InitFromBytes
static const DWORD kErrRva  = 0x42A0;   // GetLastErrorMessageW
static const DWORD kPdataRva = 0x13000; // .pdata (50 RUNTIME_FUNCTION entries)
static const DWORD kPdataCount = 50;

static FILE* g_logf = nullptr;
static void logf(const char* fmt, ...) {
    char buf[2048];
    va_list ap; va_start(ap, fmt);
    _vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    printf("%s\n", buf);
    fflush(stdout);
    if (g_logf) { fprintf(g_logf, "%s\r\n", buf); fflush(g_logf); }
}

static bool read_file(const wchar_t* path, std::vector<uint8_t>& out, size_t max_size) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER li{};
    if (!GetFileSizeEx(h, &li) || li.QuadPart <= 0 || (uint64_t)li.QuadPart > max_size) { CloseHandle(h); return false; }
    out.resize((size_t)li.QuadPart);
    DWORD rd = 0;
    BOOL ok = ReadFile(h, out.data(), (DWORD)out.size(), &rd, nullptr);
    CloseHandle(h);
    return ok && rd == out.size();
}

static void emit_u32(std::vector<uint8_t>& v, uint32_t x) { for (int i = 0; i < 4; ++i) v.push_back((uint8_t)(x >> (8 * i))); }
static void emit_u64(std::vector<uint8_t>& v, uint64_t x) { for (int i = 0; i < 8; ++i) v.push_back((uint8_t)(x >> (8 * i))); }

static std::vector<uint8_t> make_call2(uint64_t fn, uint64_t arg1, uint32_t arg2) {
    std::vector<uint8_t> s;
    const uint8_t pre[] = { 0x48, 0x83, 0xEC, 0x28, 0x48, 0xB9 };
    s.insert(s.end(), pre, pre + sizeof(pre));
    emit_u64(s, arg1);
    s.push_back(0xBA); emit_u32(s, arg2);
    s.push_back(0x48); s.push_back(0xB8); emit_u64(s, fn);
    s.push_back(0xFF); s.push_back(0xD0);
    const uint8_t post[] = { 0x48, 0x83, 0xC4, 0x28, 0xC3 };
    s.insert(s.end(), post, post + sizeof(post));
    return s;
}
static std::vector<uint8_t> make_call3(uint64_t fn, uint64_t arg1, uint32_t arg2, uint64_t arg3) {
    std::vector<uint8_t> s;
    const uint8_t pre[] = { 0x48, 0x83, 0xEC, 0x28, 0x48, 0xB9 };
    s.insert(s.end(), pre, pre + sizeof(pre));
    emit_u64(s, arg1);
    s.push_back(0xBA); emit_u32(s, arg2);
    s.push_back(0x49); s.push_back(0xB8); emit_u64(s, arg3); // mov r8, imm64
    s.push_back(0x48); s.push_back(0xB8); emit_u64(s, fn);
    s.push_back(0xFF); s.push_back(0xD0);
    const uint8_t post[] = { 0x48, 0x83, 0xC4, 0x28, 0xC3 };
    s.insert(s.end(), post, post + sizeof(post));
    return s;
}

static DWORD run_thread(HANDLE hp, const std::vector<uint8_t>& stub, DWORD timeout_ms, bool* timed_out) {
    if (timed_out) *timed_out = false;
    LPVOID mem = VirtualAllocEx(hp, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) { logf("[-] stub alloc failed err=%lu", GetLastError()); return 0xFFFFFFFFu; }
    SIZE_T wr = 0;
    if (!WriteProcessMemory(hp, mem, stub.data(), stub.size(), &wr)) { logf("[-] stub write failed err=%lu", GetLastError()); VirtualFreeEx(hp, mem, 0, MEM_RELEASE); return 0xFFFFFFFFu; }
    DWORD oldp = 0;
    VirtualProtectEx(hp, mem, 0x1000, PAGE_EXECUTE_READ, &oldp);
    HANDLE th = CreateRemoteThread(hp, nullptr, 0, (LPTHREAD_START_ROUTINE)mem, nullptr, 0, nullptr);
    if (!th) { logf("[-] CreateRemoteThread failed err=%lu", GetLastError()); VirtualFreeEx(hp, mem, 0, MEM_RELEASE); return 0xFFFFFFFFu; }
    DWORD w = WaitForSingleObject(th, timeout_ms), code = 0;
    if (w == WAIT_TIMEOUT) { if (timed_out) *timed_out = true; code = 0xFFFFFFFFu; }
    else GetExitCodeThread(th, &code);
    CloseHandle(th);
    VirtualFreeEx(hp, mem, 0, MEM_RELEASE);
    return code;
}

static uintptr_t find_remote_module(DWORD pid, const wchar_t* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W me{}; me.dwSize = sizeof(me);
    uintptr_t base = 0;
    if (Module32FirstW(snap, &me)) {
        do { if (_wcsicmp(me.szModule, name) == 0) { base = (uintptr_t)me.modBaseAddr; break; } } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return base;
}

// Load module in target process (via remote LoadLibraryA) and return local handle;
// verifies that the module base is the same in both processes (true for system DLLs).
static HMODULE ensure_remote_module(HANDLE hp, DWORD pid, const char* name) {
    wchar_t wname[260]{};
    MultiByteToWideChar(CP_ACP, 0, name, -1, wname, 260);
    HMODULE local = LoadLibraryA(name);
    if (!local) { logf("[-] local LoadLibrary(%hs) failed err=%lu", name, GetLastError()); return nullptr; }
    uintptr_t rb = find_remote_module(pid, wname);
    if (!rb) {
        const size_t n = strlen(name) + 1;
        LPVOID rstr = VirtualAllocEx(hp, nullptr, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!rstr) { logf("[-] alloc remote string failed: %hs", name); return nullptr; }
        WriteProcessMemory(hp, rstr, name, n, nullptr);
        FARPROC pLoad = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryA");
        HANDLE th = CreateRemoteThread(hp, nullptr, 0, (LPTHREAD_START_ROUTINE)pLoad, rstr, 0, nullptr);
        if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
        VirtualFreeEx(hp, rstr, 0, MEM_RELEASE);
        for (int i = 0; i < 20 && !rb; ++i) { rb = find_remote_module(pid, wname); if (!rb) Sleep(50); }
        if (!rb) { logf("[-] remote LoadLibrary(%hs) failed", name); return nullptr; }
    }
    if (rb != (uintptr_t)local) { logf("[-] module base mismatch %hs local=%p remote=%p", name, (void*)local, (void*)rb); return nullptr; }
    return local;
}

int wmain(int argc, wchar_t** argv) {
    const std::wstring log_path = og::path_join(og::path_dir(og::default_profile_path()), L"og_bridge.log");
    og::ensure_dir(og::path_dir(log_path));
    _wfopen_s(&g_logf, log_path.c_str(), L"wb");

    if (argc < 5) {
        logf("usage: og_bridge.exe <pid> <oldguard_native.bin> <oldguard_core.dll> <oldguard_loader.bin>");
        if (g_logf) fclose(g_logf);
        return 1;
    }
    const DWORD pid = wcstoul(argv[1], nullptr, 10);
    std::vector<uint8_t> native, core, loader;
    if (!read_file(argv[2], native, 16u * 1024 * 1024) || native.size() != kImgSize) {
        logf("[-] bad native image: %ls (need %u bytes)", argv[2], kImgSize); if (g_logf) fclose(g_logf); return 1;
    }
    if (!read_file(argv[3], core, 64u * 1024 * 1024)) { logf("[-] bad core file: %ls", argv[3]); if (g_logf) fclose(g_logf); return 1; }
    if (!read_file(argv[4], loader, 64 * 1024) || loader.size() < 0x100) { logf("[-] bad loader file: %ls", argv[4]); if (g_logf) fclose(g_logf); return 1; }
    logf("[*] pid=%lu native=%zu core=%zu loader=%zu", pid, native.size(), core.size(), loader.size());

    // loader context at loader+0xC0: [0]=native_base, [1]=LoadLibraryA, [2]=GetProcAddress,
    // [3]=dllmain, [4]=desc_ptr, [5]=desc_count
    uint64_t lctx[8]{};
    memcpy(lctx, loader.data() + 0xC0, sizeof(lctx));
    const uint32_t desc_off = (uint32_t)(lctx[4] & 0xFFF);
    const uint32_t desc_count = (uint32_t)lctx[5];
    logf("[*] loader descriptors: off=%#x count=%u", desc_off, desc_count);

    HANDLE hp = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hp) { logf("[-] OpenProcess(%lu) failed err=%lu", pid, GetLastError()); if (g_logf) fclose(g_logf); return 3; }

    // resolve imports into the local image copy (IAT slots are RVAs in the dump)
    int resolved = 0;
    if (desc_count > 512 || desc_off + desc_count * 16 > loader.size()) { logf("[-] malformed import descriptors"); CloseHandle(hp); if (g_logf) fclose(g_logf); return 3; }
    for (uint32_t i = 0; i < desc_count; ++i) {
        const uint8_t* d = loader.data() + desc_off + i * 16;
        uint32_t name_rva = 0, func_rva = 0, iat_rva = 0, lib_slot = 0;
        memcpy(&name_rva, d + 0, 4); memcpy(&func_rva, d + 4, 4); memcpy(&iat_rva, d + 8, 4); memcpy(&lib_slot, d + 12, 4);
        if (name_rva >= kImgSize || iat_rva + 8 > kImgSize) { logf("[-] bad import descriptor #%u", i); CloseHandle(hp); if (g_logf) fclose(g_logf); return 3; }
        const char* lib = (const char*)(native.data() + name_rva);
        HMODULE hmod = ensure_remote_module(hp, pid, lib);
        if (!hmod) { CloseHandle(hp); if (g_logf) fclose(g_logf); return 3; }
        FARPROC fn = nullptr;
        const char* fname = "?";
        if ((int32_t)func_rva < 0) {
            fname = "(ordinal)";
            fn = GetProcAddress(hmod, (LPCSTR)(uintptr_t)(func_rva & 0xFFFF));
        } else {
            if (func_rva + 2 >= kImgSize) { logf("[-] bad func rva #%u", i); CloseHandle(hp); if (g_logf) fclose(g_logf); return 3; }
            fname = (const char*)(native.data() + func_rva + 2);
            fn = GetProcAddress(hmod, fname);
        }
        if (!fn) { logf("[-] unresolved import %hs!%hs (#%u)", lib, fname, i); CloseHandle(hp); if (g_logf) fclose(g_logf); return 3; }
        uint64_t addr = (uint64_t)(uintptr_t)fn;
        memcpy(native.data() + iat_rva, &addr, 8);
        ++resolved;
    }
    logf("[*] imports resolved: %d", resolved);

    // map native image
    void* base = VirtualAllocEx(hp, nullptr, kImgSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!base) { logf("[-] VirtualAllocEx(native) failed err=%lu", GetLastError()); CloseHandle(hp); if (g_logf) fclose(g_logf); return 3; }
    const uint64_t new_base = (uint64_t)(uintptr_t)base;
    const uint64_t delta = new_base - kOrigBase;
    int relocs = 0;
    for (DWORD off = 0; off + 8 <= kRelocSize; ) {
        uint32_t page = 0, blk = 0;
        memcpy(&page, native.data() + kRelocRva + off, 4);
        memcpy(&blk, native.data() + kRelocRva + off + 4, 4);
        if (!blk) break;
        for (DWORD i = 0; i + 2 <= blk - 8; i += 2) {
            uint16_t e = 0; memcpy(&e, native.data() + kRelocRva + off + 8 + i, 2);
            if ((e >> 12) == IMAGE_REL_BASED_DIR64) {
                const uint32_t t = page + (e & 0x0FFF);
                if (t + 8 <= kImgSize) { uint64_t v = 0; memcpy(&v, native.data() + t, 8); v += delta; memcpy(native.data() + t, &v, 8); ++relocs; }
            }
        }
        off += blk;
    }
    SIZE_T wr = 0;
    if (!WriteProcessMemory(hp, base, native.data(), native.size(), &wr) || wr != native.size()) {
        logf("[-] write native failed err=%lu", GetLastError()); CloseHandle(hp); if (g_logf) fclose(g_logf); return 3;
    }
    struct Prot { DWORD off, size, prot; };
    const Prot prots[] = {
        { 0x0000, 0x0400, PAGE_NOACCESS },
        { 0x1000, 0x3C00, PAGE_EXECUTE_READ },
        { 0x5000, 0x1E00, PAGE_READONLY },
        { 0x7000, 0xB138, PAGE_READWRITE },
        { 0x13000, 0x0400, PAGE_READONLY },
        { 0x14000, 0x0200, PAGE_READONLY },
    };
    for (auto& p : prots) { DWORD o = 0; VirtualProtectEx(hp, (uint8_t*)base + p.off, p.size, p.prot, &o); }
    logf("[*] native mapped at %p (relocs=%d delta=0x%llX)", base, relocs, (unsigned long long)delta);

    // register x64 exception directory
    {
        FARPROC rtlAdd = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlAddFunctionTable");
        if (rtlAdd) {
            bool to = false;
            DWORD r = run_thread(hp, make_call3((uint64_t)(uintptr_t)rtlAdd, new_base + kPdataRva, kPdataCount, new_base), 5000, &to);
            logf("[*] RtlAddFunctionTable -> %lu%s", r, to ? " (timeout)" : "");
        } else logf("[!] RtlAddFunctionTable not found");
    }

    // core blob
    void* rcore = VirtualAllocEx(hp, nullptr, core.size(), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!rcore) { logf("[-] VirtualAllocEx(core) failed err=%lu", GetLastError()); CloseHandle(hp); if (g_logf) fclose(g_logf); return 3; }
    wr = 0;
    if (!WriteProcessMemory(hp, rcore, core.data(), core.size(), &wr) || wr != core.size()) {
        logf("[-] write core failed err=%lu", GetLastError()); CloseHandle(hp); if (g_logf) fclose(g_logf); return 3;
    }
    logf("[*] core mapped at %p (%zu bytes), calling InitFromBytes...", rcore, core.size());

    const uint64_t init_fn = new_base + kInitRva;
    const uint64_t err_fn  = new_base + kErrRva;
    bool to = false;
    DWORD hr = run_thread(hp, make_call2(init_fn, (uint64_t)(uintptr_t)rcore, (uint32_t)core.size()), 120000, &to);
    if (to) logf("[!] InitFromBytes timed out after 120s");
    logf("[*] InitFromBytes returned 0x%08lX%s", hr, hr == 0 ? " (OK)" : "");

    if (hr != 0) {
        void* rbuf = VirtualAllocEx(hp, nullptr, 0x400, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (rbuf) {
            bool to2 = false;
            DWORD er = run_thread(hp, make_call2(err_fn, (uint64_t)(uintptr_t)rbuf, 0x400), 5000, &to2);
            wchar_t wbuf[512]{};
            SIZE_T rd = 0;
            if (ReadProcessMemory(hp, rbuf, wbuf, sizeof(wbuf) - sizeof(wchar_t), &rd) && rd >= 2) {
                wbuf[rd / sizeof(wchar_t)] = 0;
                logf("[*] GetLastErrorMessageW (ret=0x%lX): %ls", er, wbuf);
            } else logf("[*] GetLastErrorMessageW ret=0x%lX (buffer read failed)", er);
        }
    }
    CloseHandle(hp);
    if (g_logf) fclose(g_logf);
    return hr == 0 ? 0 : 2;
}
