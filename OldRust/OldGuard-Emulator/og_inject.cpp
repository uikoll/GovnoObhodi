// C++, file: og_inject.cpp, target: Windows 11 x64, console (MSVC)
// Manual mapper for hwid_spoof.dll: allocates the image in a target process,
// applies base relocations, resolves imports, calls DllMainCRTStartup on a
// remote thread and erases the PE header. The module is never linked into the
// PEB loader lists, so module enumeration (Toolhelp/EnumProcessModules) does
// not see it.
// Usage: og_inject.exe <pid> <dll_path> [--no-erase]
// Exit: 0 = mapped + HWID ready event seen, 1 = usage/file/PE, 2 = open process,
//       3 = remote memory, 4 = reloc, 5 = imports, 6 = entry failed, 7 = no ready event.
#include <windows.h>
#include <tlhelp32.h>
#include <cstdint>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <cwchar>
#include <initializer_list>
#include <string>
#include <vector>
#include "hwid_profile.h"

static HANDLE g_log = INVALID_HANDLE_VALUE;

static void logw(const wchar_t* fmt, ...) {
    wchar_t wbuf[1024];
    va_list ap; va_start(ap, fmt);
    _vsnwprintf_s(wbuf, _TRUNCATE, fmt, ap);
    va_end(ap);
    wprintf(L"%ls\n", wbuf);
    if (g_log != INVALID_HANDLE_VALUE) {
        char a[2048];
        int n = WideCharToMultiByte(CP_ACP, 0, wbuf, -1, a, (int)sizeof(a), nullptr, nullptr);
        if (n > 1) {
            DWORD w = 0;
            WriteFile(g_log, a, (DWORD)(n - 1), &w, nullptr);
            WriteFile(g_log, "\r\n", 2, &w, nullptr);
        }
    }
}

static uintptr_t find_remote_module(DWORD pid, const wchar_t* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W me{}; me.dwSize = sizeof(me);
    uintptr_t base = 0;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, name) == 0) { base = (uintptr_t)me.modBaseAddr; break; }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return base;
}

// Make sure the imported module is loaded in the target and that its base is the
// same as in this process (true for system DLLs: ASLR picks one base per boot).
static bool ensure_remote_module(HANDLE hp, DWORD pid, const char* name, HMODULE& local_out, uintptr_t& remote_out) {
    wchar_t wname[260]{};
    MultiByteToWideChar(CP_ACP, 0, name, -1, wname, 260);
    HMODULE local = GetModuleHandleW(wname);
    if (!local) local = LoadLibraryW(wname);
    if (!local) { logw(L"import module: local load failed: %hs", name); return false; }

    uintptr_t rb = find_remote_module(pid, wname);
    if (!rb) {
        const size_t n = strlen(name) + 1;
        LPVOID rstr = VirtualAllocEx(hp, nullptr, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!rstr) { logw(L"ensure_remote_module(%hs): VirtualAllocEx failed: %lu", name, GetLastError()); return false; }
        WriteProcessMemory(hp, rstr, name, n, nullptr);
        FARPROC pLoad = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryA");
        HANDLE th = CreateRemoteThread(hp, nullptr, 0, (LPTHREAD_START_ROUTINE)pLoad, rstr, 0, nullptr);
        if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
        VirtualFreeEx(hp, rstr, 0, MEM_RELEASE);
        for (int i = 0; i < 20 && !rb; ++i) { rb = find_remote_module(pid, wname); if (!rb) Sleep(50); }
        if (!rb) { logw(L"import module: remote LoadLibrary failed: %hs", name); return false; }
        logw(L"remote loaded %hs at %p", name, (void*)rb);
    }
    if (rb != (uintptr_t)local) {
        logw(L"import module base mismatch: %hs local=%p remote=%p", name, (void*)local, (void*)rb);
        return false;
    }
    local_out = local;
    remote_out = rb;
    return true;
}

static int map_dll(DWORD pid, const wchar_t* dll_path, bool erase, const wchar_t* ready_event) {
    // ── read the DLL ──────────────────────────────────────────────────────
    HANDLE hf = CreateFileW(dll_path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) { logw(L"cannot open dll: %ls (err=%lu)", dll_path, GetLastError()); return 1; }
    LARGE_INTEGER li{};
    if (!GetFileSizeEx(hf, &li) || li.QuadPart < 0x1000 || li.QuadPart > 64ll * 1024 * 1024) { CloseHandle(hf); logw(L"bad dll size"); return 1; }
    std::vector<uint8_t> file((size_t)li.QuadPart);
    DWORD rd = 0;
    BOOL rr = ReadFile(hf, file.data(), (DWORD)file.size(), &rd, nullptr);
    CloseHandle(hf);
    if (!rr || rd != file.size()) { logw(L"read dll failed"); return 1; }

    auto* dos = (IMAGE_DOS_HEADER*)file.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > file.size()) { logw(L"not a PE file"); return 1; }
    auto* nt = (IMAGE_NT_HEADERS64*)(file.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) { logw(L"not a x64 PE32+ image"); return 1; }
    if (!(nt->FileHeader.Characteristics & IMAGE_FILE_DLL)) { logw(L"not a DLL"); return 1; }
    const IMAGE_OPTIONAL_HEADER64& opt = nt->OptionalHeader;
    const DWORD size_of_image = opt.SizeOfImage, size_of_headers = opt.SizeOfHeaders;
    if (size_of_image < 0x1000 || size_of_image > 256u * 1024 * 1024 || size_of_headers > file.size() || size_of_headers > size_of_image) {
        logw(L"bad image sizes"); return 1;
    }
    const WORD num_sec = nt->FileHeader.NumberOfSections;
    if (!num_sec || (size_t)((uint8_t*)IMAGE_FIRST_SECTION(nt) - file.data()) + (size_t)num_sec * sizeof(IMAGE_SECTION_HEADER) > file.size()) {
        logw(L"bad section table"); return 1;
    }
    std::vector<IMAGE_SECTION_HEADER> sh(IMAGE_FIRST_SECTION(nt), IMAGE_FIRST_SECTION(nt) + num_sec);

    // ── build local image ─────────────────────────────────────────────────
    std::vector<uint8_t> img(size_of_image, 0);
    memcpy(img.data(), file.data(), size_of_headers);
    for (auto& s : sh) {
        if (!s.SizeOfRawData) continue;
        if ((uint64_t)s.PointerToRawData + s.SizeOfRawData > file.size() ||
            (uint64_t)s.VirtualAddress + s.SizeOfRawData > size_of_image) { logw(L"section out of range"); return 1; }
        memcpy(img.data() + s.VirtualAddress, file.data() + s.PointerToRawData, s.SizeOfRawData);
    }

    // ── target process ────────────────────────────────────────────────────
    HANDLE hp = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hp) { logw(L"OpenProcess(%lu) failed: %lu", pid, GetLastError()); return 2; }
    void* remote = VirtualAllocEx(hp, nullptr, size_of_image, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!remote) { logw(L"VirtualAllocEx failed: %lu", GetLastError()); CloseHandle(hp); return 3; }
    logw(L"target pid=%lu image=%p size=0x%X preferred=%p", pid, remote, size_of_image, (void*)opt.ImageBase);

    // ── base relocations ──────────────────────────────────────────────────
    const uint64_t delta = (uint64_t)(uintptr_t)remote - (uint64_t)opt.ImageBase;
    if (delta != 0) {
        const auto& dir = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (!dir.Size || (uint64_t)dir.VirtualAddress + dir.Size > size_of_image) {
            logw(L"no relocation directory, cannot move image (delta=0x%llX)", (unsigned long long)delta);
            VirtualFreeEx(hp, remote, 0, MEM_RELEASE); CloseHandle(hp); return 4;
        }
        size_t off = 0; int count = 0; bool bad = false;
        while (off + sizeof(IMAGE_BASE_RELOCATION) <= dir.Size) {
            auto* blk = (IMAGE_BASE_RELOCATION*)(img.data() + dir.VirtualAddress + off);
            if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) { bad = true; break; }
            const size_t n = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            auto* ent = (WORD*)(blk + 1);
            for (size_t i = 0; i < n && !bad; ++i) {
                const WORD e = ent[i], type = e >> 12, ofs = e & 0x0FFF;
                const size_t at = (size_t)blk->VirtualAddress + ofs;
                if (type == IMAGE_REL_BASED_ABSOLUTE) continue;
                if (type == IMAGE_REL_BASED_DIR64 && at + 8 <= size_of_image) { *(uint64_t*)(img.data() + at) += delta; ++count; }
                else if (type == IMAGE_REL_BASED_HIGHLOW && at + 4 <= size_of_image) { *(uint32_t*)(img.data() + at) += (uint32_t)delta; ++count; }
                else bad = true;
            }
            if (bad) break;
            off += blk->SizeOfBlock;
        }
        if (bad) {
            logw(L"unsupported or malformed relocation entry");
            VirtualFreeEx(hp, remote, 0, MEM_RELEASE); CloseHandle(hp); return 4;
        }
        logw(L"relocations applied: %d (delta=0x%llX)", count, (unsigned long long)delta);
    }

    // ── imports ───────────────────────────────────────────────────────────
    const auto& imp = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp.Size) {
        size_t off = 0;
        while (off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= imp.Size) {
            auto* d = (IMAGE_IMPORT_DESCRIPTOR*)(img.data() + imp.VirtualAddress + off);
            off += sizeof(IMAGE_IMPORT_DESCRIPTOR);
            if (!d->Name) break;
            if (d->Name >= size_of_image || !d->FirstThunk || d->FirstThunk >= size_of_image) { logw(L"malformed import descriptor"); return 5; }
            const char* mod = (const char*)(img.data() + d->Name);
            HMODULE local_mod = nullptr; uintptr_t remote_mod = 0;
            if (!ensure_remote_module(hp, pid, mod, local_mod, remote_mod)) {
                VirtualFreeEx(hp, remote, 0, MEM_RELEASE); CloseHandle(hp); return 5;
            }
            const DWORD thunk_rva = d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk;
            if (thunk_rva >= size_of_image) { logw(L"malformed thunk RVA"); return 5; }
            auto* oft = (IMAGE_THUNK_DATA64*)(img.data() + thunk_rva);
            auto* ft = (IMAGE_THUNK_DATA64*)(img.data() + d->FirstThunk);
            for (size_t k = 0; k < 65536; ++k) {
                if ((uint8_t*)(ft + k + 1) > img.data() + size_of_image || (uint8_t*)(oft + k + 1) > img.data() + size_of_image) {
                    logw(L"malformed thunk table for %hs", mod); return 5;
                }
                const uint64_t u = oft[k].u1.AddressOfData;
                if (!u) break;
                FARPROC fn = nullptr;
                const char* fname = "?";
                if (u & IMAGE_ORDINAL_FLAG64) {
                    fname = "(ordinal)";
                    fn = GetProcAddress(local_mod, (LPCSTR)(uintptr_t)(u & 0xFFFF));
                } else if ((u & 0x7FFFFFFF) + 2 < size_of_image) {
                    auto* ibn = (IMAGE_IMPORT_BY_NAME*)(img.data() + (u & 0x7FFFFFFF));
                    fname = (const char*)ibn->Name;
                    fn = GetProcAddress(local_mod, fname);
                }
                if (!fn) {
                    logw(L"import not resolved: %hs!%hs", mod, fname);
                    VirtualFreeEx(hp, remote, 0, MEM_RELEASE); CloseHandle(hp); return 5;
                }
                ft[k].u1.Function = (uint64_t)(uintptr_t)fn;
            }
        }
    }

    // ── write + protect image ─────────────────────────────────────────────
    SIZE_T wr = 0;
    if (!WriteProcessMemory(hp, remote, img.data(), size_of_image, &wr) || wr != size_of_image) {
        logw(L"WriteProcessMemory failed (%zu/%u): %lu", (size_t)wr, size_of_image, GetLastError());
        VirtualFreeEx(hp, remote, 0, MEM_RELEASE); CloseHandle(hp); return 3;
    }
    DWORD oldp = 0;
    VirtualProtectEx(hp, remote, size_of_headers, PAGE_READONLY, &oldp);
    for (auto& s : sh) {
        const DWORD sz = s.Misc.VirtualSize ? s.Misc.VirtualSize : s.SizeOfRawData;
        if (!sz) continue;
        const DWORD ch = s.Characteristics;
        DWORD prot;
        if (ch & IMAGE_SCN_MEM_EXECUTE) prot = (ch & IMAGE_SCN_MEM_WRITE) ? PAGE_EXECUTE_READWRITE : ((ch & IMAGE_SCN_MEM_READ) ? PAGE_EXECUTE_READ : PAGE_EXECUTE);
        else prot = (ch & IMAGE_SCN_MEM_WRITE) ? PAGE_READWRITE : ((ch & IMAGE_SCN_MEM_READ) ? PAGE_READONLY : PAGE_NOACCESS);
        if (!VirtualProtectEx(hp, (uint8_t*)remote + s.VirtualAddress, sz, prot, &oldp)) {
            logw(L"VirtualProtectEx section failed: %lu", GetLastError());
            VirtualFreeEx(hp, remote, 0, MEM_RELEASE); CloseHandle(hp); return 3;
        }
    }

    // ── call DllMainCRTStartup(hmod, DLL_PROCESS_ATTACH, nullptr) ─────────
    std::vector<uint8_t> stub;
    auto emit = [&](std::initializer_list<uint8_t> b) { stub.insert(stub.end(), b.begin(), b.end()); };
    auto emit64 = [&](uint64_t v) { for (int i = 0; i < 8; ++i) stub.push_back((uint8_t)(v >> (8 * i))); };
    const uint64_t hmod = (uint64_t)(uintptr_t)remote;
    const uint64_t entry = hmod + opt.AddressOfEntryPoint;
    emit({0x48, 0x83, 0xEC, 0x28});       // sub rsp, 28h
    emit({0x48, 0xB9}); emit64(hmod);       // mov rcx, hmod
    emit({0xBA, 0x01, 0x00, 0x00, 0x00});   // mov edx, 1 (DLL_PROCESS_ATTACH)
    emit({0x45, 0x31, 0xC0});               // xor r8d, r8d
    emit({0x48, 0xB8}); emit64(entry);      // mov rax, entry
    emit({0xFF, 0xD0});                     // call rax
    emit({0x48, 0x83, 0xC4, 0x28});        // add rsp, 28h
    emit({0xC3});                           // ret

    void* rstub = VirtualAllocEx(hp, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!rstub) { logw(L"stub alloc failed: %lu", GetLastError()); CloseHandle(hp); return 6; }
    WriteProcessMemory(hp, rstub, stub.data(), stub.size(), nullptr);
    VirtualProtectEx(hp, rstub, 0x1000, PAGE_EXECUTE_READ, &oldp);
    HANDLE th = CreateRemoteThread(hp, nullptr, 0, (LPTHREAD_START_ROUTINE)rstub, nullptr, 0, nullptr);
    DWORD wait = th ? WaitForSingleObject(th, 15000) : WAIT_FAILED;
    DWORD code = 0;
    if (th) { if (wait == WAIT_OBJECT_0) GetExitCodeThread(th, &code); CloseHandle(th); }
    VirtualFreeEx(hp, rstub, 0, MEM_RELEASE);
    if (wait != WAIT_OBJECT_0 || code == 0) {
        logw(L"entry call failed (wait=%lu code=%lu err=%lu)", wait, code, GetLastError());
        CloseHandle(hp); return 6;
    }
    logw(L"entry returned %lu (DllMainCRTStartup ok)", code);

    // ── wait for the hook init thread ─────────────────────────────────────
    bool ready = false;
    for (int i = 0; i < 60; ++i) {
        HANDLE ev = OpenEventW(SYNCHRONIZE, FALSE, ready_event);
        if (ev) { CloseHandle(ev); ready = true; break; }
        Sleep(100);
    }
    logw(L"ready event: %ls", ready ? L"seen" : L"NOT seen (check hwid_spoof.log)");

    if (erase && ready) {
        DWORD op = 0;
        if (VirtualProtectEx(hp, remote, size_of_headers, PAGE_READWRITE, &op)) {
            std::vector<uint8_t> z(size_of_headers, 0);
            WriteProcessMemory(hp, remote, z.data(), z.size(), nullptr);
            VirtualProtectEx(hp, remote, size_of_headers, PAGE_READONLY, &op);
            logw(L"PE header erased (%u bytes)", size_of_headers);
        }
    }
    CloseHandle(hp);
    return ready ? 0 : 7;
}

int wmain(int argc, wchar_t** argv) {
    const std::wstring log_path = og::path_join(og::path_dir(og::default_profile_path()), L"og_inject.log");
    og::ensure_dir(og::path_dir(log_path));
    g_log = CreateFileW(log_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);

    if (argc < 3) {
        wprintf(L"usage: og_inject.exe <pid> <dll_path> [--no-erase] [--event=NAME]\n");
        if (g_log != INVALID_HANDLE_VALUE) CloseHandle(g_log);
        return 1;
    }
    const DWORD pid = wcstoul(argv[1], nullptr, 10);
    bool erase = true;
    std::wstring evname = L"Local\\OldGuardEmuHwidReady";
    for (int i = 3; i < argc; ++i) {
        if (!_wcsicmp(argv[i], L"--no-erase")) erase = false;
        else if (!wcsncmp(argv[i], L"--event=", 8) && argv[i][8]) evname = argv[i] + 8;
    }
    int rc = 1;
    if (!pid) logw(L"bad pid: %ls", argv[1]);
    else rc = map_dll(pid, argv[2], erase, evname.c_str());
    logw(L"exit=%d", rc);
    if (g_log != INVALID_HANDLE_VALUE) CloseHandle(g_log);
    return rc;
}
