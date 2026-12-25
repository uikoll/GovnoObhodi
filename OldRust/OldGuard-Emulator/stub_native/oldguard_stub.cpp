// C++, file: oldguard_stub.cpp, target: Windows 11 x64, MSVC (cl /LD)
// Minimal OldGuard "native" stand-in for the launcher-side emulation.
// The real native module is downloaded by the launcher from anticheat.olddeveloper.app
// (/api/loader/native) and manual-mapped into RustClient.exe. The launcher resolves
// "InitFromBytes" / "GetLastErrorMessageW" (OldGuard Bridge, OGBR1) and calls them.
// This stub only has to answer "success" and never touch the game.
#include <windows.h>
#include <cstdint>

extern "C" {

// The launcher's OldGuard Bridge entry. Signature is not documented in the binary
// strings; x64 calling convention tolerates extra args, so keep it permissive.
__declspec(dllexport) HRESULT __cdecl InitFromBytes(const void* /*data*/, SIZE_T /*size*/) {
    // S_OK: emulated "OldGuard Core initialized". No checks, no telemetry, no HWID.
    return S_OK;
}

// Alias in case the mapper resolves the longer bridge name.
__declspec(dllexport) HRESULT __cdecl OldGuardBridge_InitFromBytes(const void* data, SIZE_T size) {
    return InitFromBytes(data, size);
}

// The launcher calls this to format the bridge error into a wide string.
__declspec(dllexport) int __cdecl GetLastErrorMessageW(wchar_t* buffer, int buffer_chars) {
    if (buffer && buffer_chars > 0) buffer[0] = L'\0';
    return 0;
}

// OGBR1 magic helper if the mapper looks for an export by that name.
__declspec(dllexport) uint32_t __cdecl OldGuardBridgeMagic() { return 0x3147424Fu; /* 'OGBR1' */ }

} // extern "C"

BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID) { return TRUE; }
