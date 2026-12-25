// C++, file: main.cpp, target: Windows 10/11 x64, MSVC 14.51
// CompanyGuard Emulator - CompanyRust v2 anti-cheat screenshot emulator GUI.
// Data-only engine: patches the guard's last-self-shot buffer and replays the
// chosen screenshot through the real CompanyNative request bridge. No DLLs are
// injected into RustClient.exe and no guard code pages are modified.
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
#include <initguid.h>
#include <wincodec.h>
#include <wrl/client.h>
#include <string>
#include <vector>
#include <deque>
#include <cstdint>
#include <cstdio>
#include <share.h>
#include <cwchar>
#include <cstdarg>
#include <algorithm>
#include <cmath>

#pragma comment(lib, "d2d1.lib")
#pragma comment(lib, "dwrite.lib")
#pragma comment(lib, "windowscodecs.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "oleaut32.lib")

using Microsoft::WRL::ComPtr;

// ---------------------------------------------------------------- constants
static constexpr int   WND_W = 1240;
static constexpr int   WND_H = 820;
static constexpr float CARD_R = 16.0f;

// CompanyGuard c1409 (verified against mtimes from manifest c1409)
static constexpr uint64_t RVA_CG_SELF_VEC   = 0x312470; // std::vector<ShotPart>, 0x80-byte records
static constexpr uint64_t RVA_CG_TS_FRESH   = 0x319658; // last self-shot timestamp (GetTickCount64)
static constexpr uint64_t RVA_CG_TS_FRESH2  = 0x319660;
static constexpr uint64_t RVA_CG_REQ_BRIDGE = 0x63040;  // MG_RequestServerScreenCapture
static constexpr uint64_t RVA_CN_BRIDGE     = 0x5c230;  // CompanyNative screenshot bridge -> MG_RequestServerScreenCapture
static constexpr uint64_t REC_SIZE          = 0x80;
static constexpr uint64_t REC_JPEG_BEGIN    = 0x00;
static constexpr uint64_t REC_JPEG_END      = 0x08;
static constexpr uint64_t REC_JPEG_CAP      = 0x10;
static constexpr uint64_t REC_DIMS          = 0x18;     // low32 = width, high32 = height
static constexpr uint64_t REC_LABEL_BUF     = 0x20;     // std::string (SSO-capable)
static constexpr uint64_t REC_LABEL_SIZE    = 0x30;
static constexpr uint64_t REC_LABEL_CAP     = 0x38;

static const unsigned char SIG_CG_BRIDGE[16] = {0x48,0x83,0xec,0x68,0x48,0x8b,0x05,0xb5,0x31,0x2b,0x00,0x48,0x33,0xc4,0x48,0x89};
static const unsigned char SIG_CG_LOG[16]    = {0x48,0x89,0x5c,0x24,0x18,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57};
static const unsigned char SIG_CN_BRIDGE[16] = {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x30,0x48,0x8b,0xd9,0x33,0xff,0x48};

// ---------------------------------------------------------------- app state
struct LogLine { std::wstring text; int kind; };
struct ShotInfo {
    bool present = false;
    int parts = 0;
    int gameIndex = -1;
    uint64_t recAddr = 0;
    uint64_t jpegBegin = 0, jpegEnd = 0, jpegCap = 0;
    uint32_t w = 0, h = 0;
    uint64_t vecBegin = 0, vecEnd = 0, vecCap = 0;
};

struct HitBox { int id; float x, y, w, h; };

enum HitId { H_NONE = 0, H_MIN, H_CLOSE, H_PICK, H_CAPTURE, H_SEND, H_LAUNCH, H_FOLDER, H_TOGGLE, H_HWID };

struct UiSnap {
    bool guardOnline = false;
    bool attached = false;
    bool buildOk = false;
    bool shotPresent = false;
    int  shotParts = 0;
    uint32_t shotW = 0, shotH = 0;
    bool applied = false;
    int  mode = 0;              // 0 neutral, 1 good, 2 warn, 3 error
    std::wstring status;
    int  sentCount = 0;
    std::wstring lastSent;
};

static HWND g_hwnd = nullptr;
static ComPtr<ID2D1Factory> g_d2d;
static ComPtr<ID2D1HwndRenderTarget> g_rt;
static ComPtr<ID2D1SolidColorBrush> g_brush;
static ComPtr<IDWriteFactory> g_dw;
static ComPtr<IWICImagingFactory> g_wic;

static ComPtr<IDWriteTextFormat> F_TITLE, F_H2, F_BODY, F_BODY_B, F_SMALL, F_SMALL_B, F_BTN, F_BTN_S, F_CHIP, F_MONO, F_MONO_S, F_ICON, F_ICON_L, F_LOGO;

// image
static bool g_hasImage = false;
static std::wstring g_imagePath, g_imageName;
static uint32_t g_imgW = 0, g_imgH = 0;
static uint64_t g_imgBytes = 0;
static ComPtr<IWICBitmapSource> g_srcFrame;   // full decoded image (BGRA)
static ComPtr<IWICBitmapSource> g_previewWic; // scaled preview
static ComPtr<ID2D1Bitmap> g_previewBmp;
static std::vector<uint8_t> g_payload;
static uint32_t g_payW = 0, g_payH = 0;

// settings / paths
static std::wstring g_appDataDir, g_captureDir, g_iniPath, g_logPath;
static std::wstring g_gameDir = L"C:\\Users\\user\\Desktop\\CompanyRust";
static bool g_enabled = true;
static bool g_stripParts = true;
static bool g_hwidSpoof = false;

// game / memory
static DWORD g_pid = 0;
static HANDLE g_proc = nullptr;
static uint64_t g_cgBase = 0, g_cnBase = 0, g_uiBase = 0, g_gvBase = 0;
static std::wstring g_release;
static bool g_buildOk = false;
static ULONGLONG g_lastProbe = 0;
static ULONGLONG g_retryAt = 0;
static bool g_retryPending = false;

static UiSnap g_ui;
static std::deque<LogLine> g_log;
static std::vector<HitBox> g_hits;
static int g_hot = 0;
static ULONGLONG g_lastTsWrite = 0;
static bool g_applyFailed = false;
static std::wstring g_applyErr;

// forward decl
static void add_log(const std::wstring& text, int kind = 0);
static void invalidate();
static void save_settings();
static void update_ui_status();
static void engine_tick();
static bool send_request_now(bool from_user);

// ---------------------------------------------------------------- helpers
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
static bool file_exists(const std::wstring& p) {
    return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
}
static std::wstring file_name_of(const std::wstring& p) {
    size_t k = p.find_last_of(L"\\/");
    return k == std::wstring::npos ? p : p.substr(k + 1);
}
static std::wstring read_file_ansi(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    LARGE_INTEGER sz{}; GetFileSizeEx(h, &sz);
    if (sz.QuadPart <= 0 || sz.QuadPart > 8 * 1024 * 1024) { CloseHandle(h); return L""; }
    std::string buf((size_t)sz.QuadPart, '\0');
    DWORD rd = 0; ReadFile(h, &buf[0], (DWORD)buf.size(), &rd, nullptr); CloseHandle(h);
    buf.resize(rd);
    int wn = MultiByteToWideChar(CP_UTF8, 0, buf.data(), (int)buf.size(), nullptr, 0);
    if (wn <= 0) return L"";
    std::wstring out((size_t)wn, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, buf.data(), (int)buf.size(), &out[0], wn);
    return out;
}
static std::wstring posix_path(const std::wstring& p) {
    std::wstring r = p; for (auto& c : r) if (c == L'/') c = L'\\'; return r;
}

// ---------------------------------------------------------------- log
static FILE* g_logFile = nullptr;
static void add_log(const std::wstring& text, int kind) {
    LogLine l; l.text = L"[" + now_hms() + L"] " + text; l.kind = kind;
    g_log.push_back(l);
    if (g_log.size() > 300) g_log.pop_front();
    if (g_logFile) {
        fwprintf(g_logFile, L"%s\n", l.text.c_str());
        fflush(g_logFile);
    }
    invalidate();
}

// ---------------------------------------------------------------- settings
static void load_settings() {
    wchar_t v[1024]{};
    GetPrivateProfileStringW(L"emulator", L"game_dir", L"", v, 1023, g_iniPath.c_str());
    if (v[0]) g_gameDir = posix_path(v);
    GetPrivateProfileStringW(L"emulator", L"image", L"", v, 1023, g_iniPath.c_str());
    if (v[0]) { g_imagePath = posix_path(v); g_imageName = file_name_of(g_imagePath); }
    g_enabled = GetPrivateProfileIntW(L"emulator", L"enabled", 1, g_iniPath.c_str()) != 0;
    g_stripParts = GetPrivateProfileIntW(L"emulator", L"strip_parts", 1, g_iniPath.c_str()) != 0;
    g_hwidSpoof = GetPrivateProfileIntW(L"emulator", L"hwid_spoof", 0, g_iniPath.c_str()) != 0;
}
static void save_settings() {
    WritePrivateProfileStringW(L"emulator", L"game_dir", g_gameDir.c_str(), g_iniPath.c_str());
    WritePrivateProfileStringW(L"emulator", L"image", g_imagePath.c_str(), g_iniPath.c_str());
    WritePrivateProfileStringW(L"emulator", L"enabled", g_enabled ? L"1" : L"0", g_iniPath.c_str());
    WritePrivateProfileStringW(L"emulator", L"strip_parts", g_stripParts ? L"1" : L"0", g_iniPath.c_str());
    WritePrivateProfileStringW(L"emulator", L"hwid_spoof", g_hwidSpoof ? L"1" : L"0", g_iniPath.c_str());
}

// ---------------------------------------------------------------- WIC image helpers
static bool wic_load_image(const std::wstring& path) {
    if (!g_wic) return false;
    ComPtr<IWICBitmapDecoder> dec;
    HRESULT hr = g_wic->CreateDecoderFromFilename(path.c_str(), nullptr, GENERIC_READ,
                                                  WICDecodeMetadataCacheOnLoad, &dec);
    if (FAILED(hr)) return false;
    ComPtr<IWICBitmapFrameDecode> frame;
    hr = dec->GetFrame(0, &frame);
    if (FAILED(hr)) return false;
    ComPtr<IWICFormatConverter> conv;
    hr = g_wic->CreateFormatConverter(&conv);
    if (FAILED(hr)) return false;
    hr = conv->Initialize(frame.Get(), GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone, nullptr, 0,
                          WICBitmapPaletteTypeCustom);
    if (FAILED(hr)) return false;
    UINT w = 0, h = 0; conv->GetSize(&w, &h);
    if (!w || !h) return false;

    double s = std::min(1.0, 900.0 / (double)std::max(w, h));
    UINT pw = (UINT)std::max(1.0, std::floor(w * s + 0.5)), ph = (UINT)std::max(1.0, std::floor(h * s + 0.5));
    ComPtr<IWICBitmapScaler> scaler;
    hr = g_wic->CreateBitmapScaler(&scaler);
    if (FAILED(hr)) return false;
    hr = scaler->Initialize(conv.Get(), pw, ph, WICBitmapInterpolationModeHighQualityCubic);
    if (FAILED(hr)) return false;

    g_srcFrame = conv;
    g_previewWic = scaler;
    g_previewBmp.Reset();
    g_imgW = w; g_imgH = h;
    g_payload.clear(); g_payW = 0; g_payH = 0;
    return true;
}

static bool encode_jpeg_cover(IWICBitmapSource* src, UINT tw, UINT th, size_t maxBytes, std::vector<uint8_t>& out) {
    if (!g_wic || !src || !tw || !th) return false;
    UINT sw = 0, sh = 0; src->GetSize(&sw, &sh);
    if (!sw || !sh) return false;
    double scale = std::max((double)tw / sw, (double)th / sh);
    UINT scw = (UINT)std::max((double)tw, std::ceil(sw * scale));
    UINT sch = (UINT)std::max((double)th, std::ceil(sh * scale));

    ComPtr<IWICBitmapScaler> scaler;
    if (FAILED(g_wic->CreateBitmapScaler(&scaler))) return false;
    if (FAILED(scaler->Initialize(src, scw, sch, WICBitmapInterpolationModeFant))) return false;

    UINT ox = (scw > tw) ? (scw - tw) / 2 : 0;
    UINT oy = (sch > th) ? (sch - th) / 2 : 0;
    ComPtr<IWICBitmapClipper> clip;
    if (FAILED(g_wic->CreateBitmapClipper(&clip))) return false;
    WICRect rc{ (INT)ox, (INT)oy, (INT)tw, (INT)th };
    if (FAILED(clip->Initialize(scaler.Get(), &rc))) return false;

    ComPtr<IWICFormatConverter> conv;
    if (FAILED(g_wic->CreateFormatConverter(&conv))) return false;
    if (FAILED(conv->Initialize(clip.Get(), GUID_WICPixelFormat24bppBGR, WICBitmapDitherTypeNone, nullptr, 0,
                                WICBitmapPaletteTypeCustom))) return false;

    static const float quals[] = { 0.88f, 0.80f, 0.72f, 0.64f, 0.56f, 0.48f, 0.40f, 0.32f, 0.25f, 0.18f, 0.12f, 0.08f, 0.05f };
    std::vector<uint8_t> best;
    for (float q : quals) {
        ComPtr<IStream> stream;
        if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream))) return false;
        ComPtr<IWICBitmapEncoder> enc;
        if (FAILED(g_wic->CreateEncoder(GUID_ContainerFormatJpeg, nullptr, &enc))) return false;
        if (FAILED(enc->Initialize(stream.Get(), WICBitmapEncoderNoCache))) return false;
        ComPtr<IWICBitmapFrameEncode> fr;
        ComPtr<IPropertyBag2> props;
        if (FAILED(enc->CreateNewFrame(&fr, &props))) return false;
        if (props) {
            PROPBAG2 opt{}; opt.pstrName = (LPOLESTR)L"ImageQuality";
            VARIANT v; VariantInit(&v); v.vt = VT_R4; v.fltVal = q;
            props->Write(1, &opt, &v);
        }
        if (FAILED(fr->Initialize(props.Get()))) return false;
        fr->SetSize(tw, th);
        fr->SetResolution(96.0f, 96.0f);
        WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
        if (FAILED(fr->SetPixelFormat(&pf))) return false;
        if (FAILED(fr->WriteSource(conv.Get(), nullptr))) return false;
        if (FAILED(fr->Commit())) return false;
        if (FAILED(enc->Commit())) return false;
        STATSTG st{}; stream->Stat(&st, STATFLAG_NONAME);
        size_t sz = (size_t)st.cbSize.QuadPart;
        if (sz < 4 || sz > 32 * 1024 * 1024) continue;
        LARGE_INTEGER zero{}; stream->Seek(zero, STREAM_SEEK_SET, nullptr);
        std::vector<uint8_t> data(sz);
        ULONG rd = 0; stream->Read(data.data(), (ULONG)sz, &rd); data.resize(rd);
        if (data.size() >= 4 && data[0] == 0xFF && data[1] == 0xD8) {
            if (best.empty() || data.size() < best.size()) best = data;
            if (data.size() <= maxBytes) { out.swap(data); return true; }
        }
    }
    if (!best.empty() && best.size() <= maxBytes) { out.swap(best); return true; }
    return false;
}

static bool capture_screen_png(std::wstring& outPath) {
    int w = GetSystemMetrics(SM_CXSCREEN), h = GetSystemMetrics(SM_CYSCREEN);
    if (w <= 0 || h <= 0) return false;
    HDC sdc = GetDC(nullptr), mdc = CreateCompatibleDC(sdc);
    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = -h; bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HBITMAP bmp = CreateDIBSection(sdc, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!bmp || !bits) { if (mdc) DeleteDC(mdc); if (sdc) ReleaseDC(nullptr, sdc); return false; }
    HGDIOBJ old = SelectObject(mdc, bmp);
    BOOL ok = BitBlt(mdc, 0, 0, w, h, sdc, 0, 0, SRCCOPY | CAPTUREBLT);
    bool result = false;
    if (ok) {
        ComPtr<IWICBitmap> wb;
        HRESULT hr = g_wic->CreateBitmapFromMemory(w, h, GUID_WICPixelFormat32bppBGR, (UINT)w * 4, (UINT)(w * h * 4),
                                                   (BYTE*)bits, &wb);
        if (SUCCEEDED(hr)) {
            ComPtr<IWICFormatConverter> c24;
            hr = g_wic->CreateFormatConverter(&c24);
            if (SUCCEEDED(hr)) hr = c24->Initialize(wb.Get(), GUID_WICPixelFormat24bppBGR, WICBitmapDitherTypeNone, nullptr, 0, WICBitmapPaletteTypeCustom);
            if (SUCCEEDED(hr)) {
                SYSTEMTIME st{}; GetLocalTime(&st);
                outPath = g_captureDir + fmtw(L"\\capture_%04d%02d%02d_%02d%02d%02d.png",
                        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
                ComPtr<IWICStream> stream;
                hr = g_wic->CreateStream(&stream);
                if (SUCCEEDED(hr)) hr = stream->InitializeFromFilename(outPath.c_str(), GENERIC_WRITE);
                ComPtr<IWICBitmapEncoder> enc;
                if (SUCCEEDED(hr)) hr = g_wic->CreateEncoder(GUID_ContainerFormatPng, nullptr, &enc);
                if (SUCCEEDED(hr)) hr = enc->Initialize(stream.Get(), WICBitmapEncoderNoCache);
                ComPtr<IWICBitmapFrameEncode> fr;
                if (SUCCEEDED(hr)) hr = enc->CreateNewFrame(&fr, nullptr);
                if (SUCCEEDED(hr)) hr = fr->Initialize(nullptr);
                if (SUCCEEDED(hr)) hr = fr->SetSize(w, h);
                if (SUCCEEDED(hr)) hr = fr->SetResolution(96.0f, 96.0f);
                WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
                if (SUCCEEDED(hr)) hr = fr->SetPixelFormat(&pf);
                if (SUCCEEDED(hr)) hr = fr->WriteSource(c24.Get(), nullptr);
                if (SUCCEEDED(hr)) hr = fr->Commit();
                if (SUCCEEDED(hr)) hr = enc->Commit();
                result = SUCCEEDED(hr);
            }
        }
    }
    SelectObject(mdc, old); DeleteObject(bmp); DeleteDC(mdc); ReleaseDC(nullptr, sdc);
    return result;
}

static void select_image_file(const std::wstring& path, bool logIt) {
    if (!file_exists(path)) { add_log(L"Файл не найден: " + path, 3); return; }
    if (!wic_load_image(path)) { add_log(L"Не удалось прочитать изображение: " + file_name_of(path), 3); return; }
    g_imagePath = path; g_imageName = file_name_of(path); g_hasImage = true;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    g_imgBytes = 0;
    if (h != INVALID_HANDLE_VALUE) { LARGE_INTEGER sz{}; GetFileSizeEx(h, &sz); g_imgBytes = sz.QuadPart; CloseHandle(h); }
    save_settings();
    if (logIt) add_log(fmtw(L"Выбран скриншот: %s (%ux%u, %llu КБ)", g_imageName.c_str(), g_imgW, g_imgH, (unsigned long long)(g_imgBytes / 1024)), 1);
}

// ---------------------------------------------------------------- memory / process
static bool read_mem(uint64_t addr, void* buf, size_t n) {
    if (!g_proc || !addr || !n) return false;
    SIZE_T got = 0;
    if (!ReadProcessMemory(g_proc, (LPCVOID)(uintptr_t)addr, buf, n, &got)) return false;
    return got == n;
}
static bool write_mem(uint64_t addr, const void* buf, size_t n) {
    if (!g_proc || !addr || !n) return false;
    SIZE_T done = 0;
    if (!WriteProcessMemory(g_proc, (LPVOID)(uintptr_t)addr, buf, n, &done)) return false;
    return done == n;
}
static bool read_u64(uint64_t addr, uint64_t& v) { return read_mem(addr, &v, 8); }
static bool write_u64(uint64_t addr, uint64_t v) { return write_mem(addr, &v, 8); }

static DWORD find_rust_pid() {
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

static void reset_process() {
    if (g_proc) { CloseHandle(g_proc); g_proc = nullptr; }
    g_pid = 0; g_cgBase = g_cnBase = g_uiBase = g_gvBase = 0;
    g_release.clear(); g_buildOk = false;
    g_payload.clear(); g_payW = g_payH = 0;
}

static void parse_attest_log() {
    std::wstring p = g_gameDir + L"\\RustClient_Data\\CompanyNative\\logs\\attest.log";
    std::wstring txt = read_file_ansi(p);
    if (txt.empty()) return;
    auto grab = [&](const wchar_t* key, uint64_t& dst) {
        size_t pos = txt.rfind(key);
        if (pos == std::wstring::npos) return;
        pos += wcslen(key);
        wchar_t* end = nullptr;
        unsigned long long v = wcstoull(txt.c_str() + pos, &end, 16);
        if (end != txt.c_str() + pos && v) dst = (uint64_t)v;
    };
    grab(L"mapped companyguard base=", g_cgBase);
    grab(L"mapped companynative base=", g_cnBase);
    grab(L"mapped companyui base=", g_uiBase);
    grab(L"mapped guardvm base=", g_gvBase);
    size_t p2 = txt.rfind(L"[attest] ok c");
    if (p2 != std::wstring::npos) {
        size_t a = p2 + wcslen(L"[attest] ok ");
        size_t b = txt.find(L' ', a);
        if (b != std::wstring::npos && b - a < 16) g_release = txt.substr(a, b - a);
    }
}

static bool check_build() {
    if (!g_proc || !g_cgBase || !g_cnBase) return false;
    unsigned char b1[16]{}, b2[16]{}, b3[16]{};
    if (!read_mem(g_cgBase + RVA_CG_REQ_BRIDGE, b1, 16)) return false;
    if (!read_mem(g_cgBase + 0x860d0, b2, 16)) return false;
    if (!read_mem(g_cnBase + RVA_CN_BRIDGE, b3, 16)) return false;
    return memcmp(b1, SIG_CG_BRIDGE, 16) == 0 && memcmp(b2, SIG_CG_LOG, 16) == 0 && memcmp(b3, SIG_CN_BRIDGE, 16) == 0;
}

static bool probe_shot(ShotInfo& si) {
    si = ShotInfo{};
    if (!g_proc || !g_cgBase) return false;
    uint64_t vb = 0, ve = 0, vc = 0;
    if (!read_u64(g_cgBase + RVA_CG_SELF_VEC + 0x00, vb)) return false;
    if (!read_u64(g_cgBase + RVA_CG_SELF_VEC + 0x08, ve)) return false;
    if (!read_u64(g_cgBase + RVA_CG_SELF_VEC + 0x10, vc)) return false;
    if (!vb || !ve || ve < vb || ve - vb > 64 * REC_SIZE || (ve - vb) % REC_SIZE != 0) return false;
    if (vc < ve || vc - vb > 16 * 1024 * 1024) return false;
    int n = (int)((ve - vb) / REC_SIZE);
    if (n <= 0) return false;
    si.vecBegin = vb; si.vecEnd = ve; si.vecCap = vc; si.parts = n;
    for (int i = 0; i < n; ++i) {
        uint64_t rec = vb + (uint64_t)i * REC_SIZE;
        unsigned char raw[REC_SIZE]{};
        if (!read_mem(rec, raw, REC_SIZE)) return false;
        uint64_t jb = 0, je = 0, jc = 0, dims = 0, lsize = 0, lcap = 0;
        memcpy(&jb, raw + REC_JPEG_BEGIN, 8);
        memcpy(&je, raw + REC_JPEG_END, 8);
        memcpy(&jc, raw + REC_JPEG_CAP, 8);
        memcpy(&dims, raw + REC_DIMS, 8);
        memcpy(&lsize, raw + REC_LABEL_SIZE, 8);
        memcpy(&lcap, raw + REC_LABEL_CAP, 8);
        if (!jb || je <= jb || jc < je || je - jb > 8 * 1024 * 1024) continue;
        if (lsize != 4 || lsize > 15) continue;
        char label[8]{};
        if (lcap <= 15) memcpy(label, raw + REC_LABEL_BUF, 4);
        else {
            uint64_t lp = 0; memcpy(&lp, raw + REC_LABEL_BUF, 8);
            if (!lp || !read_mem(lp, label, 4)) continue;
        }
        if (memcmp(label, "game", 4) == 0) {
            si.present = true; si.gameIndex = i; si.recAddr = rec;
            si.jpegBegin = jb; si.jpegEnd = je; si.jpegCap = jc;
            si.w = (uint32_t)(dims & 0xFFFFFFFFu);
            si.h = (uint32_t)(dims >> 32);
            if (!si.w || !si.h || si.w > 8192 || si.h > 8192) { si.w = 1600; si.h = 900; }
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------- engine
static bool prepare_payload(const ShotInfo& si) {
    if (!g_hasImage || !g_srcFrame) return false;
    size_t cap = (size_t)(si.jpegCap - si.jpegBegin);
    if (!g_payload.empty() && g_payW == si.w && g_payH == si.h && g_payload.size() <= cap) return true;
    std::vector<uint8_t> data;
    if (!encode_jpeg_cover(g_srcFrame.Get(), si.w, si.h, cap, data)) return false;
    g_payload.swap(data); g_payW = si.w; g_payH = si.h;
    return g_payload.size() <= cap;
}

static void engine_attach_tick() {
    ULONGLONG now = GetTickCount64();
    if (now - g_lastProbe < 500) return;
    g_lastProbe = now;
    DWORD pid = find_rust_pid();
    if (pid != g_pid) {
        reset_process();
        if (pid) {
            g_pid = pid;
            g_proc = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION, FALSE, pid);
            if (!g_proc) {
                add_log(fmtw(L"RustClient.exe найден (PID %lu), но OpenProcess не удался (%lu)", pid, GetLastError()), 3);
            } else {
                add_log(fmtw(L"RustClient.exe найден: PID %lu", pid), 1);
                wchar_t img[MAX_PATH]{}; DWORD isz = MAX_PATH;
                if (QueryFullProcessImageNameW(g_proc, 0, img, &isz) && isz) {
                    std::wstring dir = img; size_t k = dir.find_last_of(L"\\/");
                    if (k != std::wstring::npos) dir.resize(k);
                    if (!dir.empty() && _wcsicmp(dir.c_str(), g_gameDir.c_str()) != 0) {
                        g_gameDir = dir; save_settings();
                        add_log(L"Папка игры определена по процессу: " + g_gameDir, 0);
                    }
                }
                parse_attest_log();
                g_buildOk = check_build();
                if (g_cgBase && g_cnBase) {
                    add_log(fmtw(L"Guard c1409: CG=%llX CN=%llX UI=%llX GV=%llX", (unsigned long long)g_cgBase, (unsigned long long)g_cnBase, (unsigned long long)g_uiBase, (unsigned long long)g_gvBase), g_buildOk ? 1 : 2);
                    if (!g_buildOk) add_log(L"Сигнатуры сборки guard не совпали — подмена отключена", 3);
                } else {
                    add_log(L"attest.log ещё не содержит base-адресов guard", 2);
                }
            }
        } else {
            add_log(L"RustClient.exe не запущен", 0);
        }
    } else if (g_proc && (!g_cgBase || !g_cnBase)) {
        parse_attest_log();
        if (g_cgBase && g_cnBase) {
            g_buildOk = check_build();
            add_log(fmtw(L"Guard c1409 подключён: CG=%llX CN=%llX", (unsigned long long)g_cgBase, (unsigned long long)g_cnBase), g_buildOk ? 1 : 2);
            if (!g_buildOk) add_log(L"Сигнатуры сборки guard не совпали — подмена отключена", 3);
        }
    }
}

static bool apply_shot_now(bool quiet) {
    if (!g_enabled || !g_hasImage || !g_proc || !g_buildOk) return false;
    ShotInfo si;
    if (!probe_shot(si)) return false;
    if (!prepare_payload(si)) {
        g_applyFailed = true; g_applyErr = L"Кадр не кодируется под лимит guard-буфера";
        if (!quiet) add_log(L"Не удалось закодировать выбранный скрин под размер guard-кадра", 3);
        return false;
    }
    if (g_payload.size() > (size_t)(si.jpegCap - si.jpegBegin)) {
        g_applyFailed = true; g_applyErr = L"Кадр не помещается в буфер guard";
        if (!quiet) add_log(L"Кадр не помещается в буфер guard", 3);
        return false;
    }
    g_applyFailed = false; g_applyErr.clear();
    // already applied?
    uint64_t curEnd = 0; unsigned char head[8]{};
    bool applied = read_u64(si.recAddr + REC_JPEG_END, curEnd) &&
                   curEnd == si.jpegBegin + g_payload.size() &&
                   read_mem(si.jpegBegin, head, 8) && memcmp(head, g_payload.data(), 8) == 0;
    if (!applied) {
        // re-validate record right before write
        ShotInfo again;
        if (!probe_shot(again) || again.jpegBegin != si.jpegBegin || again.recAddr != si.recAddr) return false;
        if (!write_mem(si.jpegBegin, g_payload.data(), g_payload.size())) return false;
        uint64_t newEnd = si.jpegBegin + g_payload.size();
        if (!write_u64(si.recAddr + REC_JPEG_END, newEnd)) return false;
        if (g_stripParts && si.gameIndex == 0 && si.parts > 1) {
            // keep only the single chosen game picture; leak trailing part records (harmless)
            write_u64(g_cgBase + RVA_CG_SELF_VEC + 0x08, si.vecBegin + REC_SIZE);
        }
        if (!quiet)
            add_log(fmtw(L"Кадр подменён: %s · %ux%u · %zu КБ", g_imageName.c_str(), si.w, si.h, g_payload.size() / 1024), 1);
    }
    // keep the last-self-shot considered fresh; guard then replays it instead of recapturing
    ULONGLONG now = GetTickCount64();
    if (now - g_lastTsWrite >= 200) {
        write_u64(g_cgBase + RVA_CG_TS_FRESH, now);
        write_u64(g_cgBase + RVA_CG_TS_FRESH2, now);
        g_lastTsWrite = now;
    }
    return true;
}

static void update_ui_status() {
    UiSnap u{};
    u.attached = (g_pid != 0 && g_proc != nullptr);
    u.buildOk = g_buildOk;
    u.guardOnline = u.attached && g_buildOk;
    ShotInfo si;
    if (u.guardOnline && probe_shot(si)) {
        u.shotPresent = true; u.shotParts = si.parts; u.shotW = si.w; u.shotH = si.h;
    }
    u.sentCount = g_ui.sentCount; u.lastSent = g_ui.lastSent;
    if (!g_hasImage) {
        u.mode = 0; u.status = L"Скриншот не выбран — нажмите «Выбрать скрин…»";
    } else if (!g_enabled) {
        u.mode = 2; u.status = L"Подмена выключена — guard отдаёт реальный экран";
    } else if (!u.attached) {
        u.mode = 0; u.status = L"RustClient.exe не запущен";
    } else if (!u.buildOk) {
        u.mode = 3; u.status = L"Сборка guard не совпала с c1409";
    } else if (!u.shotPresent) {
        u.mode = 0; u.status = L"Ожидание селф-шота guard — зайдите в мир";
    } else if (g_applyFailed) {
        u.mode = 3; u.status = g_applyErr.empty() ? L"Подмена не применилась" : g_applyErr;
    } else {
        u.applied = true;
        u.mode = 1; u.status = fmtw(L"Подмена активна — guard отдаёт выбранный кадр (%ux%u)", u.shotW, u.shotH);
    }
    g_ui = u;
}

static void engine_tick() {
    engine_attach_tick();
    if (g_proc && g_buildOk && g_enabled && g_hasImage) {
        apply_shot_now(true);
    }
    if (g_retryPending && g_retryAt && GetTickCount64() >= g_retryAt) {
        g_retryPending = false; g_retryAt = 0;
        send_request_now(false);
    }
    update_ui_status();
    invalidate();
}

static bool send_request_now(bool from_user) {
    if (!g_proc || !g_buildOk) {
        add_log(from_user ? L"Отправка невозможна: guard не подключён" : L"Повтор отменён: guard не подключён", 3);
        return false;
    }
    ShotInfo si;
    if (!probe_shot(si)) {
        add_log(L"Нет селф-шота guard — зайдите в мир и дождитесь кадра", 2);
        return false;
    }
    if (!apply_shot_now(false)) {
        add_log(L"Не удалось применить выбранный скрин перед отправкой", 3);
        return false;
    }
    // re-read base values as guard may have refreshed parts after apply
    if (!probe_shot(si)) return false;
    uint64_t ts = GetTickCount64();
    write_u64(g_cgBase + RVA_CG_TS_FRESH, ts);
    write_u64(g_cgBase + RVA_CG_TS_FRESH2, ts);

    HANDLE h = g_proc;
    void* mem = VirtualAllocEx(h, nullptr, 0x200, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) { add_log(L"VirtualAllocEx не удался", 3); return false; }
    unsigned char zeros[0x80]{}; SIZE_T wr = 0;
    WriteProcessMemory(h, mem, zeros, 0x80, &wr);
    DWORD tid = 0;
    HANDLE th = CreateRemoteThread(h, nullptr, 0, (LPTHREAD_START_ROUTINE)(uintptr_t)(g_cnBase + RVA_CN_BRIDGE), mem, 0, &tid);
    if (!th) {
        add_log(fmtw(L"CreateRemoteThread не удался (%lu)", GetLastError()), 3);
        VirtualFreeEx(h, mem, 0, MEM_RELEASE);
        return false;
    }
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    unsigned char out[0x30]{}; SIZE_T rd = 0;
    ReadProcessMemory(h, mem, out, sizeof(out), &rd);
    uint64_t ptr = 0, size = 0, cap = 0;
    memcpy(&ptr, out + 0x00, 8); memcpy(&size, out + 0x10, 8); memcpy(&cap, out + 0x18, 8);
    std::wstring ret;
    if (size > 0 && size < 128) {
        std::string s(size, '\0');
        if (cap > 0x0f && ptr) ReadProcessMemory(h, (LPCVOID)(uintptr_t)ptr, &s[0], size, &rd);
        else memcpy(&s[0], out, std::min<size_t>(size, 16));
        ret.assign(s.begin(), s.end());
    }
    VirtualFreeEx(h, mem, 0, MEM_RELEASE);

    if (ret.empty() && size == 0 && cap == 0x0f) {
        g_ui.sentCount++;
        g_ui.lastSent = now_hms();
        g_retryPending = false; g_retryAt = 0;
        add_log(L"Запрос отправлен · guard отыграл выбранный скриншот (replay)", 1);
        return true;
    }
    if (ret == L"capture unavailable") {
        add_log(L"Guard занят (кулдаун 5 c) — повторю автоматически", 2);
        if (!g_retryPending) { g_retryPending = true; g_retryAt = GetTickCount64() + 5200; }
        return false;
    }
    add_log(ret.empty() ? L"Неизвестный ответ guard" : (L"Guard ответил: " + ret), 2);
    return false;
}

static bool launch_game() {
    std::wstring exe = g_gameDir + L"\\RustClient.exe";
    if (!file_exists(exe)) { add_log(L"RustClient.exe не найден в " + g_gameDir, 3); return false; }
    std::wstring cnDir = g_gameDir + L"\\RustClient_Data\\CompanyNative";
    CreateDirectoryW((g_gameDir + L"\\RustClient_Data").c_str(), nullptr);
    CreateDirectoryW(cnDir.c_str(), nullptr);
    CreateDirectoryW((cnDir + L"\\config").c_str(), nullptr);
    CreateDirectoryW((cnDir + L"\\logs").c_str(), nullptr);

    std::wstring logPath = cnDir + L"\\logs\\attest.log";
    if (file_exists(logPath)) {
        MoveFileExW(logPath.c_str(), (cnDir + L"\\logs\\attest.prev.log").c_str(), MOVEFILE_REPLACE_EXISTING);
    }
    LARGE_INTEGER li{}; QueryPerformanceCounter(&li);
    uint64_t sess = (uint64_t)li.QuadPart ^ ((uint64_t)GetTickCount64() << 17) ^ (uint64_t)GetCurrentProcessId();
    std::wstring s = fmtw(L"%016llx", (unsigned long long)sess);
    std::wstring cfg = cnDir + L"\\config\\launcher_session.json";
    std::string a; a.reserve(s.size()); for (wchar_t ch : s) a.push_back((char)ch);
    std::string fj = "{\"session\":\"" + a + "\",\"telemetry\":false}";
    HANDLE hh = CreateFileW(cfg.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hh != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hh, fj.data(), (DWORD)fj.size(), &w, nullptr); CloseHandle(hh); }
    std::wstring cmd = L"\"" + exe + L"\" --company-session=" + s + L" --company-telemetry=false";
    STARTUPINFOW si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> cmdbuf(cmd.begin(), cmd.end()); cmdbuf.push_back(0);
    DWORD flags = g_hwidSpoof ? CREATE_SUSPENDED : 0;
    BOOL ok = CreateProcessW(exe.c_str(), cmdbuf.data(), nullptr, nullptr, FALSE, flags, nullptr, g_gameDir.c_str(), &si, &pi);
    if (!ok) { add_log(fmtw(L"Не удалось запустить RustClient.exe (%lu)", GetLastError()), 3); return false; }

    if (g_hwidSpoof) {
        wchar_t self[MAX_PATH]{}; GetModuleFileNameW(nullptr, self, MAX_PATH);
        std::wstring exedir = self; size_t sl = exedir.find_last_of(L"\\/");
        if (sl != std::wstring::npos) exedir.resize(sl);
        std::wstring inj = exedir + L"\\vendor\\og_inject.exe";
        std::wstring dll = exedir + L"\\vendor\\cg_hwid_spoof.dll";
        if (!file_exists(inj) || !file_exists(dll)) {
            add_log(L"HWID-модуль не найден в vendor (og_inject.exe / cg_hwid_spoof.dll)", 3);
            TerminateProcess(pi.hProcess, 1); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            return false;
        }
        std::wstring icmd = L"\"" + inj + L"\" " + std::to_wstring(pi.dwProcessId) + L" \"" + dll + L"\"";
        std::vector<wchar_t> ibuf(icmd.begin(), icmd.end()); ibuf.push_back(0);
        STARTUPINFOW isi{}; isi.cb = sizeof(isi); PROCESS_INFORMATION ipi{};
        DWORD ec = 999;
        if (CreateProcessW(inj.c_str(), ibuf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, exedir.c_str(), &isi, &ipi)) {
            if (WaitForSingleObject(ipi.hProcess, 20000) == WAIT_TIMEOUT) { TerminateProcess(ipi.hProcess, 998); ec = 998; }
            else GetExitCodeProcess(ipi.hProcess, &ec);
            CloseHandle(ipi.hThread); CloseHandle(ipi.hProcess);
        }
        if (ec != 0) {
            add_log(fmtw(L"HWID-инъекция не удалась (код %lu) — запуск отменён", ec), 3);
            TerminateProcess(pi.hProcess, 1); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            return false;
        }
        ResumeThread(pi.hThread);
        add_log(L"HWID-профиль замаплен до старта (эксперим., vendor/cg_hwid_spoof.dll)", 2);
    }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    add_log(fmtw(L"RustClient.exe запущен: PID %lu (сессия %s)", pi.dwProcessId, s.c_str()), 1);
    g_lastProbe = 0;
    return true;
}

// ---------------------------------------------------------------- UI colors
static D2D1_COLOR_F C(uint32_t rgb, float a = 1.0f) {
    return D2D1::ColorF(((rgb >> 16) & 0xFF) / 255.0f, ((rgb >> 8) & 0xFF) / 255.0f, (rgb & 0xFF) / 255.0f, a);
}
static const uint32_t COL_TEXT = 0xF1F5FF, COL_SUB = 0x9AA8C7, COL_MUTED = 0x6F7F9F;
static const uint32_t COL_ACCENT = 0x4FE3C1, COL_ACCENT2 = 0x8B8CFF, COL_WARN = 0xFFB454, COL_ERR = 0xFF6B7A, COL_GREEN = 0x4ADE9E;

static D2D1_ROUNDED_RECT rr(float x, float y, float w, float h, float r) {
    return D2D1::RoundedRect(D2D1::RectF(x, y, x + w, y + h), r, r);
}

// ---------------------------------------------------------------- D2D resources
static void release_device_res() {
    g_brush.Reset();
    g_previewBmp.Reset();
    g_rt.Reset();
}
static void create_formats() {
    auto mk = [&](ComPtr<IDWriteTextFormat>& f, const wchar_t* fam, DWRITE_FONT_WEIGHT w, float size,
                  DWRITE_TEXT_ALIGNMENT ta = DWRITE_TEXT_ALIGNMENT_LEADING,
                  DWRITE_PARAGRAPH_ALIGNMENT pa = DWRITE_PARAGRAPH_ALIGNMENT_NEAR) {
        g_dw->CreateTextFormat(fam, nullptr, w, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, size, L"ru-ru", &f);
        if (f) { f->SetTextAlignment(ta); f->SetParagraphAlignment(pa); }
    };
    mk(F_TITLE, L"Segoe UI", DWRITE_FONT_WEIGHT_BOLD, 29.0f);
    mk(F_H2, L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 17.0f);
    mk(F_BODY, L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, 13.2f);
    mk(F_BODY_B, L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 13.2f);
    mk(F_SMALL, L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, 11.6f);
    mk(F_SMALL_B, L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 11.6f);
    mk(F_BTN, L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 13.2f, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    mk(F_BTN_S, L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 12.2f, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    mk(F_CHIP, L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 10.5f);
    mk(F_MONO, L"Consolas", DWRITE_FONT_WEIGHT_NORMAL, 11.8f);
    mk(F_MONO_S, L"Consolas", DWRITE_FONT_WEIGHT_NORMAL, 10.5f);
    mk(F_ICON, L"Segoe MDL2 Assets", DWRITE_FONT_WEIGHT_NORMAL, 12.0f, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    mk(F_ICON_L, L"Segoe MDL2 Assets", DWRITE_FONT_WEIGHT_NORMAL, 22.0f, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    mk(F_LOGO, L"Segoe UI", DWRITE_FONT_WEIGHT_BOLD, 11.0f, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
}

static bool ensure_rt() {
    if (g_rt) return true;
    if (!g_d2d || !g_hwnd) return false;
    RECT rc{}; GetClientRect(g_hwnd, &rc);
    D2D1_SIZE_U sz = D2D1::SizeU(std::max(1L, rc.right - rc.left), std::max(1L, rc.bottom - rc.top));
    D2D1_RENDER_TARGET_PROPERTIES rtp = D2D1::RenderTargetProperties(
        D2D1_RENDER_TARGET_TYPE_DEFAULT,
        D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE), 96.0f, 96.0f,
        D2D1_RENDER_TARGET_USAGE_NONE, D2D1_FEATURE_LEVEL_DEFAULT);
    HRESULT hr = g_d2d->CreateHwndRenderTarget(rtp, D2D1::HwndRenderTargetProperties(g_hwnd, sz), &g_rt);
    if (FAILED(hr)) return false;
    g_rt->SetDpi(96.0f, 96.0f);
    g_rt->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
    g_rt->CreateSolidColorBrush(D2D1::ColorF(D2D1::ColorF::White), &g_brush);
    g_previewBmp.Reset();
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
static void text_draw(IDWriteTextFormat* f, const std::wstring& s, float x, float y, float w, float h,
                      const D2D1_COLOR_F& c, bool ellipsis = false) {
    if (!f) return;
    g_brush->SetColor(c);
    if (!ellipsis) {
        g_rt->DrawTextW(s.c_str(), (UINT32)s.size(), f, D2D1::RectF(x, y, x + w, y + h), g_brush.Get(),
                        D2D1_DRAW_TEXT_OPTIONS_CLIP);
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

static void text_draw(const ComPtr<IDWriteTextFormat>& f, const std::wstring& s, float x, float y, float w, float h,
                      const D2D1_COLOR_F& c, bool ellipsis = false) {
    text_draw(f.Get(), s, x, y, w, h, c, ellipsis);
}

static void add_hit(int id, float x, float y, float w, float h) { g_hits.push_back(HitBox{ id, x, y, w, h }); }
static bool hit_test(int id, float mx, float my) {
    for (auto& h : g_hits) if (h.id == id && mx >= h.x && mx <= h.x + h.w && my >= h.y && my <= h.y + h.h) return true;
    return false;
}
static int hit_at(float mx, float my) {
    for (auto it = g_hits.rbegin(); it != g_hits.rend(); ++it)
        if (mx >= it->x && mx <= it->x + it->w && my >= it->y && my <= it->y + it->h) return it->id;
    return H_NONE;
}

// ---------------------------------------------------------------- paint
static void paint_ui() {
    if (!ensure_rt()) return;
    auto* rt = g_rt.Get();
    rt->BeginDraw();
    rt->SetTransform(D2D1::Matrix3x2F::Identity());
    g_hits.clear();

    // background gradient
    D2D1_GRADIENT_STOP stops[3] = {
        { 0.0f, C(0x0A0F1E) }, { 0.55f, C(0x0E1528) }, { 1.0f, C(0x131A30) }
    };
    ComPtr<ID2D1GradientStopCollection> sc;
    g_rt->CreateGradientStopCollection(stops, 3, &sc);
    ComPtr<ID2D1LinearGradientBrush> bg;
    g_rt->CreateLinearGradientBrush(D2D1::LinearGradientBrushProperties(D2D1::Point2F(0, 0), D2D1::Point2F(WND_W, WND_H)), sc.Get(), &bg);
    rt->FillRectangle(D2D1::RectF(0, 0, (float)WND_W, (float)WND_H), bg.Get());

    // soft glows
    {
        D2D1_GRADIENT_STOP gs[2] = { { 0.0f, C(0x4FE3C1, 0.16f) }, { 1.0f, C(0x4FE3C1, 0.0f) } };
        ComPtr<ID2D1GradientStopCollection> gsc; g_rt->CreateGradientStopCollection(gs, 2, &gsc);
        ComPtr<ID2D1RadialGradientBrush> rb;
        g_rt->CreateRadialGradientBrush(D2D1::RadialGradientBrushProperties(D2D1::Point2F(1120, 30), D2D1::Point2F(0, 0), 380, 380), gsc.Get(), &rb);
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(1120, 30), 380, 380), rb.Get());
        D2D1_GRADIENT_STOP gs2[2] = { { 0.0f, C(0x8B8CFF, 0.12f) }, { 1.0f, C(0x8B8CFF, 0.0f) } };
        ComPtr<ID2D1GradientStopCollection> gsc2; g_rt->CreateGradientStopCollection(gs2, 2, &gsc2);
        ComPtr<ID2D1RadialGradientBrush> rb2;
        g_rt->CreateRadialGradientBrush(D2D1::RadialGradientBrushProperties(D2D1::Point2F(80, 780), D2D1::Point2F(0, 0), 420, 420), gsc2.Get(), &rb2);
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(80, 780), 420, 420), rb2.Get());
    }

    const D2D1_COLOR_F cardFill = C(0x121A2E, 0.92f), cardBorder = C(0x273350, 0.95f);

    // ---------------- title bar
    line(0, 46, WND_W, 46, C(0x1E2A44));
    // logo tile
    {
        D2D1_GRADIENT_STOP ls[2] = { { 0, C(0x4FE3C1) }, { 1, C(0x8B8CFF) } };
        ComPtr<ID2D1GradientStopCollection> lsc; g_rt->CreateGradientStopCollection(ls, 2, &lsc);
        ComPtr<ID2D1LinearGradientBrush> lb;
        g_rt->CreateLinearGradientBrush(D2D1::LinearGradientBrushProperties(D2D1::Point2F(18, 10), D2D1::Point2F(44, 36)), lsc.Get(), &lb);
        rt->FillRoundedRectangle(rr(18, 10, 26, 26, 7), lb.Get());
        text_draw(F_LOGO, L"CG", 18, 10, 26, 26, C(0x07131F));
    }
    text_draw(F_BODY_B, L"CompanyGuard Emulator", 54, 12, 220, 22, C(COL_TEXT));
    text_draw(F_SMALL, L"CompanyRust v2", 250, 15, 160, 18, C(COL_MUTED));

    // window buttons
    {
        bool hotMin = (g_hot == H_MIN), hotClose = (g_hot == H_CLOSE);
        if (hotMin) fill_rr(1144, 0, 46, 46, 0, C(0xFFFFFF, 0.08f));
        if (hotClose) fill_rr(1194, 0, 46, 46, 0, C(0xE81123));
        text_draw(F_ICON, L"\uE921", 1144, 0, 46, 46, C(COL_SUB));
        text_draw(F_ICON, L"\uE8BB", 1194, 0, 46, 46, hotClose ? C(0xFFFFFF) : C(COL_SUB));
        add_hit(H_MIN, 1142, 0, 48, 44);
        add_hit(H_CLOSE, 1194, 0, 46, 44);
    }

    // ---------------- hero
    text_draw(F_TITLE, L"CompanyGuard Emulator", 34, 58, 760, 40, C(COL_TEXT));
    {
        std::wstring sub = L"Эмуляция античита CompanyRust";
        if (!g_release.empty()) sub += L" · release " + g_release;
        sub += L" · data-only";
        text_draw(F_SMALL, sub, 36, 100, 760, 18, C(COL_SUB));
    }
    // guard status pill
    {
        float px = 978, py = 68, pw = 228, ph = 36;
        bool on = g_ui.guardOnline;
        fill_rr(px, py, pw, ph, 18, on ? C(0x4ADE9E, 0.10f) : C(0x2A3245, 0.6f));
        stroke_rr(px, py, pw, ph, 18, on ? C(0x4ADE9E, 0.38f) : C(0x3A4560, 0.7f));
        fill_circle(px + 20, py + ph / 2, 4.5f, on ? C(COL_GREEN) : C(0x8291AD));
        text_draw(F_BTN_S, on ? L"GUARD ONLINE" : L"GUARD OFFLINE", px + 30, py, pw - 40, ph, on ? C(0xCBFFE9) : C(0xB5C1DB));
    }

    // ---------------- left card: screenshot
    {
        float cx = 32, cy = 136, cw = 724, ch = 444;
        fill_rr(cx, cy, cw, ch, CARD_R, cardFill);
        stroke_rr(cx, cy, cw, ch, CARD_R, cardBorder);
        text_draw(F_H2, L"Скриншот для античита", cx + 24, cy + 18, 300, 24, C(COL_TEXT));

        // toggle
        {
            bool on = g_enabled;
            text_draw(F_SMALL, L"Подмена", cx + 504, cy + 20, 92, 22, C(COL_SUB));
            float tx = cx + 604, ty = cy + 18, tw = 46, th = 24;
            fill_rr(tx, ty, tw, th, 12, on ? C(0x2FBF9F) : C(0x2A3450));
            fill_circle(on ? (tx + tw - 12) : (tx + 12), ty + th / 2, 9, C(0xFFFFFF));
            add_hit(H_TOGGLE, cx + 496, cy + 12, 164, 36);
        }

        // preview
        float px = cx + 24, py = cy + 60, pw = 444, ph = 250;
        fill_rr(px, py, pw, ph, 12, C(0x0A1120));
        if (g_previewWic) {
            if (!g_previewBmp) rt->CreateBitmapFromWicBitmap(g_previewWic.Get(), nullptr, &g_previewBmp);
            if (g_previewBmp) {
                D2D1_SIZE_F bs = g_previewBmp->GetSize();
                if (bs.width > 0 && bs.height > 0) {
                    float sc = std::max(pw / bs.width, ph / bs.height);
                    float sw = pw / sc, sh = ph / sc;
                    D2D1_RECT_F src = D2D1::RectF((bs.width - sw) * 0.5f, (bs.height - sh) * 0.5f,
                                                  (bs.width + sw) * 0.5f, (bs.height + sh) * 0.5f);
                    rt->DrawBitmap(g_previewBmp.Get(), D2D1::RectF(px, py, px + pw, py + ph), 1.0f,
                                   D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, src);
                }
            }
        } else {
            text_draw(F_ICON_L, L"\uEB9F", px, py + 78, pw, 44, C(0x4A5A7C));
            text_draw(F_SMALL, L"Нажмите «Выбрать скрин…», чтобы указать кадр", px, py + 128, pw, 20, C(COL_MUTED));
        }
        stroke_rr(px, py, pw, ph, 12, C(0x2C3A59));

        // right column of the card
        float rx = cx + 492, rw = 208;
        if (g_hasImage) {
            text_draw(F_CHIP, L"ОТПРАВЛЯЕМЫЙ КАДР", rx, cy + 62, rw, 16, C(COL_ACCENT));
            text_draw(F_BODY_B, g_imageName, rx, cy + 82, rw, 22, C(COL_TEXT), true);
            uint32_t dw = g_payW ? g_payW : g_imgW, dh = g_payH ? g_payH : g_imgH;
            uint64_t kb = (g_payload.empty() ? g_imgBytes : g_payload.size()) / 1024;
            text_draw(F_SMALL, fmtw(L"%u×%u · JPEG · %llu КБ", dw, dh, (unsigned long long)kb), rx, cy + 106, rw, 18, C(COL_SUB));
            text_draw(F_SMALL, L"CompanyGuard получит этот кадр вместо реального скриншота.", rx, cy + 132, rw, 52, C(COL_MUTED));
        } else {
            text_draw(F_CHIP, L"КАДР НЕ ВЫБРАН", rx, cy + 62, rw, 16, C(COL_MUTED));
            text_draw(F_SMALL, L"Выберите готовый скриншот или снимите текущий экран.", rx, cy + 86, rw, 70, C(COL_MUTED));
        }
        // pick / capture buttons
        {
            float bw = rw, bh = 38;
            bool hb = (g_hot == H_PICK), hc = (g_hot == H_CAPTURE);
            fill_rr(rx, cy + 220, bw, bh, 10, hb ? C(0x25314D) : C(0x1B243A));
            stroke_rr(rx, cy + 220, bw, bh, 10, C(0x384766)); 
            text_draw(F_ICON, L"\uE838", rx + 12, cy + 220, 24, bh, C(0xBFD0F2));
            text_draw(F_BTN_S, L"Выбрать скрин…", rx + 26, cy + 220, bw - 32, bh, C(0xE8F0FF));
            add_hit(H_PICK, rx, cy + 220, bw, bh);

            fill_rr(rx, cy + 266, bw, bh, 10, hc ? C(0x25314D) : C(0x1B243A));
            stroke_rr(rx, cy + 266, bw, bh, 10, C(0x384766));
            text_draw(F_ICON, L"\uE722", rx + 12, cy + 266, 24, bh, C(0xBFD0F2));
            text_draw(F_BTN_S, L"Снять экран", rx + 26, cy + 266, bw - 32, bh, C(0xE8F0FF));
            add_hit(H_CAPTURE, rx, cy + 266, bw, bh);
        }

        // separator + status row
        line(cx + 24, cy + 332, cx + cw - 24, cy + 332, C(0x222E48));
        {
            D2D1_COLOR_F dot = C(COL_SUB);
            if (g_ui.mode == 1) dot = C(COL_GREEN); else if (g_ui.mode == 2) dot = C(COL_WARN); else if (g_ui.mode == 3) dot = C(COL_ERR);
            fill_circle(cx + 32, cy + 366, 4.5f, dot);
            text_draw(F_BODY, g_ui.status, cx + 46, cy + 350, 448, 44, C(0xD9E4FA));
            text_draw(F_MONO_S, L"selftshot store · CG+0x312470 · replay", cx + 46, cy + 390, 448, 16, C(COL_MUTED));
        }
        // send button
        {
            float bx = rx, by = cy + 350, bw = rw, bh = 46;
            bool hov = (g_hot == H_SEND);
            D2D1_COLOR_F c1 = hov ? C(0x7CF2D8) : C(0x4FE3C1);
            fill_rr(bx, by, bw, bh, 12, c1);
            text_draw(F_ICON, L"\uE724", bx + 14, by, 22, bh, C(0x06231C));
            text_draw(F_BTN, L"Отправить сейчас", bx + 26, by, bw - 32, bh, C(0x06231C));
            add_hit(H_SEND, bx, by, bw, bh);
        }
    }

    // ---------------- right top card: game
    {
        float cx = 772, cy = 136, cw = 436, ch = 212;
        fill_rr(cx, cy, cw, ch, CARD_R, cardFill); stroke_rr(cx, cy, cw, ch, CARD_R, cardBorder);
        text_draw(F_H2, L"Игра", cx + 24, cy + 18, 200, 24, C(COL_TEXT));

        auto dotline = [&](float y, bool on, const std::wstring& l, const std::wstring& r, bool mono) {
            fill_circle(cx + 32, y + 10, 4.0f, on ? C(COL_GREEN) : C(0x5A6884));
            text_draw(F_BODY, l, cx + 46, y, 190, 22, C(on ? 0xD9E4FA : COL_SUB));
            text_draw(mono ? F_MONO_S : F_SMALL, r, cx + 196, y + 2, cw - 220, 20, C(COL_SUB), true);
        };
        dotline(cy + 48, g_pid != 0, L"RustClient.exe", g_pid ? fmtw(L"PID %lu", g_pid) : L"не запущен", true);
        dotline(cy + 68, g_cgBase != 0, L"CompanyGuard", g_cgBase ? fmtw(L"0x%llX", (unsigned long long)g_cgBase) : L"—", true);
        dotline(cy + 88, g_cnBase != 0, L"CompanyNative", g_cnBase ? fmtw(L"0x%llX", (unsigned long long)g_cnBase) : L"—", true);
        dotline(cy + 108, g_buildOk, L"Сборка", g_buildOk ? (L"c1409 · сигнатуры OK") : L"не подтверждена", false);
        dotline(cy + 128, file_exists(g_gameDir + L"\\RustClient.exe"), L"Папка игры", g_gameDir, true);

        {
            float by = cy + 152, bh = 38;
            bool hv = (g_hot == H_LAUNCH);
            float bx = cx + 24, bw = 190;
            fill_rr(bx, by, bw, bh, 10, hv ? C(0x243553) : C(0x1B243A));
            stroke_rr(bx, by, bw, bh, 10, C(0x3A4A6C));
            text_draw(F_ICON, L"\uE768", bx + 12, by, 20, bh, C(0xBFD0F2));
            text_draw(F_BTN_S, L"Запустить игру", bx + 26, by, bw - 32, bh, C(0xE8F0FF));
            add_hit(H_LAUNCH, bx, by, bw, bh);

            bool hf = (g_hot == H_FOLDER);
            float fx = cx + 222, fw = 190;
            fill_rr(fx, by, fw, bh, 10, hf ? C(0x243553) : C(0x1B243A));
            stroke_rr(fx, by, fw, bh, 10, C(0x3A4A6C));
            text_draw(F_ICON, L"\uE838", fx + 12, by, 20, bh, C(0xBFD0F2));
            text_draw(F_BTN_S, L"Папка игры…", fx + 26, by, fw - 32, bh, C(0xE8F0FF));
            add_hit(H_FOLDER, fx, by, fw, bh);
        }
    }

    // ---------------- right bottom card: emulation state
    {
        float cx = 772, cy = 360, cw = 436, ch = 220;
        fill_rr(cx, cy, cw, ch, CARD_R, cardFill); stroke_rr(cx, cy, cw, ch, CARD_R, cardBorder);
        text_draw(F_H2, L"Эмуляция", cx + 24, cy + 18, 200, 24, C(COL_TEXT));

        auto row = [&](float y, const std::wstring& l, const std::wstring& v, const D2D1_COLOR_F& vc) {
            text_draw(F_BODY, l, cx + 24, y, 190, 22, C(COL_SUB));
            text_draw(F_SMALL_B, v, cx + 206, y + 2, cw - 230, 20, vc, true);
        };
        row(cy + 50, L"Селф-шот guard", g_ui.shotPresent ? fmtw(L"%d частей", g_ui.shotParts) : L"нет", g_ui.shotPresent ? C(0xD9E4FA) : C(COL_MUTED));
        row(cy + 73, L"Кадр guard", g_ui.shotPresent ? fmtw(L"%u×%u", g_ui.shotW, g_ui.shotH) : L"—", g_ui.shotPresent ? C(0xD9E4FA) : C(COL_MUTED));
        row(cy + 96, L"Подмена", !g_enabled ? L"выключена" : (g_ui.applied ? L"активна" : L"ожидание"),
            !g_enabled ? C(COL_WARN) : (g_ui.applied ? C(COL_GREEN) : C(COL_SUB)));
        row(cy + 119, L"Последний ответ", g_ui.lastSent.empty() ? L"—" : g_ui.lastSent, C(0xD9E4FA));
        row(cy + 142, L"Запросов отправлено", fmtw(L"%d", g_ui.sentCount), C(0xD9E4FA));

        text_draw(F_SMALL, L"HWID-профиль (β) при запуске", cx + 24, cy + 170, 260, 22, C(COL_SUB));
        {
            bool on = g_hwidSpoof;
            float tx = cx + cw - 24 - 46, ty = cy + 168;
            fill_rr(tx, ty, 46, 24, 12, on ? C(0x2FBF9F) : C(0x2A3450));
            fill_circle(on ? (tx + 34) : (tx + 12), ty + 12, 9, C(0xFFFFFF));
            add_hit(H_HWID, cx + 18, cy + 162, cw - 36, 36);
        }
        text_draw(F_SMALL, L"Код guard не патчится: подмена буфера селф-шота.", cx + 24, cy + 196, cw - 48, 18, C(COL_MUTED));
    }

    // ---------------- log card
    {
        float cx = 32, cy = 596, cw = 1176, ch = 196;
        fill_rr(cx, cy, cw, ch, CARD_R, cardFill); stroke_rr(cx, cy, cw, ch, CARD_R, cardBorder);
        text_draw(F_H2, L"Журнал", cx + 24, cy + 14, 200, 24, C(COL_TEXT));
        text_draw(F_MONO_S, L"companyemu.log", cx + cw - 190, cy + 18, 170, 18, C(COL_MUTED));
        line(cx + 24, cy + 46, cx + cw - 24, cy + 46, C(0x1F2B45));
        int start = (int)g_log.size() - 6; if (start < 0) start = 0;
        float y = cy + 56;
        for (int i = start; i < (int)g_log.size(); ++i) {
            const auto& l = g_log[i];
            D2D1_COLOR_F c = C(0xB9C6E3);
            if (l.kind == 1) c = C(0x6FE7C0); else if (l.kind == 2) c = C(0xFFC46B); else if (l.kind == 3) c = C(0xFF8A95);
            text_draw(F_MONO, l.text, cx + 24, y, cw - 48, 20, c, true);
            y += 21;
        }
    }

    HRESULT hr = rt->EndDraw();
    if (hr == D2DERR_RECREATE_TARGET) release_device_res();
}

// ---------------------------------------------------------------- actions
static void on_pick() {
    ComPtr<IFileOpenDialog> dlg;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) {
        add_log(L"Не удалось открыть диалог выбора файла", 3); return;
    }
    COMDLG_FILTERSPEC filters[] = {
        { L"Изображения", L"*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.tif;*.tiff" },
        { L"Все файлы", L"*.*" }
    };
    dlg->SetFileTypes(2, filters);
    dlg->SetTitle(L"Выберите скриншот для CompanyGuard");
    if (SUCCEEDED(dlg->Show(g_hwnd))) {
        ComPtr<IShellItem> item;
        if (SUCCEEDED(dlg->GetResult(&item))) {
            PWSTR p = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &p)) && p) {
                select_image_file(p, true);
                CoTaskMemFree(p);
            }
        }
    }
}

static void on_pick_folder() {
    ComPtr<IFileOpenDialog> dlg;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) {
        add_log(L"Не удалось открыть диалог выбора папки", 3); return;
    }
    DWORD opts = 0;
    if (SUCCEEDED(dlg->GetOptions(&opts))) dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    dlg->SetTitle(L"Выберите папку с RustClient.exe");
    if (SUCCEEDED(dlg->Show(g_hwnd))) {
        ComPtr<IShellItem> item;
        if (SUCCEEDED(dlg->GetResult(&item))) {
            PWSTR p = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &p)) && p) {
                std::wstring dir = posix_path(p);
                CoTaskMemFree(p);
                if (!file_exists(dir + L"\\RustClient.exe")) {
                    add_log(L"В выбранной папке нет RustClient.exe — папка не изменена", 3);
                } else {
                    if (!g_gameDir.empty() && _wcsicmp(g_gameDir.c_str(), dir.c_str()) != 0) {
                        g_gameDir = dir; save_settings();
                        reset_process(); g_lastProbe = 0;
                        add_log(L"Папка игры: " + g_gameDir, 1);
                    }
                }
            }
        }
    }
}

static void on_capture() {
    std::wstring path;
    if (capture_screen_png(path)) {
        select_image_file(path, false);
        add_log(L"Снимок экрана сохранён и выбран: " + file_name_of(path), 1);
    } else {
        add_log(L"Не удалось снять экран", 3);
    }
}

static void on_click(int id) {
    switch (id) {
    case H_CLOSE: PostMessageW(g_hwnd, WM_CLOSE, 0, 0); break;
    case H_MIN: ShowWindow(g_hwnd, SW_MINIMIZE); break;
    case H_PICK: on_pick(); break;
    case H_CAPTURE: on_capture(); break;
    case H_SEND: send_request_now(true); update_ui_status(); break;
    case H_LAUNCH: launch_game(); break;
    case H_FOLDER: on_pick_folder(); break;
    case H_HWID:
        g_hwidSpoof = !g_hwidSpoof;
        save_settings();
        add_log(g_hwidSpoof ? L"HWID-профиль включён (эксперим.): запуск через manual-map cg_hwid_spoof.dll" : L"HWID-профиль выключен", g_hwidSpoof ? 2 : 0);
        break;
    case H_TOGGLE:
        g_enabled = !g_enabled;
        save_settings();
        add_log(g_enabled ? L"Подмена скриншотов включена" : L"Подмена скриншотов выключена", g_enabled ? 1 : 2);
        g_lastTsWrite = 0;
        break;
    default: break;
    }
    invalidate();
}

// ---------------------------------------------------------------- window proc
static void invalidate() {
    if (g_hwnd) InvalidateRect(g_hwnd, nullptr, FALSE);
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps; BeginPaint(hwnd, &ps);
        paint_ui();
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_TIMER:
        if (wp == 1) engine_tick();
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
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) {
            POINT pt; GetCursorPos(&pt); ScreenToClient(hwnd, &pt);
            int h = hit_at((float)pt.x, (float)pt.y);
            if (h != H_NONE && h != H_TOGGLE) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return TRUE; }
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
        if (pt.y >= 0 && pt.y < 46 && pt.x < 1142) return HTCAPTION;
        return HTCLIENT;
    }
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) PostMessageW(hwnd, WM_CLOSE, 0, 0);
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, 1);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// ---------------------------------------------------------------- entry
int APIENTRY wWinMain(HINSTANCE hi, HINSTANCE, LPWSTR, int) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    SetProcessDPIAware();

    wchar_t lad[MAX_PATH]{}; GetEnvironmentVariableW(L"LOCALAPPDATA", lad, MAX_PATH);
    g_appDataDir = std::wstring(lad) + L"\\CompanyEmu";
    g_captureDir = g_appDataDir + L"\\captures";
    g_iniPath = g_appDataDir + L"\\settings.ini";
    g_logPath = g_appDataDir + L"\\companyemu.log";
    CreateDirectoryW(g_appDataDir.c_str(), nullptr);
    CreateDirectoryW(g_captureDir.c_str(), nullptr);
    g_logFile = _wfsopen(g_logPath.c_str(), L"a, ccs=UTF-8", _SH_DENYNO);

    // command line: --image <path>
    int argc = 0; LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::wstring cliImage;
    for (int i = 1; argv && i + 1 < argc; ++i)
        if (_wcsicmp(argv[i], L"--image") == 0) cliImage = argv[i + 1];
    if (argv) LocalFree(argv);

    ID2D1Factory* d2f = nullptr; if (SUCCEEDED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &d2f))) g_d2d.Attach(d2f);
    IDWriteFactory* dwf = nullptr; if (SUCCEEDED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), (IUnknown**)&dwf))) g_dw.Attach(dwf);
    CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&g_wic));
    create_formats();

    load_settings();
    if (!cliImage.empty()) g_imagePath = cliImage;
    if (!g_imagePath.empty() && file_exists(g_imagePath)) select_image_file(g_imagePath, false);

    WNDCLASSEXW wc{}; wc.cbSize = sizeof(wc); wc.lpfnWndProc = wnd_proc; wc.hInstance = hi;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW); wc.hbrBackground = nullptr; wc.lpszClassName = L"CompanyEmuWnd";
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION); wc.style = CS_HREDRAW | CS_VREDRAW;
    RegisterClassExW(&wc);

    int sx = GetSystemMetrics(SM_CXSCREEN), sy = GetSystemMetrics(SM_CYSCREEN);
    int x = (sx - WND_W) / 2, y = (sy - WND_H) / 2 - 10;
    g_hwnd = CreateWindowExW(WS_EX_APPWINDOW, L"CompanyEmuWnd", L"CompanyGuard Emulator", WS_POPUP | WS_MINIMIZEBOX | WS_SYSMENU,
                             x, y, WND_W, WND_H, nullptr, nullptr, hi, nullptr);
    if (!g_hwnd) return 1;

    // rounded window region (Win10 has no DWM corner preference for popups)
    HRGN rgn = CreateRoundRectRgn(0, 0, WND_W + 1, WND_H + 1, 22, 22);
    SetWindowRgn(g_hwnd, rgn, TRUE);

    ShowWindow(g_hwnd, SW_SHOW);
    UpdateWindow(g_hwnd);
    SetTimer(g_hwnd, 1, 200, nullptr);

    add_log(L"CompanyGuard Emulator запущен", 1);
    add_log(L"Режим: data-only подмена последнего селф-шота guard (без DLL в процессе)", 0);
    if (g_hasImage) add_log(fmtw(L"Загружен скриншот: %s (%ux%u)", g_imageName.c_str(), g_imgW, g_imgH), 1);
    else add_log(L"Скриншот не выбран", 2);
    engine_tick();

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }

    if (g_proc) CloseHandle(g_proc);
    if (g_logFile) fclose(g_logFile);
    return 0;
}
