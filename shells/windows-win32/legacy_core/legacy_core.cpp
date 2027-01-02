// QWGuard Windows XP+ 兼容核心（C++ 兜底实现）
// 与 Rust 主核心保持同一套 FFI 导出签名，供 Win32 兼容壳通过 GetProcAddress 动态加载。
// 只依赖 Windows XP 自带 API（NT 5.1/5.2），不静态导入 Vista+ 符号。
// 构建：MinGW-w64 i686/x86_64，/MT 等价静态 libgcc/libstdc++，PE 子系统 5.01/5.02。

#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

#ifndef QWGUARD_TARGET_WINVER
#define QWGUARD_TARGET_WINVER 0x0501
#endif

namespace {

std::string WideToUtf8(const std::wstring& text) {
    if (text.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                        out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string& text) {
    if (text.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), n);
    return out;
}

std::string JsonEscape(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string Num(double value, int decimals) {
    char buf[64] = {};
    std::snprintf(buf, sizeof(buf), "%.*f", decimals, value);
    return buf;
}

int ReturnJson(char* buf, size_t len, const std::string& json) {
    if (!buf || len == 0) return -1;
    if (json.size() + 1 > len) {
        buf[0] = '\0';
        return -2;
    }
    std::memcpy(buf, json.c_str(), json.size() + 1);
    return 0;
}

std::string Ok(const std::string& message, const std::string& data) {
    return "{\"success\":true,\"message\":\"" + JsonEscape(message) + "\",\"data\":" + data + "}";
}

std::string Fail(const std::string& message) {
    return "{\"success\":false,\"message\":\"" + JsonEscape(message) + "\"}";
}

uint64_t FileTimeToU64(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

std::wstring TempDir() {
    wchar_t buf[MAX_PATH + 1] = {};
    DWORD n = GetTempPathW(MAX_PATH, buf);
    if (n == 0 || n > MAX_PATH) return L"";
    return std::wstring(buf, n);
}

void ScanDir(const std::wstring& dir, int depth, std::vector<std::string>* items, uint64_t* total) {
    if (depth > 2 || items->size() >= 2000 || dir.empty()) return;
    WIN32_FIND_DATAW fd;
    std::wstring pattern = dir;
    if (!pattern.empty() && pattern.back() != L'\\') pattern += L'\\';
    pattern += L"*";
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        std::wstring full = dir;
        if (!full.empty() && full.back() != L'\\') full += L'\\';
        full += fd.cFileName;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                ScanDir(full, depth + 1, items, total);
            }
            continue;
        }
        uint64_t size = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
        *total += size;
        std::string utf8 = WideToUtf8(full);
        char sizeBuf[32] = {};
        std::snprintf(sizeBuf, sizeof(sizeBuf), "%llu", static_cast<unsigned long long>(size));
        items->push_back("{\"path\":\"" + JsonEscape(utf8) + "\",\"size_bytes\":" + sizeBuf + "}");
        if (items->size() >= 2000) break;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

std::vector<std::string> ParsePaths(const std::string& req) {
    std::vector<std::string> paths;
    size_t p = req.find("\"paths\"");
    if (p == std::string::npos) return paths;
    p = req.find('[', p);
    if (p == std::string::npos) return paths;
    ++p;
    while (p < req.size()) {
        while (p < req.size() && (req[p] == ' ' || req[p] == '\t' || req[p] == '\n' || req[p] == '\r' || req[p] == ',')) ++p;
        if (p >= req.size() || req[p] == ']') break;
        if (req[p] != '"') break;
        ++p;
        std::string value;
        while (p < req.size()) {
            char c = req[p++];
            if (c == '"') break;
            if (c == '\\' && p < req.size()) {
                char e = req[p++];
                switch (e) {
                    case 'n': value.push_back('\n'); break;
                    case 'r': value.push_back('\r'); break;
                    case 't': value.push_back('\t'); break;
                    case '"': value.push_back('"'); break;
                    case '\\': value.push_back('\\'); break;
                    case '/': value.push_back('/'); break;
                    default: value.push_back(e); break;
                }
            } else {
                value.push_back(c);
            }
        }
        if (!value.empty()) paths.push_back(value);
    }
    return paths;
}

std::string CpuName() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                      0, KEY_READ, &key) != ERROR_SUCCESS) {
        return "CPU";
    }
    wchar_t buf[256] = {};
    DWORD type = 0;
    DWORD bytes = sizeof(buf) - sizeof(wchar_t);
    std::string out = "CPU";
    if (RegQueryValueExW(key, L"ProcessorNameString", nullptr, &type,
                         reinterpret_cast<LPBYTE>(buf), &bytes) == ERROR_SUCCESS && type == REG_SZ) {
        buf[sizeof(buf) / sizeof(wchar_t) - 1] = 0;
        out = WideToUtf8(buf);
    }
    RegCloseKey(key);
    return out.empty() ? "CPU" : out;
}

int CpuLoadPercent() {
    using GetSystemTimesFn = BOOL(WINAPI*)(LPFILETIME, LPFILETIME, LPFILETIME);
    static GetSystemTimesFn fn = reinterpret_cast<GetSystemTimesFn>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetSystemTimes"));
    if (!fn) return 0;
    FILETIME idle{}, kernel{}, user{};
    if (!fn(&idle, &kernel, &user)) return 0;
    static bool havePrev = false;
    static uint64_t prevIdle = 0, prevTotal = 0;
    uint64_t i = FileTimeToU64(idle);
    uint64_t t = FileTimeToU64(kernel) + FileTimeToU64(user);
    int result = 0;
    if (havePrev && t > prevTotal) {
        uint64_t di = i - prevIdle;
        uint64_t dt = t - prevTotal;
        if (dt > 0) {
            int busy = static_cast<int>((dt - std::min(di, dt)) * 100 / dt);
            result = std::max(0, std::min(100, busy));
        }
    }
    havePrev = true;
    prevIdle = i;
    prevTotal = t;
    return result;
}

}  // namespace

extern "C" {

__declspec(dllexport) int ping() { return 20261120; }

__declspec(dllexport) int get_hardware_info(char* buf, size_t len) {
    MEMORYSTATUSEX mem;
    std::memset(&mem, 0, sizeof(mem));
    mem.dwLength = sizeof(mem);
    GlobalMemoryStatusEx(&mem);
    double totalGb = static_cast<double>(mem.ullTotalPhys) / (1024.0 * 1024.0 * 1024.0);
    double usedGb = totalGb - static_cast<double>(mem.ullAvailPhys) / (1024.0 * 1024.0 * 1024.0);
    SYSTEM_INFO si;
    GetSystemInfo(&si);

    std::string disks;
    wchar_t drives[512] = {};
    DWORD n = GetLogicalDriveStringsW(511, drives);
    for (DWORD i = 0; i < n;) {
        std::wstring root(drives + i);
        i += static_cast<DWORD>(root.size()) + 1;
        if (GetDriveTypeW(root.c_str()) != DRIVE_FIXED) continue;
        ULARGE_INTEGER freeAvail, totalBytes, totalFree;
        if (!GetDiskFreeSpaceExW(root.c_str(), &freeAvail, &totalBytes, &totalFree)) continue;
        wchar_t label[MAX_PATH + 1] = {};
        if (!GetVolumeInformationW(root.c_str(), label, MAX_PATH, nullptr, nullptr, nullptr, nullptr, 0)) {
            label[0] = 0;
        }
        std::string name = WideToUtf8(label[0] ? label : root.c_str());
        if (name.empty()) name = WideToUtf8(root);
        double total = static_cast<double>(totalBytes.QuadPart) / (1024.0 * 1024.0 * 1024.0);
        double freeGb = static_cast<double>(freeAvail.QuadPart) / (1024.0 * 1024.0 * 1024.0);
        if (!disks.empty()) disks += ",";
        disks += "{\"name\":\"" + JsonEscape(name) + "\",\"free_gb\":" + Num(freeGb, 2) +
                 ",\"total_gb\":" + Num(total, 2) + "}";
    }

    std::string data = "{\"cpu_name\":\"" + JsonEscape(CpuName()) +
                       "\",\"cpu_cores\":" + std::to_string(si.dwNumberOfProcessors) +
                       ",\"cpu_load\":" + std::to_string(CpuLoadPercent()) +
                       ",\"mem_used_gb\":" + Num(usedGb, 2) +
                       ",\"mem_total_gb\":" + Num(totalGb, 2) +
                       ",\"gpus\":[],\"disks\":[" + disks + "]}";
    return ReturnJson(buf, len, Ok("OK", data));
}

__declspec(dllexport) int cleanup_scan_mode(const char* mode, const char* path, char* buf, size_t len) {
    (void)mode;
    (void)path;
    std::vector<std::string> items;
    std::vector<std::wstring> dirs;
    std::wstring temp = TempDir();
    if (!temp.empty()) dirs.push_back(temp);
    wchar_t windir[MAX_PATH + 1] = {};
    if (GetWindowsDirectoryW(windir, MAX_PATH) > 0) {
        dirs.push_back(std::wstring(windir) + L"\\Temp");
    }
    uint64_t total = 0;
    for (const auto& d : dirs) ScanDir(d, 0, &items, &total);
    std::string arr;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) arr += ",";
        arr += items[i];
    }
    char sizeBuf[32] = {};
    std::snprintf(sizeBuf, sizeof(sizeBuf), "%llu", static_cast<unsigned long long>(total));
    std::string msg = "找到 " + std::to_string(items.size()) + " 项可清理文件";
    std::string data = "{\"items\":[" + arr + "],\"total_bytes\":" + sizeBuf + "}";
    return ReturnJson(buf, len, Ok(msg, data));
}

__declspec(dllexport) int execute_cleanup(const char* request, char* buf, size_t len) {
    std::vector<std::string> paths = ParsePaths(request ? request : "");
    uint64_t freed = 0;
    int deleted = 0;
    int failed = 0;
    for (const auto& p : paths) {
        std::wstring wp = Utf8ToWide(p);
        if (wp.empty()) continue;
        DWORD attrs = GetFileAttributesW(wp.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) continue;
        WIN32_FILE_ATTRIBUTE_DATA fad;
        if (GetFileAttributesExW(wp.c_str(), GetFileExInfoStandard, &fad)) {
            freed += (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
        }
        if (DeleteFileW(wp.c_str())) ++deleted;
        else ++failed;
    }
    char sizeBuf[32] = {};
    std::snprintf(sizeBuf, sizeof(sizeBuf), "%llu", static_cast<unsigned long long>(freed));
    std::string msg = "已清理 " + std::to_string(deleted) + " 项";
    if (failed) msg += "，失败 " + std::to_string(failed) + " 项";
    std::string data = "{\"freed_bytes\":" + std::string(sizeBuf) +
                       ",\"deleted\":" + std::to_string(deleted) +
                       ",\"failed\":" + std::to_string(failed) + "}";
    return ReturnJson(buf, len, Ok(msg, data));
}

__declspec(dllexport) int scan_file(const char* engine, const char* target, char* buf, size_t len) {
    (void)engine;
    if (!target || !*target) return ReturnJson(buf, len, Fail("扫描路径为空"));
    std::wstring wp = Utf8ToWide(target);
    DWORD attrs = GetFileAttributesW(wp.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        return ReturnJson(buf, len, Fail("文件不存在"));
    }
    HANDLE h = CreateFileW(wp.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return ReturnJson(buf, len, Fail("无法读取文件"));
    std::string data(4 * 1024 * 1024, '\0');
    DWORD read = 0;
    if (!ReadFile(h, &data[0], static_cast<DWORD>(data.size()), &read, nullptr)) read = 0;
    CloseHandle(h);
    data.resize(read);

    std::vector<std::string> threats;
    if (data.find("EICAR-STANDARD-ANTIVIRUS-TEST-FILE") != std::string::npos) {
        threats.push_back("EICAR-Test-File");
    }
    if (data.find("powershell -enc") != std::string::npos ||
        data.find("powershell.exe -enc") != std::string::npos) {
        threats.push_back("Suspicious-PowerShell-Encoded");
    }
    if (data.find("WScript.Shell") != std::string::npos && data.size() < 2 * 1024 * 1024) {
        threats.push_back("Suspicious-Script-Downloader");
    }
    std::string arr;
    for (const auto& t : threats) {
        if (!arr.empty()) arr += ",";
        arr += "\"" + JsonEscape(t) + "\"";
    }
    bool infected = !threats.empty();
    std::string dataJson = "{\"infected\":" + std::string(infected ? "true" : "false") +
                           ",\"threats\":[" + arr + "],\"bytes\":" + std::to_string(data.size()) + "}";
    return ReturnJson(buf, len, Ok(infected ? "发现威胁" : "未发现威胁", dataJson));
}

__declspec(dllexport) int env_check(char* buf, size_t len) {
    std::string data = "{\"core_loaded\":true,\"source\":\"legacy-cpp\",\"min_windows\":\"5.01\"}";
    return ReturnJson(buf, len, Ok("XP 兼容核心运行正常", data));
}

__declspec(dllexport) int runtime_status(char* buf, size_t len) {
#if defined(_WIN64)
    std::string arch = "x64";
    std::string minWin = "5.02";
#else
    std::string arch = "x86";
    std::string minWin = "5.01";
#endif
    std::string data = "{\"core\":\"legacy-cpp\",\"arch\":\"" + arch + "\",\"min_windows\":\"" + minWin + "\"}";
    return ReturnJson(buf, len, Ok("XP 兼容核心运行中", data));
}

__declspec(dllexport) int os_version(char* buf, size_t len) {
    OSVERSIONINFOW vi;
    std::memset(&vi, 0, sizeof(vi));
    vi.dwOSVersionInfoSize = sizeof(vi);
    GetVersionExW(&vi);
    char ver[64] = {};
    std::snprintf(ver, sizeof(ver), "%lu.%lu.%lu", vi.dwMajorVersion, vi.dwMinorVersion, vi.dwBuildNumber);
    std::string data = "{\"major\":" + std::to_string(vi.dwMajorVersion) +
                       ",\"minor\":" + std::to_string(vi.dwMinorVersion) +
                       ",\"build\":" + std::to_string(vi.dwBuildNumber) +
                       ",\"version\":\"" + ver + "\"}";
    return ReturnJson(buf, len, Ok(ver, data));
}

__declspec(dllexport) int shortcut_arrow(int on, char* buf, size_t len) {
    const wchar_t* keyPath = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Icons";
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, keyPath, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS) {
        return ReturnJson(buf, len, Fail("无法写入注册表"));
    }
    LONG rc;
    if (on) {
        const wchar_t* value = L"%windir%\\System32\\shell32.dll,50";
        rc = RegSetValueExW(key, L"29", 0, REG_SZ, reinterpret_cast<const BYTE*>(value),
                            static_cast<DWORD>((wcslen(value) + 1) * sizeof(wchar_t)));
    } else {
        rc = RegDeleteValueW(key, L"29");
        if (rc == ERROR_FILE_NOT_FOUND) rc = ERROR_SUCCESS;
    }
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS) return ReturnJson(buf, len, Fail("设置快捷方式箭头失败"));
    return ReturnJson(buf, len, Ok(on ? "已设置去除快捷方式小箭头（重启资源管理器生效）" : "已恢复快捷方式小箭头", "{}"));
}

__declspec(dllexport) int file_ext_show(int show, char* buf, size_t len) {
    const wchar_t* keyPath = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced";
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, keyPath, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS) {
        return ReturnJson(buf, len, Fail("无法写入注册表"));
    }
    DWORD value = show ? 0 : 1;
    LONG rc = RegSetValueExW(key, L"HideFileExt", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value));
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS) return ReturnJson(buf, len, Fail("设置文件扩展名显示失败"));
    return ReturnJson(buf, len, Ok(show ? "已显示文件扩展名" : "已隐藏文件扩展名", "{}"));
}

__declspec(dllexport) int launch_external(const char* name, char* buf, size_t len) {
    if (!name || !*name) return ReturnJson(buf, len, Fail("名称为空"));
    std::wstring target = Utf8ToWide(name);
    HINSTANCE r = ShellExecuteW(nullptr, L"open", target.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(r) <= 32) return ReturnJson(buf, len, Fail("启动失败"));
    return ReturnJson(buf, len, Ok("已启动", "{}"));
}

}  // extern "C"

BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID) { return TRUE; }
