#pragma once

#include "json.h"

#include <windows.h>

#include <string>
#include <vector>

struct CoreResult {
    bool ok = false;
    int code = -1;
    std::string message;
    std::string raw;
    Json data;
};

// 加载同目录 toolkit_native.dll，所有 FFI 函数都走 GetProcAddress 动态解析，
// 不静态导入 Rust DLL，DLL 缺失/损坏时 Win32 壳仍可正常提示而不是直接起不来。
class Core {
public:
    static Core& Instance();

    bool Load(const std::wstring& dir, std::string* error = nullptr);
    bool Loaded() const { return module_ != nullptr; }

    CoreResult Ping();
    CoreResult HardwareInfo();
    CoreResult CleanupScan(const std::string& mode, const std::string& path);
    CoreResult ExecuteCleanup(const std::string& request);
    CoreResult ScanFile(const std::string& engine, const std::string& target);
    CoreResult EnvCheck();
    CoreResult RuntimeStatus();
    CoreResult OsVersion();
    CoreResult ShortcutArrow(bool on);
    CoreResult FileExtShow(bool show);
    CoreResult External(const std::string& name);

private:
    CoreResult CallBuffer(int (*fn)(char*, size_t));
    CoreResult CallStrBuffer(int (*fn)(const char*, char*, size_t), const std::string& value);
    CoreResult CallTwoStrBuffer(int (*fn)(const char*, const char*, char*, size_t),
                               const std::string& a, const std::string& b);
    CoreResult CallIntBuffer(int (*fn)(int, char*, size_t), int value);
    CoreResult FromBuffer(const std::vector<char>& buf, int code);
    CoreResult Missing(const char* name);

    HMODULE module_ = nullptr;
    int (*ping_)() = nullptr;
    int (*get_hardware_info_)(char*, size_t) = nullptr;
    int (*cleanup_scan_mode_)(const char*, const char*, char*, size_t) = nullptr;
    int (*execute_cleanup_)(const char*, char*, size_t) = nullptr;
    int (*scan_file_)(const char*, const char*, char*, size_t) = nullptr;
    int (*env_check_)(char*, size_t) = nullptr;
    int (*runtime_status_)(char*, size_t) = nullptr;
    int (*os_version_)(char*, size_t) = nullptr;
    int (*shortcut_arrow_)(int, char*, size_t) = nullptr;
    int (*file_ext_show_)(int, char*, size_t) = nullptr;
    int (*launch_external_)(const char*, char*, size_t) = nullptr;
};
