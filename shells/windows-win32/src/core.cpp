#include "core.h"

#include <vector>

namespace {
constexpr size_t kBufSize = 4 * 1024 * 1024;
}

Core& Core::Instance() {
    static Core instance;
    return instance;
}

bool Core::Load(const std::wstring& dir, std::string* error) {
    if (module_) return true;
    std::wstring path = dir + L"\\toolkit_native.dll";
    module_ = LoadLibraryW(path.c_str());
    if (!module_) {
        module_ = LoadLibraryW(L"toolkit_native.dll");
    }
    if (!module_) {
        if (error) {
            *error = "无法加载 toolkit_native.dll（错误码 " + std::to_string(GetLastError()) + "）";
        }
        return false;
    }
    auto resolve = [&](const char* name) -> FARPROC {
        return GetProcAddress(module_, name);
    };
    ping_ = reinterpret_cast<decltype(ping_)>(resolve("ping"));
    get_hardware_info_ = reinterpret_cast<decltype(get_hardware_info_)>(resolve("get_hardware_info"));
    cleanup_scan_mode_ = reinterpret_cast<decltype(cleanup_scan_mode_)>(resolve("cleanup_scan_mode"));
    execute_cleanup_ = reinterpret_cast<decltype(execute_cleanup_)>(resolve("execute_cleanup"));
    scan_file_ = reinterpret_cast<decltype(scan_file_)>(resolve("scan_file"));
    env_check_ = reinterpret_cast<decltype(env_check_)>(resolve("env_check"));
    runtime_status_ = reinterpret_cast<decltype(runtime_status_)>(resolve("runtime_status"));
    os_version_ = reinterpret_cast<decltype(os_version_)>(resolve("os_version"));
    shortcut_arrow_ = reinterpret_cast<decltype(shortcut_arrow_)>(resolve("shortcut_arrow"));
    file_ext_show_ = reinterpret_cast<decltype(file_ext_show_)>(resolve("file_ext_show"));
    launch_external_ = reinterpret_cast<decltype(launch_external_)>(resolve("launch_external"));
    auto* missing = "必要的导出函数缺失";
    if (!ping_ || !get_hardware_info_ || !cleanup_scan_mode_ || !execute_cleanup_ ||
        !scan_file_ || !env_check_ || !runtime_status_ || !os_version_ ||
        !shortcut_arrow_ || !file_ext_show_ || !launch_external_) {
        if (error) *error = missing;
        return false;
    }
    return true;
}

CoreResult Core::FromBuffer(const std::vector<char>& buf, int code) {
    CoreResult result;
    result.code = code;
    size_t len = 0;
    while (len < buf.size() && buf[len] != '\0') ++len;
    result.raw.assign(buf.data(), len);
    bool parsed = false;
    Json root = Json::Parse(result.raw, &parsed);
    if (!parsed) {
        result.ok = false;
        result.message = "核心返回了无法解析的数据 (code=" + std::to_string(code) + ")";
        return result;
    }
    if (const Json* success = root.Get("success")) result.ok = success->Bool(false);
    if (const Json* message = root.Get("message")) result.message = message->Str();
    if (result.message.empty()) result.message = "code=" + std::to_string(code);
    if (const Json* data = root.Get("data")) result.data = *data;
    return result;
}

CoreResult Core::Missing(const char* name) {
    CoreResult result;
    result.message = std::string("核心函数不可用: ") + name;
    return result;
}

CoreResult Core::CallBuffer(int (*fn)(char*, size_t)) {
    if (!fn) return Missing("buffer");
    std::vector<char> buf(kBufSize, 0);
    int code = fn(buf.data(), buf.size());
    return FromBuffer(buf, code);
}

CoreResult Core::CallStrBuffer(int (*fn)(const char*, char*, size_t), const std::string& value) {
    if (!fn) return Missing("str-buffer");
    std::vector<char> buf(kBufSize, 0);
    int code = fn(value.c_str(), buf.data(), buf.size());
    return FromBuffer(buf, code);
}

CoreResult Core::CallTwoStrBuffer(int (*fn)(const char*, const char*, char*, size_t),
                                 const std::string& a, const std::string& b) {
    if (!fn) return Missing("two-str-buffer");
    std::vector<char> buf(kBufSize, 0);
    int code = fn(a.c_str(), b.c_str(), buf.data(), buf.size());
    return FromBuffer(buf, code);
}

CoreResult Core::CallIntBuffer(int (*fn)(int, char*, size_t), int value) {
    if (!fn) return Missing("int-buffer");
    std::vector<char> buf(kBufSize, 0);
    int code = fn(value, buf.data(), buf.size());
    return FromBuffer(buf, code);
}

CoreResult Core::Ping() {
    if (!ping_) return Missing("ping");
    int value = ping_();
    CoreResult result;
    result.ok = value == 20261120;
    result.code = value;
    result.message = std::to_string(value);
    return result;
}

CoreResult Core::HardwareInfo() { return CallBuffer(get_hardware_info_); }
CoreResult Core::CleanupScan(const std::string& mode, const std::string& path) {
    return CallTwoStrBuffer(cleanup_scan_mode_, mode, path);
}
CoreResult Core::ExecuteCleanup(const std::string& request) {
    return CallStrBuffer(execute_cleanup_, request);
}
CoreResult Core::ScanFile(const std::string& engine, const std::string& target) {
    return CallTwoStrBuffer(scan_file_, engine, target);
}
CoreResult Core::EnvCheck() { return CallBuffer(env_check_); }
CoreResult Core::RuntimeStatus() { return CallBuffer(runtime_status_); }
CoreResult Core::OsVersion() { return CallBuffer(os_version_); }
CoreResult Core::ShortcutArrow(bool on) { return CallIntBuffer(shortcut_arrow_, on ? 1 : 0); }
CoreResult Core::FileExtShow(bool show) { return CallIntBuffer(file_ext_show_, show ? 1 : 0); }
CoreResult Core::External(const std::string& name) { return CallStrBuffer(launch_external_, name); }
