// QW 安全电脑管家 —— 多编程语言版 Windows 兼容壳（C++ Win32）
// 目标：Windows 8 及以上（x86 32 位 / x64），不依赖 WinUI3 / .NET / Flutter 运行时。
// 与 Rust 核心 toolkit_native.dll 通过 GetProcAddress 动态绑定。

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#ifndef WINVER
#define WINVER _WIN32_WINNT
#endif

#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "core.h"
#include "i18n.h"
#include "json.h"

#ifndef FW_SEMIBOLD
#define FW_SEMIBOLD 600
#endif
#ifndef _countof
#define _countof(a) (sizeof(a) / sizeof((a)[0]))
#endif

#if defined(QWGUARD_TARGET_XP) && defined(_WIN64)
#define QWGUARD_EDITION_TEXT L"Windows XP x64 兼容版"
#define QWGUARD_EDITION_SHORT L"Windows XP x64+"
#define QWGUARD_WINDOWS_MIN_TEXT L"windows_min=5.2"
#elif defined(QWGUARD_TARGET_XP)
#define QWGUARD_EDITION_TEXT L"Windows XP 兼容版"
#define QWGUARD_EDITION_SHORT L"Windows XP+"
#define QWGUARD_WINDOWS_MIN_TEXT L"windows_min=5.1"
#elif defined(QWGUARD_TARGET_VISTA)
#define QWGUARD_EDITION_TEXT L"Windows Vista 兼容版"
#define QWGUARD_EDITION_SHORT L"Windows Vista+"
#define QWGUARD_WINDOWS_MIN_TEXT L"windows_min=6.0"
#elif defined(QWGUARD_TARGET_WIN7)
#define QWGUARD_EDITION_TEXT L"Windows 7 兼容版"
#define QWGUARD_EDITION_SHORT L"Windows 7+"
#define QWGUARD_WINDOWS_MIN_TEXT L"windows_min=7"
#else
#define QWGUARD_EDITION_TEXT L"Windows 8+ 兼容版"
#define QWGUARD_EDITION_SHORT L"Windows 8+"
#define QWGUARD_WINDOWS_MIN_TEXT L"windows_min=8"
#endif

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")

namespace {

constexpr wchar_t kAppVersion[] = L"1.4.0";
constexpr wchar_t kWindowClass[] = L"QWGuardWin32Window";
constexpr wchar_t kPageClass[] = L"QWGuardWin32Page";

constexpr int ID_NAV_BASE = 100;
constexpr int ID_LANG_COMBO = 110;
constexpr int ID_HW_REFRESH = 201;
constexpr int ID_CLEAN_SCAN = 202;
constexpr int ID_CLEAN_RUN = 203;
constexpr int ID_SCAN_PATH = 204;
constexpr int ID_SCAN_GO = 205;
constexpr int ID_TOOL_BASE = 210;
constexpr int ID_SETTINGS_REFRESH = 220;

constexpr int ID_HW_STATUS = 301;
constexpr int ID_HW_INFO = 302;
constexpr int ID_CLEAN_STATUS = 303;
constexpr int ID_SCAN_RESULT = 304;
constexpr int ID_TOOLS_STATUS = 305;
constexpr int ID_SETTINGS_STATUS = 306;

constexpr int NAV_COUNT = 5;
const char* kNavIds[NAV_COUNT] = {"hardware", "cleanup", "scan", "tools", "settings"};
const wchar_t* kNavFallbacks[NAV_COUNT] = {L"硬件检测", L"系统清理", L"病毒查杀", L"工具合集", L"设置"};

struct ToolItem {
    const char* id;
    const char* title_key;
    const char* desc_key;
    const wchar_t* title_fallback;
    const wchar_t* desc_fallback;
};

const ToolItem kTools[] = {
    {"autorun", "toolAutorunTitle", "toolAutorun", L"启动项管理", L"查看和管理开机启动的程序"},
    {"processes", "toolProcessesTitle", "toolProcesses", L"进程管理", L"看谁在吃 CPU 和内存"},
    {"network", "toolNetworkTitle", "toolNetwork", L"网络诊断", L"测连通性、看端口占用"},
    {"disk", "toolDiskTitle", "toolDisk", L"磁盘分析", L"哪些目录最占地方"},
    {"shredder", "toolShredderTitle", "toolShredder", L"文件粉碎机", L"先解除占用，再三遍覆写"},
    {"registry", "toolRegistryTitle", "toolRegistry", L"注册表清理", L"清无效项，动手前先备份"},
    {"shortcut_arrow", "toolArrowTitle", "toolArrow", L"去除快捷方式小箭头", L"可逆，再点一次恢复"},
    {"show_ext", "toolExtTitle", "toolExt", L"显示文件后缀", L"可逆，再点一次隐藏"},
    {"selfcheck", "toolSelfTitle", "toolSelf", L"环境自检", L"检查本机环境是否完整"},
    {"runtimes", "toolRuntimesTitle", "toolRuntimes", L"运行库补全", L"查 VC++ / DirectX 缺什么，一键补齐"},
};
constexpr int TOOL_COUNT = static_cast<int>(sizeof(kTools) / sizeof(kTools[0]));

HINSTANCE g_instance = nullptr;
HWND g_hwnd = nullptr;
HWND g_content = nullptr;
HWND g_title = nullptr;
HWND g_subtitle = nullptr;
HWND g_langCombo = nullptr;
HWND g_nav[NAV_COUNT] = {};
HFONT g_font = nullptr;
HFONT g_fontBold = nullptr;
HFONT g_fontTitle = nullptr;
HFONT g_fontSub = nullptr;
I18n g_i18n;
std::string g_page = "hardware";
std::vector<std::string> g_cleanPaths;

std::wstring Fmt(const wchar_t* fmt, ...) {
    wchar_t buf[1024] = {};
    va_list args;
    va_start(args, fmt);
#ifdef __MINGW32__
    _vsnwprintf(buf, _countof(buf) - 1, fmt, args);
    buf[_countof(buf) - 1] = L'\0';
#else
    _vsnwprintf_s(buf, _countof(buf), _TRUNCATE, fmt, args);
#endif
    va_end(args);
    return buf;
}

std::wstring NumberText(double value, int decimals = 1) {
    wchar_t buf[64] = {};
#ifdef __MINGW32__
    _snwprintf(buf, _countof(buf) - 1, L"%.*f", decimals, value);
    buf[_countof(buf) - 1] = L'\0';
#else
    swprintf_s(buf, L"%.*f", decimals, value);
#endif
    return buf;
}

std::wstring FmtBytes(double bytes) {
    const wchar_t* units[] = {L"B", L"KB", L"MB", L"GB"};
    int unit = 0;
    while (bytes >= 1024.0 && unit < 3) {
        bytes /= 1024.0;
        ++unit;
    }
    return Fmt(L"%.1f %s", bytes, units[unit]);
}

std::wstring FieldText(const Json& obj, const char* key, const std::wstring& fallback = L"-") {
    const Json* v = obj.Get(key);
    if (!v) return fallback;
    if (v->type == Json::Type::String) {
        auto wide = Utf8ToWide(v->text);
        return wide.empty() ? fallback : wide;
    }
    if (v->type == Json::Type::Number) return NumberText(v->number, 1);
    if (v->type == Json::Type::Bool) return v->boolean ? L"true" : L"false";
    return fallback;
}

HWND MakeControl(const wchar_t* cls, const std::wstring& text, DWORD style, DWORD exStyle,
                 int x, int y, int w, int h, int id, HWND parent = nullptr) {
    if (!parent) parent = g_content;
    HWND hwnd = CreateWindowExW(exStyle, cls, text.c_str(), style | WS_CHILD | WS_VISIBLE,
                                x, y, w, h, parent,
                                reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), g_instance, nullptr);
    if (hwnd && g_font) {
        SendMessageW(hwnd, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);
    }
    return hwnd;
}

HWND MakeLabel(const std::wstring& text, int x, int y, int w, int h, int id = 0,
               DWORD extra = 0, HFONT font = nullptr, HWND parent = nullptr) {
    HWND label = MakeControl(L"STATIC", text, SS_LEFT | SS_NOPREFIX | extra, 0, x, y, w, h, id, parent);
    if (label && font) SendMessageW(label, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    return label;
}

HWND MakeButton(const std::wstring& text, int x, int y, int w, int h, int id, HWND parent = nullptr) {
    return MakeControl(L"BUTTON", text, BS_PUSHBUTTON | WS_TABSTOP | WS_GROUP, 0,
                       x, y, w, h, id, parent);
}

void SetStatus(int id, const std::wstring& text) {
    HWND h = GetDlgItem(g_content, id);
    if (h) SetWindowTextW(h, text.c_str());
}

BOOL CALLBACK EnumChildCollect(HWND child, LPARAM lparam) {
    reinterpret_cast<std::vector<HWND>*>(lparam)->push_back(child);
    return TRUE;
}

void DestroyContentChildren() {
    if (!g_content) return;
    std::vector<HWND> children;
    EnumChildWindows(g_content, EnumChildCollect, reinterpret_cast<LPARAM>(&children));
    for (HWND child : children) DestroyWindow(child);
}

void UpdateChrome() {
    if (g_title) {
        SetWindowTextW(g_title, (g_i18n.T("app", L"QW 安全电脑管家") + L" " + kAppVersion).c_str());
    }
    for (int i = 0; i < NAV_COUNT; ++i) {
        if (g_nav[i]) {
            std::wstring label = g_i18n.T(kNavIds[i], kNavFallbacks[i]);
            SetWindowTextW(g_nav[i], label.c_str());
        }
    }
    if (g_langCombo) {
        const char* codes[] = {"zh", "hant", "en", "ja", "ko"};
        for (int i = 0; i < 5; ++i) {
            if (g_page.empty()) break;
            if (codes[i] == g_i18n.Lang()) {
                SendMessageW(g_langCombo, CB_SETCURSEL, i, 0);
                break;
            }
        }
    }
}

std::wstring FormatHardware(const CoreResult& r) {
    if (!r.ok) return g_i18n.T("coreUnavailable", L"核心不可用: ") + Utf8ToWide(r.message);
    const Json& d = r.data;
    std::wstring out;
    out += L"CPU: " + FieldText(d, "cpu_name") + L"\n";
    out += g_i18n.T("cores", L"核心数") + L": " + FieldText(d, "cpu_cores") + L"\n";
    out += g_i18n.T("cpuLoad", L"CPU 占用") + L": " + FieldText(d, "cpu_load") + L" %\n";
    out += g_i18n.T("memory", L"内存") + L": " + FieldText(d, "mem_used_gb") + L" / " +
           FieldText(d, "mem_total_gb") + L" GB\n";
    if (d.Has("cpu_temp")) {
        out += g_i18n.T("cpuTemp", L"CPU 温度") + L": " + FieldText(d, "cpu_temp") + L" °C\n";
    }
    if (d.Has("gpu_temp")) {
        out += g_i18n.T("gpuTemp", L"显卡温度") + L": " + FieldText(d, "gpu_temp") + L" °C\n";
    }
    if (const Json* gpus = d.Get("gpus"); gpus && gpus->type == Json::Type::Array) {
        out += L"\nGPU:\n";
        for (const auto& gpu : gpus->items) {
            std::wstring name = FieldText(gpu, "name", L"-");
            std::wstring vram = FieldText(gpu, "vram_mb", L"0");
            out += L"  " + name + L"  (" + vram + L" MB)\n";
        }
    }
    if (const Json* disks = d.Get("disks"); disks && disks->type == Json::Type::Array) {
        out += L"\n" + g_i18n.T("disk", L"磁盘") + L":\n";
        for (const auto& disk : disks->items) {
            out += L"  " + FieldText(disk, "name") + L"  " + FieldText(disk, "free_gb") + L" / " +
                   FieldText(disk, "total_gb") + L" GB\n";
        }
    }
    return out;
}

void RefreshHardware() {
    SetCursor(LoadCursorW(nullptr, IDC_WAIT));
    SetStatus(ID_HW_STATUS, g_i18n.T("loading", L"正在读取..."));
    CoreResult r = Core::Instance().HardwareInfo();
    SetStatus(ID_HW_STATUS, Utf8ToWide(r.message));
    HWND info = GetDlgItem(g_content, ID_HW_INFO);
    if (info) SetWindowTextW(info, FormatHardware(r).c_str());
    SetCursor(LoadCursorW(nullptr, IDC_ARROW));
}

void BuildHardware() {
    MakeLabel(g_i18n.T("hw", L"硬件检测"), 16, 4, 760, 34, 0, 0, g_fontTitle);
    MakeLabel(g_i18n.T("hwSub", L"CPU、内存、显卡、磁盘与温度，一次读全。"), 16, 38, 760, 24);
    MakeButton(g_i18n.T("refresh", L"刷新"), 16, 68, 110, 32, ID_HW_REFRESH);
    MakeLabel(L"", 140, 74, 640, 24, ID_HW_STATUS);
    MakeLabel(L"", 16, 112, 788, 460, ID_HW_INFO, SS_EDITCONTROL);
    RefreshHardware();
}

void BuildCleanup() {
    MakeLabel(g_i18n.T("clean", L"系统清理"), 16, 4, 760, 34, 0, 0, g_fontTitle);
    MakeLabel(g_i18n.T("cleanSub", L"扫描临时文件、缓存和回收站，确认后再删除。"), 16, 38, 760, 24);
    MakeLabel(g_i18n.T("cleanHint", L"扫描系统临时文件、缓存和日志，确认后再删除。"), 16, 70, 788, 44, 0, SS_EDITCONTROL);
    MakeButton(g_i18n.T("scanNow", L"开始扫描"), 16, 126, 120, 34, ID_CLEAN_SCAN);
    HWND clean = MakeButton(g_i18n.T("doClean", L"确认清理"), 148, 126, 120, 34, ID_CLEAN_RUN);
    EnableWindow(clean, FALSE);
    MakeLabel(g_i18n.T("empty", L"暂无数据"), 16, 178, 788, 100, ID_CLEAN_STATUS, SS_EDITCONTROL);
    g_cleanPaths.clear();
}

void DoCleanupScan() {
    SetCursor(LoadCursorW(nullptr, IDC_WAIT));
    SetStatus(ID_CLEAN_STATUS, g_i18n.T("scanning", L"正在扫描..."));
    CoreResult r = Core::Instance().CleanupScan("quick", "");
    g_cleanPaths.clear();
    double total = 0.0;
    if (r.ok) {
        const Json* items = r.data.Get("items");
        if (items && items->type == Json::Type::Array) {
            for (const auto& item : items->items) {
                if (const Json* p = item.Get("path")) {
                    std::string path = p->Str();
                    if (!path.empty()) g_cleanPaths.push_back(path);
                }
                if (const Json* size = item.Get("size_bytes")) total += size->Num();
            }
        }
    }
    EnableWindow(GetDlgItem(g_content, ID_CLEAN_RUN), !g_cleanPaths.empty());
    std::wstring text = Utf8ToWide(r.message) + L" · " + std::to_wstring(g_cleanPaths.size()) + L" " +
                        g_i18n.T("items", L"项") + L" · " + FmtBytes(total);
    SetStatus(ID_CLEAN_STATUS, text);
    SetCursor(LoadCursorW(nullptr, IDC_ARROW));
}

void DoCleanupRun() {
    if (g_cleanPaths.empty()) return;
    std::wstring confirm = Fmt(L"确认删除这 %zu 项？此操作不可撤销。", g_cleanPaths.size());
    if (MessageBoxW(g_hwnd, confirm.c_str(), g_i18n.T("app", L"QW 安全电脑管家").c_str(),
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
        return;
    }
    std::string req = "{\"paths\":[";
    for (size_t i = 0; i < g_cleanPaths.size(); ++i) {
        if (i) req += ",";
        req += "\"" + JsonEscape(g_cleanPaths[i]) + "\"";
    }
    req += "],\"dry_run\":false}";
    SetCursor(LoadCursorW(nullptr, IDC_WAIT));
    CoreResult r = Core::Instance().ExecuteCleanup(req);
    std::wstring text = Utf8ToWide(r.message);
    if (r.ok) {
        text += L" · " + FieldText(r.data, "freed_bytes", L"0") + L" bytes";
    }
    SetStatus(ID_CLEAN_STATUS, text);
    g_cleanPaths.clear();
    EnableWindow(GetDlgItem(g_content, ID_CLEAN_RUN), FALSE);
    SetCursor(LoadCursorW(nullptr, IDC_ARROW));
}

void BuildScan() {
    MakeLabel(g_i18n.T("scan", L"病毒查杀"), 16, 4, 760, 34, 0, 0, g_fontTitle);
    MakeLabel(g_i18n.T("scanSub", L"内置 YARA-X 引擎，可扫描单个文件或目录。"), 16, 38, 780, 44, 0, SS_EDITCONTROL);
    HWND edit = MakeControl(L"EDIT", L"C:\\Windows\\System32\\notepad.exe",
                            WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE,
                            16, 94, 788, 28, ID_SCAN_PATH);
    (void)edit;
    MakeButton(g_i18n.T("startScan", L"开始扫描"), 16, 134, 120, 34, ID_SCAN_GO);
    MakeLabel(g_i18n.T("ready", L"就绪"), 16, 186, 788, 100, ID_SCAN_RESULT, SS_EDITCONTROL);
}

void DoScan() {
    HWND edit = GetDlgItem(g_content, ID_SCAN_PATH);
    if (!edit) return;
    wchar_t buf[1024] = {};
    GetWindowTextW(edit, buf, _countof(buf));
    std::string target = WideToUtf8(buf);
    if (target.empty()) {
        SetStatus(ID_SCAN_RESULT, L"先填扫描路径");
        return;
    }
    SetCursor(LoadCursorW(nullptr, IDC_WAIT));
    SetStatus(ID_SCAN_RESULT, g_i18n.T("scanning", L"正在扫描..."));
    CoreResult r = Core::Instance().ScanFile("builtin", target);
    std::wstring result;
    if (r.ok) {
        bool infected = r.data.Get("infected") && r.data.Get("infected")->Bool(false);
        result = infected ? g_i18n.T("infected", L"发现威胁") : g_i18n.T("cleanFile", L"未发现威胁");
        if (const Json* threats = r.data.Get("threats"); threats && !threats->items.empty()) {
            result += L"\n";
            for (const auto& t : threats->items) {
                result += L"  " + Utf8ToWide(t.type == Json::Type::String ? t.text : g_i18n.Lang()) + L"\n";
            }
        }
    } else {
        result = Utf8ToWide(r.message);
    }
    SetStatus(ID_SCAN_RESULT, result);
    SetCursor(LoadCursorW(nullptr, IDC_ARROW));
}

void ShowToolsMessage(const std::wstring& text) { SetStatus(ID_TOOLS_STATUS, text); }

void RunTool(int index) {
    if (index < 0 || index >= TOOL_COUNT) return;
    std::string id = kTools[index].id;
    auto shell = [&](const wchar_t* target) -> bool {
        HINSTANCE r = ShellExecuteW(g_hwnd, L"open", target, nullptr, nullptr, SW_SHOWNORMAL);
        bool ok = reinterpret_cast<INT_PTR>(r) > 32;
        ShowToolsMessage(ok ? g_i18n.T("launched", L"已启动") : L"启动失败");
        return ok;
    };
    if (id == "autorun" || id == "processes") {
        shell(L"taskmgr.exe");
        return;
    }
    if (id == "network") {
        shell(L"resmon.exe");
        return;
    }
    if (id == "disk") {
        shell(L"cleanmgr.exe");
        return;
    }
    if (id == "registry") {
        shell(L"regedit.exe");
        return;
    }
    if (id == "runtimes") {
        shell(L"https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist");
        return;
    }
    if (id == "shredder") {
        ShowToolsMessage(g_i18n.T("shredderHint", L"文件粉碎机需要选择具体文件，请在完整版主界面使用。"));
        return;
    }
    SetCursor(LoadCursorW(nullptr, IDC_WAIT));
    CoreResult r;
    if (id == "shortcut_arrow") r = Core::Instance().ShortcutArrow(true);
    else if (id == "show_ext") r = Core::Instance().FileExtShow(true);
    else if (id == "selfcheck") r = Core::Instance().EnvCheck();
    else r = Core::Instance().External(id);
    ShowToolsMessage(Utf8ToWide(r.message));
    SetCursor(LoadCursorW(nullptr, IDC_ARROW));
}

void BuildTools() {
    MakeLabel(g_i18n.T("tools", L"工具合集"), 16, 4, 760, 34, 0, 0, g_fontTitle);
    MakeLabel(g_i18n.T("toolsSub", L"系统维护常用工具，直接调起本机能力。"), 16, 38, 760, 24);
    int y = 76;
    for (int i = 0; i < TOOL_COUNT; ++i) {
        MakeLabel(g_i18n.T(kTools[i].title_key, kTools[i].title_fallback), 16, y, 520, 24);
        MakeLabel(g_i18n.T(kTools[i].desc_key, kTools[i].desc_fallback), 16, y + 22, 580, 20);
        MakeButton(g_i18n.T("open", L"打开"), 690, y + 4, 96, 30, ID_TOOL_BASE + i);
        y += 48;
    }
    MakeLabel(L"", 16, 566, 788, 24, ID_TOOLS_STATUS);
}

void RefreshRuntimeStatus() {
    SetStatus(ID_SETTINGS_STATUS, g_i18n.T("loading", L"正在读取..."));
    CoreResult r = Core::Instance().RuntimeStatus();
    std::wstring text = r.ok ? Utf8ToWide(r.raw) : Utf8ToWide(r.message);
    SetStatus(ID_SETTINGS_STATUS, text);
}

void BuildSettings() {
    MakeLabel(g_i18n.T("settings", L"设置"), 16, 4, 760, 34, 0, 0, g_fontTitle);
    MakeLabel(g_i18n.T("settingsSub", L"主题、语言与运行状态。"), 16, 38, 760, 24);
    std::wstring about =
        L"QW 安全电脑管家 1.4.0\n"
        L"多编程语言版 · Rust 核心 + C++ Win32 原生壳\n"
        L"支持 " QWGUARD_EDITION_SHORT L" · x86 (32 位) / x64\n"
        L"五语言：简体中文 / 繁體中文 / English / 日本語 / 한국어";
    MakeLabel(about, 16, 78, 788, 110);
    MakeLabel(g_i18n.T("language", L"语言") + L":", 16, 206, 100, 24);
    MakeLabel(L"简体中文 / 繁體中文 / English / 日本語 / 한국어", 120, 206, 600, 24);
    MakeButton(g_i18n.T("refresh", L"刷新"), 16, 250, 110, 32, ID_SETTINGS_REFRESH);
    MakeLabel(g_i18n.T("runtime", L"运行状态"), 16, 300, 788, 24);
    MakeLabel(L"", 16, 330, 788, 200, ID_SETTINGS_STATUS, SS_EDITCONTROL);
    RefreshRuntimeStatus();
}

void BuildPage() {
    DestroyContentChildren();
    if (g_page == "hardware") BuildHardware();
    else if (g_page == "cleanup") BuildCleanup();
    else if (g_page == "scan") BuildScan();
    else if (g_page == "tools") BuildTools();
    else BuildSettings();
    InvalidateRect(g_content, nullptr, TRUE);
}

void SwitchPage(const std::string& page) {
    g_page = page;
    BuildPage();
}

void OnLanguageChanged() {
    int idx = static_cast<int>(SendMessageW(g_langCombo, CB_GETCURSEL, 0, 0));
    const char* codes[] = {"zh", "hant", "en", "ja", "ko"};
    if (idx < 0 || idx >= 5) return;
    g_i18n.SetLang(codes[idx]);
    UpdateChrome();
    BuildPage();
}

void CreateChrome(HWND hwnd) {
    g_title = MakeLabel(L"", 24, 14, 760, 34, 0, 0, g_fontTitle, hwnd);
    g_subtitle = MakeLabel(L"", 24, 50, 760, 22, 0, 0, g_fontSub, hwnd);
    MakeLabel(L"兼容版 · " QWGUARD_EDITION_SHORT L" · x86 / x64", 24, 78, 420, 20, 0, 0, g_fontSub, hwnd);

    g_langCombo = MakeControl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, 0,
                              824, 24, 168, 180, ID_LANG_COMBO, hwnd);
    const wchar_t* names[] = {L"简体中文", L"繁體中文", L"English", L"日本語", L"한국어"};
    for (const wchar_t* name : names) {
        SendMessageW(g_langCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(name));
    }

    const int ids[NAV_COUNT] = {ID_NAV_BASE, ID_NAV_BASE + 1, ID_NAV_BASE + 2,
                                ID_NAV_BASE + 3, ID_NAV_BASE + 4};
    for (int i = 0; i < NAV_COUNT; ++i) {
        g_nav[i] = MakeButton(L"", 20, 112 + i * 48, 146, 40, ids[i], hwnd);
        SetWindowLongPtrW(g_nav[i], GWLP_USERDATA, i);
    }

    g_content = CreateWindowExW(0, kPageClass, L"", WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN,
                                180, 108, 820, 570, hwnd, nullptr, g_instance, nullptr);
}

void UpdateSubtitle() {
    SetWindowTextW(g_subtitle, L"多编程语言版 · Rust + C++ Win32 · " QWGUARD_EDITION_TEXT L" · x86 (32 位) / x64");
}

LRESULT CALLBACK PageProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_CTLCOLORSTATIC || msg == WM_CTLCOLORBTN) {
        HDC dc = reinterpret_cast<HDC>(wParam);
        SetBkMode(dc, TRANSPARENT);
        return reinterpret_cast<LRESULT>(GetSysColorBrush(COLOR_WINDOW));
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            g_hwnd = hwnd;
            g_font = CreateFontW(-15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                 OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                 DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");
            g_fontBold = CreateFontW(-15, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                     DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");
            g_fontTitle = CreateFontW(-25, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                      OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                      DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");
            g_fontSub = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                    OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                    DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");
            CreateChrome(hwnd);
            UpdateSubtitle();
            UpdateChrome();
            BuildPage();
            return 0;
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (id == ID_LANG_COMBO && code == CBN_SELCHANGE) {
                OnLanguageChanged();
                return 0;
            }
            if (id >= ID_NAV_BASE && id < ID_NAV_BASE + NAV_COUNT && code == BN_CLICKED) {
                SwitchPage(kNavIds[id - ID_NAV_BASE]);
                return 0;
            }
            if (code != BN_CLICKED) return 0;
            if (id == ID_HW_REFRESH) {
                RefreshHardware();
            } else if (id == ID_CLEAN_SCAN) {
                DoCleanupScan();
            } else if (id == ID_CLEAN_RUN) {
                DoCleanupRun();
            } else if (id == ID_SCAN_GO) {
                DoScan();
            } else if (id == ID_SETTINGS_REFRESH) {
                RefreshRuntimeStatus();
            } else if (id >= ID_TOOL_BASE && id < ID_TOOL_BASE + TOOL_COUNT) {
                RunTool(id - ID_TOOL_BASE);
            }
            return 0;
        }
        case WM_CTLCOLORSTATIC: {
            HDC dc = reinterpret_cast<HDC>(wParam);
            SetBkMode(dc, TRANSPARENT);
            return reinterpret_cast<LRESULT>(GetSysColorBrush(COLOR_WINDOW));
        }
        case WM_DESTROY: {
            if (g_font) DeleteObject(g_font);
            if (g_fontBold) DeleteObject(g_fontBold);
            if (g_fontTitle) DeleteObject(g_fontTitle);
            if (g_fontSub) DeleteObject(g_fontSub);
            PostQuitMessage(0);
            return 0;
        }
        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

bool WriteSelfCheck(const std::wstring& path) {
    Core& core = Core::Instance();
    std::string loadError;
    bool loaded = core.Load(ExeDirectory(), &loadError);
    CoreResult ping = loaded ? core.Ping() : CoreResult{};
    std::wostringstream report;
    report << L"app=QWGuard.Win32\n";
#if defined(_M_IX86)
    report << L"arch=x86\n";
#elif defined(_M_X64)
    report << L"arch=x64\n";
#elif defined(_M_ARM64)
    report << L"arch=arm64\n";
#else
    report << L"arch=unknown\n";
#endif
    report << QWGUARD_WINDOWS_MIN_TEXT L"\n";
    report << L"core_loaded=" << (loaded ? 1 : 0) << L"\n";
    report << L"core_ping=" << Utf8ToWide(ping.message) << L"\n";
    report << L"core_ok=" << (ping.ok ? 1 : 0) << L"\n";
    if (!loadError.empty()) report << L"error=" << Utf8ToWide(loadError) << L"\n";
    std::ofstream out(WideToUtf8(path), std::ios::binary | std::ios::trunc);
    std::string utf8 = WideToUtf8(report.str());
    out.write(utf8.data(), static_cast<std::streamsize>(utf8.size()));
    return loaded && ping.ok;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR commandLine, int showCmd) {
    g_instance = instance;
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv && argc >= 3 && std::wstring(argv[1]) == L"--self-check") {
        bool ok = WriteSelfCheck(argv[2]);
        LocalFree(argv);
        return ok ? 0 : 1;
    }
    if (argv) LocalFree(argv);

    // SetProcessDPIAware 是 Vista+ API；动态解析，XP 上自动跳过。
    if (HMODULE user32 = GetModuleHandleW(L"user32.dll")) {
        using SetDpiAwareFn = BOOL(WINAPI*)();
        auto setDpiAware = reinterpret_cast<SetDpiAwareFn>(
            GetProcAddress(user32, "SetProcessDPIAware"));
        if (setDpiAware) setDpiAware();
    }
    INITCOMMONCONTROLSEX icc = {sizeof(icc), ICC_STANDARD_CLASSES | ICC_BAR_CLASSES};
    InitCommonControlsEx(&icc);
    g_i18n.Load(ExeDirectory());
    Core::Instance().Load(ExeDirectory());

    WNDCLASSEXW wc = {sizeof(wc)};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = instance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hbrBackground = GetSysColorBrush(COLOR_WINDOW);
    wc.lpszClassName = kWindowClass;
    RegisterClassExW(&wc);

    WNDCLASSEXW pc = {sizeof(pc)};
    pc.lpfnWndProc = PageProc;
    pc.hInstance = instance;
    pc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    pc.hbrBackground = GetSysColorBrush(COLOR_WINDOW);
    pc.lpszClassName = kPageClass;
    RegisterClassExW(&pc);

    RECT rc = {0, 0, 1020, 700};
    AdjustWindowRectEx(&rc, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE, 0);
    HWND hwnd = CreateWindowExW(0, kWindowClass, L"QW 安全电脑管家 1.4.0 · 多编程语言版",
                                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_VISIBLE,
                                CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
                                nullptr, nullptr, instance, nullptr);
    if (!hwnd) return 1;
    ShowWindow(hwnd, showCmd);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}
