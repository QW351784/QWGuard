#include "i18n.h"

#include "json.h"

#include <windows.h>

#include <cstdio>
#include <cwctype>
#include <fstream>
#include <map>
#include <sstream>
#include <vector>

#ifndef LOCALE_NAME_MAX_LENGTH
#define LOCALE_NAME_MAX_LENGTH 85
#endif

std::wstring Utf8ToWide(const std::string& text) {
    if (text.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), n);
    return out;
}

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

std::wstring ExeDirectory() {
    wchar_t path[MAX_PATH] = {};
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (n == 0) return L".";
    std::wstring p(path, n);
    size_t slash = p.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"." : p.substr(0, slash);
}

static std::vector<std::string> SplitCodepoints(const std::string& s) {
    std::vector<std::string> out;
    for (size_t i = 0; i < s.size();) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        size_t len = 1;
        if ((c & 0xE0) == 0xC0) len = 2;
        else if ((c & 0xF0) == 0xE0) len = 3;
        else if ((c & 0xF8) == 0xF0) len = 4;
        if (i + len > s.size()) len = 1;
        out.push_back(s.substr(i, len));
        i += len;
    }
    return out;
}

void I18n::Load(const std::wstring& dir) {
    dicts_.clear();
    hant_chars_.clear();
    std::ifstream file(WideToUtf8(dir + L"\\i18n.json").c_str(), std::ios::binary);
    if (!file) return;
    std::ostringstream ss;
    ss << file.rdbuf();
    bool ok = false;
    Json root = Json::Parse(ss.str(), &ok);
    if (!ok) return;
    if (const Json* dicts = root.Get("dicts")) {
        for (const auto& kv : dicts->fields) {
            std::map<std::string, std::string> entries;
            for (const auto& item : kv.second.fields) {
                entries[item.first] = item.second.Str();
            }
            dicts_[kv.first] = std::move(entries);
        }
    }
    if (const Json* hant = root.Get("hant_char")) {
        for (const auto& kv : hant->fields) {
            auto cps = SplitCodepoints(kv.first);
            if (cps.size() == 1 && !kv.second.Str().empty()) {
                hant_chars_[kv.first] = kv.second.Str();
            }
        }
    }
    lang_ = DetectLang();
}

void I18n::SetLang(const std::string& code) {
    if (code == "zh" || code == "hant" || code == "en" || code == "ja" || code == "ko") {
        lang_ = code;
    }
}

static std::string ToHantText(const std::string& text,
                              const std::map<std::string, std::string>& chars) {
    if (chars.empty()) return text;
    std::string out;
    for (const auto& cp : SplitCodepoints(text)) {
        auto it = chars.find(cp);
        out += it == chars.end() ? cp : it->second;
    }
    return out;
}

std::wstring I18n::T(const std::string& key, const std::wstring& fallback) const {
    auto lookup = [&](const std::string& code) -> std::string {
        auto dit = dicts_.find(code);
        if (dit == dicts_.end()) return {};
        auto eit = dit->second.find(key);
        return eit == dit->second.end() ? std::string() : eit->second;
    };
    std::string value;
    if (lang_ == "hant") {
        value = lookup("hant");
        if (value.empty()) value = lookup("zh");
        if (!value.empty()) value = ToHantText(value, hant_chars_);
    } else if (lang_ == "ja") {
        value = lookup("ja");
        if (value.empty()) value = lookup("en");
        if (value.empty()) value = lookup("zh");
    } else if (lang_ == "ko") {
        value = lookup("ko");
        if (value.empty()) value = lookup("en");
        if (value.empty()) value = lookup("zh");
    } else if (lang_ == "en") {
        value = lookup("en");
        if (value.empty()) value = lookup("zh");
    } else {
        value = lookup("zh");
    }
    if (value.empty()) return fallback;
    return Utf8ToWide(value);
}

std::string I18n::DetectLang() {
    // GetUserDefaultLocaleName 是 Vista+ API；XP 上退回 GetUserDefaultUILanguage。
    wchar_t locale[LOCALE_NAME_MAX_LENGTH] = {};
    int localeLen = 0;
    if (HMODULE k32 = GetModuleHandleW(L"kernel32.dll")) {
        using GetLocaleNameFn = int(WINAPI*)(LPWSTR, int);
        auto getLocaleName = reinterpret_cast<GetLocaleNameFn>(
            GetProcAddress(k32, "GetUserDefaultLocaleName"));
        if (getLocaleName) localeLen = getLocaleName(locale, LOCALE_NAME_MAX_LENGTH);
    }
    if (localeLen > 0) {
        std::wstring name(locale);
        for (auto& c : name) c = static_cast<wchar_t>(towlower(c));
        if (name.rfind(L"ja", 0) == 0) return "ja";
        if (name.rfind(L"ko", 0) == 0) return "ko";
        if (name.rfind(L"zh", 0) == 0) {
            if (name.find(L"hant") != std::wstring::npos ||
                name.find(L"tw") != std::wstring::npos ||
                name.find(L"hk") != std::wstring::npos ||
                name.find(L"mo") != std::wstring::npos) {
                return "hant";
            }
            return "zh";
        }
        if (name.rfind(L"en", 0) == 0) return "en";
    }
    LANGID lang = GetUserDefaultUILanguage();
    switch (PRIMARYLANGID(lang)) {
        case LANG_JAPANESE: return "ja";
        case LANG_KOREAN: return "ko";
        case LANG_CHINESE: {
            WORD sub = SUBLANGID(lang);
            if (sub == SUBLANG_CHINESE_TRADITIONAL || sub == SUBLANG_CHINESE_HONGKONG ||
                sub == SUBLANG_CHINESE_MACAU) {
                return "hant";
            }
            return "zh";
        }
        case LANG_ENGLISH: return "en";
        default: return "zh";
    }
}
