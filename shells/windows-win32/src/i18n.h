#pragma once

#include <map>
#include <string>

std::wstring Utf8ToWide(const std::string& text);
std::string WideToUtf8(const std::wstring& text);
std::string JsonEscape(const std::string& text);

std::wstring ExeDirectory();

class I18n {
public:
    void Load(const std::wstring& dir);
    void SetLang(const std::string& code);
    std::string Lang() const { return lang_; }
    std::wstring T(const std::string& key, const std::wstring& fallback) const;
    static std::string DetectLang();

private:
    std::map<std::string, std::map<std::string, std::string>> dicts_;
    std::map<std::string, std::string> hant_chars_;
    std::string lang_ = "zh";
};
