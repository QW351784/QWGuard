#pragma once

#include <map>
#include <string>
#include <vector>

// 极简 JSON 解析器：只依赖标准库，Windows 8 也能跑，不引第三方运行库。
struct Json {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    std::string text;
    std::vector<Json> items;
    std::map<std::string, Json> fields;

    static Json Parse(const std::string& input, bool* ok = nullptr);

    const Json* Get(const std::string& key) const;
    std::string Str(const std::string& fallback = "") const;
    double Num(double fallback = 0.0) const;
    bool Bool(bool fallback = false) const;
    bool Has(const std::string& key) const { return Get(key) != nullptr; }
};
