#!/usr/bin/env python3
"""校验 app/lib/i18n.dart 中 _moreZh/_moreEn/_moreJa/_moreKo 词条完整性。

检查项：
1. 四张表 key 集合完全一致、数量不少于 1000；
2. 每条词条非空，且各语言占位符（{name}）集合与中文/英文一致；
3. 日语、韩语不得残留未翻译的英文回退（语言中立项在白名单内）；
4. NativeI18n 动态模板正则有效、三语占位符集合一致且捕获组编号存在；
5. 繁体字映射表不少于 2000 字，避免退回零散字符转换。
"""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "app" / "lib" / "i18n.dart"
NATIVE_SRC = ROOT / "app" / "lib" / "native_i18n.dart"
LANGS = ("Zh", "En", "Ja", "Ko")
PLACEHOLDER = re.compile(r"\{[A-Za-z0-9_]+\}")

# 这些词条是语言中立内容，允许 ja/ko 与 en 相同。
NEUTRAL_KEYS = {
    r"mConfirm", r"pHwOk", r"pHwHuorong", r"wMatMica", "确定", "Windows 11 云母", "繁體中文", "酷安：QW123456780", r"{id}：{ok}", r"：{err}",
    r"{vendor} {name} · {kind}",
    "阿里 DNS  223.5.5.5 / 223.6.6.6",
    "腾讯 DNSPod  119.29.29.29 / 182.254.116.116",
    r"UAC：{u}　SmartScreen：{s}", r"TPM：{v}",
    r"ufw：{u}　firewalld：{f}", r"SELinux：{s}　AppArmor：{a}",
    r"Gatekeeper：{g}　SIP：{s}", r"FileVault：{v}",
    r"\nSHA-256：{sha}", r"{head}\n\n{steps}",
    r"{tag} pid={pid} ppid={ppid} {image}", r"、", r"；", r"NVIDIA#{i} {name}: 使用率 {util}%、VRAM {used}/{total} MB、温度 {temp}°C",
}


def parse_map(text: str, name: str) -> dict[str, str]:
    match = re.search(
        rf"static const Map<String, String> {name} = \{{(.*?)\n  \}};", text, re.S
    )
    if not match:
        raise SystemExit(f"找不到词条表 {name}")
    result: dict[str, str] = {}
    for line in match.group(1).splitlines():
        item = re.match(r"^\s*'((?:\\.|[^'\\])*)'\s*:\s*'((?:\\.|[^'\\])*)'\s*,\s*$", line)
        if not item:
            continue
        key, value = item.group(1), item.group(2)
        if key in result:
            raise SystemExit(f"{name} 存在重复 key: {key!r}")
        result[key] = value
    return result


def placeholders(value: str) -> set[str]:
    return set(PLACEHOLDER.findall(value))


def check_used_literals(text: str, tables: dict[str, dict[str, str]]) -> list[str]:
    known = set(tables["Zh"]) | set(table_keys(text, "_zh")) | set(table_keys(text, "_setupZh"))
    missing: dict[str, set[str]] = {}
    for path in sorted((ROOT / "app" / "lib").rglob("*.dart")):
        if path.name == "i18n.dart":
            continue
        source = path.read_text(encoding="utf-8")
        for match in re.finditer(r"I18n\.(?:ts|t)\(\s*'((?:\\.|[^'\\])*)'", source):
            key = match.group(1)
            if "$" in key:
                continue
            if key not in known:
                missing.setdefault(key, set()).add(path.name)
    return [
        f"界面调用了不存在的 i18n key {key!r}（{', '.join(sorted(files))}）"
        for key, files in sorted(missing.items())
    ]


def check_escaped_newlines(tables: dict[str, dict[str, str]]) -> list[str]:
    bad = "\\\\" + "n"
    errors: list[str] = []
    for lang in LANGS:
        for key, value in tables[lang].items():
            if bad in key or bad in value:
                errors.append(f"_more{lang} 存在双重转义换行符（应为 \\n 而非 \\\\n）: {key!r}")
    return errors


def table_keys(text: str, name: str) -> list[str]:
    match = re.search(rf"static const Map<String, String> {name} = \{{(.*?)\n  \}};", text, re.S)
    if not match:
        return []
    return re.findall(r"^\s*'((?:\\.|[^'\\])*)'\s*:", match.group(1), re.M)


def check_native_templates() -> list[str]:
    text = NATIVE_SRC.read_text(encoding="utf-8")
    match = re.search(r"_templates = \[(.*?)\n  \];", text, re.S)
    if not match:
        return ["找不到 NativeI18n._templates"]
    item_re = re.compile(
        r"\(RegExp\(r'((?:\\.|[^'\\])*)'\), \[\s*"
        r"'((?:\\.|[^'\\])*)',\s*"
        r"'((?:\\.|[^'\\])*)',\s*"
        r"'((?:\\.|[^'\\])*)',\s*"
        r"\]\),"
    )
    items = item_re.findall(match.group(1))
    if len(items) < 100:
        return [f"NativeI18n 动态模板数量异常偏少: {len(items)}"]
    errors: list[str] = []
    for pattern, en, ja, ko in items:
        try:
            groups = re.compile(pattern).groups
        except re.error as exc:
            errors.append(f"NativeI18n 正则无效 {pattern!r}: {exc}")
            continue
        sets = []
        for lang, value in (("en", en), ("ja", ja), ("ko", ko)):
            nums = {int(x) for x in re.findall(r"\{(\d+)\}", value)}
            sets.append(nums)
            if any(i < 1 or i > groups for i in nums):
                errors.append(f"NativeI18n {lang} 占位符越界 {pattern!r}: 捕获组 {groups}，占位符 {sorted(nums)}")
        if len({frozenset(x) for x in sets}) != 1:
            errors.append(f"NativeI18n 三语占位符不一致 {pattern!r}: {sets}")
    return errors


def check_hant_map() -> list[str]:
    text = SRC.read_text(encoding="utf-8")
    match = re.search(r"static const Map<String, String> _hantChar = \{(.*?)\n  \};", text, re.S)
    if not match:
        return ["找不到 _hantChar 繁体字映射表"]
    count = len(re.findall(r"'((?:\\.|[^'\\])*)': '((?:\\.|[^'\\])*)'", match.group(1)))
    if count < 2000:
        return [f"_hantChar 映射字数量异常偏少: {count}"]
    return []


def main() -> int:
    text = SRC.read_text(encoding="utf-8")
    tables = {lang: parse_map(text, f"_more{lang}") for lang in LANGS}
    errors: list[str] = []
    errors.extend(check_escaped_newlines(tables))
    errors.extend(check_used_literals(text, tables))
    base = set(tables["Zh"])
    if len(base) < 1000:
        errors.append(f"词条数量异常偏少: {len(base)}")
    for lang in LANGS[1:]:
        keys = set(tables[lang])
        missing = base - keys
        extra = keys - base
        if missing:
            errors.append(f"_more{lang} 缺少 {len(missing)} 个 key，例如 {sorted(missing)[:5]}")
        if extra:
            errors.append(f"_more{lang} 多出 {len(extra)} 个 key，例如 {sorted(extra)[:5]}")
        for key in base & keys:
            value = tables[lang][key]
            if not value.strip():
                errors.append(f"_more{lang} 空值: {key!r}")
                continue
            want = placeholders(tables["Zh"][key]) | placeholders(tables["En"].get(key, ""))
            got = placeholders(value)
            if want != got:
                errors.append(f"_more{lang} 占位符不一致 {key!r}: 期望 {sorted(want)}，实际 {sorted(got)}")
    for lang in ("Ja", "Ko"):
        untranslated = [
            key for key, value in tables[lang].items()
            if value == tables["En"].get(key) and key not in NEUTRAL_KEYS
        ]
        if untranslated:
            errors.append(
                f"_more{lang} 仍有 {len(untranslated)} 条回退英文，例如 {untranslated[:8]}"
            )
    errors.extend(check_native_templates())
    errors.extend(check_hant_map())
    if errors:
        print("\n".join(f"ERROR: {e}" for e in errors))
        return 1
    print(
        f"i18n OK: {len(base)} 条词条，4 种语言 key 一致、占位符一致，ja/ko 无未翻译回退；NativeI18n 动态模板校验通过，繁体字表完整"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
