# 主程序多语言改造记录

## 方案

- 语言：简体中文 `zh`、繁体中文 `hant`（字符映射）、英文 `en`、日文 `ja`、韩文 `ko`。
- `app/lib/i18n.dart`：
  - 原有语义 key 表 `_zh/_en/_ja/_ko` 保留；
  - 新增 `// >>> MORE_I18N_BEGIN` 至 `// <<< MORE_I18N_END` 区间，生成 `_moreZh/_moreEn/_moreJa/_moreKo` 四张表（当前 935 条）；
  - `I18n.t(key)` 先查 `_more*` 再查原表；`I18n.ts(key, {vars})` 支持 `{name}` 占位符，用于拼接动态文案；
  - ja/ko 尚未逐条人工翻译的词条自动回退英文。
- `app/lib/pages.dart` / `main.dart`：界面字面量直接以中文原文作为 key 调用 `I18n.t`，动态文案使用 `I18n.ts` 占位符模板。
- 注意：Dart `const` 表达式不能调用 `I18n.t`，相关 `const Text/InputDecoration/Dialog/Padding/ScanFx` 已按需改为非 const。

## 已完成

- `main.dart`：窗口标题、退出/验证/系统版本过低/缺文件/自检对话框、托盘、搜索面板。
- `pages.dart`：helpers、硬件、清理、白名单、隔离库、欢迎向导、杂项、设置页、病毒查杀页。
- 工具合集页：工具网格名称/描述、全部静态对话框与提示、动态提示/结果/确认弹窗（占位符模板）。

## 待完成

- 工具合集页部分 PowerShell 脚本片段内的中文（属于命令/脚本正文，不直接替换）；
- 工具合集页部分长报告正文（驱动/硬件/扫描结果等 `writeln` 内容）仍为中文；
- Rust 后端返回的错误/提示消息尚未本地化（前端可透传或按错误码映射）；
- 完成后重新打包 Windows 安装器并做五语言冒烟验证。