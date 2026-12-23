# 主程序多语言改造记录

## 方案

- 语言：简体中文 `zh`、繁体中文 `hant`（2635 字 OpenCC s2tw 字符映射）、英文 `en`、日文 `ja`、韩文 `ko`。
- `app/lib/i18n.dart`：
  - 原有语义 key 表 `_zh/_en/_ja/_ko` 保留；
  - 新增 `// >>> MORE_I18N_BEGIN` 至 `// <<< MORE_I18N_END` 区间，生成 `_moreZh/_moreEn/_moreJa/_moreKo` 四张表（当前 1093 条）；
  - `I18n.t(key)` 先查 `_more*` 再查原表；`I18n.ts(key, {vars})` 支持 `{name}` 占位符，用于拼接动态文案；
  - ja/ko 已逐条翻译全部界面词条；仅语言中立项（OK/Mica、DNS 地址、UAC/TPM 等技术标签、占位符模板）保留英文。
- `app/lib/pages.dart` / `main.dart`：界面字面量直接以中文原文作为 key 调用 `I18n.t`，动态文案使用 `I18n.ts` 占位符模板。
- 注意：Dart `const` 表达式不能调用 `I18n.t`，相关 `const Text/InputDecoration/Dialog/Padding/ScanFx` 已按需改为非 const。

## 已完成

- `main.dart`：窗口标题、退出/验证/系统版本过低/缺文件/自检对话框、托盘、搜索面板。
- `pages.dart`：helpers、硬件、清理、白名单、隔离库、欢迎向导、杂项、设置页、病毒查杀页、工具合集页静态与动态报告（含 USB 快查/清理、内核 HIPS/WFP/ELAM 状态、资源压缩、多核调度、CPU 指令集与跑分、漏洞扫描、运行库补全、DirectX Repair 清单）。
- 附属界面：`desktop_monitor.dart`、`floating_monitor.dart`、`scan_fx.dart`、`theme_transition.dart`、`theme.dart`（弹窗关闭 tooltip 与默认“好”按钮）、`update_util.dart`、`oobe.dart`、`installer.dart`（安装/卸载阶段状态）。
- 安装器/卸载器五语言（zh/hant/en/ja/ko）自动选择已完成。

## 待完成与边界

- 工具合集页内嵌 PowerShell 脚本里的中文标签属于脚本正文，未替换；
- 语言选择器保留各语言原生名称，设置搜索关键词保留中文锚点；
- 离线 AI 搜索的停用词与同义词表仍是中文输入法导向（英文/日韩可按本地化标题匹配）；
- Rust 后端返回的 `message/detail/note/error` 已在 FFI JSON 解码入口接入 `NativeI18n`：542 条静态失败/成功/字段标签消息与 256 条动态正则模板（路径、错误详情、数量等参数）已支持 en/ja/ko，繁体走字符映射；剩余未覆盖的动态拼接消息仍会回退中文，需继续补齐；
- 日语/韩语 1093 条词条已全部完成，后续新增词条需同步补齐 ja/ko，避免回退英文；
- 完成后重新打包 Windows 安装器并做五语言冒烟验证。
