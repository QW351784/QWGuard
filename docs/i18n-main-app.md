# 主程序多语言改造记录

## 方案

- 语言：简体中文 `zh`、繁体中文 `hant`（2635 字 OpenCC s2tw 字符映射）、英文 `en`、日文 `ja`、韩文 `ko`。
- `app/lib/i18n.dart`：
  - 原有语义 key 表 `_zh/_en/_ja/_ko` 保留；
  - 新增 `// >>> MORE_I18N_BEGIN` 至 `// <<< MORE_I18N_END` 区间，生成 `_moreZh/_moreEn/_moreJa/_moreKo` 四张表（当前 1204 条）；
  - `I18n.t(key)` 先查 `_more*` 再查原表；`I18n.ts(key, {vars})` 支持 `{name}` 占位符，用于拼接动态文案；
  - ja/ko 已逐条翻译全部界面词条；仅语言中立项（OK/Mica、DNS 地址、UAC/TPM 等技术标签、占位符模板）保留英文。
- `app/lib/pages.dart` / `main.dart`：界面字面量直接以中文原文作为 key 调用 `I18n.t`，动态文案使用 `I18n.ts` 占位符模板。
- 注意：Dart `const` 表达式不能调用 `I18n.t`，相关 `const Text/InputDecoration/Dialog/Padding/ScanFx` 已按需改为非 const。

## 已完成

- `main.dart`：窗口标题、退出/验证/系统版本过低/缺文件/自检对话框、托盘、搜索面板。
- `pages.dart`：helpers、硬件、清理、白名单、隔离库、欢迎向导、杂项、设置页、病毒查杀页、工具合集页静态与动态报告（含 USB 快查/清理、内核 HIPS/WFP/ELAM 状态、资源压缩、多核调度、CPU 指令集与跑分、漏洞扫描、运行库补全、DirectX Repair 清单）。
- 附属界面：`desktop_monitor.dart`、`floating_monitor.dart`、`scan_fx.dart`、`theme_transition.dart`、`theme.dart`（弹窗关闭 tooltip 与默认“好”按钮）、`update_util.dart`、`oobe.dart`、`installer.dart`（安装/卸载阶段状态）。
- 安装器/卸载器五语言（zh/hant/en/ja/ko）自动选择已完成。
- 扫描/工具合集/设置/卸载说明四处 `PageTitle` 副标题改为统一 `I18n.t`，修复 ja/ko 误落中文分支的问题。
- 工具合集 PowerShell 只读检测输出：电脑/系统/主板/发布日期/核/线程/厂商/型号/序列号/内存等固定标签按当前语言替换（`_localizePsOutput`），不改动脚本命令。
- 离线 AI 搜索：`normalize` 增加英文与全角标点剔除；新增 en/ja/ko 口语虚词表（英文按整词边界剥离，日韩只剥多字短语避免拆词）；补充英文同义词；新增纯 Dart 回归 `app/tool/test_ai_search.dart`（zh/en/ja/ko 停用词、标点、同义词、排序）。
- 修复 `_moreZh/_moreEn/_moreJa/_moreKo` 中 154 处双重转义 `\\n`（运行时为字面反斜杠+n），统一改为真实换行，修复多行文案 key 不命中与译文换行异常；清理合并后产生的 2 组重复 key；补齐 6 条缺失词条（GPU 列表行、扫描路径提示单反斜杠版、粉碎机/断网修复正文、Windows/Linux 自启动说明），英日韩全部翻译，词条数 1102→1106。
- `tools/check_i18n.py` 新增三项静态校验：界面 `I18n.t/ts` 字面量 key 必须存在于词条表（含安装器 `_setupZh`）、禁止双重转义换行符、重复 key 报错；`tools/test_native_i18n.dart` 增补多行、单反斜杠路径与新增词条回归断言。
- 补齐 Rust 后端漏译：`native_i18n.dart` 新增 18 条静态消息（防御体检建议、推荐安装位置、清理模式、隔离库删除/清空、系统检查建议、安装阶段状态、规则订阅错误）与 6 条动态正则模板（权重变化、Windows 构建过旧/停更、最近补丁时长、reg.exe 错误），`tools/test_native_i18n.dart` 增补 14 条后端 en/ja/ko 回归断言。
- 设置页 AI 搜索：新增 en/ja/ko 三套本地关键词同义词表（15 类设置项，覆盖主题/语言/动画、悬浮窗、后台任务、安全、AI 代理、频率与性能模式等）；分区锚点先按本地化标题反查中文规范 key，繁中关键词走 `I18n.t` 字符映射，非中文语言合并本地词与已译词，不再只按中文关键词匹配。

## 待完成与边界

- 工具合集 PowerShell 脚本正文仍输出中文标签，由展示层替换；后续脚本若新增中文标签需同步补 `I18n` 词条；
- 语言选择器保留各语言原生名称；
- Rust 后端返回的 `message/detail/note/error` 已在 FFI JSON 解码入口接入 `NativeI18n`：962 条静态失败/成功/字段标签消息与 265 条动态正则模板（路径、错误详情、数量等参数）已支持 en/ja/ko，繁体走字符映射；剩余未覆盖的动态拼接消息仍会回退中文，需继续补齐；
- 日语/韩语 1204 条词条已全部完成，后续新增词条需同步补齐 ja/ko，避免回退英文；
- 完成后重新打包 Windows 安装器并做五语言冒烟验证。

## 2026-12-26 更新：五个工具入口多语言

- `pages.dart` 新增启动项管理、进程管理、磁盘分析、注册表清理、网络诊断五个工具页，共新增 56 条界面词条并同步补齐英/日/韩，`check_i18n.py` 验证 1189 条词条四语 key 与占位符一致、日韩无英文回退。
- `native_i18n.dart` 新增 24 条静态消息与 9 条动态模板（注册表扫描/清理、启动项开关、进程结束、磁盘与网络诊断）；`test_native_i18n.dart` 增补 16 组后端与动态占位符回归，共 31 组后端用例通过。
- 新增纯 Dart `app/tool/test_treemap.dart`（磁盘分析树状图布局回归），并接入 `verify_fast.py` 与 `build-multiplatform.yml` 的 linux-x64 校验步骤；CI 同时新增 `cargo test --lib --locked`。

## 2026-12-27 更新：硬件虚拟化加固六条文案

- 防护中心“核晶硬件虚拟化防护”开关新增 6 条 VBS/HVCI 状态与错误文案，已同步补齐 en/ja/ko；`tools/check_i18n.py` 校验通过：四语 key 与占位符一致，无未翻译回退。


## 2026-12-27 更新：HVM 内核能力探测文案
- 新增 HVM 阶段七、阶段八 HVM 内核能力探测、VMCS 明细、启动规划（VMXON/VMCS 区域、EPT 恒等映射、根模式状态）、VMX 控制位、完整 VMCS 状态预置自检、受控 VMLAUNCH/VM-exit 及退出分发自检状态/确认文案，四语共 1222 条词条；`tools/check_i18n.py` 通过。

## 2026-12-28 更新：HVM 阶段九持久根模式文案
- 新增阶段九 HVM 内核能力探测标题、工具说明、持久根模式自检状态行与运行确认文案共 6 条，四语共 1228 条词条；`tools/check_i18n.py` 通过。


## 2026-12-28 更新：HVM 阶段十保护策略与 CPUID 仿真文案
- 新增阶段十 HVM 内核能力探测标题、工具说明、保护策略自检状态行、运行选项与确认标题/正文共 6 条，四语共 1234 条词条；`tools/check_i18n.py` 通过。


## 2026-12-28 更新：HVM 阶段十一 EPT 写保护守卫文案
- 新增阶段十一 HVM 内核能力探测标题、工具说明、EPT 守卫自检状态行、运行选项与确认标题/正文共 6 条，四语共 1240 条词条；`tools/check_i18n.py` 通过。


## 2026-12-28 更新：HVM 阶段十二 MSR 位图拦截文案
- 新增阶段十二 HVM 内核能力探测标题、工具说明、MSR 拦截自检状态行、运行选项与确认标题/正文共 6 条，四语共 1246 条词条；`tools/check_i18n.py` 通过。


## 2026-12-29 更新：HVM 阶段十五异常位图 #UD 拦截文案
- 更新阶段十五 HVM 内核能力探测标题与工具说明，并新增异常拦截自检状态行、运行选项与确认标题/正文共 6 条新词条，四语共 1262 条词条；`tools/check_i18n.py` 通过。

## 2026-12-29 更新：HVM 阶段十四 CR0/CR4 写保护拦截文案
- 更新阶段十四 HVM 内核能力探测标题与工具说明，并新增 CR 拦截自检状态行、运行选项与确认标题/正文共 6 条新词条，四语共 1256 条词条；`tools/check_i18n.py` 通过。

## 2026-12-29 更新：HVM 阶段十三 I/O 端口位图拦截文案
- 更新阶段十三 HVM 内核能力探测标题与工具说明，并新增 I/O 拦截自检状态行、运行选项与确认标题/正文共 4 条新词条，四语共 1250 条词条；`tools/check_i18n.py` 通过。
