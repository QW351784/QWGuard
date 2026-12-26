# macOS 活跃开源查杀 / 清理工具清单与融入点

核对日期：2026-12-26。只列仍在更新维护、且许可证允许做独立进程/CLI 集成或规则/思路参考的项目；GPL/AGPL 组件一律独立进程调用，不静态链接进主程序。

## 一、macOS 查杀 / 安全 12 款

| # | 项目 | 许可证 | 最新活跃版本 | 核心优点 | 融入 QWGuard 的点 |
|---|---|---|---|---|---|
| 1 | ClamAV | GPL-2.0 | 1.5.5（2026-11-18） | 成熟特征库、CLI/daemon、自动更新、官方 macOS 包 | 作为可选独立扫描进程，补签名查杀与病毒库更新 |
| 2 | YARA-X | BSD-3-Clause | 1.25.0（2026-11-26） | 纯 Rust 进程内、快且内存安全，含 Mach-O 模块 | 主规则引擎升级到 1.25.0，补 macOS Mach-O 规则 |
| 3 | YARA | BSD-3-Clause | 4.6.0（2026-10-27） | 经典规则生态大、兼容性稳（维护模式） | 规则兼容测试与旧规则导入，不作为主力引擎 |
| 4 | Santa | Apache-2.0 | 2026.11（2026-12-21） | 二进制/文件访问授权，CDHash、TeamID、签名规则，执行拦截 | macOS 可执行文件白名单、blocklist、执行事件日志 |
| 5 | LuLu | GPL-3.0 | 4.6.0（2026-11-27） | 出站网络放行弹窗、按签名规则、防退出自保护 | macOS 出站连接告警、按签名/路径生成网络规则 |
| 6 | BlockBlock | GPL-3.0 | 2.5.2（2026-09-14） | 持续监控持久化位置，允许/阻止并删除持久化项 | 启动项/LaunchAgent 实时守护与一键处置 |
| 7 | KnockKnock | GPL-3.0 | 4.1.0（2026-09-15） | 枚举所有持久化安装项并查 VirusTotal | 持久化清单、签名/信誉聚合展示 |
| 8 | TaskExplorer | GPL-3.0 | 3.1.1（2026-11-10） | Endpoint Security 实时进程、dylib、打开文件、网络连接、签名状态 | 进程树/模块/网络详情页与可疑进程取证 |
| 9 | osquery | Apache-2.0 OR GPL-2.0 | 5.24.1（2026-10-29） | SQL 化终端可观测性，macOS 事件表、进程/启动项/网络盘点 | 结构化基线采集与 SQL 查询式排查 |
| 10 | Wazuh | GPLv2 + AGPLv3（引擎） | 5.0.0（2026-12-15） | HIDS/SIEM/XDR，文件完整性、SCA、主动响应，macOS Agent | 文件完整性基线与合规检查，可选服务端 |
| 11 | Velociraptor | AGPL-3.0 | 0.77.6（2026-12-22） | VQL 按需取证、Hunt、Artifact 采集，macOS Client | 按需取证采集包与威胁狩猎任务 |
| 12 | Lynis | GPL-3.0 | 3.1.7（2026-06-25） | 系统加固审计，已支持 macOS Tahoe | 只读安全体检评分项与修复建议 |

补充：capa 10.0.0（Apache-2.0，2026-10-16）有 macOS 二进制，但静态能力分析主要面向 PE/ELF，不作为 macOS 主查杀；OverSight 2.4.0（GPL-3.0，2024-09）可做摄像头/麦克风告警参考，但更新不够活跃，暂不列入 12 款。

## 二、macOS 清理 / 空间分析 12 款

| # | 项目 | 许可证 | 最新活跃版本 | 核心优点 | 融入 QWGuard 的点 |
|---|---|---|---|---|---|
| 1 | Mole | GPL-3.0（CLI） | V1.78.0（2026-12-23） | 清理、卸载残留、磁盘分析、维护、实时监控；dry-run 预览 | 终端清理引擎、保守规则与定时维护流程 |
| 2 | PureMac | MIT | 3.6.0（2026-12-22） | SwiftUI 原生；Xcode/Homebrew/npm/Docker/AI 缓存；符号链接校验、系统应用保护、无遥测 | 开发者缓存规则 + 删除前安全校验 |
| 3 | Peel | GPL-3.0 | 1.4.1（2026-11-28） | 每个残留文件给出匹配原因与置信度，历史可恢复，保护共享数据/钥匙串/照片库 | 可解释卸载残留、回收站优先与恢复记录 |
| 4 | MangoDisk | GPL-3.0 | 3.0.2（2026-12-19） | Rust，深度清理、大文件、重复文件、磁盘分析、启动项、操作历史、规则公开 | 统一清理规则格式、操作历史与只读预扫 |
| 5 | Mac Sai | BSD-3-Clause | 1.33.1（2026-12-01） | 16+ 垃圾类别；识别 node_modules/target/venv 等项目垃圾；APFS 克隆去重；Clean History | 项目垃圾识别与 APFS 克隆重复处理 |
| 6 | Tidymint | MIT | 1.0.7（2026-12-23） | 全部先移废纸篓、可撤销；safe/review/locked 风险分级；删重前检查脚本引用 | 可撤销清理、风险分级、脚本引用保护 |
| 7 | Purge | MIT | 1.22.0（2026-12-18） | 存储总览、开发工具缓存、大文件、应用残留；Safe to clean 分级 | 开发缓存规则集（Xcode/Homebrew/Node/Docker/Cargo 等） |
| 8 | GrandPerspective | GPL-2.0+ | 3.8.3（2026-12-22） | 树状图磁盘可视化，按类型/年龄筛选，支持 Time Machine/云目录 | 树状图/大文件定位视图 |
| 9 | Czkawka / Krokiet | MIT（Krokiet GUI 为 GPL-3.0） | 12.0.2（2026-09-09） | Rust 多线程、重复/相似图片视频音乐、空目录/坏文件、扫描缓存 | 复用扫描缓存与相似媒体/重复文件算法思路 |
| 10 | rmlint | GPL-3.0 | 2.11.0（2026-11-01） | 极快重复/空目录/坏链接扫描，先输出可审阅脚本，处理硬链接 | 脚本化预览、硬链接感知的重复清理 |
| 11 | fdupes | MIT 风格 | 2.5.2（2026-12-11） | 轻量 CLI 内容去重、硬链接合并、脚本友好 | 轻量重复文件扫描后端 |
| 12 | jdupes | MIT | 1.31.3（2026-11-14） | 大目录高速去重，细粒度过滤与硬链接处理，Homebrew 可用 | 大目录重复文件加速后端 |

暂不列入：PearCleaner（2025 年底起因作者缺开发机暂停，且 Apache-2.0 + Commons Clause 不是 OSI 开源）、dupeGuru（4.3.1 停更于 2022，macOS cask 已因未公证被禁用，虽然仓库仍有提交）、fclones（最后更新 2025-03）。

## 三、融入顺序（先做高收益、低许可风险）

1. 清理核心：Purge/PureMac 的开发缓存分类 + Mac Sai 的项目垃圾识别 + Tidymint 的回收站优先/撤销 + Peel 的残留解释 + GrandPerspective 树状图。
2. 查杀核心：YARA-X 1.25.0（含 Mach-O 规则）+ ClamAV 独立进程 + 签名二进制白名单 + 启动项/进程/网络告警。
3. 许可边界：MIT/BSD/Apache 可带版权声明复用；GPL/AGPL 只做独立进程/CLI 调用，不把代码复制进主程序；不复制商业软件规则库。
## 四、已落地记录（增量）

- Tidymint / MangoDisk：清理默认移入系统回收站，新增“撤销上次清理”一键还原；原位置已有同名项时拒绝覆盖，跨磁盘时递归复制后删源，XDG Trash 同步清理 `.trashinfo`。Windows 通过 Shell 回收站枚举与还原动作为尽力而为，尚待真机复验。
- Peel：清理项补充 `safe/review` 风险分级与可解释理由（已在前序提交落地）。
- Czkawka / rmlint：大文件、目录占用、重复文件（大小 + 前缀指纹 + 完整 SHA256，保留首份）、空目录、失效符号链接扫描已在清理页提供；永久删除模式同步修复为真正移除目录与符号链接本体且不跟随链接目标。
- GrandPerspective：目录占用扫描提供子目录体积排序，并新增 Squarified 树状图视图（矩形面积按体积比例铺满、可点选清理项、四语文案 + 纯 Dart 单测）。
- TaskExplorer / LuLu / osquery：新增只读网络连接盘点并在工具合集提供「网络连接详情」：Linux 解析 `/proc/net/tcp[6]`、`udp[6]` 并通过 socket inode 映射 PID/进程，macOS 解析 `lsof -nP -iTCP -iUDP`，Windows 走 PowerShell `Get-NetTCPConnection`/`Get-NetUDPEndpoint` 并以 `netstat -ano` 兜底；按监听/已建立排序，四语文案与解析单测已补。
- 跨平台移植（2026-12-26）：文档防勒索备份/快照恢复从仅 Windows 移植到 Linux/macOS，Linux 读取 `~/.config/user-dirs.dirs` 的 XDG 桌面/文档/图片目录并回退标准目录，Windows 继续覆盖 OneDrive；U 盘 autorun 防护与快速查杀移植到 Linux/macOS，Linux 解析 `/proc/mounts` 中 `/dev` 设备挂载点（`/media`、`/run/media`、`/mnt`），macOS 枚举 `/Volumes`，清理前统一备份内容并用路径安全的文件名保存；漏洞扫描在 Linux/macOS 复用防御体检的 ASLR、ptrace、AppArmor/SELinux、Gatekeeper、SIP、FileVault、防火墙等只读检查；补充 XDG 目录、挂载路径转义、可移动盘过滤、备份文件名与漏洞汇总映射单测。
