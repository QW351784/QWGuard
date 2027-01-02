# QW 安全电脑管家（Windows）

Flutter（UI）+ Impeller（渲染）+ Rust（底层 DLL）实现的 Windows 安全管家。

> **最新发布：v1.4.0（2026-12-31）** — https://github.com/QW351784/QWGuard/releases/tag/v1.4.0
>
> **多编程语言版 32 位兼容发布：v1.4.0-multilang（2027-01-02）** — Windows 8+ x86/x64 安装器与便携包、Linux amd64/arm64/i386 tar.gz 与 deb：https://github.com/QW351784/QWGuard/releases/tag/v1.4.0-multilang
> 已上传 Windows x64 安装器（标准版/task4 版）、Windows ARM64 安装器、Linux amd64/arm64 tar.gz/deb、macOS x64/arm64 zip/dmg、HarmonyOS PC arm64 HAP，并附 `RELEASE-MANIFEST.json`、`SHA256SUMS.txt`、`RELEASE-VERIFICATION.txt` 与签名状态文件；发布校验门禁已通过，且已在 Windows runner 对已发布标准版与 task4 两个安装器实跑安装、注册表落盘、启动存活与卸载清理并 PASS。
> 本次交付范围已完成（表 1-4、两项已知缺陷修复、v1.4.0 发布与发布验收）；付费 EV/WHQL/ELAM 证书、真实硬件/真机验收、厂商私有云协议样本等条件项已移出本次范围，不计入剩余进度。安装器为 `unsigned-skipped`、驱动为 CI 测试签名的事实保留说明。

## 两个版本

- **纯 Rust 版（Rust + Flutter）**：沿用既有设计——Rust 核心 + Flutter 界面（Dart/平台 runner），不启用其他语言原生壳；Windows 安装器为 `QWGuard-Setup-1.4.0.exe`。平台：Windows 10/11 x64/ARM64、Linux x64/ARM64、macOS x64/ARM64（Flutter 官方只支持 64 位，不含 Win8/32 位/鸿蒙 PC）。
- **多编程语言版**：在 Rust 核心基础上按平台选用原生壳，配置见 `platform/profiles.toml`。
  - **Windows 8 / 8.1 / 10 / 11**：`x86 (32 位)` 与 `x64` 使用 **C++ Win32 兼容壳**（`shells/windows-win32`，静态 CRT，不依赖 .NET/WinUI3/Flutter 运行时；默认 GDI 原生控件），安装器 `QWGuard-MultiLang-Win8-x86-Setup-1.4.0.exe` / `QWGuard-MultiLang-Win8-x64-Setup-1.4.0.exe`，另有便携 zip。
  - **Windows 10/11 x64/ARM64**：C# / .NET 10 WinUI3 壳（`shells/windows-winui3`），保留 D3D12 默认、D3D11 降级。
  - **Windows 7 SP1 x86/x64（Legacy 兼容线）**：`build-windows-legacy.yml` 的 `win7` 任务，C++ Win32 壳 + Rust 核心（`*-win7-windows-msvc`、`build-std`、静态 CRT、子系统 6.01）；Rust 核心按 `win7-compat` 特性构建，不含静态 SRW/CondVar，也不依赖 `d3dcompiler_47.dll`；产出便携 zip 与 Inno Setup 安装器（`MinVersion=6.1`）。
  - **Windows XP SP3 x86 / XP x64（Legacy 实验线）**：MinGW-w64 交叉编译 C++17 Win32 壳 + C++ 兼容核心 `legacy_core.cpp`（导出与 Rust 核心相同的 11 个 C ABI 函数），屏蔽 Vista+ 条件变量导入，PE 子系统 x86 5.01 / x64 5.02；产出便携 zip 与 NSIS XP 兼容安装器 `QWGuard-MultiLang-WinXP-{x86,x64}-Setup-1.4.0.exe`（安装/注册表/自检/卸载冒烟）。
  - **Windows Vista（NT 6.0）x86/x64**：`build-windows-legacy.yml` 的 `vista` 任务，复用 MinGW C++17 Win32 壳与 Legacy 核心，PE 子系统 6.00，产出 `QWGuard-MultiLang-Vista-{x86,x64}` 便携 zip 与 NSIS 安装器 `Setup-1.4.0.exe`，并在 windows-latest 运行安装/自检/卸载冒烟（`windows_min=6.0`）。
  - **Linux x86 (32 位) / x64 / ARM64**：Rust GTK4 原生壳（`shells/linux-gtk4`），提供 tar.gz + deb（x86 为 `i386` 包）。
  - **macOS x64/ARM64**：Rust + Swift SwiftUI 壳（`shells/macos-swiftui`，macOS 14+）；macOS 无 32 位系统支持。
  - **HarmonyOS PC ARM64**：Rust 核心 + ArkTS/ArkUI 壳（`shells/harmonyos-pc`），HAP 已随 v1.4.0 发布，未真机验证。
  - **PYAS 3.7.7 本地规则/模型导入**：新增 FFI `pyas_import(path)` 与 `pyas_import_status()`（`native/src/pyas_update.rs`），从本机合法安装/解包的 PYAS 目录导入更新后的 YARA 扩展规则（A1/B1，经 YARA-X 试编译后热重载）、驱动防护规则 JSON（保存规范化副本并统计分类）及新版 ONNX 机学模型/特征表（保存到本机规则目录并记录 SHA-256）；另在 `DEFAULT_YARA` 增加 13 条自有写法规则覆盖 PYAS 3.7.7 新增行为，`QW_BUILTIN_YARA_REV=4`；新增 `pyas_check_process(exe, cmdline)` FFI，实时防护在发现新进程时按导入的驱动规则 `DynamicRules` 的 Process/Execute 项匹配并生成事件（命中高优先级规则可自动结束进程）；新增纯 Rust 机学推理模块 `native/src/pyas_ml.rs`，解析 `Pefile_General_T1.onnx` 的 LightGBM `TreeEnsembleClassifier` 并按 `features.json` 提取 PE 特征，提供 `pyas_ml_scan(path)` FFI 与 `pyas_ml`/`ml` 查杀引擎，已接入深度查杀复核。不随仓库再分发第三方规则/模型文件。

目录：
- `app/` Flutter 工程（Windows/Linux/macOS 平台目录已生成）
- `native/` Rust 底层（已编译验证，导出 7 个 FFI 函数）
- `build_windows.ps1` 一键构建脚本
- `.github/workflows/build-windows-task4.yml` 打 Rust SFX 单文件安装器（卸载项、快捷方式、D3D12 探测）

---

## 一、当前完成情况

### Rust 底层（已实测）

`native` 已在本机 `cargo build --release` 通过，并用 ctypes 调用验证：

```
ping            -> 20261120        自检通过
get_hardware_info -> 0             真实读到 CPU 型号/负载/内存/磁盘
scan_cleanup      -> 0             扫出可清理项与体积
execute_cleanup   -> 0             dry-run 模式正常，只统计不删除
```

导出函数：

| 函数 | 说明 |
|---|---|
| `ping()` | 自检，返回固定值 20261120 |
| `get_hardware_info(buf, len)` | 硬件 JSON；温度取不到则**不输出该字段** |
| `scan_cleanup(buf, len)` | 清理扫描，返回分类/路径/体积/是否默认勾选 |
| `execute_cleanup(json, dry_run)` | 执行清理；含系统关键目录护栏 |
| `scan_file(engine, path, buf, len)` | Defender / YARA 走子进程，特征库与启发式在 Rust 进程内 |
| `launch_external(name, buf, len)` | 唤起火绒 / PYAS |

约束：
- 返回 0 成功、-1 参数错、-2 缓冲区不足、-3 执行失败
- 缓冲区内为 UTF-8 JSON，末尾自动补 `\0`

### 查杀 / 清理增强（2026-12-19，参考 360 / 火绒 / PYAS 静态逆向）
- 启动项 / 持久化查杀：`scan_by_mode("startup")` / `persistence_scan`（Windows Run/RunOnce/Winlogon/启动目录/计划任务；Unix autostart/systemd/crontab/LaunchAgents），查杀页「启动项查杀」
- YARA：内置规则扩到 26 条；支持 `rules/yara_custom/` 自定义规则与 `yara_import`，查杀页「导入 YARA 规则」
- 清理：winapp2.ini 兼容规则导入与匹配（`winapp2_import` / `winapp2_status`）、内置 Windows 清理类目扩到 24 类、着色器/浏览器多用户缓存、占用进程提示；修复 Firefox Profiles 误删风险
- 云查杀：`cloud_cache_clear` 清缓存；多命中逐条隔离/信任处理；只发 SHA-256
- 防御体检：`defense_audit` / 查杀页「防御体检」（Defender/防火墙/UAC/Secure Boot/VBS/HVCI、Linux ASLR/AppArmor、macOS Gatekeeper/SIP/FileVault）
- 统一云查杀：`cloud_multi_enabled` 合并 PYAS + VirusTotal + 通用接口，多源一致才直接判毒；VT 1~2 家报毒降为可疑，降低误杀
- 信任区加固：禁止把整盘或系统关键目录加入白名单
- 详细说明：`docs/av-scan-cleanup-integration.md`

### Flutter 界面（已在 CI 六平台编译）

- iOS 27 液态玻璃材质，浅色/深色两套同一套玻璃逻辑
- 澎湃 OS 4 布局：大圆角、宽留白、侧边栏展开/收起、页面切换缩放淡入
- 弥散光斑随明暗切换配色
- 首次启动引导：浅色 / 深色 / 跟随系统 + 中英文切换（默认中文）
- 四个页面：硬件检测、系统清理（勾选 + 预演 + 二次确认）、病毒查杀、工具合集
- FFI 全部走 `Native` 桥，DLL 缺失时界面不崩，返回可读错误
- 悬浮玻璃 Dock、粒子层、折射层（边缘色散 + 扫光 + 镜面高光）
- 无边框圆角窗口（window_manager）+ 自绘标题栏
- 悬浮监控浮层（CPU/内存/GPU/温度/NPU，DIY，默认关）
- 桌面级置顶监控窗口：`desktop_multi_window` 第二引擎窗口 + Rust `set_topmost`（已交叉检查 Windows 目标编译）
- 五语言：简体中文（默认）/ 繁體中文 / English / 日本語 / 한국어
- 查杀引擎：**QW 安全电脑管家 · 查杀引擎** —— 四个子引擎（Defender / 特征库 / 启发式 / YARA）合并为一个整体，全部内置、用户零安装；另有火绒 hrscan / PYAS 外部唤起（可选）
- 无档位：只有一个「深度查杀」，四子引擎固定全开并发，并发数 = CPU 逻辑核数；显卡不参与查杀判定
- 动画全部可在设置关闭，默认全开：玻璃、实时模糊、折射、扫光带、粒子、光斑漂浮、Dock 弹簧、页面切换、按钮按压、卡片入场、辉光呼吸、背景动态流光
- 动态取色：启动时读取 Windows DWM 系统强调色作为 Material 3 种子色；字体全局加极轻柔边阴影
- 严格模式：密码保护开启后默认启用，设置项、清理、查杀、隔离区添加/恢复/删除逐项验密码；后台自动清理/隔离在严格模式下不静默执行
- 隔离沙盒：隔离库样本可按需解密到 `<配置目录>/sandbox/<id>`，校验 SHA-256 后在受限用户态沙盒中限时运行（12 秒超时，最小化环境变量，独立 profile/temp 目录，日志尾部保留 8KB，最多保留 20 条运行历史），支持重建与销毁沙盒，恢复/删除/清空隔离项时同步清理；该沙盒用于行为观察，不是虚拟机，不阻断网络与内核
- 配置加密备份与导入（.qwbk）：设置页「配置与数据」可全量打包配置目录数据与 Flutter 设置项（主题/语言等），用 PBKDF2-HMAC-SHA256（120000 轮）+ AES-256-GCM 64KB 分块（沿用 QQT2 AAD 绑定）加密保存；导入先校验密码、清单与 SHA-256，再按 设置与凭据 / 安全策略与白名单 / 隔离库 / 规则与模型 / 备份 / 其他 分类勾选恢复，失败自动回滚并写回界面设置
- QW 插件中心（.qwp）：工具合集右上角玻璃按钮「QW 插件」打开插件中心，显示已安装数量与列表、居中玻璃「导入插件」入口；安装前校验插件清单（plugin.json files 大小+SHA-256）、版本号、最低管家版本，拒绝同版本重装与降级，支持卸载
- 首页磁吸卡片与主题切换动画：首页查杀/清理/状态等卡片升级为微式磁吸卡片（3D 透视跟随指针倾斜、柔光高光与描边随指针移动；按下时由弹簧-阻尼物理引擎驱动下凹：按压点在哪就往哪凹，按得越久/压力越大凹得越深，单轴倾角上限 8°、深度有上限，松手回弹，低占用模式自动降级为静态玻璃卡）；明暗主题切换升级为「日月食」扩散光波动画，Dock 新增主题快捷切换按钮

> Windows x64/ARM64、Linux x64/ARM64、macOS x64/ARM64 已在 GitHub Actions 构建通过；安装器冒烟覆盖安装、卸载项、快捷方式启动与应用存活。

---

## 二、在 Windows 上跑起来

### 1. 环境
- Flutter SDK（3.19+，开启 Windows 桌面支持）
- Visual Studio 2022 + C++ 桌面开发组件
- Rust（stable，`x86_64-pc-windows-msvc`）

### 2. 生成 Windows 平台目录

```powershell
cd app
flutter create --platforms=windows .
```
该命令只补 `windows/` 等平台目录，不会覆盖 `lib/`。

### 3. 编译 Rust

```powershell
cd ..\native
cargo build --release
copy target\release\toolkit_native.dll ..\app\build\windows\x64\runner\Release\
```

### 4. 运行 / 打包

```powershell
cd ..\app
flutter run -d windows --enable-impeller
flutter build windows --enable-impeller
```

或直接跑根目录的 `build_windows.ps1`。

---

## 三、已知限制（诚实说明）

1. **Mica 云母**：用 `flutter_acrylic` 调用；若云母透不出来，说明 runner 需要透明化处理，此时界面会退回自带的渐变背景（不影响功能）。Win10 自动退回普通背景。
2. **硬件温度**：依赖系统传感器接口，桌面机/虚拟机常常拿不到。拿不到时字段直接不输出，界面不显示该项（符合需求）。
3. **YARA**：`yara64.exe`（YARA 官方 4.6.0 win64，BSD-3-Clause，2.4MB 静态单文件）随包放在 exe 旁的 `yara\` 目录，规则为 18 条自研 `qw_basic.yar`。运行时优先查内置路径，用户装没装都不影响。ClamAV 因国内病毒库站点不可达（实测 403）已整体移除，不留空壳引擎。
4. **PYAS**：没有命令行与 SDK，只能唤起主程序，拿不到扫描结果回传。
5. **火绒**：`hrscan.exe` 路径因版本而异，代码里已列常见路径，找不到时提示未安装。
6. **winapp2.ini**：当前内置了常用规则（Chrome/Edge/Firefox/微信/QQ），如需全量规则库，把 `winapp2.ini` 解析器接进 Rust 即可。

---

## 三之二、ARM64 版：已构建

Flutter 官方 Windows 归档仍只带 x64 Dart SDK，但 3.50.2 的引擎仓库已有 `windows-arm64` 包。构建时用 x64 Flutter SDK 补 ARM64 引擎，并让 `cl/lib/link` 走 `Hostarm64\arm64`，即可产出原生 PE32+ AArch64。

当前已产出：

- Windows ARM64：`QWGuard.exe`、`toolkit_native.dll` 均为 PE32+ AArch64，29.1 MB。
- Linux ARM64：ELF 64-bit ARM aarch64，29.2 MB。
- macOS ARM64：Mach-O arm64，已随 SwiftUI 壳交付。

`.github/workflows/build-windows-arm64.yml` 保留为手动触发，构建细节见 `docs/platform-matrix.md`。

---

## 三之三、安装包

当前交付 `QWGuard-Setup-task4.exe`：Rust SFX 外壳 + Flutter 安装界面，单个 exe，装到用户选择目录，写 `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\QWGuard` 卸载项，建开始菜单/桌面快捷方式。

> Flutter 的 Windows runner 按 `pubspec.yaml` 的 `name` 出 exe，CI 构建后会重命名为 `QWGuard.exe`。

---

## 四、范围与完成度

本次可执行范围完成度 **100%**：表 1-4、源码备份、Windows x64 双路径补丁、多平台构建、多语言安装器、D3D12 默认与 task4 D3D11 降级、两项真机缺陷修复、v1.4.0 发布与发布验收均已完成。

按用户要求移出本次范围、不再计入剩余进度：付费 EV/WHQL/ELAM 证书及微软审核、真实 GPU/VT-x/Win7–8.1/鸿蒙真机验收、360/火绒/腾讯私有云协议样本、需 VT-x 真机的 HVM 全系统根模式与自保护策略。

## AI 代理（MCP，只读）

安装目录内附带 `qw_mcp.exe`，可通过 stdio 被 Claude Desktop / Cursor 等支持 MCP 的 AI 客户端拉起：

```json
{
  "mcpServers": {
    "qwguard": {
      "command": "C:\\Program Files\\QWGuard\\qw_mcp.exe"
    }
  }
}
```

只开放六个只读工具：安全状态、硬件指标、清理预览、隔离库列表、白名单、单文件扫描。不开放删除、隔离、改设置，AI 无法直接动用户文件；严格模式不会被 MCP 绕过。

---

## 运行库补全（工具箱第十个工具）

工具箱里的「运行库补全」先扫本机 VC++ / DirectX 组件，缺什么补什么。

两个底层工具都是原版，不拆不改：

- `VisualCppRedist_AIO_x86_x64.exe` —— abbodi1406/vcredist，GitHub 开源，管 VC++ 2002~2026 全套 + VB 运行库 + UCRT；静默参数 `/ai`
- `DirectX Repair.exe` —— 原版 exe，只外部调用，管 DirectX 9 / XInput / 着色器编译组件；静默参数 `/silent`

放在 `vendor/runtime/`，安装时复制到 `<安装目录>/runtime/`。

该目录可放一个 `tools.json` 登记哈希，有清单就严格比对、对不上拒绝执行，没清单放行但提示未校验：

    {
      "VisualCppRedist_AIO_x86_x64.exe": "<sha256>",
      "DirectX Repair.exe": "<sha256>"
    }

分工：VC++ 一律走 AIO，DirectX 走 Repair，两边不重叠，避免抢注册表。

---

## 借鉴与致谢

谢谢下面这些团队的支持：

- **Windows Defender 查杀引擎** — Microsoft · 命令行 MpCmdRun
- **YARA 规则引擎（内置）** — VirusTotal · BSD-3-Clause · https://github.com/VirusTotal/yara
- **火绒安全 hrscan** — 火绒安全 · https://www.huorong.cn
- **PYAS 引擎** — 外部集成，日志回传
- **VisualCppRedist AIO**（VC++ 2002~2026 全套 + VB6 + UCRT）— abbodi1406 · https://github.com/abbodi1406/vcredist
- **DirectX Repair 增强版**（DirectX 9 / XInput / 着色器编译组件修复）— zysoftware · https://www.zysoftware.top
- **Flutter / Rust** — 界面与底层框架

漏了谁、写错了谁，提 issue，我立刻补上。

---

**酷安作者账号：QW123456780**

---

### 支持作者

作者制作维护不容易，爱心捐款，一杯奶茶价钱，就是作者继续维护更新的动力。

<img src="app/assets/donate_qr.png" alt="微信赞赏码" width="240">
