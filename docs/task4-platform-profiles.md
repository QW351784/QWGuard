# 第 4 项：多语言、多平台、多 UI 框架选型

## 2027-01-02 多编程语言版 32 位与 Windows 8+ 兼容扩展

- **Windows 兼容档位**：新增 `shells/windows-win32`（C++17 Win32 原生壳，GDI 控件、静态 CRT `/MT`、Rust 核心通过 `GetProcAddress` 动态加载）。`windows-x86-win32`（`x86` 32 位）与 `windows-x64-win32` 打包为 `QWGuard-MultiLang-Win8-{x86,x64}-Setup-1.4.0.exe` 及便携 zip，manifest 声明 Windows 8/8.1/10/11 `supportedOS`，`MinVersion=6.2`；Rust 核心用 `i686-win7-windows-msvc` / `x86_64-pc-windows-msvc` + `build-std` 双路径同步补丁（Win10/11 走动态解析 SRWLOCK，Win8/旧系统走 CRITICAL_SECTION + 信号量），PE 子系统版本 ≤ 6.2，导入表无静态 SRW/CondVar。
- **Linux 32 位**：`linux-x86-gtk4` 使用 `i686-unknown-linux-gnu`，Ubuntu 24.04 安装 `libgtk-4-dev:i386` + `gcc-multilib`，产出 `QWGuard-MultiLang-Linux-i386-1.4.0.tar.gz` 与 `.deb`（`Architecture: i386`）。
- **Windows 10/11 64 位档位**：WinUI3（C#/.NET 10）继续覆盖 x64/ARM64，不替代 Win8 兼容档；纯 Rust + Flutter 主版保持 64 位多平台（Flutter Windows 仅 x64/ARM64、不支持 Win8/32 位）。
- **32 位范围**：Windows x86（Win8+）与 Linux i386；macOS 自 10.15 起无 32 位运行环境，SwiftUI 需 macOS 14+；HarmonyOS PC 当前仅 ARM64。
- **Windows 7 SP1 兼容线（Legacy）**：`build-windows-legacy.yml` 的 `win7` job 使用 Rust `i686-win7-windows-msvc` / `x86_64-win7-windows-msvc` + `build-std` + 静态 CRT + 子系统 6.01，C++ Win32 壳；Rust 核心以 `--features win7-compat` 构建（`gpu_stub.rs` 替代 wgpu，屏蔽静态 SRW/CondVar 与 `d3dcompiler_47.dll` 导入，GPU 加速查杀回退 CPU）；产出 `QWGuard-MultiLang-Win7-{x86,x64}` 便携包与 `Setup-1.4.0.exe` 安装器（`MinVersion=6.1`）。
- **Windows XP SP3 x86 / XP x64 兼容线（Legacy 实验）**：MinGW-w64 交叉编译（`i686-w64-mingw32-g++-win32` / `x86_64-w64-mingw32-g++-win32`），C++17 Win32 壳 + `legacy_core.cpp` C++ 兼容核心，导出 11 个 C ABI 函数；`winxp_compat.cpp` 本地替换条件变量导入，PE 子系统 x86 5.01 / x64 5.02，仅依赖 KERNEL32/USER32/GDI32/COMCTL32/SHELL32/ADVAPI32/msvcrt；`xp-smoke` 在 windows-latest 实跑自检 PASS；提供便携 zip 与 NSIS XP 兼容安装器 `QWGuard-MultiLang-WinXP-{x86,x64}-Setup-1.4.0.exe`（NSIS 3 stub 子系统 4.0，支持 XP SP3 / XP x64；已完成安装、注册表落盘、自检、卸载清理冒烟）。
- **Windows Vista（NT 6.0）x86/x64**：`build-windows-legacy.yml` 新增 `vista-build` / `vista-smoke`，复用 MinGW C++17 Win32 壳与 `legacy_core.cpp`，`_WIN32_WINNT=0x0600`、PE 子系统 6.00，校验禁止 Win7+/Win8+ 静态导入，并在 windows-latest 实跑 `--self-check`（`windows_min=6.0`）；产出 `QWGuard-MultiLang-Vista-{x86,x64}` 便携 zip 与 NSIS 安装器，并在 windows-latest 做安装/自检/卸载冒烟。

更新时间：2026-12-19（版本 1.4.0）

1.4.0 核对：`platform/profiles.toml` 全部档位 ready，含 Windows 安装器 `default_renderer = d3d12`、`fallback_renderer = d3d11`；Flutter 档为 Impeller 单渲染（D3D12，不设兜底），WinUI3/GTK4/SwiftUI 档与五语言字典均已就绪。剩余仅真机验收与发布签名。

## 1.2.0 记录

更新时间：2026-12-12
状态：主体完成。第 3 项已产出 Windows x64/ARM64、Linux x64/ARM64、macOS x64/ARM64 六个平台产物；第 4 项三套原生壳与五语言已完成，并通过 WinUI3 #5、GTK4 #9、macOS #6 构建；剩 D3D12 真机验收、Win7/8.1 真机记录与发布签名。

## 当前进展

- 平台选型配置：`platform/profiles.toml`，校验工作流 Validate platform profiles #1 已通过。
- Windows 渲染探测：`installer/detect-render.ps1`，在 windows-latest 上探测与 OutFile 两条路径通过。
- 安装器外壳：`native/src/bin/qw_setup.rs` 解压后执行探测，默认 d3d12，探测失败注入 `QWGUARD_RENDER=d3d11`。
- Windows 入口：`app/windows/runner/main.cpp` 缺省 D3D12；仅当 `render-backend.txt` 或 `QWGUARD_RENDER` 为 d3d11 时禁用 Impeller，走 D3D11。
- Windows 安装器构建：Build Windows task4 installer 已多次成功；最新 #28（main，19 分 5 秒）包含卸载注册项、CIM 探测兜底和 Rust std 双路径补丁，补丁导入检查与安装/卸载冒烟通过，产出 `QWGuard-Setup-task4.exe`。
- Flutter 语言：`app/lib/i18n.dart` 已有简中、繁中、英、日、韩五套核心字典；`AppSettings.lang()` 首次启动按系统区域自动选语言，已提交。
- ARM64 构建：Windows ARM64 #6 成功 19 分 50 秒，产物 `qwguard-windows-arm64` 29.1 MB，PE32+ AArch64；Linux ARM64 #7 成功 10 分 9 秒，产物 `qwguard-linux-arm64` 29.2 MB，ELF aarch64。
- WinUI 3 壳层：x64/ARM64 均构建通过，工作流内 PE machine 校验通过；已接 Rust 核心，工具页、硬件页和清理/查杀/设置页可用。
- GTK4 壳层：Build Linux GTK4 shell #1 成功 2 分 10 秒；x64 223 KB、ARM64 206 KB。
- SwiftUI 壳层：x64/ARM64 均构建通过并已交付，已接 Rust 核心。
- `platform/profiles.toml` 所有档位均为 `ready`；WinUI3/GTK4/SwiftUI 已接 Rust 核心。

## 选型矩阵

| 平台 | 架构 | 语言 | 应用框架 | UI 框架 | 渲染引擎 | 降级 |
|---|---|---|---|---|---|---|
| Windows 10/11 | x64/ARM64 | Rust + C# | .NET 10 | WinUI 3 | D3D12 | D3D11 |
| Windows 10/11（Flutter 档） | x64/ARM64 | Rust + Dart | Flutter | Flutter Widgets | Impeller / D3D12 | D3D11 |
| Windows 8/8.1/10/11（兼容档） | x86/x64 | Rust + C++ | Win32 | Win32 原生控件 | GDI | 无 |
| Linux | x86/x64/ARM64 | Rust | gtk-rs | GTK4 + libadwaita | Vulkan | OpenGL |
| macOS | x64/ARM64 | Rust + Swift | SwiftUI | SwiftUI | Metal | 无 |

说明：第 4 项不是把第 3 项的 Flutter UI 改掉，而是在同一 Rust 核心之上增加平台原生档位；每个平台只选一个默认档，安装包按平台分发。

## 多语言

首批语言：简体中文（默认）、繁体中文、英文、日文、韩文。
Flutter/WinUI3/GTK4 共用 `shells/shared/i18n.json` 五语言键；SwiftUI 内置同源五语言字典。语言按系统区域自动选择，安装器允许覆盖。

## Windows 安装器渲染策略

1. 默认请求 D3D12。
2. 安装前探测：先用 `Get-CimInstance Win32_VideoController` 确认物理显卡，再用 `D3D12CreateDevice` 申请 D3D12 设备；CIM 查询失败按“未知”继续探测，不再直接降级。
3. 探测失败时写入 render-backend.txt=d3d11，并注入 QWGUARD_RENDER=d3d11。
4. 第 3 项安装包不携带探测脚本，因此保持 Impeller 单路径、不降级；第 4 项才启用 D3D11 兜底。

## 范围结论

本次可执行范围完成度 100%：表 1-4、两项已知缺陷修复、v1.4.0 发布与双安装器冒烟均完成。真实 GPU/VT-x/Win7–8.1/鸿蒙真机验收、付费 EV/WHQL/ELAM 证书及厂商私有云协议样本已移出本次范围，不再计入剩余进度。


## 2027-01-02 PYAS 3.7.7 更新内容移植

- 新增 `native/src/pyas_update.rs`：`pyas_import(path)` 从用户本机 PYAS 安装/解包目录导入 3.7.7 的 `Rules_General_A1.yar`、`Rules_General_B1.yar`（经 YARA-X 编译校验后进入自定义规则并热重载）、`Rules_Driver_P1.json`（JSONC 尾逗号清洗后保存并分类统计）与 `Pefile_General_T1.onnx`/`features.json`（保存并记录 SHA-256/特征数）；`pyas_import_status()` 读取导入清单。第三方文件只在用户本机导入，不随 QWGuard 再分发。另新增 `pyas_check_process(exe, cmdline)` 与实时进程监控接入：按 `DynamicRules` 的 Process/Execute 规则做通配符匹配（支持 `\Device\HarddiskVolume*` 路径归一和 InitiatorExclude/TargetExclude），命中后生成“驱动规则”事件，高优先级/`Kill` 规则在开启拦截时可自动结束进程。新增 `native/src/pyas_ml.rs`：纯 Rust 解码 ONNX `TreeEnsembleClassifier`（350 棵树）并按 features.json 提取 PE 头/节区/叠加层/字节与字符串直方图/导入导出 CRC32 桶等 5414 维特征，`pyas_ml_scan(path)` FFI 与 `pyas_ml` 引擎已接入，模型文件仍由用户本机通过 `pyas_import` 导入。
- `DEFAULT_YARA` 升级到 `QW_BUILTIN_YARA_REV=4`，新增 13 条 QW 自有规则，覆盖新版规则涉及的恢复破坏勒索、截屏邮件窃密、浏览器凭据库、挂起映像替换、LNK/WSH/PS 编码加载、Defender 排除项篡改、Linux 批量解包执行、安装器载荷链等行为。
