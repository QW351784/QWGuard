# 第 4 项：多语言、多平台、多 UI 框架选型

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
| Windows 10/11（Flutter 档） | x64 | Rust + Dart | Flutter | Flutter Widgets | Impeller / D3D12 | D3D11 |
| Linux | x64/ARM64 | Rust | gtk-rs | GTK4 + libadwaita | Vulkan | OpenGL |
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

## 下一步

1. 在真实 Windows 10/11 GPU 机器跑 `QWGuard-Setup-task4.exe`，确认 `render-backend.txt` 为 `d3d12`、Impeller D3D12 窗口可创建、应用存活。
2. 在无独显 Windows 10/11 机器验证 D3D11 降级与快捷方式启动。
3. Rust std 双路径补丁已接入正式 x64 构建，并通过 #27/#28 导入表校验；后续补 Win7/8.1 真机记录。
4. 安装器代码签名与 SmartScreen 信誉（发布硬化，非功能阻塞）。
