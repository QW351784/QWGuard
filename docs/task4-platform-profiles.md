# 第 4 项：多语言、多平台、多 UI 框架选型

更新时间：2026-12-07
状态：进行中。第 3 项已产出 Windows x64/ARM64、Linux x64/ARM64、macOS x64/ARM64 六个平台产物；本项继续补原生 UI 档位与真实机验证。

## 当前进展

- 平台选型配置：`platform/profiles.toml`，校验工作流 Validate platform profiles #1 已通过。
- Windows 渲染探测：`installer/detect-render.ps1`，在 windows-latest 上探测与 OutFile 两条路径通过。
- 安装器外壳：`native/src/bin/qw_setup.rs` 解压后执行探测，默认 d3d12，探测失败注入 `QWGUARD_RENDER=d3d11`。
- Windows 入口：`app/windows/runner/main.cpp` 缺省 D3D12；仅当 `render-backend.txt` 或 `QWGUARD_RENDER` 为 d3d11 时禁用 Impeller，走 D3D11。
- Windows 安装器构建：Build Windows task4 installer #1 成功，14 分 52 秒，产出 `QWGuard-Setup-task4.exe` 165 MB。
- Flutter 语言：`app/lib/i18n.dart` 已有简中、繁中、英、日、韩五套核心字典；`AppSettings.lang()` 首次启动按系统区域自动选语言，已提交。
- ARM64 构建：Windows ARM64 #6 成功 19 分 50 秒，产物 `qwguard-windows-arm64` 29.1 MB，PE32+ AArch64；Linux ARM64 #7 成功 10 分 9 秒，产物 `qwguard-linux-arm64` 29.2 MB，ELF aarch64。
- WinUI 3 壳层：Build Windows WinUI3 shell #1 成功 2 分 7 秒；x64 93.1 MB、ARM64 91 MB，工作流内 PE machine 校验通过。当前是独立最小壳层，尚未接 Rust 核心。
- GTK4 壳层：Build Linux GTK4 shell #1 成功 2 分 10 秒；x64 223 KB、ARM64 206 KB。
- SwiftUI 壳层：Build macOS SwiftUI shell #1 已提交，macOS runner 排队中，尚未出 artifact。
- `platform/profiles.toml` 新增 `shell` 状态：WinUI3/GTK4 四个档位标记为 shell，表示壳层可构建但未完成产品集成。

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
Flutter 档使用 intl/ARB；WinUI 3 使用 .resw；macOS 使用 .strings；Linux 使用 gettext。语言按系统区域自动选择，安装器允许覆盖。

## Windows 安装器渲染策略

1. 默认请求 D3D12。
2. 安装前探测：d3d12.dll 可加载，dxdiag 报告存在 11_0/12_x 功能级别且 WDDM 2.0+。
3. 探测失败时写入 render-backend.txt=d3d11，并注入 QWGUARD_RENDER=d3d11。
4. 第 3 项安装包不携带探测脚本，因此保持 Impeller 单路径、不降级；第 4 项才启用 D3D11 兜底。

## 下一步

1. 在真实 Windows 10/11 虚拟机跑 `QWGuard-Setup-task4.exe`，验证安装、启动、快捷方式和 D3D11 降级。
2. 确认安装后 `render-backend.txt` 持久化到安装目录，快捷方式启动仍保持后端选择。
3. 先做 WinUI 3 壳层最小可运行版，再补 Linux GTK4 与 macOS SwiftUI 壳层。
4. 补 `.resw`、`.strings`、gettext 资源，保持五语言键一致。
