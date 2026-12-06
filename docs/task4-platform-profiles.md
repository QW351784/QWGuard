# 第 4 项：多语言、多平台、多 UI 框架选型

更新时间：2026-12-07
状态：已启动，未完成。第 3 项保持 Rust + Flutter + Impeller 单一路线，本项提供按平台切换的技术档位，不替换第 3 项产物。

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
2. 安装前探测：d3d12.dll 可加载，且 D3D12CreateDevice 能创建 Feature Level 11_0 设备。
3. 探测失败时写入 render_backend=d3d11，并以 --renderer=d3d11 启动主程序。
4. 不把 D3D11 当作第 3 项的默认兜底；仅第 4 项安装器在 D3D12 不可用时降级。

## 下一步

1. 落地 platform/profiles.toml，作为构建矩阵唯一配置源。
2. 增加 Windows 安装器渲染探测脚本与 SetupApp 参数。
3. 先做 WinUI 3 壳层最小可运行版，再补 Linux GTK4 与 macOS SwiftUI 壳层。
