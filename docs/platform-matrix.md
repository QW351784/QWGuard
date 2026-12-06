# QWGuard 1.2.0 多平台构建矩阵

更新时间：2026-12-07

## 已确认（run #3）

工作流：Build Rust + Flutter multi-platform #3
状态：Success，总时长 51 分 9 秒，Flutter 3.50.2。

| 平台 | 架构 | 状态 | 产物 | 大小 |
|---|---|---|---|---|
| Windows 10/11 | x64 | 构建通过 | qwguard-windows-x64 | 510 MB |
| Linux | x64 | 构建通过 | qwguard-linux-x64 | 429 MB |
| macOS | x64 | 构建通过 | qwguard-macos-x64 | 1.03 GB |
| macOS | ARM64 | 构建通过 | qwguard-macos-arm64 | 1.02 GB |

## 阻塞

Windows ARM64、Linux ARM64：Flutter 3.50 官方稳定版发布索引中只有 Linux/Windows x64 包，没有 ARM64 包。subosito/flutter-action 在 ARM64 runner 上无法解析 stable + arm64，任务在 Setup Flutter 阶段退出。

不能把 x64 Flutter 包当作 ARM64 原生构建；需要自建 Flutter ARM64 SDK，或等 Flutter 官方发布对应归档。

## 渲染

Windows：app/windows/runner/main.cpp 强制 ImpellerSwitch::Enabled，保留 Impeller 单渲染路径。
Linux：app/linux/runner/my_application.cc 设置 fl_dart_project_set_enable_impeller(project, TRUE)。
macOS：app/macos/Runner/Info.plist 增加 FLTEnableImpeller=true。

Windows 的 D3D12 默认后端仍取决于 Flutter 引擎自身能力；当前没有在 runner 层硬编码 D3D11 兜底。

## 下一步

1. 第 3 项：单独处理 Windows/Linux ARM64；优先自建 Flutter ARM64 SDK，失败则明确记录上游阻塞，不伪称完成。
2. 第 4 项：建立多语言、多平台、多 UI 框架选型矩阵，并实现 Windows 安装器 D3D12 默认、D3D12 不可用降 D3D11。
