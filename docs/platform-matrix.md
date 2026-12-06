# QWGuard 1.2.0 多平台构建矩阵

更新时间：2026-12-06

## 已确认

| 平台 | 架构 | 状态 | 产物 |
|---|---|---|---|
| Windows 10/11 | x64 | 构建通过 | `qwguard-windows-x64` |
| Linux | x64 | 构建通过 | `qwguard-linux-x64` |
| macOS | x64 | 构建中 | 待上传 |
| macOS | ARM64 | 构建中 | 待上传 |

## 阻塞

- Windows ARM64、Linux ARM64：Flutter 3.50 官方稳定版发布索引中只有 Linux/Windows x64 包，没有 ARM64 包。`subosito/flutter-action` 在 ARM64 runner 上无法解析 `stable` + `arm64`，任务在 `Setup Flutter` 阶段退出。
- 不能把 x64 Flutter 包当作 ARM64 原生构建；需要自建 Flutter ARM64 SDK，或等 Flutter 官方发布对应归档。

## 渲染

- Windows：`app/windows/runner/main.cpp` 强制 `ImpellerSwitch::Enabled`，保留 Impeller 单渲染路径。
- Linux：`app/linux/runner/my_application.cc` 设置 `fl_dart_project_set_enable_impeller(project, TRUE)`。
- macOS：`app/macos/Runner/Info.plist` 增加 `FLTEnableImpeller=true`。
- Windows 的 D3D12 默认后端仍取决于 Flutter 引擎自身能力；当前没有在 runner 层硬编码 D3D11 兜底。

## 下一步

1. 等 macOS x64/ARM64 结果并下载产物。
2. 把矩阵 Flutter 版本升到最新稳定补丁版（3.50.2）后重跑 x64。
3. 单独处理 Windows/Linux ARM64：优先自建 Flutter ARM64 SDK，失败则明确记录上游阻塞，不伪称完成。
