# QWGuard 1.2.0 多平台构建矩阵

更新时间：2026-12-07 17:05

## 已确认（run #3）

工作流：Build Rust + Flutter multi-platform #3
状态：Success，总时长 51 分 9 秒，Flutter 3.50.2。

| 平台 | 架构 | 状态 | 产物 | 大小 |
|---|---|---|---|---|
| Windows 10/11 | x64 | 构建通过 | qwguard-windows-x64 | 510 MB |
| Linux | x64 | 构建通过 | qwguard-linux-x64 | 429 MB |
| macOS | x64 | 构建通过 | qwguard-macos-x64 | 1.03 GB |
| macOS | ARM64 | 构建通过 | qwguard-macos-arm64 | 1.02 GB |


## 最新进展（2026-12-07 17:05）

### Linux ARM64

Build Linux ARM64 #7 成功，10 分 9 秒，产物 `qwguard-linux-arm64` 29.2 MB，SHA-256 `57087244fba5d594a939f89b71b9b5ab82f47ca8fc36ac0d0209d8917056db0a`。本地产物 `system_toolbox` 与 `libapp.so` 均为 ELF 64-bit ARM aarch64。

关键修复：官方 Linux Flutter 归档只带 x64 Dart，qemu 跑 Dart JIT 会 SIGSEGV；改为在 Flutter 缓存里替换为 ARM64 Dart SDK 3.14.2，删掉 flutter_tools 快照重建，Flutter 工具原生运行。

### Windows ARM64

Flutter ARM64 AOT 已打通；#5 失败在 `accessibility_manager.obj` 的 LNK1112：x64 object 链进 ARM64。已修 Flutter `visual_studio.dart`，原生资产编译强制 `Hostarm64\arm64` 的 cl/lib/link 与 `vcvarsarm64.bat`。#6 正在构建，尚未出 artifact。

## 剩余问题

Windows ARM64 仍需等 #6 链接与 staging 结果；Linux ARM64 已解决。官方 x64 Flutter 归档不能直接当 ARM64 原生 SDK，Linux 已用 ARM64 Dart 替换，Windows 已用 ARM64 引擎包 + MSVC ARM64 工具链。

## 渲染

Windows：app/windows/runner/main.cpp 强制 ImpellerSwitch::Enabled，保留 Impeller 单渲染路径。
Linux：app/linux/runner/my_application.cc 设置 fl_dart_project_set_enable_impeller(project, TRUE)。
macOS：app/macos/Runner/Info.plist 增加 FLTEnableImpeller=true。

Windows 的 D3D12 默认后端仍取决于 Flutter 引擎自身能力；当前没有在 runner 层硬编码 D3D11 兜底。

## 下一步

1. 第 3 项：Windows ARM64 #6 出 artifact 后做 PE ARM64 校验；Linux ARM64 已通过。
2. 第 4 项：补齐 WinUI 3、GTK4、SwiftUI 壳层，并在真实 Windows 10/11 验证安装器与 D3D11 降级。
