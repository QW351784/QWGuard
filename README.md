# QW 安全电脑管家（Windows）

Flutter（UI）+ Impeller（渲染）+ Rust（底层 DLL）实现的 Windows 安全管家。

目录：
- `app/` Flutter 工程（Dart 代码已完成，平台目录需在 Windows 上生成）
- `native/` Rust 底层（已编译验证，导出 7 个 FFI 函数）
- `build_windows.ps1` 一键构建脚本
- `build_installer.ps1` + `installer/setup.iss` 打 EXE 安装包（卸载清残留）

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

### Flutter 界面（代码已完成，未在本机编译）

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
- 三语言：简体（默认）/ 繁體 / English
- 查杀引擎：**QW 安全电脑管家 · 查杀引擎** —— 四个子引擎（Defender / 特征库 / 启发式 / YARA）合并为一个整体，全部内置、用户零安装；另有火绒 hrscan / PYAS 外部唤起（可选）
- 无档位：只有一个「深度查杀」，四子引擎固定全开并发，并发数 = CPU 逻辑核数；显卡不参与查杀判定
- 动画全部可在设置关闭，默认全开：玻璃、实时模糊、折射、扫光带、粒子、光斑漂浮、Dock 弹簧、页面切换、按钮按压、卡片入场、辉光呼吸、背景动态流光
- 动态取色：启动时读取 Windows DWM 系统强调色作为 Material 3 种子色；字体全局加极轻柔边阴影
- 严格模式：密码保护开启后默认启用，设置项、清理、查杀、隔离区添加/恢复/删除逐项验密码；后台自动清理/隔离在严格模式下不静默执行

> 本机是 Linux 且无 Flutter SDK，Flutter 部分只做了代码编写，**没有编译验证**。首次在 Windows 上跑如遇 API 差异，改一两行即可。

---

## 二、在 Windows 上跑起来

### 1. 环境
- Flutter SDK（3.27+，开启 Windows 桌面支持）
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

### 5. 静态检查与单测

```powershell
cd app
flutter pub get
flutter analyze
flutter test
```

`test/` 下有 47 个用例，覆盖：版本号比较与“同版本重发”判断、安装目录推导
（盘符根 / 已带 QWGuard / 卸载）、字节与间隔格式化、命令行参数解析、三语言包、
动画开关与 `FrameTick`、pubspec / Cargo.toml / 界面文案的版本号一致性，
以及界面文案风格约束（禁用“一键”“极致”“不设防”“敬请期待”等营销腔与情绪化表达）。

当前基线：Flutter 3.50.1 / Dart 3.14.0 上 **0 error、0 warning**，只剩 22 条 info
（`package:flutter/material.dart` 预告废弃、`tray_manager` 旧版 API 提示），
均为框架侧预告，不影响编译与运行。

---

## 三、已知限制（诚实说明）

1. **Mica 云母**：用 `flutter_acrylic` 调用；若云母透不出来，说明 runner 需要透明化处理，此时界面会退回自带的渐变背景（不影响功能）。Win10 自动退回普通背景。
2. **硬件温度**：依赖系统传感器接口，桌面机/虚拟机常常拿不到。拿不到时字段直接不输出，界面不显示该项（符合需求）。
3. **YARA**：`yara64.exe`（YARA 官方 4.6.0 win64，BSD-3-Clause，2.4MB 静态单文件）随包放在 exe 旁的 `yara\` 目录，规则为 18 条自研 `qw_basic.yar`。运行时优先查内置路径，用户装没装都不影响。ClamAV 因国内病毒库站点不可达（实测 403）已整体移除，不留空壳引擎。
4. **PYAS**：没有命令行与 SDK，只能唤起主程序，拿不到扫描结果回传。
5. **火绒**：`hrscan.exe` 路径因版本而异，代码里已列常见路径，找不到时提示未安装。
6. **winapp2.ini**：当前内置了常用规则（Chrome/Edge/Firefox/微信/QQ），如需全量规则库，把 `winapp2.ini` 解析器接进 Rust 即可。

---

## 三之二、ARM64 版：现在编不出来，原因在 Flutter 官方

想编原生 Windows ARM64 版，实测两轮都失败，不是配置问题：

**第一次**，用 `flutter build windows --release --target-platform windows-arm64`：

```
Could not find an option named "--target-platform".
```

`flutter build windows` 根本没有这个参数。

**第二次**，换 GitHub 的 `windows-11-arm` 原生 ARM64 runner（Rust 那边正常，`host: aarch64-pc-windows-msvc`、rustc 1.100.0），挂在装 Flutter 这步：

```
Unable to determine Flutter version for channel: stable version: any architecture: arm64
```

**根因**：查 Flutter 官方发布清单 `releases_windows.json`，751 条 release 里 **arm64 条目为 0 条**，最新 stable `3.50.1` 的 `dart_sdk_arch` 是 `x64`。

官方文档写的 `Windows — arch x64, Arm64, supported 10, 11`，含义是 **ARM64 的 Windows 能运行 Flutter 应用**（走微软 Prism 的 x64 模拟），不是官方发了 ARM64 的 Flutter SDK。没有 ARM64 的 engine（`flutter_windows.dll`），就产不出 ARM64 的 exe。

**当前做法**

- 只发 x64 包，在 Windows 11 ARM64 上通过 Prism 模拟层正常运行，功能不缺，代价是启动和 CPU 密集扫描慢一些
- `.github/workflows/build-windows-arm64.yml` 保留但改为手动触发，文件头写明阻塞原因；等 Flutter 官方发 arm64 SDK 再打开

---

## 三之三、安装包

只发安装版，不产 portable 包：

| 文件 | 说明 |
|---|---|
| `QWGuard-Setup-1.2.0.exe` | 单文件安装器（Rust SFX + Flutter 安装向导），装到 `Program Files\QW 安全电脑管家`，建开始菜单/桌面快捷方式/卸载项 |

> 注意：Flutter 的 Windows runner 是按 `pubspec.yaml` 的 `name` 出 exe 的，原来叫 `system_toolbox.exe`，所以 CI 里构建后会 `Move-Item` 成 `QWGuard.exe`。（依据：https://docs.flutter.dev/reference/supported-platforms）

---

## 四、下一步

1. 在 Windows 上跑通 UI（`flutter create` + `cargo build`）
2. 补 winapp2.ini 全量规则解析
3. 加文件/目录选择器（`file_selector`），扫描路径不用手输
4. 加扫描进度回传（Rust 侧回调 → Dart）
5. Inno Setup 打 `setup.exe`

## AI 代理（MCP）

安装目录内附带 `qw_mcp.exe`，两种接入方式。

**① stdio（默认，推荐）** —— 客户端自己拉起进程，不开端口：

```json
{
  "mcpServers": {
    "qwguard": {
      "command": "C:\\Program Files\\QWGuard\\qw_mcp.exe"
    }
  }
}
```

**② HTTP** —— `qw_mcp.exe --http`（默认端口 39301），只监听 `127.0.0.1`：

```
POST http://127.0.0.1:39301/mcp      JSON-RPC
GET  http://127.0.0.1:39301/health   健康检查
Authorization: Bearer <令牌>
```

令牌在 `%APPDATA%\QWGuard\mcp_token.txt`，首次启动自动生成，Unix 下自动设 600、
Windows 下用 icacls 去掉继承权限，只留给当前用户。要局域网/公网访问必须加
`--allow-remote`（`--bind=0.0.0.0`），没有令牌一律 401。

几条边界：

- **令牌只认请求头** `Authorization: Bearer <令牌>`，不接受 `?token=`（URL 会进代理日志和浏览器历史）
- `/health` 不带令牌只返回 `{"ok":true}`；带令牌才给版本号和工具数，避免被当成指纹
- 并发连接上限 16，超了回 503；单行请求头上限 8KB、最多 64 个头，超了回 431
- 令牌比较是定长比较，不按字节短路；`--token` 只建议临时调试用，会出现在进程列表里
- `POST /mcp` 之外的方法回 405；每条连接 15 秒读写超时

**只读 11 个**：安全状态、硬件指标、清理预览、隔离库列表、白名单列表、单文件扫描、
扫描进度、规则库状态、环境自检、系统版本、联网检查更新（会访问 GitHub，只查不下载）。

**写操作 8 个**：清理、隔离区恢复、隔离区删除、白名单增删、改设置、运行库补全、下载更新包。
全部两段式确认：

1. 第一次调用不带 `confirm_token` —— 只返回 `pending: true`、令牌和动作摘要，**什么都不执行**
2. 第二次带同一个 `confirm_token` 且业务参数一致才执行；令牌单次有效、120 秒过期、与工具名+参数绑定
3. 密码保护开启时，第二次还必须带 `password`：先验密（写入 5 秒一次性授权），再走原生 `require_admin` 闸门

也就是说 AI 不能一次调用就把文件删掉；它必须先把要做什么汇报出来，人再确认第二遍。
严格模式不会被 MCP 绕过。

---


## 体积与性能取舍

- `qw_mcp.exe` 改为**运行时加载** `toolkit_native.dll`（`libloading`），不再静态链整个引擎：
  release 产物从 **19 MB 降到 610 KB**，安装包里少塞一份 YARA-X / zip / AES / sysinfo。
  代价是它必须和 DLL 同目录（安装目录本来就在一起）；DLL 缺失时工具调用返回错误而不是崩溃。
- 安装包 payload 从 PowerShell 的 Deflate 换成 **Zstd 19**（`qw_pack.exe`）：
  同样的 DLL/资源大约 2.5 倍 → 3.5 倍压缩，解压比 lzma 快一个量级，装机不会卡进度条。
- Rust release：`lto = "fat"`、`codegen-units = 1`、`strip = "symbols"`；保留 `panic = "unwind"`，
  因为 FFI 边界靠 `catch_unwind` 兜 panic，换 abort 省的那点体积不值得让一次越界带走整个管家。
- 单文件安装器仍只带一份 Flutter 运行时（主程序和安装向导是同一个 exe，靠 `--setup` 切界面），
  不存在「安装器里再塞一套 Flutter」的重复。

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


## 许可证

本项目以 **GNU General Public License v3.0（GPL-3.0）** 发布，完整文本见 [LICENSE](LICENSE)。
