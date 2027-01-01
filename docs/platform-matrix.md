# QWGuard 多平台构建矩阵

更新时间：2026-12-27（版本 1.4.0，功能提交 `76b4642`，CI 修复 `044ed81`，文档同步 `52ad2c3`）

## 2026-12-27 最新验证

- `76b4642` 触发的 Windows/Linux/HarmonyOS 等工作流全部通过；`Build macOS SwiftUI shell` 在 `76b4642` 上 x64 因 30 分钟超时被截断、arm64 遇 runner 容量不足；`044ed81` 将超时延长到 60 分钟后重跑，x64 34分30秒、arm64 5分53秒均成功。后续 `Test task4 installer` 通过（`uninstall-cleanup-ok=true`）。
- Windows 端新增 VBS/HVCI 防护开关、应用与安装包签名脚本、ELAM 专用证书修复、HVM 状态探针；无 EV 证书时按预期跳过并输出跳过模式文件。
- 本地回归：`cargo test --lib --locked` 86 passed；`tools/check_i18n.py` 1195 条四语一致；`test_native_i18n.dart`、`test_ai_search.dart`、`test_treemap.dart` 全部通过。
- 详细 Windows 状态见 `docs/windows-feature-parity.md`。

## 1.4.0 上一轮验收（2026-12-20，commit `4b5ab2e`）

- 多平台工作流已改为 main 分支相关路径自动触发；推送后 8 路构建全部成功：
  - `50636395341` Build Rust + Flutter multi-platform（Windows x64、Linux x64、macOS x64/ARM64）
  - `50636395277` Build Windows ARM64
  - `50636395241` Build Linux ARM64
  - `50636395294` Build Windows WinUI3 shell（x64/ARM64）
  - `50636395315` Build Linux GTK4 shell（x64/ARM64）
  - `50636395209` Build macOS SwiftUI shell（x64/ARM64）
  - `50636395369` Build Windows；`50636395271` Build Windows task4 installer
- 修复 `qw_setup.rs` 渲染探测未加 `cfg(windows)` 导致 Linux/macOS 无法编译的问题；`build-multiplatform.yml` 的 Windows x64 已接入 Rust std 双路径补丁并校验导入表。
- Flutter 日韩首页 26 个缺失词条已补齐；WinUI3、SwiftUI 首次启动改为按系统区域自动选语言，Flutter 未知区域回落英文。

## 1.4.0 基础状态（由 1.3.0 升级，基线 commit 4d0abbd）

- 六平台矩阵（Windows x64/ARM64、Linux x64/ARM64、macOS x64/ARM64）四路构建全部成功；XP x64 纯 Rust 核心构建成功。
- 源码备份：标签 `backup/1.3.0-src-20261219`、分支 `backup/1.3.0-src` 均指向 `4d0abbd`。
- Rust std 双路径补丁只接入 Windows x64 的 `build-windows.yml` / `build-windows-task4.yml` / `build-windows-runtime.yml` / `build-multiplatform.yml`；Windows ARM64、Linux、macOS 工作流不应用补丁，保留无补丁版标准库。
- 交付：3 个直出 exe + 5 个 7z（`-mx=9` 固实压缩），已取消 zip 交付。

## 1.2.0 构建记录

更新时间：2026-12-12

## 第 3 项：Windows / Linux / macOS 六个平台产物

| 平台 | 架构 | 工作流 | 状态 | 产物 | 大小 | SHA-256 |
|---|---|---|---|---|---|---|
| Windows 10/11 | x64 | Build Rust + Flutter multi-platform #3 | 成功 | qwguard-windows-x64 | 510 MB | 044e392957615ade544ce6c9fad325f8bf2700888a6c25cd4629ed1b0e921063 |
| Windows 10/11 | ARM64 | Build Windows ARM64 #6 | 成功 | qwguard-windows-arm64 | 29.1 MB | 6d5872f7bfa582f1644829cce1636819d1ba922ae97987447537efdce724bea4 |
| Linux | x64 | Build Rust + Flutter multi-platform #3 | 成功 | qwguard-linux-x64 | 429 MB | 0dc0f2303aa15e3dcfbb550283a193cfe7ecf0ff211b7b7185dc9e0ab1198224 |
| Linux | ARM64 | Build Linux ARM64 #7 | 成功 | qwguard-linux-arm64 | 29.2 MB | 57087244fba5d594a939f89b71b9b5ab82f47ca8fc36ac0d0209d8917056db0a |
| macOS | x64 | Build Rust + Flutter multi-platform #3 | 成功 | qwguard-macos-x64 | 1.03 GB | 69bb75f07bbc15f64018aaff014f67787d82dc8448e85f7f0c8f11be7852b3cd |
| macOS | ARM64 | Build Rust + Flutter multi-platform #3 | 成功 | qwguard-macos-arm64 | 1.02 GB | 4394c4d02c8c9d088a4f2f21e8920e87b742d3d3edb73de061ea9348eaa5e8dd |

## 产物架构校验

- Linux ARM64：`system_toolbox`、`libapp.so` 均为 ELF 64-bit ARM aarch64。
- Windows ARM64：`QWGuard.exe`、`toolkit_native.dll` 均为 PE32+ AArch64；同目录 `flutter_windows.dll`、`cnativeapi.dll`、`dartjni.dll` 等插件已随 ARM64 包输出。

## ARM64 关键修复

### Linux ARM64

官方 Linux Flutter 归档只带 x64 Dart，qemu 跑 Dart JIT 会 SIGSEGV。改为替换 Flutter 缓存中的 Dart SDK 为 ARM64 Dart 3.14.2，删除 `flutter_tools.snapshot` / `.stamp` 后原生重建，Flutter 工具、CMake、Ninja 全部在 ARM64 runner 原生运行。

### Windows ARM64

Flutter 官方 Windows 归档只有 x64 SDK，但引擎存储有 `windows-arm64` / `windows-arm64-release` 包。构建时手动安装 Flutter 3.50.2 x64 SDK，补 ARM64 引擎包，并 patch `build_windows.dart` 把默认 target 固定为 `windows-arm64`。

第二轮失败是原生资产 `accessibility_manager.obj` 被 x64 MSVC 编译后链进 ARM64，报 LNK1112。patch `visual_studio.dart`，强制 `cl/lib/link` 使用 `Hostarm64\arm64`，`vcvarsarm64.bat` 提供 ARM64 环境，之后 CMake 识别为 `Hostarm64/arm64/cl.exe`，构建通过。

## 渲染

Windows：`app/windows/runner/main.cpp` 默认 `ImpellerSwitch::Enabled`、D3D12；仅在第 4 项安装器探测到 D3D11 时禁用 Impeller。

Linux：`app/linux/runner/my_application.cc` 设置 `fl_dart_project_set_enable_impeller(project, TRUE)`。

macOS：`app/macos/Runner/Info.plist` 增加 `FLTEnableImpeller=true`。

## 第 2 项：Rust std 双路径补丁

`native/patches/windows7-runtime/` 提供 Win x64 的 Mutex/Condvar 运行时双路径：Win10/11 走 SRWLOCK/CONDITION_VARIABLE，旧系统走 CRITICAL_SECTION/信号量，函数通过 `GetProcAddress` 动态加载，避免静态导入导致旧系统加载失败。

本轮已把补丁接进 `build-windows-task4.yml` 的正式 x64 构建：nightly + rust-src + `-Z build-std=std,panic_abort`，并在构建后检查 `toolkit_native.dll`、`qw_setup.exe` 导入表，禁止出现静态 SRW/CondVar 导入。独立 runtime-sync 工作流 run `50660717402`（main `cf7cea6`）在 Windows runner 上通过：Win7 x64 MSVC 目标编译、导入检查与运行时测试全部成功；Win7/8.1 真机仍待验证。

## 卸载器修复与自清理验证

- 复验（main `cf7cea6`）：`Build Rust + Flutter multi-platform` run `50660507270` 四路（Windows x64 / Linux x64 / macOS x64 / macOS ARM64）全部成功；`Validate platform profiles` run `50660510852` 成功。

- 卸载流程改到后台 isolate，界面不再因同步删除卡死无响应；`--silent --uninstall` 自动执行。
- 卸载进程先写临时 `.ps1` 清理脚本（带 UTF-8 BOM），再以 `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP` 异步启动 `powershell.exe -File`，避免多层引号转义。
- 清理脚本记录 `qwguard_cleanup.log`，等待 2 秒后循环删除被锁的 `QWGuard.exe`、DLL 与安装目录，并保留 RunOnce 兜底。
- 最新 `cc334c2`：`build-windows-task4` run `50657205441` 成功；`test-installer-task4` run `50659381549` 成功，卸载后目录与注册表均已清空，日志确认 `spawned pid`、`start`、`exists=False`。

## 安装器多语言

安装器/卸载器全部界面文案已接入 `I18n.ts`：支持简体中文、繁體中文、English、日本語、한국어 五套语言包；安装器启动时按系统区域自动选择（与主程序共用 `AppSettings.lang()` 偏好），安装/卸载耗时阶段的中文原始进度也会映射到当前语言显示。

- 提交 `67f1da7`；`build-windows-task4` run `50806288197`、`test-installer-task4` run `50810210762`、`Build Rust + Flutter multi-platform` run `50806288761`（Windows x64 / Linux x64 / macOS x64 / macOS ARM64）、`Build Windows` run `50806288308`、`Build Windows ARM64` run `50806288557`、`Build Linux ARM64` run `50806288305` 全部成功。
- 交付包 `pkg_1.4.0_67f1da7`：exe SHA256 `2aaa1f1dc6cb424f5414994aaddf78c718dde88d441b4f056edb91d591779a33`，7z SHA256 `ee22dc7a30a4c586128ba32fda41b2cbfb65097ca70ababbb10b1733e29f25f8`。

## 下一步

1. 第 4 项：真实 Windows 10/11 GPU 机器验证 `render-backend.txt=d3d12`、Impeller D3D12 窗口可创建、应用存活。
2. 第 2 项：在 Win7/8.1 真机跑 runtime-sync 测试，确认走 CRITICAL_SECTION/信号量路径。
3. 发布硬化：配置真实 EV/ELAM 证书 Secrets，跑正式签名并提交 WHQL/ELAM 审核。
4. 外部阻塞项：私有云协议样本、自研核晶 HVM 驱动真机验证。

## macOS ARM64 交叉构建验证（2026-12-22）

- `794e335` 的 `Build Rust + Flutter multi-platform` run `51067651132`：macOS ARM64 改在 `macos-15-intel` 交叉构建成功，`lipo` 确认主程序为 `x86_64 arm64` 通用二进制、Rust 动态库含 `arm64`，并成功生成 zip/dmg 安装包。
- 同一 run 的 macOS x64 因校验脚本用 `x64` 匹配 `lipo` 输出的 `x86_64` 失败，已在 `c62d36f` 修正；macOS ARM64 runner 容量不足的阻塞由此绕过。

## 鸿蒙 PC 预留（2026-12-26）

- 已在 `platform/profiles.toml` 增加 `harmonyos-pc-arm64-arkui`（`platform=harmonyos`，`arch=arm64`，`status=shell`）并在 `tools/validate_profiles.py` 放开 `harmonyos` 平台与 `arkui` 渲染标记。
- 路线：Rust 核心（`aarch64-unknown-linux-ohos`）→ NAPI JSON FFI → ArkUI 壳 → HAP 打包；详见 `docs/harmonyos-pc.md`。

## 鸿蒙 PC 适配桥接与导出（2026-12-26）

- `native/src/ohos.rs` 实装 `qw_ohos_invoke` JSON 桥与能力白名单（`ohos-json-v1`），Windows 专属能力返回 `code=-5`；
  `shells/harmonyos-pc/napi/qw_ohos_bridge.h` 提供 NAPI 头文件契约，Rust `ohos::` 5 条单测通过。
- `platform/profiles.toml` 的 `harmonyos-pc-arm64-arkui` 固定 `native_bridge`/`bridge_version`，`tools/validate_profiles.py` 校验契约文件。
- 使用 OpenHarmony 6.1.1-LTS API 23 SDK 交叉编译 ARM64 `libtoolkit_native.so`，`napi/qw_ohos_module.cpp` 注册 NAPI 模块，
  Stage 模型 ArkUI 壳与 `scripts/build_hap.sh` 打包签名脚本落地；`QWGuard-1.4.0-ohos-arm64-signed.hap` 已通过
  `hap-sign-tool verify-app` 验签，未在真机安装运行，待补真机验收与 AppGallery 上架。

## 鸿蒙 PC 功能移植扩展（2026-12-27）

- 桥协议升至 `ohos-json-v2`：只读 23 项、用户确认 13 项、初始化 1 项（`set_state_dir`），Windows 专属能力仍返回 `code=-5`；
  新增安全体检、防御体检、漏洞扫描、系统版本、规则库状态、隔离库列表/隔离当前文件/恢复/删除/清空、清理扫描多模式、可撤销安全清理、
  文档防勒索备份/恢复、U 盘 autorun 扫描/清理与快速查杀、AI/启发式/特征/YARA 文件查杀、文件粉碎预演/确认粉碎。
- 鸿蒙应用启动时把状态目录固定到沙箱 `filesDir/qwguard`，使隔离库、撤销记录、备份与配置在无 `HOME`/`XDG` 环境可落盘；
  U 盘挂载识别补 `/storage`。
- ArkUI 首页按分组挂出上述入口，销毁性操作统一 `AlertDialog` 二次确认；Rust 82 条单测通过（`ohos::` 7 条），
  Hvigor 编译 + `hap-sign-tool` 验签重新导出 `QWGuard-1.4.0-ohos-arm64-signed.hap`。
- 剩余：`DocumentViewPicker` 授权目录/文件选择、查杀命中自动隔离联动、云查杀 Key 设置、后台权限/通知策略与 UI 异步化、真机安装运行与 AppGallery 正式签名。

- 2026-12-27：HVM 驱动推进到阶段三（VMX 启动规划：控制位计算、4KB VMXON/VMCS 区域预分配、4GB 2MB 大页 EPT 恒等映射与 200 字节 GET_PLAN IOCTL `0x00226148`），仍不执行 VMXON、不进入根模式；修正 `IA32_VMX_PROCBASED_CTLS2` allowed-1 位（33/37/39）与 `IA32_VMX_EPT_VPID_CAP` bit6/14/16/17/20/32 解析。

- 2026-12-27：HVM 驱动推进到阶段四（显式触发的单核 VMX 操作自检：VMXON/VMCLEAR/VMPTRLD/VMWRITE/VMREAD/VMXOFF 并恢复 CR4，GET_SELFTEST 0x0022614C、RUN_SELFTEST 0x0022A150），默认不执行、不启动客户机；尚未在 VT-x 真机验证。
- 2026-12-27：HVM 驱动推进到阶段五（1.0.4，QW_HVM_SELFTEST 20×ULONGLONG=160 字节）：在单核自检中批量写入并回读校验 18 个 VMCS 控制/CR/EPTP 字段（Pin/Proc/Exception bitmap/PF mask+match/CR3 target count/Exit/Exit MSR counts/Entry/Entry MSR count/Entry intr info/Secondary/EPTP/Guest CR0+CR4/Host CR0+CR4），失败记录 FailedField 与返回码后 VMXOFF 并恢复 CR4；仍不 VMLAUNCH、不启动客户机，未在 VT-x 真机验证。
- 2026-12-27：HVM 驱动推进到阶段六（1.0.5，QW_HVM_SELFTEST 30×ULONGLONG=240 字节）：预置并回读约 99 个 VMCS 字段，覆盖 64 位客户机段寄存器/GDTR/IDTR/TR/CR3/EFER/PAT/RSP/RIP（VMCALL;HLT 桩）与宿主机 CR3/EFER/PAT/FS-GS base/TR/段选择子/栈/RIP 占位桩；仍不 VMLAUNCH、VM-exit 真实入口未挂接，未在 VT-x 真机验证。
- 2026-12-27：HVM 驱动推进到阶段七（1.0.6，QW_HVM_LAUNCH 26×ULONGLONG=208 字节，GET_LAUNCH 0x00226154 / RUN_LAUNCH 0x0022A158）：4GB 内连续客户机页表+代码+栈内存，真实宿主 VM-exit 桩调用 C 处理函数，专用系统线程单次 VMLAUNCH，客户机仅执行 VMCALL 后退出并 VMCLEAR/VMXOFF/恢复 CR4；仍不持久驻留根模式，未在 VT-x 真机验证。
- 2026-12-28：HVM 驱动推进到阶段八（1.0.7，QW_HVM_DISPATCH 32×ULONGLONG=256 字节，GET_DISPATCH 0x0022615C / RUN_DISPATCH 0x0022A160）：客户机执行 CPUID 触发 VM-exit，分发处理函数记录并推进 RIP 后经可执行页 VMRESUME 返回客户机，随后 VMCALL 退出并 VMCLEAR/VMXOFF/恢复 CR4；记录退出计数、首末退出原因、位图、VMRESUME 返回标志与清理状态；仍不持久驻留根模式，未在 VT-x 真机验证。
- 2026-12-28：HVM 驱动推进到阶段九（1.0.8，QW_HVM_PERSIST 40×ULONGLONG=320 字节，GET_PERSIST 0x00226164 / RUN_PERSIST 0x0022A168 / STOP_PERSIST 0x0022A16C）：专用系统线程在 VMX 根模式下持久运行，客户机循环执行 CPUID/VMCALL/HLT 触发多轮 VM-exit，按原因分发表推进 RIP 并 VMRESUME 返回，默认 64 轮后或收到 STOP 请求时自动 VMCLEAR/VMXOFF/恢复 CR4；不支持 HLT exiting 时回退 CPUID+VMCALL 循环并标记；仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-28：HVM 驱动推进到阶段十（1.0.10，QW_HVM_PROTECT 48×ULONGLONG=384 字节，GET_PROTECT 0x00226170 / RUN_PROTECT 0x0022A174 / STOP_PROTECT 0x0022A178）：退出桩完整保存 15 个客户机 GPR，恢复桩在 VMRESUME 前恢复全部 GPR；CPUID 退出处理仿真 leaf 1（清除 hypervisor 位）、0x40000000/0x40000001 自有签名与接口，并阻断未知 hypervisor leaf，VMCALL 校验全部 GPR 跨退出保持；客户机每轮 5 条 CPUID 探针 + VMCALL + HLT，默认 16 轮后清理；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-28：HVM 驱动推进到阶段十一（1.0.11，QW_HVM_GUARD 54×ULONGLONG=432 字节，GET_GUARD 0x0022617C / RUN_GUARD 0x0022A180 / STOP_GUARD 0x0022A184）：把客户机数据页所在 2MB EPT 大页拆为 4KB 页表并清除目标 PTE 写位，经 INVEPT 刷新；客户机写入触发 EPT violation，处理函数校验写访问/线性地址/GPA/RIP 后跳过写指令，VMCALL 校验 15 个 GPR 与哨兵数据未变，16 轮后恢复 EPT 大页项并再次 INVEPT，再清理 VMX；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-28：HVM 驱动推进到阶段十二（1.0.12，QW_HVM_MSR 54×ULONGLONG=432 字节，GET_MSR 0x00226188 / RUN_MSR 0x0022A18C / STOP_MSR 0x0022A190）：启用 VMCS MSR 位图拦截 IA32_FEATURE_CONTROL（0x3A）读写，RDMSR 仿真返回 0 隐藏 VMX 能力，WRMSR 被拦截跳过并校验宿主机 MSR 未变，VMCALL 校验 15 个 GPR 与仿真返回值，16 轮后清空位图并清理 VMX；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-29：HVM 驱动推进到阶段十四（1.0.14，QW_HVM_CR 54×ULONGLONG=432 字节，GET_CR 0x002261A0 / RUN_CR 0x0022A1A4 / STOP_CR 0x0022A1A8）：配置 CR0/CR4 guest/host mask 与 read shadow（CR0.WP、CR4.PGE 宿主机所有），客户机清除 CR0.WP/CR4.PGE 触发 CR access 退出并被阻止、RIP 推进，VMCALL 校验 15 个 GPR 与 CR0/CR4 未变，16 轮后清理 VMX；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-30：修正阶段十八 PAUSE 退出控制位：PAUSE exiting 为二级处理器控制字段 0x401E 的 bit10，按 MSR 0x48B 高 32 位能力校验；原写入主控 0x4002 bit10（实际为 MWAIT exiting）会导致客户机 PAUSE 不退出，现已改为 0x401E 读写/退出后回读。
- 2026-12-30：HVM 驱动推进到阶段十九（1.0.19，QW_HVM_MWAIT 50×ULONGLONG=400 字节，GET_MWAIT 0x002261DC / RUN_MWAIT 0x0022A1E0 / STOP_MWAIT 0x0022A1E4）：启用主控 0x4002 bit10 MWAIT exiting，客户机每轮执行 MWAIT、MWAIT、VMCALL，每次 MWAIT 后触发 VM-exit（原因 36），处理函数校验退出 RIP 并推进至下一指令，VMCALL（原因 18）校验每轮两次 MWAIT 退出并重置，16 轮共 32 次 MWAIT 退出，完成后清理并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-30：HVM 驱动推进到阶段二十二（1.0.22，QW_HVM_TIMER 48×ULONGLONG=384 字节，GET_TIMER 0x00226200 / RUN_TIMER 0x0022A204 / STOP_TIMER 0x0022A208）：启用 Pin 主控 0x4000 bit5 VMX 抢占定时器，向 0x482E 写入计数值 0x2000，客户机执行 jmp $ 循环，每次到期触发 VM-exit（原因 52），处理函数校验退出 RIP 与 Pin 主控回读、重装计数值后 VMRESUME，16 次退出后清理并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-30：HVM 驱动推进到阶段二十三（1.0.23，QW_HVM_WBINVD 50×ULONGLONG=400 字节，GET_WBINVD 0x0022620C / RUN_WBINVD 0x0022A210 / STOP_WBINVD 0x0022A214）：启用二级控制 0x401E bit6 WBINVD exiting，客户机每轮执行 WBINVD、WBINVD、VMCALL，每次 WBINVD 后触发 VM-exit（原因 54），处理函数校验退出 RIP 并推进至下一指令，VMCALL（原因 18）校验每轮两次 WBINVD 退出并重置，16 轮共 32 次 WBINVD 退出，完成后清理并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-30：HVM 驱动推进到阶段二十一（1.0.21，QW_HVM_RDTSC 54×ULONGLONG=432 字节，GET_RDTSC 0x002261F4 / RUN_RDTSC 0x0022A1F8 / STOP_RDTSC 0x0022A1FC）：启用主控 0x4002 bit12 RDTSC exiting，客户机每轮执行 RDTSC 触发 VM-exit（原因 16），处理函数校验 RIP 与 RAX/RDX 初值并仿真 EAX/EDX=0x9ABCDEF0/0x12345678，VMCALL（原因 18）校验全部 15 个 GPR 与仿真值，16 轮共 16 次 RDTSC 退出，完成后清理并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-30：HVM 驱动推进到阶段二十（1.0.20，QW_HVM_HLT 50×ULONGLONG=400 字节，GET_HLT 0x002261E8 / RUN_HLT 0x0022A1EC / STOP_HLT 0x0022A1F0）：启用主控 0x4002 bit7 HLT exiting，客户机每轮执行 HLT、HLT、VMCALL，每次 HLT 后触发 VM-exit（原因 12），处理函数校验退出 RIP 并推进至下一指令，VMCALL（原因 18）校验每轮两次 HLT 退出并重置，16 轮共 32 次 HLT 退出，完成后清理并恢复 CR4；同时修正阶段十九 MWAIT 的 GET IOCTL 误用、DriverEntry 漏初始化与 QwPauseThread 误插入；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-29：HVM 驱动推进到阶段十八（1.0.18，QW_HVM_PAUSE 50×ULONGLONG=400 字节，GET_PAUSE 0x002261D0 / RUN_PAUSE 0x0022A1D4 / STOP_PAUSE 0x0022A1D8）：启用二级控制 0x401E bit10 PAUSE exiting（修正：非主控 0x4002），客户机每轮执行 PAUSE、PAUSE、VMCALL，每次 PAUSE 后触发 VM-exit（原因 40），处理函数校验退出 RIP 并推进至下一指令，VMCALL（原因 18）校验每轮两次 PAUSE 退出并重置，16 轮共 32 次 PAUSE 退出，完成后清理并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-29：HVM 驱动推进到阶段十七（1.0.17，QW_HVM_MTF 58×ULONGLONG=464 字节，GET_MTF 0x002261C4 / RUN_MTF 0x0022A1C8 / STOP_MTF 0x0022A1CC）：启用主控 bit27 监控陷阱标志（MTF），客户机每轮逐条执行 NOP、inc qword ptr [0x402800]、NOP、NOP、VMCALL，前四条指令每条后触发 MTF VM-exit（原因 37），处理函数校验退出 RIP 与内存计数、清除并回读 MTF 位后重置 VMRESUME，VMCALL（原因 18）复核计数并进入下一轮，16 轮共 64 次 MTF 退出，完成后清理并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-29：HVM 驱动推进到阶段十六（1.0.16，QW_HVM_INJ 54×ULONGLONG=432 字节，GET_INJ 0x002261B8 / RUN_INJ 0x0022A1BC / STOP_INJ 0x0022A1C0）：保持异常位图仅拦截 #UD，把 Guest IDTR 指向客户机数据页 0x402000（limit 0xFFF）并安装向量 3 的 64 位中断门；向 VM-entry 中断信息字段写入 #BP（0x80000303）注入客户机，IDT 处理桩执行内存计数自增与 VMCALL，校验计数及返回栈帧 RIP=0x400000/CS=0x10，16 轮后清理并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-29：HVM 驱动推进到阶段十五（1.0.15，QW_HVM_EX 51×ULONGLONG=408 字节，GET_EX 0x002261AC / RUN_EX 0x0022A1B0 / STOP_EX 0x0022A1B4）：把 VMCS 异常位图改写为仅拦截 #UD（向量 6，0x40）并回读校验，客户机顺序执行两条 UD2 触发异常退出（原因 0、中断信息 0x80000306），处理函数校验中断信息/向量/RIP 并跳过 UD2，再以 VMCALL 校验 15 个 GPR 保持，16 轮后清理 VMX；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-29：HVM 驱动推进到阶段十三（1.0.13，QW_HVM_IO 54×ULONGLONG=432 字节，GET_IO 0x00226194 / RUN_IO 0x0022A198 / STOP_IO 0x0022A19C）：启用 VMCS I/O 端口位图拦截（Use I/O Bitmaps，IO_BITMAP_A/B 两页 4KB），置位端口 0x80 位图 A 字节 16 掩码 0x01，客户机 IN AL,DX 被拦截并仿真返回 0x5A、OUT DX,AL 被拦截跳过，VMCALL 校验 15 个 GPR 与仿真值，16 轮后清空位图并清理 VMX；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。

- 2026-12-31：HVM 驱动推进到阶段二十四（1.0.24，QW_HVM_XSETBV 50×ULONGLONG=400 字节，GET_XSETBV 0x00226218 / RUN_XSETBV 0x0022A21C / STOP_XSETBV 0x0022A220）：启用主控 0x4002 bit18 XSETBV exiting，客户机每轮执行 XSETBV、XSETBV、VMCALL，每次 XSETBV 后触发 VM-exit（原因 55），处理函数校验退出 RIP 并推进至下一指令，VMCALL（原因 18）校验每轮两次 XSETBV 退出并重置，16 轮共 32 次 XSETBV 退出，完成后清理并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。（2026-12-31 修正：原误写为二级控制 0x401E bit20。）
- 2026-12-31：HVM 驱动推进到阶段二十五（1.0.25，QW_HVM_RDSEED 50×ULONGLONG=400 字节，GET_RDSEED 0x00226224 / RUN_RDSEED 0x0022A228 / STOP_RDSEED 0x0022A22C）：启用二级控制 0x401E bit16 RDSEED exiting，客户机每轮执行 RDSEED（0F C7 F8）、RDSEED、VMCALL，每次 RDSEED 后触发 VM-exit（原因 61），处理函数校验退出 RIP 并推进至下一指令，VMCALL（原因 18）校验每轮两次 RDSEED 退出并重置，16 轮共 32 次 RDSEED 退出，完成后清理并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-31：HVM 驱动推进到阶段二十六（1.0.26，QW_HVM_RDRAND 50×ULONGLONG=400 字节，GET_RDRAND 0x00226230 / RUN_RDRAND 0x0022A234 / STOP_RDRAND 0x0022A238）：启用二级控制 0x401E bit11 RDRAND exiting，客户机每轮执行 RDRAND EAX（0F C7 F0）、RDRAND、VMCALL，每次 RDRAND 后触发 VM-exit（原因 57），处理函数校验退出 RIP 并推进至下一指令，VMCALL（原因 18）校验每轮两次 RDRAND 退出并重置，16 轮共 32 次 RDRAND 退出，完成后清理并恢复 CR4；同时修正阶段二十五 PERSISTENT_LOOP 标志与 VMCS_FAULT 冲突（改为 bit20）。仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-31：HVM 驱动推进到阶段二十七（1.0.27，QW_HVM_RDTSCP 50×ULONGLONG=400 字节，GET_RDTSCP 0x0022623C / RUN_RDTSCP 0x0022A240 / STOP_RDTSCP 0x0022A244）：启用二级控制 0x401E bit3 RDTSCP exiting，客户机每轮执行 RDTSCP（0F 01 F9）、RDTSCP、VMCALL，每次 RDTSCP 后触发 VM-exit（原因 51），处理函数校验退出 RIP 并推进至下一指令，VMCALL（原因 18）校验每轮两次 RDTSCP 退出并重置，16 轮共 32 次 RDTSCP 退出，完成后清理并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-31：HVM 驱动推进到阶段二十八（1.0.28，QW_HVM_INVPCID 50×ULONGLONG=400 字节，GET_INVPCID 0x00226248 / RUN_INVPCID 0x0022A24C / STOP_INVPCID 0x0022A250）：启用二级控制 0x401E bit12 INVPCID exiting，客户机每轮先 xor eax,eax、mov ebx,0x402000，再执行 INVPCID EAX,[RBX]（66 0F 38 82 03）两次并 VMCALL，每次 INVPCID 后触发 VM-exit（原因 58），处理函数校验退出 RIP（0x400007→0x40000C→0x400011）并推进至下一指令，VMCALL（原因 18）校验每轮两次 INVPCID 退出并重置，16 轮共 32 次 INVPCID 退出，完成后 VMCLEAR/VMXOFF 并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-31：HVM 驱动推进到阶段二十九（1.0.29，QW_HVM_RDPMC 50×ULONGLONG=400 字节，GET_RDPMC 0x00226254 / RUN_RDPMC 0x0022A258 / STOP_RDPMC 0x0022A25C）：启用主控 0x4002 bit11 RDPMC exiting，客户机顺序执行 RDPMC（0F 33）两次并 VMCALL，每条 RDPMC 触发 VM-exit（原因 15），处理函数校验退出 RIP（0x400000→0x400002→0x400004）并推进至下一指令，VMCALL（原因 18）校验每轮两次 RDPMC 退出并重置，16 轮共 32 次 RDPMC 退出，完成后 VMCLEAR/VMXOFF 并恢复 CR4；同时补入阶段二十八 INVPCID 的 GET/STOP/RUN IOCTL 分派分支；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-31：HVM 驱动推进到阶段三十（1.0.30，QW_HVM_MONITOR 50×ULONGLONG=400 字节，GET_MONITOR 0x00226260 / RUN_MONITOR 0x0022A264 / STOP_MONITOR 0x0022A268）：启用主控 0x4002 bit29 MONITOR exiting，客户机每轮先 mov eax,0x402000、xor ecx,ecx、xor edx,edx，再执行 MONITOR（0F 01 C8）两次并 VMCALL，每条 MONITOR 触发 VM-exit（原因 39），处理函数校验退出 RIP（0x400009→0x40000C→0x40000F）并推进至下一指令，VMCALL（原因 18）校验每轮两次 MONITOR 退出并重置，16 轮共 32 次 MONITOR 退出，完成后 VMCLEAR/VMXOFF 并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-31：HVM 驱动推进到阶段三十一（1.0.31，QW_HVM_INVLPG 50×ULONGLONG=400 字节，GET_INVLPG 0x0022626C / RUN_INVLPG 0x0022A270 / STOP_INVLPG 0x0022A274）：启用主控 0x4002 bit9 INVLPG exiting，客户机先 mov eax,0x400000，再执行 INVLPG（0F 01 38，[rax]）两次并 VMCALL，每条 INVLPG 触发 VM-exit（原因 14），处理函数校验退出 RIP（0x400005→0x400008→0x40000B）并推进至下一指令，VMCALL（原因 18）校验每轮两次 INVLPG 退出并重置，16 轮共 32 次 INVLPG 退出，完成后 VMCLEAR/VMXOFF 并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-31：HVM 驱动推进到阶段三十二（1.0.32，QW_HVM_SGDT 50×ULONGLONG=400 字节，GET_SGDT 0x00226278 / RUN_SGDT 0x0022A27C / STOP_SGDT 0x0022A280）：启用二级控制 0x401E bit2 描述符表退出，客户机先 mov eax,0x402000，再执行 SGDT [rax]（0F 01 00）两次并 VMCALL，每条 SGDT 触发 VM-exit（原因 46），处理函数校验退出 RIP（0x400005→0x400008→0x40000B）并推进至下一指令，VMCALL（原因 18）校验每轮两次 SGDT 退出并重置，16 轮共 32 次 SGDT 退出，完成后 VMCLEAR/VMXOFF 并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-31：HVM 驱动推进到阶段三十三（1.0.33，QW_HVM_MOVDR 50×ULONGLONG=400 字节，GET_MOVDR 0x00226284 / RUN_MOVDR 0x0022A288 / STOP_MOVDR 0x0022A28C）：启用主控 0x4002 bit23 MOV-DR exiting，客户机执行 mov rax,dr0（0F 21 C0）两次并 VMCALL，每条 MOV DR 访问触发 VM-exit（原因 29），处理函数校验退出 RIP（MOVDR1 0x400000→0x400003、MOVDR2 0x400003→0x400006、VMCALL 0x400006→0x400009）并推进至下一指令，VMCALL（原因 18）校验每轮两次 MOV-DR 退出并重置，16 轮共 32 次 MOV-DR 退出，完成后 VMCLEAR/VMXOFF 并恢复 CR4；仅专用线程短暂驻留根模式，仍不拦截系统进程，未在 VT-x 真机验证。
- 2026-12-31：修正阶段二十四 XSETBV 退出拦截控制位语义偏差（实为主控 0x4002 bit18，非二级控制 0x401E bit20），并清理 kernel/qwguard_hvm.c 中重复的 HLT IOCTL 分派分支（保留唯一正确分支）。
- 2026-12-31：正式发布 `v1.4.0`（https://github.com/QW351784/QWGuard/releases/tag/v1.4.0），资产含 Windows x64 两个安装器（`QWGuard-Setup-1.4.0.exe` 68049744 字节、`QWGuard-Setup-task4-1.4.0.exe` 180233652 字节）、Linux amd64 tar.gz/deb、macOS x64/arm64 zip/dmg、`SHA256SUMS.txt`、`SIGNING-MODE.txt`；安装器 `mode=unsigned-skipped`，驱动为测试自签名，EV/WHQL/ELAM 与真机验收仍待完成。
- 2027-01-01：补齐 v1.4.0 Release 发行资产并完成校验门禁 `Verify release assets`（run 53000223325，success）：新增 Windows ARM64 安装器、Linux arm64 tar.gz/deb、HarmonyOS PC arm64 HAP；生成 `RELEASE-MANIFEST.json` 与 `RELEASE-VERIFICATION.txt`，全部 `SHA256SUMS.txt` 校验通过；安装器仍为 `unsigned-skipped`，EV/WHQL/ELAM 与真机验收待完成。
- 2027-01-01：发布校验门禁增加 `windows-smoke` 独立任务（run 53112571374，finalize success）：从 `v1.4.0` Release 下载已发布 `QWGuard-Setup-task4-1.4.0.exe`，在 `windows-latest` 实跑静默安装、卸载注册项落盘与版本回读、`render-backend.txt` 探测（无物理 GPU runner 走 `d3d11`）、应用启动 25 秒存活、静默卸载及目录/注册表/Run 项清理全部通过；`RELEASE-VERIFICATION.txt` 已写入并上传 `windows-release-smoke: PASS` 明细。
- 2027-01-01：发布冒烟脚本 `installer/smoke-published.ps1` 复用到两个已发布安装器（run 53126272115，success，`windows-smoke-reports: 2/2`）：`QWGuard-Setup-1.4.0.exe`（标准版，`render_backend=d3d12`）与 `QWGuard-Setup-task4-1.4.0.exe`（`render_backend=d3d11`）均通过安装、卸载注册项/版本回读、启动 25 秒存活、静默卸载和目录/注册表/Run 项清理；`RELEASE-VERIFICATION.txt` 已更新两份 PASS 明细。
- 2027-01-01：macOS SwiftUI 双架构构建改在 `macos-15-intel` 上交叉构建 ARM64，并修正 ARM64 链接时 `LIBRARY_PATH` 指向 `native/target/aarch64-apple-darwin/release`（run `53125667172`，x64/arm64 两个 job 均 success）；x64 与 arm64 的 SwiftUI 可执行文件和 `libtoolkit_native.dylib` 均完成架构校验并上传 artifact。
- 2027-01-01：发布校验新增 `tools/verify_release_binaries.py` 架构核验（run `53139389939`，success）：校验已发布三个 Windows PE（x64/x64/ARM64）、Linux tar.gz+deb（amd64/arm64 ELF）、macOS zip（x64/arm64 Mach-O，主程序与 Rust dylib）、HarmonyOS HAP（arm64 ELF），`RELEASE-VERIFICATION.txt` 已写入 `binary_arch: ok`，双安装器冒烟仍为 `2/2 PASS`。
- 2027-01-01：发布校验新增 GitHub OIDC 构建来源证明（provenance attestation），`verify-release` 对全部 12 个发布二进制逐一生成并 `gh attestation verify` 验证（任务 `attest`），`finalize` 将 `provenance-attestation: success` 写入 `RELEASE-VERIFICATION.txt`；run `53140847394` 全流程 success，双安装器冒烟 `2/2 PASS`。该证明用于验证构建来源，不等同 EV/WHQL/ELAM 代码签名。
- 2027-01-01：内核驱动自保护增强（run `53148567267` success）：`qwguard_kernel.sys` 在进程句柄创建与句柄复制两条路径上同时剥离 `PROCESS_TERMINATE/CREATE_THREAD/VM_OPERATION/VM_READ/VM_WRITE/DUP_HANDLE/SET_INFORMATION/SUSPEND_RESUME` 权限，修复原先复制句柄分支误用 `CreateHandleInformation` 的问题；新测试自签驱动已更新到 `native/kernel/qwguard_kernel.sys`，SHA-256 `d40829dac08c91bedbfba496ce500ea93212c6dc305f69e1231156f3d4b1d669`，仍标记为测试自签，需真机加载验证。
