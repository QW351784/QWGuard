# 鸿蒙 PC（HarmonyOS PC）适配

用户要求：QWGuard 适配鸿蒙 PC，同时不阻塞 Windows/Linux/macOS 现有功能。当前 Rust 核心、NAPI 桥、ArkUI 壳与 HAP 导出链路均已跑通，正在按“先移植功能、之后打补丁、再导鸿蒙”的顺序补齐跨平台能力。

## 平台画像（shell）

见 `platform/profiles.toml`：

- id：`harmonyos-pc-arm64-arkui`
- platform：`harmonyos`，arch：`arm64`
- Rust 核心 + ArkTS/ArkUI 界面（`openharmony-native` / `arkui`）
- 状态：`shell`（可编译出签名 HAP，待真机验收与上架）

## 迁移顺序

1. **Rust 核心先跨端**：验证 `aarch64-unknown-linux-ohos` 工具链把 `toolkit_native` 编成 `.so`。
2. **NAPI 桥接层**：按 ArkTS/NAPI 规范封装 JSON FFI（与现有 Flutter/其他 UI 共用同一返回结构），文件路径与沙箱目录要重新映射。
3. **ArkUI 壳**：接入安全体检、清理/项目缓存/重复文件、隔离库、文档备份、U 盘检查、启动项、进程、网络与文件查杀页面；文件选择后续接 `DocumentViewPicker`，不硬编码全盘权限。
4. **后台与打包**：核对鸿蒙 PC 对后台任务、网络和自启动的限制，能落 HAP 的才落，不能落的改为手动触发；最后接 AppGallery 签名与上架流程。
5. **系统能力边界**：内核驱动、WFP、文件过滤驱动这类 Windows 专属能力不强行移植，鸿蒙侧用系统公开 API + 只读体检 + 用户授权清理替代。

当前已按 OpenHarmony 6.1.1-LTS 公开 SDK（API 23，arm64）核对并实编译验证；后续 SDK 升级只需重跑 `scripts/build_hap.sh`。

## 2026-12-27 进展：跨平台功能批量接入鸿蒙桥与 ArkUI

- **桥协议升级 `ohos-json-v2`**：
  - 只读 23 项：原有硬件/进程/启动项/网络/磁盘/清理扫描，新增 `security_posture`、`defense_audit`、`vuln_scan`、`os_version`、`rules_status`、`quarantine_list`、`cleanup_progress`、`cleanup_scan_mode`、`ai_search`、`scan_file`、`usb_guard_scan`、`usb_autoscan`。
  - 用户确认 13 项：原有 `persistence_toggle`、`process_kill`，新增 `execute_cleanup`、`cleanup_execute_safe`、`undo_last_cleanup`、`doc_backup`、`doc_restore`、`usb_guard_clean`、`quarantine_add`、`quarantine_restore`、`quarantine_delete`、`quarantine_clear`、`shredder_run`。
  - 初始化 1 项：`set_state_dir`（仅接受非根目录的绝对路径），鸿蒙应用启动时把状态目录指向 `filesDir/qwguard`，解决沙箱内 `HOME`/`XDG` 不可用导致隔离库、撤销记录、文档备份无法落盘的问题。
  - `execute_cleanup` 强制显式 `dry_run`，永久删除还要求 `confirm_permanent=true`；`shredder_run` 默认预演，真实粉碎要求 `confirm_shred=true`。
  - `cleanup_execute_safe` 只挑扫描结果中 `risk=safe` 且默认勾选的项移入回收站，并保留撤销记录（Tidymint/MangoDisk 式可撤销清理）。
  - U 盘挂载识别补充鸿蒙/部分 Linux 的 `/storage` 路径；清理扫描模式白名单覆盖 `quick/full/custom/projects/tree/emptydirs/badlinks/bigfiles/duplicates`。
- **ArkUI 首页扩容**：
  - 接入安全体检、防御体检、漏洞扫描、系统版本、规则库状态；清理扫描/进度/大文件/重复文件/项目缓存、安全清理（确认弹窗）、撤销上次清理；文档防勒索备份/恢复；隔离库列表/隔离当前文件/恢复/删除/清空；AI 文件搜索、启发式/特征/YARA 查杀；文件粉碎预演与确认粉碎；U 盘 autorun 扫描/清理、U 盘快速查杀；网络连接/诊断；启动项开关、结束进程；硬件与 GPU 能力。
  - 销毁性动作统一走 ArkUI `AlertDialog` 二次确认。
- **验证**：`cargo test --lib --locked` 82 条通过（含 7 条 `ohos::` 测试：能力矩阵、Windows 专属拒绝、坏请求校验、状态目录覆盖、安全清理筛选、C ABI 缓冲保护等）；Hvigor + Node 20 重新编译并通过 `hap-sign-tool` 验签。
- **仍未完成/待验收**：
  - `DocumentViewPicker` 授权目录选择、文件选择器交互与权限声明（当前路径输入框需手动填写，沙箱外的真实用户文档/U 盘仍需授权访问）。
  - 查杀命中自动隔离联动与云查杀 API Key 设置页面；后台定时扫描/通知策略与 UI 异步化；`module.json5` 后台权限核对。
  - 鸿蒙 PC 真机/模拟器安装运行与全动作实跑、AppGallery 正式签名上架。
  - Windows 内核/驱动/WFP/注册表能力与实时防护不移植，继续按平台边界隐藏。

## 2026-12-26 进展：Rust NAPI JSON 桥与签名 HAP 落地

- 新增 `native/src/ohos.rs` 与 C ABI `qw_ohos_invoke(action, request_json, buf, len)`：
  统一 JSON 信封，只读/用户确认动作白名单，Windows 专属动作返回 `code=-5` 并附带原因。
- 新增 `shells/harmonyos-pc/napi/qw_ohos_bridge.h`、NAPI 封装与 ArkUI 工程；
  `platform/profiles.toml` 固化 `native_bridge` 与 `bridge_version`，`tools/validate_profiles.py` 校验头文件契约存在。
- Rust 核心交叉编译为 ARM64 `libtoolkit_native.so`（仅依赖 `libc.so`），
  `scripts/build_hap.sh` 一键完成交叉编译 → Hvigor `assembleHap` → `hap-sign-tool` 签名/验签；
  产出 `QWGuard-1.4.0-ohos-arm64-signed.hap`（约 23 MB），包内含 `libs/arm64-v8a/` 与 `ets/modules.abc`。