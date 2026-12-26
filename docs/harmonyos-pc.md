# 鸿蒙 PC（HarmonyOS PC）适配

用户要求：QWGuard 适配鸿蒙 PC，同时不阻塞 Windows/Linux/macOS 现有功能。当前 Rust 核心、NAPI 桥、ArkUI 壳与 HAP 导出链路均已跑通。

## 平台画像（shell）

见 `platform/profiles.toml`：

- id：`harmonyos-pc-arm64-arkui`
- platform：`harmonyos`，arch：`arm64`
- Rust 核心 + ArkTS/ArkUI 界面（`openharmony-native` / `arkui`）
- 状态：`shell`（可编译出签名 HAP，待真机验收与上架）

## 迁移顺序

1. **Rust 核心先跨端**：验证 `aarch64-unknown-linux-ohos` 工具链把 `toolkit_native` 编成 `.so`，先跑通 `ping`、`get_hardware_info` 两个最小 FFI。
2. **NAPI 桥接层**：按 ArkTS/NAPI 规范封装 JSON FFI（与现有 Flutter/其他 UI 共用同一返回结构），文件路径与沙箱目录要重新映射。
3. **ArkUI 壳**：先迁「安全体检 / 清理扫描 / 项目缓存 / 重复文件 / 隔离库」五个页面；界面文件用用户授权的 `DocumentViewPicker` 选择，不硬编码全盘权限。
4. **后台与打包**：核对鸿蒙 PC 对后台任务、网络和自启动的限制，能落 HAP 的才落，不能落的改为手动触发；最后接 AppGallery 签名与上架流程。
5. **系统能力边界**：内核驱动、WFP、文件过滤驱动这类 Windows 专属能力不强行移植，鸿蒙侧用系统公开 API + 只读体检 + 用户授权清理替代。

当前已按 OpenHarmony 6.1.1-LTS 公开 SDK（API 23，arm64）核对并实编译验证；后续 SDK 升级只需重跑 `scripts/build_hap.sh`。

## 2026-12-26 进展：Rust NAPI JSON 桥已落地

- 新增 `native/src/ohos.rs` 与 C ABI `qw_ohos_invoke(action, request_json, buf, len)`：
  统一 JSON 信封，只读/用户确认动作白名单，Windows 专属动作返回 `code=-5` 并附带原因；
  `platform_capabilities` 可查询完整能力矩阵（含 `profile=harmonyos-pc-arm64-arkui`、`bridge=ohos-json-v1`）。
- 新增 `shells/harmonyos-pc/napi/qw_ohos_bridge.h` 与 `shells/harmonyos-pc/README.md`，明确 ArkTS/ArkUI
  下一步迁移范围、权限边界与 DevEco 构建步骤；`platform/profiles.toml` 固化 `native_bridge` 与 `bridge_version`，
  `tools/validate_profiles.py` 校验头文件契约存在。
- Rust 单元测试 5 条覆盖：ping/能力矩阵、Windows 专属动作拒绝、未知动作、坏请求、C ABI 缓冲保护。
- NAPI 模块、ArkUI 壳与 HAP 打包签名于同日落地，见下节。

## 2026-12-26 进展：Rust 交叉编译、NAPI/ArkUI 与签名 HAP 已导出

- **Rust 核心**：安装 `aarch64-unknown-linux-ohos` target，使用 OpenHarmony SDK 6.1.1-LTS API 23 的
  `aarch64-unknown-linux-ohos-clang` 链接出 ARM64 `libtoolkit_native.so`（21 MB，仅依赖 `libc.so`，
  导出 `qw_ohos_invoke` 等符号）。
- **NAPI + ArkUI**：`shells/harmonyos-pc/napi/qw_ohos_module.cpp` 注册 `invoke`/`bridgeVersion`；
  `entry/` 为 Stage 模型工程（`2in1`/`tablet`），ArkUI 首页可触发能力矩阵、硬件信息/指标、进程列表、
  启动项扫描、网络连接、磁盘分析等只读动作。Hvigor 6.26.22 + Node 20 编译通过。
- **HAP 导出**：`scripts/build_hap.sh` 一键完成 Rust 交叉编译 → Hvigor `assembleHap` →
  `hap-sign-tool` 签名/验签；产出 `QWGuard-1.4.0-ohos-arm64-signed.hap`（约 23 MB），
  包内含 `libs/arm64-v8a/{libqw_ohos.so, libtoolkit_native.so, libc++_shared.so}` 与 `ets/modules.abc`。
- **未验证项**：尚未在鸿蒙 PC 真机/模拟器上安装运行，未做 AppGallery 上架；清理/隔离/文档备份等需要
  `DocumentViewPicker` 授权目录的页面仍待接入。
