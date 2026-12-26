# 鸿蒙 PC（HarmonyOS PC）适配预留

用户要求：QWGuard 以后适配鸿蒙 PC。当前先在平台清单和架构层预留，不阻塞 Windows/Linux/macOS 现有功能。

## 平台画像（planned）

见 `platform/profiles.toml`：

- id：`harmonyos-pc-arm64-arkui`
- platform：`harmonyos`，arch：`arm64`
- Rust 核心 + ArkTS/ArkUI 界面（`openharmony-native` / `arkui`）
- 状态：`planned`，默认只预留，不参与当前构建矩阵

## 迁移顺序

1. **Rust 核心先跨端**：验证 `aarch64-unknown-linux-ohos` 工具链把 `toolkit_native` 编成 `.so`，先跑通 `ping`、`get_hardware_info` 两个最小 FFI。
2. **NAPI 桥接层**：按 ArkTS/NAPI 规范封装 JSON FFI（与现有 Flutter/其他 UI 共用同一返回结构），文件路径与沙箱目录要重新映射。
3. **ArkUI 壳**：先迁「安全体检 / 清理扫描 / 项目缓存 / 重复文件 / 隔离库」五个页面；界面文件用用户授权的 `DocumentViewPicker` 选择，不硬编码全盘权限。
4. **后台与打包**：核对鸿蒙 PC 对后台任务、网络和自启动的限制，能落 HAP 的才落，不能落的改为手动触发；最后接 AppGallery 签名与上架流程。
5. **系统能力边界**：内核驱动、WFP、文件过滤驱动这类 Windows 专属能力不强行移植，鸿蒙侧用系统公开 API + 只读体检 + 用户授权清理替代。

具体 API 名称与 SDK 版本待鸿蒙 PC 开发环境可用时按官方文档核对，不提前写死未经核验的接口。
