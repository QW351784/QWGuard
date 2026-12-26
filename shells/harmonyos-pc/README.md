# 鸿蒙 PC（HarmonyOS PC）适配层

目标设备画像：`harmonyos-pc-arm64-arkui`（见 `platform/profiles.toml`）。

## 当前进度

- **已落地（Rust 侧）**：`native/src/ohos.rs` 提供唯一的 C ABI 入口
  `qw_ohos_invoke(action, request_json, buf, len)`，带白名单分发、能力矩阵、缓冲保护与 5 条单元测试。
- **已落地（契约）**：`shells/harmonyos-pc/napi/qw_ohos_bridge.h` 可作为 NAPI C++ 模块 `#include` 的头文件。
- **待落地（需 DevEco Studio / OpenHarmony SDK 与 `aarch64-unknown-linux-ohos` 工具链）**：
  Rust 动态库交叉编译、Node-API 模块注册、ArkTS/ArkUI 页面、`module.json5` 权限、HAP 打包与签名上架。
  未经验证的 SDK API 不提前写死，避免把占位代码误当可编译实现。

## C ABI

```c
int qw_ohos_invoke(const char *action, const char *request_json, char *buf, size_t len);
```

- 返回 `0`：JSON 信封已写入 `buf`（以 `\0` 结尾），业务结果看信封内 `success` / `code`。
- 返回 `-1`：参数错；`-2`：缓冲区不足；`-4`：内部 panic 已拦截。
- 信封格式与主程序一致：`{"success":true,"code":0,"message":"...","data":{...}}`。
- 建议 `buf` ≥ 1 MiB；动作名与请求均为 UTF-8。

## 动作白名单（`platform_capabilities` 可动态查询）

| 分类 | 动作 |
|---|---|
| 只读 | `platform_capabilities` `ping` `hardware_info` `hardware_metrics` `gpu_capabilities` `process_list` `disk_analyze` `persistence_scan` `network_connections` `network_diagnose` `cleanup_scan` |
| 用户确认 | `persistence_toggle` `process_kill` |
| 仅 Windows（返回 `code=-5`） | `registry_scan` `registry_clean` `self_protect` `wfp_status` `fs_hips_status` `kernel_status` `elam_status` `realtime_start` `system_check` `system_repair` |

请求参数示例：

- `disk_analyze`：`{"path":"/data/storage/el2/base/haps/entry/files"}`（空路径默认用户主目录）
- `network_diagnose`：`{"host":"www.baidu.com","port":443,"local_port":0}`
- `persistence_toggle`：`{"id":"...","enable":true}`
- `process_kill`：`{"pid":123,"force":true}`

## ArkTS 壳迁移范围（下一阶段）

1. 用 `DocumentViewPicker` 获取用户授权目录，不硬编码全盘路径；磁盘分析/清理只处理授权目录。
2. 首版页面：安全体检、清理扫描、项目缓存、重复文件、隔离库；再接入启动项、进程、磁盘、网络诊断四个跨平台工具。
3. 启动项开关只处理应用沙箱/用户授权范围内条目；系统级项只读展示。
4. 后台任务、通知、网络权限在 `module.json5` 按官方 SDK 版本核对后声明；Windows 驱动/WFP/注册表能力不移植。
5. DevEco 构建出 HAP 后接入签名与 AppGallery 上架流程。

## 构建步骤（SDK 就绪后）

```bash
# 1) 添加 OHOS Rust 目标并编译核心动态库（需 OpenHarmony NDK 链接器环境）
rustup target add aarch64-unknown-linux-ohos
cd native
cargo build --release --locked --target aarch64-unknown-linux-ohos

# 2) 本地可先跑桥接测试（Linux 即可）
cargo test --lib ohos:: --locked -- --nocapture
```

产物为 `libtoolkit_native.so`，由 NAPI 模块链接并通过 `napi_register_module_v1` 导出 `invoke` 方法。
