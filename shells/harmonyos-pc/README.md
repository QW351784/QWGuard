# 鸿蒙 PC（HarmonyOS PC）适配层

目标设备画像：`harmonyos-pc-arm64-arkui`（见 `platform/profiles.toml`）。

## 当前进度

- **已落地（Rust 侧）**：`native/src/ohos.rs` 提供唯一的 C ABI 入口
  `qw_ohos_invoke(action, request_json, buf, len)`，带白名单分发、能力矩阵、缓冲保护与 5 条单元测试。
  已用 OpenHarmony API 23 NDK 交叉编译 `aarch64-unknown-linux-ohos` 的 `libtoolkit_native.so`。
- **已落地（NAPI + ArkUI 壳）**：`napi/qw_ohos_module.cpp` 通过 `napi_module_register` 注册
  `invoke` / `bridgeVersion`；`entry/` 提供可直接编译的 ArkUI 页面（能力矩阵、硬件信息、进程、启动项、
  网络连接、磁盘分析只读入口）与 `module.json5`（`2in1` / `tablet`）。
- **已落地（HAP 导出）**：`scripts/build_hap.sh` 一键完成 Rust 交叉编译、Hvigor 打包、OpenHarmony
  `hap-sign-tool` 签名与验签，产出 `dist/QWGuard-1.4.0-ohos-arm64-signed.hap`。
- **未验证（需真机/模拟器）**：HAP 安装到鸿蒙 PC 真机后的 ArkUI 运行、NAPI 全动作实跑、AppGallery 上架，
  以及 `DocumentViewPicker` 授权目录下的清理/隔离交互；不把未真机验证的流程标成完成。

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

## 构建步骤（OpenHarmony SDK 6.1.x）

```bash
export OHOS_SDK_HOME=/path/to/ohos-sdk/linux   # 目录下需有 23/{native,ets,js,toolchains,previewer}
cd shells/harmonyos-pc
bash scripts/build_hap.sh
# 产物: dist/QWGuard-1.4.0-ohos-arm64-signed.hap
```

- SDK 来自 OpenHarmony 6.1.1-LTS 公开包（`ohos-sdk-windows_linux-public.tar.gz`，API 23），需按 `23/` 目录布局解压。
- Hvigor 6.26.22 的 `fs-extra` 在 Node 26 会报 `options.recursive` 错误，脚本优先使用 Node 20/22。
- 仅重打包（Rust 库已存在）可设 `QWGUARD_OHOS_SKIP_RUST=1`；脚本自动安装本地 npm `node_modules`（已 gitignore）。
- 本地产物用 `hap-sign-tool verify-app` 验签通过；真机安装仍需在鸿蒙 PC/模拟器上执行 `hdc install`。

## 组件与产物

- `libtoolkit_native.so`（Rust 核心）与 `libqw_ohos.so`（NAPI 封装）一起打进 HAP 的 `libs/arm64-v8a/`。
- `scripts/sign_hap.sh` 可使用 SDK 里的 `OpenHarmony.p12` 和证书模板本地签名，不依赖 DevEco 登录；
  正式上架 AppGallery 时再替换为开发者自有签名证书。
