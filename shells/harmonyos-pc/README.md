# 鸿蒙 PC（HarmonyOS PC）适配层

目标设备画像：`harmonyos-pc-arm64-arkui`（见 `platform/profiles.toml`）。

## 当前进度

- **已落地（Rust 侧）**：`native/src/ohos.rs` 提供唯一 C ABI 入口
  `qw_ohos_invoke(action, request_json, buf, len)`，桥协议 `ohos-json-v2`，
  带白名单分发、能力矩阵、缓冲保护、路径/确认参数校验与 7 条单元测试。
  已用 OpenHarmony API 23 NDK 交叉编译 `aarch64-unknown-linux-ohos` 的 `libtoolkit_native.so`。
- **已落地（功能移植）**：
  - 只读：硬件信息/指标/GPU 能力、进程列表、磁盘分析、启动项扫描、网络连接/诊断、清理扫描/进度/多种模式（大文件、重复文件、项目缓存、空目录、坏链接等）、安全体检、防御体检、漏洞扫描、系统版本、规则库状态、隔离库列表、AI 文件搜索、文件启发式/特征/YARA 查杀、U 盘 autorun 扫描与快速查杀。
  - 用户确认：清理执行/安全项移入回收站（可撤销）/撤销上次清理、文档防勒索备份/恢复、U 盘 autorun 清理、隔离当前文件/恢复/删除/清空、文件粉碎预演/确认粉碎、启动项开关、结束进程。
  - 初始化：`set_state_dir` 把状态目录固定到应用沙箱 `filesDir/qwguard`，用于隔离库、撤销记录、备份与配置落盘。
- **已落地（NAPI + ArkUI 壳）**：`napi/qw_ohos_module.cpp` 通过 `napi_module_register` 注册
  `invoke` / `bridgeVersion`；`entry/` 为 ArkUI 页面，按分组挂出上述入口，销毁性动作走
  `AlertDialog` 二次确认，并显示当前状态目录。
- **已落地（HAP 导出）**：`scripts/build_hap.sh` 一键完成 Rust 交叉编译、Hvigor 打包、OpenHarmony
  `hap-sign-tool` 签名与验签，产出 `dist/QWGuard-1.4.0-ohos-arm64-signed.hap`。
- **未验证/待办（需真机或后续迭代）**：HAP 安装到鸿蒙 PC 真机后的 ArkUI 运行与 NAPI 全动作实跑、
  `DocumentViewPicker` 授权目录与权限声明（当前需手动填绝对路径）、查杀命中自动隔离联动、云查杀 Key 设置、
  后台任务/通知策略、AppGallery 正式签名上架。不把未真机验证的流程标成完成。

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
| 只读 | `platform_capabilities` `ping` `hardware_info` `hardware_metrics` `gpu_capabilities` `process_list` `disk_analyze` `persistence_scan` `network_connections` `network_diagnose` `cleanup_scan` `cleanup_progress` `cleanup_scan_mode` `security_posture` `defense_audit` `vuln_scan` `os_version` `rules_status` `quarantine_list` `ai_search` `scan_file` `usb_guard_scan` `usb_autoscan` |
| 用户确认 | `persistence_toggle` `process_kill` `execute_cleanup` `cleanup_execute_safe` `undo_last_cleanup` `doc_backup` `doc_restore` `usb_guard_clean` `quarantine_add` `quarantine_restore` `quarantine_delete` `quarantine_clear` `shredder_run` |
| 初始化 | `set_state_dir` |
| 仅 Windows（返回 `code=-5`） | `registry_scan` `registry_clean` `self_protect` `wfp_status` `fs_hips_status` `kernel_status` `elam_status` `realtime_start` `system_check` `system_repair` |

请求参数示例：

- `set_state_dir`：`{"path":"/data/storage/el2/base/haps/entry/files/qwguard"}`
- `disk_analyze`：`{"path":"/data/storage/el2/base/haps/entry/files"}`（空路径默认用户主目录）
- `network_diagnose`：`{"host":"www.baidu.com","port":443,"local_port":0}`
- `cleanup_scan_mode`：`{"mode":"duplicates","path":"/data/storage/el2/base/haps/entry/files"}`
- `execute_cleanup`：`{"paths":["/path/a"],"dry_run":true,"trash":true}`（`dry_run` 必填；永久删除需 `trash:false` + `confirm_permanent:true`）
- `shredder_run`：`{"paths":["/path/a"],"passes":3,"dry_run":true}`（真实粉碎需 `confirm_shred:true`）
- `scan_file`：`{"path":"/path/a","engine":"heuristic"}`（`heuristic` / `signature` / `yara` / `cloud`）
- `quarantine_add`：`{"path":"/path/a","engine":"user","reason":"..."}`
- `quarantine_restore` / `quarantine_delete`：`{"id":"..."}`
- `persistence_toggle`：`{"id":"...","enable":true}`
- `process_kill`：`{"pid":123,"force":true}`

## 后续移植范围

1. 用 `DocumentViewPicker` 获取用户授权目录与文件，替代手动路径输入；磁盘分析/清理/文档备份/粉碎只处理授权范围。
2. 云查杀 Key 设置页、查杀命中自动隔离联动、后台扫描/通知与 UI 异步化，按官方 SDK 核对 `module.json5` 权限。
3. 鸿蒙 PC 真机/模拟器安装运行验收，替换 AppGallery 正式签名证书并走审核流程。
4. Windows 驱动/WFP/注册表/实时防护能力不移植。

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