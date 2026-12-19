# 查杀 / 清理能力整合说明

本次整合参考四款杀软安装包的静态逆向结论（详见交付报告《杀软查杀清理专项分析_20261219.md》），在 QWGuard 内新增以下模块：

## 1. 启动项 / 持久化查杀
- 代码：`native/src/persistence.rs`，FFI：`persistence_scan`，扫描模式：`scan_by_mode("startup", "")`
- UI：查杀页「启动项查杀」按钮
- Windows 覆盖：HKCU/HKLM Run、RunOnce、Wow6432Node、Winlogon Shell/Userinit、用户/公共启动目录（解析 .lnk 目标）、非微软计划任务
- Unix：`~/.config/autostart`、`/etc/xdg/autostart`、systemd 用户服务、crontab、macOS LaunchAgents
- 风险特征：PowerShell 编码/隐藏/绕过、mshta 远程 URL、regsvr32 scrobj.dll、rundll32 脚本、certutil/bitsadmin/curl 下载、临时/下载/公共目录、脚本缺失；目标文件送签名哈希/启发式/YARA 复核
- 结果：只读检测；高风险命令行进 `warnings`，只有本地引擎命中的真实文件才进 `threats` 走隔离流程，避免把 `powershell.exe` 这类系统文件误隔离

## 2. YARA 引擎增强
- 内置规则：`DEFAULT_YARA` 从 18 条扩到 26 条（卷影删除、bcdedit 篡改、WMI 事件订阅、Office 宏、清事件日志、关 UAC、Linux cron 下载、启动目录脚本）
- 自定义规则目录：`<规则目录>/yara_custom/*.yar|*.yara`
- FFI：`yara_import(path)`；UI：查杀页「导入 YARA 规则」
- 导入前与内置规则一起试编译，编译失败拒绝导入；加载时逐文件跳过坏规则，不影响其余规则
- 内置基础规则升级到 `QW_BUILTIN_YARA_REV=2`，老配置会自动刷新基础规则文件

## 3. 清理引擎增强
- 代码：`native/src/cleanup_ext.rs`
- winapp2.ini 兼容子集：
  - `[分区]`、`Default=TRUE/FALSE`、`FileKeyN=路径|文件通配符|RECURSE`
  - 支持 `%ENV%`、`~`、`*`、`?`、RECURSE；带 `ExcludeKeyN` 的分区整条跳过
  - 只返回精确匹配的文件，仍走 `execute_cleanup` 的系统目录护栏
  - 规则位置：`<用户配置目录>/rules/winapp2.ini`
  - FFI：`winapp2_import(path)`、`winapp2_status()`；UI：清理页「导入 winapp2.ini 清理规则」
- 内置 Windows 清理类目扩到 24 类（Chrome/Edge 多用户缓存、Firefox cache2/startupCache、CrashDumps、D3D/NVIDIA/AMD/Intel 着色器缓存、Steam htmlcache、WER、缩略图等），按路径去重
- 修复旧版把整个 Firefox `Profiles` 当缓存清理的高风险规则
- 系统目录护栏放行规则内安全子目录：`Windows\SoftwareDistribution\Download`、`Windows\Logs`、`ProgramData\Package Cache`、`$Recycle.Bin`；Package Cache 默认不勾选
- 清理前检测运行中的浏览器/播放器并提示（`busy_apps`）

## 4. 云查杀 / 多命中处理
- 新增 FFI `cloud_cache_clear`，云查杀设置内提供「清除缓存」
- 修复多命中只处理第一条：自动隔离、手动立即处理、加信任区均按命中去重后逐条处理（最多 32 条）
- 仍只发送 SHA-256，不上传文件；PYAS / VirusTotal / 通用接口协议不变