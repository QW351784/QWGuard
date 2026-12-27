# 查杀 / 清理能力整合说明

本次整合参考四款杀软（360 安全卫士 Beta、腾讯电脑管家 17.11.28973.206、火绒 6.0.13.5、PYAS 3.7.5）的静态逆向结论（详见交付报告《杀软查杀清理专项分析_20261219.md》），在 QWGuard 内新增以下模块：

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
## 5. 统一云查杀（多源聚合）
- 新增配置：`cloud_multi_enabled`（默认关）、`cloud_vt_key`、`cloud_pyas_key`、`cloud_generic_endpoint`、`cloud_generic_key`
- 开启后同时查询已配置的 PYAS、VirusTotal、通用接口（以及原单源主配置），按 SHA-256 聚合；结果缓存 24 小时
- 误杀抑制：多源中 ≥2 家判 malicious 才直接 malicious；1 家 malicious + 1 家 clean 降为 suspicious；VirusTotal 1~2 家报毒降为 suspicious，≥3 家才直接 malicious
- 结果保留 `providers: ["pyas:malicious","virustotal:clean"]` 明细；查杀页云设置新增「统一云查杀（多源聚合）」与各服务商 Key 输入
- 说明：360 的 `qup.f.360.cn/cloudquery.php`、`vd.f.360.cn/VirusDetection.php`，火绒的 `www.huorong.cn/svc` 与腾讯的云接口属于各厂商私有协议/鉴权，不直接接入，只作为模型参考；当前可落地接口为 PYAS + VirusTotal + 通用 HTTP 接口

## 6. 防御模型体检
- 新模块 `native/src/defense.rs`，FFI `defense_audit`，查杀页「防御体检」
- Windows 只读检查：Defender 实时保护/行为监控/篡改保护/特征库年龄、防火墙、UAC、Secure Boot、VBS/HVCI、测试签名、SmartScreen、安全中心注册的杀软
- Linux：ASLR、ptrace_scope、AppArmor/SELinux、CPU 虚拟化
- macOS：Gatekeeper、SIP、FileVault、应用防火墙、Hypervisor 支持
- 参考 360 核晶防护（Intel VT/AMD-V）、主动防御、自我保护、驱动/注册表/进程/文件防护、入口防护；腾讯电脑管家 QQPCRTP/QMHIPS + TFsFltX64 minifilter + AntiRK/QQSysMon/qmbsec/QQPCHW/QMUdisk 驱动 + 文档/反注入/0day/U 盘防护；火绒 HIPS/自保护/ELAM/WFP/NDIS/设备监控；PYAS minifilter + 驱动规则 + 实时进程监控。QWGuard 坚持只读体检、不装内核驱动、不冒充内核级主动防御

## 7. 误杀模型加固
- 360 信任区规则：禁止信任整盘与系统关键目录；白名单仍走路径前缀匹配，后端新增系统目录拒绝
- 云判定保守化：VT 单引擎/双引擎报毒先可疑；多源分歧降级可疑，交给用户确认后再隔离
- 保留恢复区/隔离备份与白名单移除入口；多命中逐条隔离/信任

## 8. 系统加固体检（腾讯 / 360 / PYAS 体检表）
- 模块 `native/src/system_check.rs`，FFI `system_check`，查杀页「系统体检」按钮
- 参考腾讯 `SafeScanPluginConf.xml`、360 `ExaminCloudScan_KeyPos.ini`、PYAS `scan_system_repair`
- Windows 只读检查：hosts 敏感域名映射、系统代理/PAC、Winlogon Notify、AppInit_DLLs、IFEO Debugger 映像劫持、WMI 事件订阅持久化、`.exe` 文件关联、DNS 配置、BootExecute 异常项、IE 默认主页
- 输出 `score/pass/warn/fail/unknown/repairable` 与逐项修复建议；体检本身不自动改注册表或删文件
- 新增 FFI `system_repair`（查杀页「系统体检 → 修复可修复项」）：操作前把 hosts 与 Internet Settings/AppInit/.exe 关联注册表导出到 `system_repair_backup/<时间戳>/`，再修复 hosts 敏感映射、代理/PAC、AppInit_DLLs、`.exe` 关联并刷新 DNS；IFEO/WMI/Winlogon Notify/BootExecute 高风险项不自动改动
- 新增按钮与开头文案接入 i18n（zh/en/ja/ko/繁體）
- Linux/macOS 检查 hosts、代理环境变量、LD_PRELOAD、DNS 配置

## 9. 信任区感染型复核（腾讯电脑管家思路）
- FFI `trust_recheck`，查杀页「信任区复核」按钮；`bridge.dart` / `api.dart` 走后台 isolate
- 白名单条目不再永久跳过：手动复核时把白名单文件或目录送 SHA-256 特征、启发式、YARA 再检查
- 单目录最多 200 个文件、单次总计最多 400 个文件，避免拖慢；命中仍走用户确认/隔离流程

## 1.4.0 第二轮补充（2026-12-19）
- 系统体检新增：系统限制策略（任务管理器/注册表/CMD/文件夹选项等）检查与一键修复（修复前导出注册表备份）；BHO 浏览器插件检查；桌面/开始菜单快捷方式劫持检查。
- 清理新增「最近使用痕迹」（默认不勾选可选清理）。
- 工具箱文件粉碎机升级：清只读属性、attrib 解锁、5 次退避重试、随机/0xFF/0x00 多遍覆写、截断后随机改名删除、粉碎历史 jsonl 记录、预演统计目录。
- 工具箱新增：弹窗拦截（用户态枚举可见窗口，按广告关键词预演/关闭）、断网修复（DNS/ARP/WinHTTP/Winsock/TCP-IP/DHCP）、漏洞扫描（补丁时效/SMBv1/UAC/防火墙/Guest/RDP/Defender）。
- 误杀模型分析见 `reports/杀软查杀清理专项分析_20261219.md` 第六节（多引擎投票、签名/白名单/云信誉、隔离可恢复与信任区复核）。


## 第五轮补齐（内核驱动获准后，1.4.0）

- **内核驱动真实修复与强化**：修正 Rust 侧 IOCTL `CTL_CODE` 漏算 access 位（导致 `DeviceIoControl` 全部 `ERROR_INVALID_FUNCTION`）及 `QW_EVENT` 结构体偏移不一致；新增 `ObRegisterCallbacks` 进程自我保护（剥离终止/写内存句柄权限）与 `0x814 SET_PROTECT_PID`，`QW_STATS` 扩展为 40 字节并返回自我保护就绪状态/受保护 PID；Windows x64 构建流程改为先编译自签名驱动再嵌入 DLL。
- **系统修复补齐**：MBR 备份（读取物理磁盘 0 前 512 字节）与 `bootrec /fixmbr` 修复（修复前自动备份）；文件关联修复（`.exe/.lnk/.txt/.zip/.bat/.cmd/.reg`，改前导出注册表备份）；图标与壁纸修复（清理 Shell Icons 覆盖、重置壁纸并重启资源管理器备份注册表）。
- **全量体检扩展**：LSP 非系统目录 DLL、IE 扩展与工具栏、Chrome/Edge 策略主页与启动页、打印机设备/端口关联、右键菜单 ContextMenuHandlers；`system_check` 输出 20+ 项检查。
- **感染型病毒专杀**：PE 节区边界解析，检测覆盖层中嵌入的第二个 PE，先扫描确认；修复前完整备份原文件再截断异常覆盖层（写入型感染仍建议重装/从干净源恢复）。
- **自动垃圾清理 / 痕迹清理 / DNS 优化**：一键扫描并清理临时文件、错误报告、缓存；清理规则新增跳转列表、PowerShell 历史、Office 最近文档（默认不勾选）；DNS 支持自动/阿里/DNSPod/114 切换并备份原配置、刷新缓存。
- **私有云查杀协议**：新增 `private` 服务商，`POST {endpoint}/api/v1/query`，JSON 仅含 `sha256/client/version/ts`，请求头 `X-QW-Timestamp` 与 `X-QW-Signature = HMAC-SHA256(secret, "ts.sha256")`，兼容自建/企业网关。

## 第六轮补齐（1.4.0，2026-12-20）

- **系统体检一键修复扩展**：新增 LSP（备份 WinSock2 参数后 `netsh winsock reset catalog`，重启生效）、IE 扩展/工具栏、Chrome/Edge 策略主页与启动页、异常打印机映射、用户级右键菜单 ContextMenuHandlers、U 盘自动运行策略（`NoDriveTypeAutoRun=0xFF`）、摄像头/麦克风隐私授权（ConsentStore 改 Deny）；全部先导出注册表备份，高风险 IFEO/WMI/Winlogon/BootExecute 仍不自动改。
- **新增体检项**：U 盘自动运行策略检查、摄像头/麦克风隐私授权检查；右键菜单改为区分用户级注入与系统/软件安装的扩展。
- **反注入扫描**：`injection_scan` 只读扫描进程已加载模块（临时/下载/公共/AppData Temp 路径）并检查 AppCertDlls、用户级 AppInit_DLLs 注入持久化点。
- **文档防勒索备份**：`doc_backup` 一键复制桌面/文档/图片常见办公文档与照片到 `ransom_backup/<时间戳>/`（单文件≤20MB、总量≤512MB、只复制不删除），供勒索或查杀前留干净快照。
- 工具箱新增「反注入扫描」「文档防勒索备份」入口。
- 补全半成品入口：新增「防护开关」面板（实时防护、内核防护开/关与卸载、云查杀、网络驱动器查杀，以及核晶硬件虚拟化入口——现接入 Windows 自带 VBS/HVCI 状态查询与开关，不冒充自研 HVM 驱动）；内核防护面板补上关闭并卸载驱动、设置拦截名单；新增文档快照恢复与 U 盘 autorun.inf 扫描/备份后清理工具。
- 实时防护扩展：每轮轮询新增 60 秒一次的 U 盘 autorun.inf 新增检测、摄像头/麦克风 LastUsedTimeStart 变化事件、桌面/文档/图片 60 秒内批量改写（疑似勒索）告警，写入实时事件流。
- **内核注册表防护（HIPS）**：驱动 1.2.0 新增 `CmRegisterCallbackEx` 回调，可拦截对 `CurrentVersion\Run`、`RunOnce`、`Policies\Explorer\Run`、`Winlogon`、`Image File Execution Options`、`Browser Helper Objects` 的写值/删值/删键，命中返回 `STATUS_ACCESS_DENIED`；`IOCTL 0x815 SET_HIPS` 开关默认关闭，`GET_STATS.Reserved` 返回拦截计数；防护开关中心新增“内核注册表防护（HIPS）”开关。
- 实时防护增强：每 60 秒执行反注入扫描并把新增的可疑模块/AppCertDlls/用户级 AppInit 写入实时事件（分类「注入」）；同时对新进程命令行做行为启发式（编码 PowerShell、FromBase64String、mshta、scrobj、certutil 下载、删除卷影等），命中记「行为」事件，不主动结束进程。
- 实时行为拦截：新增 `realtime_set_block`（`RT_BLOCK` 开关，默认关）；开启后实时防护对评分≥6的新进程调用 `taskkill /F /PID` 结束并记录「拦截」事件；防护开关中心新增对应开关与说明（可能误伤，需管理员）。
- 网络访问拦截：新增 `net_block` 工具，通过 Windows 防火墙（WFP）按 exe 路径或远程 IP 添加/解除出站阻止规则（规则名 `QWGuard-Block-<hash>`），需管理员权限；属于用户态防火墙规则，不是内核 WFP callout 驱动。
- U 盘插入自动快速查杀：新增 `usb_autoscan` 工具（PowerShell 枚举可移动盘 exe/dll/scr/bat/cmd/vbs/js/ps1/lnk/hta，Rust 内启发式+YARA 扫描，单次最多 60 个），并接入实时防护：检测到新可移动盘插入时自动扫描 30 个文件并写入「U盘」事件（只读，不自动删除）；U 盘 autorun 弹窗增加「U 盘快速查杀」入口。

- 文件级 HIPS（Minifilter）：新增 `kernel/qwguard_fs.c` 1.0.0（altitude 328000，PreCreate/PreWrite/PreSetInformation 拦截受保护目录写入/删除/重命名/覆盖），控制设备 `\\.\QWGuardFs`；Rust 新增 `fs_hips_status`/`fs_hips_config`/`fs_hips_driver`（写入驱动、创建并加载服务、默认保护文档/桌面/图片目录，规则保存到配置目录 fs_hips.json）；防护开关中心新增「文件级 HIPS（Minifilter 驱动）」开关；Windows 和 task4 工作流一并编译并打包 qwguard_fs.sys（测试自签名，需管理员）。

## 2026-12-20：文件级 HIPS 自定义保护目录 + 实时行为拦截持久化
- 文件级 HIPS：防护开关中心与工具页「文件保护（内核 HIPS）」新增自定义受保护目录编辑弹窗，支持添加/移除盘符绝对路径（最多 32 条、校验通配符与格式）；驱动未加载时也可保存 `fs_hips.json`，安装/开启驱动后自动应用。
- 实时行为拦截开关写入 `cfg_dir/realtime.json`，`realtime_start` 启动时恢复上次开关状态（默认仍为关闭）。
- 修复 `e725bf8` 的闭包编译错误后，`e73cc55` 的 Build Windows 与 Build Windows task4 installer 两个 Actions 均已构建成功。

## 2026-12-20：反注入处置 + 文档自动快照
- 反注入扫描发现含临时/下载目录模块的进程后，弹窗可确认强制结束可疑进程（FFI `injection_kill`，跳过 PID≤4 与自身进程，最多 16 个，逐个返回结果）。
- 防护开关中心新增「文档自动快照（每 6 小时）」：开关持久化到 `realtime.json`，实时防护在最近 6 小时无备份时后台执行 `doc_backup` 并写入实时事件；默认关闭。
- 内核注册表防护（HIPS）开关写入 `kernel_hips.json`，内核驱动安装/重装成功后自动恢复上次 HIPS 开关状态。

## 2026-12-20：内核态 WFP 出站 IP 拦截驱动（qwguard_wfp 1.0.0）
- 新增 `kernel/qwguard_wfp.c`：在 `FWPM_LAYER_ALE_AUTH_CONNECT_V4` 注册 WFP callout 与终止过滤规则，命中最多 64 个 IPv4 黑名单时返回 `FWP_ACTION_BLOCK`；控制设备 `\\.\QWGuardWfp` 提供统计/设置 IP 列表 IOCTL。
- Build Kernel Driver 已成功编译、自签名并上传 `qwguard_wfp.sys`；两个 Windows 构建工作流同步编译/打包该驱动。
- 主程序新增 `wfp_status` / `wfp_set_block` / `wfp_driver` FFI 与工具「内核 WFP 拦截驱动」，支持安装加载、卸载和编辑 IPv4 黑名单（离线可先保存，加载后自动下发）。

## 2026-12-20：ELAM 早期启动驱动（qwguard_elam 1.0.0）
- 新增 `kernel/qwguard_elam.c`：`IoRegisterBootDriverCallback` 注册 boot 回调，在 `BdCbInitializeImage` 阶段把来自 Temp/Downloads/Users\Public/AppData\Local\Temp/回收站的启动驱动标为 `BdCbClassificationKnownBadImage`，控制设备 `\\.\QWGuardElam` 提供统计 IOCTL；`kernel/qwguard_elam.inf` 登记 boot 服务。
- Build Kernel Driver 已成功编译/自签名；Windows 构建工作流打包 `qwguard_elam.sys`；主程序新增 `elam_status` / `elam_driver` FFI 与工具「ELAM 早期启动防护」（安装为 boot 驱动、卸载、状态说明）。正式加载仍需微软 ELAM 证书签名与审核。
