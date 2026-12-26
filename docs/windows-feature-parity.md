# Windows 端功能补齐状态（2026-12-27）

## 已代码补齐 / 已接入 CI

1. **卸载注册项未落盘**：`native/src/installer.rs` 改用 PowerShell 注册表提供程序（`HKCU:\...`）写入自启动项、控制面板卸载项并回读校验；`Test task4 installer` 在 `windows-latest` 上静默安装后校验注册项、卸载后校验清理。
2. **detect-render.ps1 误判**：保留三态探测（仅明确不支持才返回 `d3d11`，WMI/D3D12 异常返回未知并默认 `d3d12`）；新增 `installer/test-render-probe.ps1` 覆盖 WMI 异常、D3D12 异常、无物理显卡、D3D12 明确不可用等确定性用例，并接入 `Test installer render probe`。
3. **驱动正式签名流水线**：新增 `kernel/sign-drivers.ps1` 与工作流 Secrets 接入（`QWGUARD_SIGN_PFX_BASE64`、`QWGUARD_SIGN_PFX_PASSWORD`、`QWGUARD_SIGN_CROSS_CERT_B64`、`QWGUARD_ELAM_PFX_BASE64`、`QWGUARD_ELAM_PFX_PASSWORD`）。有 EV 证书时对 4 个 `.sys` 做 SHA-256 + 时间戳签名并 `signtool verify /pa`；未配置时回退测试自签名并输出 `signing-mode.txt`。
4. **既有已集成能力**：360/火绒/腾讯/YARA 逆向得出的启动项与持久化查杀、YARA-X 26 条内置规则 + 自定义规则导入/热重载/在线更新、winapp2.ini 兼容清理、24 类清理、云查杀多源聚合、防御体检、系统加固体检与修复、实时防护/行为拦截、反注入扫描与处置、文档防勒索快照、U 盘自动运行清理/快速查杀、文件粉碎、弹窗拦截、断网修复、漏洞扫描、MBR/文件关联/图标修复、PE 感染型专杀、自动垃圾清理、DNS 优化，以及内核进程拦截/自保护、注册表 HIPS、Minifilter 文件 HIPS、WFP IP 拦截、ELAM 驱动框架。

## 仍受外部条件阻塞（不能伪造为已完成）

| 项目 | 现状 | 阻塞原因 / 所需条件 |
| --- | --- | --- |
| 360 / 火绒 / 腾讯私有云协议 | 已有 PYAS、VirusTotal、通用 HTTP、私有云 HMAC 网关；没有三家厂商专用协议适配器 | 其云查接口属于私有协议/鉴权，公开资料无完整请求签名与测试凭据；需要抓包/逆向出可验证协议或厂商开放 API 后再实现适配器，不能仅凭 URL 猜测参数 |
| 360 核晶式硬件虚拟化防护 | 有 VT-x/SVM/NPT/VBS/HVCI 只读探测，UI 明确显示“未实现” | 需要在 Windows 内核实现 VT-x/AMD-V hypervisor 驱动（VMX/SVM 初始化、EPT/NPT、客户机退出处理、自保护策略），并在支持虚拟化的真机做蓝屏/兼容性验证；Linux 云主机无法完成 |
| EV / WHQL / ELAM 正式签名 | 签名脚本和 CI Secrets 通道已就绪 | 需要实际购买/持有 EV 代码签名证书、提交微软 Hardware Dev Center 做 WHQL/Attestation；ELAM 还需微软 ELAM 证书签名与审核。仓库内无证书私钥，不能用自签名冒充 |
| 真机视觉与硬件验收 | 卸载注册项与 render 探测已加 CI 自动化；D3D12 半屏黑/白蒙层、旧式标题栏/宋体回退、安装器五语言界面、Win7–8.1 运行库补丁实跑、驱动 Secure Boot 加载仍待真机 | GitHub 托管 runner 无真实 GPU/无 Win7–8.1 环境；用户本地电脑禁止操作；需在允许的 Windows 物理机/虚拟机或专门硬件测试环境验收 |
| 高风险默认关闭项 | 实时行为拦截、内核注册表 HIPS、文档自动快照等默认关闭；IFEO/WMI/Winlogon Notify/BootExecute 只读 | 属于安全设计：避免误拦截/误修复导致系统不可用；不改为默认开启，文档与开关均已保留 |

## 下一步

- 推送本次提交并通过 GitHub Actions 验证 `Build Kernel Driver`、`Test installer render probe`、`Build Windows task4 installer` 与 `Test task4 installer`。
- 对外部阻塞项，待提供协议样本/证书/真机测试环境后继续；不在当前环境伪造通过。