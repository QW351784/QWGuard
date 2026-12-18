# Windows XP x64 纯 Rust 支持（实验性）

| 项目 | 说明 |
| --- | --- |
| 目标三元组 | 内置 tier-3 `x86_64-win7-windows-msvc` + XP x64 链接基线 `RUSTFLAGS=-C link-arg=/SUBSYSTEM:CONSOLE,5.02 -C link-arg=/OSVERSION:5.2`（附带自定义 target 规格 JSON 供参考） |
| 产物 | `native/src/bin/qw_xp64.rs` → `qw_xp64.exe`（纯 Rust 控制台核心，无 Flutter） |
| 功能 | info / scan / clean / optimize / volume / brightness（不支持提示） |
| 运行时补丁 | 复用 `native/patches/windows7-runtime` 的 Mutex/Condvar 双路径（SRWLOCK→GetProcAddress，XP 走 CRITICAL_SECTION/信号量） |
| std 构建 | nightly + `-Z build-std=std,panic_abort`（需 MSVC 链接器与 Windows SDK，在 Windows runner 上跑） |

## 为什么 XP 只能用纯 Rust 核心
- Flutter/Impeller 只支持 Win10+；XP x64 没有可用的 Flutter 嵌入层。
- Rust std 新版基线是 Vista+/Win7+，所以必须 `build-std` 并应用运行时同步补丁，把 Vista+ API 改为 `GetProcAddress` 动态解析，XP 上不解析。
- 完整的 minifilter 内核驱动/图形界面不支持 XP x64；`qw_xp64.exe` 提供查杀/清理/优化/音量核心能力。

## 构建
```powershell
# Windows runner / 开发机（管理员 PowerShell，安装 VS Build Tools + Windows SDK）
.\apply-xp64.ps1            # 或 bash apply-xp64.sh
rustup component add rust-src --toolchain nightly
$env:RUSTFLAGS = "-C link-arg=/SUBSYSTEM:CONSOLE,5.02 -C link-arg=/OSVERSION:5.2"
cargo +nightly -Z build-std=std,panic_abort `
  build --release --target x86_64-win7-windows-msvc --bin qw_xp64
```
产物：`target/x86_64-win7-windows-msvc/release/qw_xp64.exe`。

## 验证状态
- 代码与目标文件已入库，CI 工作流 `build-xp64.yml` 手动触发；需真实 XP x64 虚拟机/真机验收。
