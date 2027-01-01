# QWGuard 多编程语言版 · Windows 兼容壳（C++ Win32）

- **系统要求**：Windows 8 / 8.1 / 10 / 11（`_WIN32_WINNT=0x0602`，manifest 声明 Windows 8/8.1/10/11 supportedOS）
- **架构**：x86（32 位）与 x64，同一份源码分别用 `-A Win32` / `-A x64` 构建
- **技术栈**：C++17 Win32 控件 + Rust 核心 `toolkit_native.dll`（`GetProcAddress` 动态加载）
- **运行时依赖**：静态 CRT（`/MT`），无需 .NET / WinUI3 / Flutter 运行时，不依赖 VC++ Redistributable
- **语言**：简体中文 / 繁體中文 / English / 日本語 / 한국어，按系统区域自动选择
- **渲染**：传统 GDI 原生控件，面向 Win8 老机器/虚拟机；Win10/11 仍保留 WinUI3 档位

## 构建

```powershell
# Rust 核心（x86 示例）
rustup target add i686-pc-windows-msvc
cargo build --release --locked --target i686-pc-windows-msvc --manifest-path native/Cargo.toml

cmake -S shells/windows-win32 -B build-win32 -A Win32
cmake --build build-win32 --config Release

cmake -S shells/windows-win32 -B build-win64 -A x64
cmake --build build-win64 --config Release
```

把 `toolkit_native.dll`（对应架构）和 `shells/shared/i18n.json` 放到 `QWGuard.Win32.exe` 同目录即可运行。
`QWGuard.Win32.exe --self-check report.txt` 可做无界面自检（验证 DLL 加载与 `ping()`）。
