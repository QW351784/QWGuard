# 给 rust-src 的 std 打上 XP 动态解析补丁（PowerShell）
$ErrorActionPreference = 'Stop'
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Sysroot = (rustc --print sysroot).Trim()
$Src = Join-Path $Sysroot 'lib\rustlib\src\rust\library'
Copy-Item (Join-Path $Here '..\windows7-runtime\mutex_windows7.rs') (Join-Path $Src 'std\src\sys\sync\mutex\windows7.rs') -Force
Copy-Item (Join-Path $Here '..\windows7-runtime\condvar_windows7.rs') (Join-Path $Src 'std\src\sys\sync\condvar\windows7.rs') -Force
Write-Host "已应用 XP x64 std 运行时双路径补丁到 $Src"
