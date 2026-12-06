$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$sysroot = & rustc +nightly --print sysroot
$dest = Join-Path $sysroot 'lib\rustlib\src\rust\library\std\src\sys\sync'

if (-not (Test-Path (Join-Path $dest 'mutex\windows7.rs'))) {
    throw '缺少 rust-src，请先执行: rustup component add rust-src --toolchain nightly'
}

Copy-Item (Join-Path $here 'mutex_windows7.rs') (Join-Path $dest 'mutex\windows7.rs') -Force
Copy-Item (Join-Path $here 'condvar_windows7.rs') (Join-Path $dest 'condvar\windows7.rs') -Force
Write-Host "runtime sync patch applied: $dest"
