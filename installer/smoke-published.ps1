[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$Report,
    [string]$Label = "windows-release-smoke"
)

$ErrorActionPreference = "Stop"
$exe = (Resolve-Path -LiteralPath $Installer).Path
$asset = Split-Path -Leaf $exe
$dir = Join-Path $env:RUNNER_TEMP ("QWGuardReleaseSmoke-" + $Label)
Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
$setupErr = Join-Path $env:TEMP "qw_setup_error.txt"
Remove-Item -LiteralPath $setupErr -Force -ErrorAction SilentlyContinue

$p = Start-Process -FilePath $exe -ArgumentList "--silent", "--dir=$dir" -PassThru -NoNewWindow
$deadline = (Get-Date).AddMinutes(4)
$ok = $false
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 5
    if ((Test-Path -LiteralPath (Join-Path $dir "QWGuard.exe")) -and (Test-Path -LiteralPath (Join-Path $dir "render-backend.txt"))) {
        $ok = $true
        break
    }
    if (Test-Path -LiteralPath $setupErr) {
        "setup-error: $(Get-Content -LiteralPath $setupErr -Raw)"
        break
    }
}
"install-ok=$ok"
if (-not $ok) {
    Get-Process | Where-Object { $_.ProcessName -match 'QWGuard|qw_setup|dxdiag|system_toolbox' } |
        ForEach-Object { try { $_.Kill() } catch { } }
    throw "$asset did not finish installing within 4 minutes"
}

$uninstKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\QWGuard"
if (-not (Test-Path -LiteralPath $uninstKey)) { throw "uninstall registry key missing after install: $asset" }
$u = Get-ItemProperty -Path $uninstKey
"uninstall-registry=$($u.DisplayName)|$($u.DisplayVersion)"
if ($u.DisplayName -ne "QW 安全电脑管家") { throw "unexpected DisplayName: $($u.DisplayName)" }
if ($u.DisplayVersion -ne $Version) { throw "unexpected DisplayVersion: $($u.DisplayVersion)" }
$uninstTarget = $u.UninstallString.Trim()
if ($uninstTarget.StartsWith('"')) {
    $endQuote = $uninstTarget.IndexOf('"', 1)
    if ($endQuote -gt 0) { $uninstTarget = $uninstTarget.Substring(1, $endQuote - 1) }
} else {
    $uninstTarget = ($uninstTarget -split ' ')[0]
}
if (-not (Test-Path -LiteralPath $uninstTarget)) { throw "uninstaller missing: $uninstTarget" }

$backend = (Get-Content -LiteralPath (Join-Path $dir "render-backend.txt") -Raw).Trim()
"render-backend=$backend"
if ($backend -notin @("d3d12", "d3d11")) { throw "invalid render backend: $backend" }

$app = Start-Process -FilePath (Join-Path $dir "QWGuard.exe") -WorkingDirectory $dir -PassThru
Start-Sleep -Seconds 25
if ($app.HasExited) { throw "installed app exited early, code=$($app.ExitCode)" }
"app-alive-after-25s=true"
try { $app.Kill() } catch { }
try { $app.WaitForExit(10000) } catch { }

$resultFile = Join-Path $env:TEMP "qw_uninstall_result.txt"
Remove-Item -LiteralPath $resultFile -Force -ErrorAction SilentlyContinue
$up = Start-Process -FilePath $uninstTarget -ArgumentList "--uninstall", "--silent" -PassThru
if (-not $up.WaitForExit(120000)) {
    try { $up.Kill() } catch { }
    throw "uninstaller timed out after 120s: $asset"
}
"uninstall-exit=$($up.ExitCode)"
if ($up.ExitCode -ne 0) {
    if (Test-Path -LiteralPath $resultFile) { throw "uninstall failed: $(Get-Content -LiteralPath $resultFile -Raw)" }
    throw "uninstall failed with exit code $($up.ExitCode)"
}
$deadline = (Get-Date).AddSeconds(30)
while ((Get-Date) -lt $deadline -and (Test-Path -LiteralPath (Join-Path $dir "QWGuard.exe"))) {
    Start-Sleep -Seconds 2
}
if (Test-Path -LiteralPath (Join-Path $dir "QWGuard.exe")) { throw "installed app still exists after uninstall: $asset" }
if (Test-Path -LiteralPath $uninstKey) { throw "uninstall registry key still exists after uninstall: $asset" }
$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$run = Get-ItemProperty -Path $runKey -ErrorAction SilentlyContinue
if ($run -and (($run.PSObject.Properties.Name -contains 'QW安全电脑管家') -or ($run.PSObject.Properties.Name -contains 'QWGuard'))) {
    throw "autostart Run entry still exists after uninstall: $asset"
}
"uninstall-cleanup-ok=true"

$sha = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
$lines = @(
    "${Label}: PASS",
    "tag: v$Version",
    "asset: $asset",
    "sha256: $sha",
    "registry_persisted: OK",
    "render_backend: $backend",
    "app_alive_after_25s: true",
    "uninstall_exit: 0",
    "uninstall_cleanup: OK"
)
Set-Content -LiteralPath $Report -Value $lines -Encoding utf8
Get-Content -LiteralPath $Report
