[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string[]]$Paths,
    [string]$ModeFile = ""
)

$ErrorActionPreference = "Stop"

function Write-Mode([string]$Line) {
    if ($ModeFile) {
        Set-Content -LiteralPath $ModeFile -Value $Line -Encoding ascii
    }
}

$releaseB64 = [string]$env:QWGUARD_SIGN_PFX_BASE64
if ([string]::IsNullOrWhiteSpace($releaseB64)) {
    Write-Host "release artifact signing skipped: QWGUARD_SIGN_PFX_BASE64 not configured"
    Write-Mode "mode=unsigned-skipped"
    return
}
$releasePassword = [string]$env:QWGUARD_SIGN_PFX_PASSWORD
if (-not $releasePassword) { throw "QWGUARD_SIGN_PFX_PASSWORD is required when QWGUARD_SIGN_PFX_BASE64 is set" }

$files = @()
foreach ($p in $Paths) {
    if (-not (Test-Path -LiteralPath $p)) { throw "artifact not found: $p" }
    $files += (Resolve-Path -LiteralPath $p).Path
}

$programFilesX86 = [string]${env:ProgramFiles(x86)}
$kitsRoot = if ($programFilesX86) { Join-Path $programFilesX86 "Windows Kits\10\bin" } else { "" }
$signTool = $null
if ($kitsRoot -and (Test-Path -LiteralPath $kitsRoot)) {
    $signTool = Get-ChildItem -LiteralPath $kitsRoot -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\' } |
        Sort-Object FullName -Descending |
        Select-Object -First 1
}
if (-not $signTool) {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { $signTool = Get-Item -LiteralPath $cmd.Source }
}
if (-not $signTool) { throw "signtool.exe not found; install Windows SDK signing tools first" }
$signExe = $signTool.FullName

$timestampUrl = [string]$env:QWGUARD_SIGN_TIMESTAMP_URL
if (-not $timestampUrl) { $timestampUrl = "http://timestamp.digicert.com" }
$crossB64 = [string]$env:QWGUARD_SIGN_CROSS_CERT_B64
$tempRoot = [IO.Path]::GetTempPath()
$pfx = Join-Path $tempRoot ("qwguard_artifact_" + [Guid]::NewGuid().ToString("N") + ".pfx")
$cross = $null
try {
    [IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($releaseB64))
    $extra = @()
    if (-not [string]::IsNullOrWhiteSpace($crossB64)) {
        $cross = Join-Path $tempRoot ("qwguard_artifact_cross_" + [Guid]::NewGuid().ToString("N") + ".cer")
        [IO.File]::WriteAllBytes($cross, [Convert]::FromBase64String($crossB64))
        $extra += @("/ac", $cross)
    }
    if ($timestampUrl -ne "none") { $extra += @("/tr", $timestampUrl, "/td", "sha256") }

    foreach ($file in $files) {
        $cmdArgs = @("sign", "/fd", "sha256") + $extra + @(
            "/f", $pfx, "/p", $releasePassword,
            "/d", "QWGuard",
            "/du", "https://github.com/QW351784/QWGuard",
            $file
        )
        & $signExe @cmdArgs
        if ($LASTEXITCODE -ne 0) { throw "signtool sign failed: $file (exit $LASTEXITCODE)" }
        & $signExe verify /pa /v $file
        if ($LASTEXITCODE -ne 0) { throw "signtool verify /pa failed: $file" }
        Write-Host "signed: $file"
    }
    $names = ($files | ForEach-Object { Split-Path -Leaf $_ }) -join ","
    Write-Mode "mode=release-ev`nsigned=$names"
    Write-Host "Windows artifact release signing complete ($($files.Count) files)"
} finally {
    foreach ($f in @($pfx, $cross)) {
        if ($f -and (Test-Path -LiteralPath $f)) {
            Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
        }
    }
}