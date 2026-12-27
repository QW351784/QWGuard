[CmdletBinding()]
param(
    [string]$OutDir = "",
    [switch]$TestSign
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $out = Join-Path $repo "kernel\out"
} elseif ([IO.Path]::IsPathRooted($OutDir)) {
    $out = $OutDir
} else {
    $out = Join-Path $repo $OutDir
}
if (-not (Test-Path -LiteralPath $out)) { New-Item -ItemType Directory -Path $out -Force | Out-Null }

$drivers = @("qwguard_kernel.sys", "qwguard_fs.sys", "qwguard_wfp.sys", "qwguard_elam.sys", "qwguard_hvm.sys")
foreach ($d in $drivers) {
    $p = Join-Path $out $d
    if (-not (Test-Path -LiteralPath $p)) { throw "driver not found before signing: $p" }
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
if (-not $signTool) { throw "signtool.exe not found; install Windows SDK / WDK signing tools first" }
$signExe = $signTool.FullName

$releaseB64 = [string]$env:QWGUARD_SIGN_PFX_BASE64
$releasePassword = [string]$env:QWGUARD_SIGN_PFX_PASSWORD
$crossB64 = [string]$env:QWGUARD_SIGN_CROSS_CERT_B64
$elamB64 = [string]$env:QWGUARD_ELAM_PFX_BASE64
$elamPassword = [string]$env:QWGUARD_ELAM_PFX_PASSWORD
$timestampUrl = [string]$env:QWGUARD_SIGN_TIMESTAMP_URL
if (-not $timestampUrl) { $timestampUrl = "http://timestamp.digicert.com" }
$useTimestamp = ($timestampUrl -ne "none")
$releaseMode = (-not $TestSign.IsPresent) -and (-not [string]::IsNullOrWhiteSpace($releaseB64))

$releasePfx = $null
$releaseCross = $null
$elamPfx = $null
$testPfx = $null
$elamMode = "test-self-signed"

function Invoke-SignDriver {
    param(
        [string]$File,
        [string]$Pfx,
        [string]$Password,
        [string[]]$Extra = @()
    )
    $cmdArgs = @("sign", "/fd", "sha256")
    if ($Extra.Count -gt 0) { $cmdArgs += $Extra }
    $cmdArgs += @("/f", $Pfx)
    if ($Password) { $cmdArgs += @("/p", $Password) }
    $cmdArgs += @("/d", "QWGuard Kernel Driver", $File)
    & $signExe @cmdArgs
    if ($LASTEXITCODE -ne 0) { throw "signtool sign failed: $File (exit $LASTEXITCODE)" }
}

try {
    if ($releaseMode) {
        $releasePfx = Join-Path $out "qwguard_release.pfx"
        [IO.File]::WriteAllBytes($releasePfx, [Convert]::FromBase64String($releaseB64))
        if (-not $releasePassword) { throw "QWGUARD_SIGN_PFX_PASSWORD is required when QWGUARD_SIGN_PFX_BASE64 is set" }

        $tsExtra = @()
        if ($useTimestamp) { $tsExtra += @("/tr", $timestampUrl, "/td", "sha256") }
        $extra = @()
        if (-not [string]::IsNullOrWhiteSpace($crossB64)) {
            $releaseCross = Join-Path $out "qwguard_release_cross.cer"
            [IO.File]::WriteAllBytes($releaseCross, [Convert]::FromBase64String($crossB64))
            $extra += @("/ac", $releaseCross)
        }
        $extra += $tsExtra

        $elamPfx = $releasePfx
        $elamPasswordToUse = $releasePassword
        if (-not [string]::IsNullOrWhiteSpace($elamB64)) {
            if (-not $elamPassword) { throw "QWGUARD_ELAM_PFX_PASSWORD is required when QWGUARD_ELAM_PFX_BASE64 is set" }
            $elamPfx = Join-Path $out "qwguard_elam_release.pfx"
            [IO.File]::WriteAllBytes($elamPfx, [Convert]::FromBase64String($elamB64))
            $elamPasswordToUse = $elamPassword
            $elamMode = "dedicated"
        } else {
            $elamMode = "release-cert"
        }

        foreach ($d in @("qwguard_kernel.sys", "qwguard_fs.sys", "qwguard_wfp.sys")) {
            Invoke-SignDriver -File (Join-Path $out $d) -Pfx $releasePfx -Password $releasePassword -Extra $extra
        }
        $elamExtra = if ($elamMode -eq "dedicated") { $tsExtra } else { $extra }
        Invoke-SignDriver -File (Join-Path $out "qwguard_elam.sys") -Pfx $elamPfx -Password $elamPasswordToUse -Extra $elamExtra

        foreach ($d in $drivers) {
            $file = Join-Path $out $d
            & $signExe verify /pa /v $file
            if ($LASTEXITCODE -ne 0) { throw "signtool verify /pa failed: $file" }
        }
        $mode = "release-cert"
    } else {
        $testPfx = Join-Path $out "qwguard_test.pfx"
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=QWGuard Test Driver" -KeyUsage DigitalSignature -KeyExportPolicy Exportable -CertStoreLocation "Cert:\CurrentUser\My" -NotAfter (Get-Date).AddYears(3)
        $testPassword = [Guid]::NewGuid().ToString("N")
        $secure = ConvertTo-SecureString -String $testPassword -Force -AsPlainText
        try {
            Export-PfxCertificate -Cert $cert -FilePath $testPfx -Password $secure | Out-Null
        } finally {
            Remove-Item -LiteralPath ("Cert:\CurrentUser\My\" + $cert.Thumbprint) -Force -ErrorAction SilentlyContinue
        }
        foreach ($d in $drivers) {
            $file = Join-Path $out $d
            Invoke-SignDriver -File $file -Pfx $testPfx -Password $testPassword
            $sig = Get-AuthenticodeSignature -FilePath $file
            if (-not $sig -or -not $sig.SignerCertificate) { throw "测试签名未落盘: $file" }
        }
        $mode = "test-self-signed"
        $elamMode = "test-self-signed"
    }

    $summary = @(
        "mode=$mode",
        "elam_cert=$elamMode",
        "timestamp=$(if ($useTimestamp -and $releaseMode) { $timestampUrl } else { 'none' })",
        "signtool=$signExe",
        "note=release mode requires EV code-signing cert; ELAM boot-load requires Microsoft-issued ELAM cert and review"
    )
    $summary | Set-Content -LiteralPath (Join-Path $out "signing-mode.txt") -Encoding ascii
    Write-Host ("Driver signing complete: mode=$mode elam=$elamMode")
    Get-Content -LiteralPath (Join-Path $out "signing-mode.txt")
} finally {
    foreach ($f in @($releasePfx, $releaseCross, $elamPfx, $testPfx)) {
        if ($f -and (Test-Path -LiteralPath $f)) {
            Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
        }
    }
}