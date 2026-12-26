[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$probe = Join-Path $PSScriptRoot "detect-render.ps1"

function Assert-Backend {
    param(
        [string]$Name,
        [scriptblock]$Wmi,
        [scriptblock]$D3d,
        [string]$Want
    )
    $got = & $probe -WmiProbe $Wmi -D3D12Probe $D3d | Select-Object -Last 1
    $text = ([string]$got).Trim()
    if ($text -ne $Want) {
        throw "$Name failed: want=$Want got=$text"
    }
    Write-Host "PASS $Name => $text"
}

# WMI 异常不能误判 d3d11：继续 D3D12 探测，成功/未知都默认 d3d12。
Assert-Backend -Name "wmi-throw-d3d12-true" -Wmi { throw "wmi down" } -D3d { return $true } -Want "d3d12"
Assert-Backend -Name "wmi-throw-d3d12-unknown" -Wmi { throw "wmi down" } -D3d { throw "d3d probe down" } -Want "d3d12"
Assert-Backend -Name "gpu-present-d3d12-unknown" -Wmi { return [pscustomobject]@{ Name = "Test GPU"; PNPDeviceID = "PCI\VEN_10DE&DEV_1234" } } -D3d { throw "d3d probe down" } -Want "d3d12"

# 只有明确确认无物理显卡或 D3D12 不可用时才降 d3d11。
Assert-Backend -Name "no-physical-gpu" -Wmi { return $false } -D3d { return $true } -Want "d3d11"
Assert-Backend -Name "gpu-present-d3d12-false" -Wmi { return [pscustomobject]@{ Name = "Test GPU"; PNPDeviceID = "PCI\VEN_1002&DEV_1234" } } -D3d { return $false } -Want "d3d11"

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$out = Join-Path $tempRoot ("qw-render-probe-" + [Guid]::NewGuid().ToString("N") + ".txt")
try {
    $got = & $probe -WmiProbe { throw "wmi down" } -D3D12Probe { throw "d3d down" } -OutFile $out | Select-Object -Last 1
    if (([string]$got).Trim() -ne "d3d12") { throw "OutFile case backend mismatch: $got" }
    if (-not (Test-Path -LiteralPath $out)) { throw "OutFile not written: $out" }
    $fileValue = (Get-Content -LiteralPath $out -Raw).Trim()
    if ($fileValue -ne "d3d12") { throw "OutFile content mismatch: $fileValue" }
    Write-Host "PASS outfile-unknown-default => d3d12"
} finally {
    Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue
}

Write-Host "All deterministic render probe cases passed."