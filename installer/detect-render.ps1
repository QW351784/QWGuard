[CmdletBinding()]
param(
    [string]$OutFile = ""
)

$ErrorActionPreference = "Stop"

function Test-D3D12Available {
    $d3d12 = Join-Path $env:SystemRoot "System32\d3d12.dll"
    if (-not (Test-Path -LiteralPath $d3d12)) { return $false }

    $dxdiag = Join-Path $env:SystemRoot "System32\dxdiag.exe"
    if (-not (Test-Path -LiteralPath $dxdiag)) { return $false }

    $tmp = Join-Path $env:TEMP ("qwguard-dxdiag-{0}.txt" -f [guid]::NewGuid().ToString("N"))
    try {
        # dxdiag 在无显卡/Server Core 上可能永久挂起，必须限时；超时按 D3D11 处理。
        $proc = Start-Process -FilePath $dxdiag -ArgumentList "/whql:off", "/t:$tmp" -PassThru -WindowStyle Hidden
        if (-not $proc.WaitForExit(20000)) {
            try { $proc.Kill() } catch { }
            return $false
        }
        if ($proc.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $tmp)) { return $false }

        $text = Get-Content -LiteralPath $tmp -Raw -ErrorAction Stop
        # dxdiag 的标签会随系统语言变化，只匹配稳定的版本号片段。
        $hasFeatureLevel = $text -match '(?i)\b(11_0|12_0|12_1|12_2)\b'
        $hasWddm2 = $text -match '(?i)WDDM\s*([2-9]|[1-9][0-9])\.\d+'
        return ($hasFeatureLevel -and $hasWddm2)
    } catch {
        return $false
    } finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}

$backend = if (Test-D3D12Available) { "d3d12" } else { "d3d11" }

if ($OutFile) {
    $dir = Split-Path -Parent $OutFile
    if ($dir) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Set-Content -LiteralPath $OutFile -Value $backend -Encoding ASCII
}

Write-Output $backend
exit 0
