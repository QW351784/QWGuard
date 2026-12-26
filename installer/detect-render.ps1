[CmdletBinding()]
param(
    [string]$OutFile = "",
    # 仅用于回归测试注入；生产调用不传，保持真实 WMI/D3D12 探测。
    [scriptblock]$WmiProbe = $null,
    [scriptblock]$D3D12Probe = $null
)

$ErrorActionPreference = "Stop"
$script:WmiProbe = $WmiProbe
$script:D3D12Probe = $D3D12Probe

# Windows 自带的 WARP 也能创建 D3D12 设备，但无显卡的 CI/服务器上
# Impeller 的 D3D12 后端建窗口会失败。先确认存在物理显卡，再申请设备。
function Test-PhysicalGpuPresent {
    if ($null -ne $script:WmiProbe) {
        try { return (& $script:WmiProbe) } catch { return $null }
    }
    try {
        $gpus = Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop
        foreach ($gpu in $gpus) {
            $name = [string]$gpu.Name
            $pnp = [string]$gpu.PNPDeviceID
            if ($pnp -like 'PCI\*' -and $name -notmatch 'Microsoft|Basic|Remote|Virtual|Hyper-V|VMware|VirtualBox|Todesk|Parsec') {
                return $true
            }
        }
    } catch {
        # CIM 查询失败时不要直接判 d3d11：返回 $null 表示“未知”，
        # 继续尝试 D3D12CreateDevice，避免真机因 WMI/dxdiag 异常被误降级。
        return $null
    }
    return $false
}

function Test-D3D12Available {
    $gpuPresent = Test-PhysicalGpuPresent
    if ($gpuPresent -eq $false) { return $false }

    if ($null -ne $script:D3D12Probe) {
        try { return (& $script:D3D12Probe) } catch { return $null }
    }

    $d3d12 = Join-Path $env:SystemRoot "System32\d3d12.dll"
    if (-not (Test-Path -LiteralPath $d3d12)) { return $false }

    try {
        Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace QWGuardRenderProbe
{
    public static class D3D12
    {
        [DllImport("d3d12.dll", ExactSpelling = true)]
        private static extern int D3D12CreateDevice(
            IntPtr adapter,
            int minimumFeatureLevel,
            ref Guid riid,
            out IntPtr device);

        public static bool Available()
        {
            Guid iid = new Guid("189819f1-1db6-4b57-be54-1821339b85f7");
            IntPtr device = IntPtr.Zero;
            int hr = D3D12CreateDevice(IntPtr.Zero, 0xB000, ref iid, out device);
            bool ok = hr >= 0 && device != IntPtr.Zero;
            if (device != IntPtr.Zero) Marshal.Release(device);
            return ok;
        }
    }
}
'@
        return [QWGuardRenderProbe.D3D12]::Available()
    } catch {
        # 探测本身失败 = 未知，不是“不支持”。返回 $null，让上层按
        # “默认 D3D12、确认不支持才降级”的规则处理，避免 dxdiag/WMI
        # 异常时把 Win11 独显机误判成 d3d11。
        return $null
    }
}

$probe = Test-D3D12Available
# 三态：True=D3D12 可用；False=确认不可用；$null=探测失败（未知）。
# 未知时按用户要求默认 D3D12，只有明确 False 才降 D3D11。
$backend = if ($probe -eq $false) { "d3d11" } else { "d3d12" }

if ($OutFile) {
    $dir = Split-Path -Parent $OutFile
    if ($dir) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Set-Content -LiteralPath $OutFile -Value $backend -Encoding ASCII
}

Write-Output $backend