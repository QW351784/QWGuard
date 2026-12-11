[CmdletBinding()]
param(
    [string]$OutFile = ""
)

$ErrorActionPreference = "Stop"

# Windows 自带的 WARP 也能创建 D3D12 设备，但无显卡的 CI/服务器上
# Impeller 的 D3D12 后端建窗口会失败。先确认存在物理显卡，再申请设备。
function Test-PhysicalGpuPresent {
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
        return $false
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
