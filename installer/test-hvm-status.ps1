[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$srcPath = Join-Path $PSScriptRoot "..\native\src\hvm.rs"
$src = Get-Content -LiteralPath $srcPath -Raw
$m = [regex]::Match($src, '(?s)const STATUS_SCRIPT: &str = r#"(.*?)"#;')
if (-not $m.Success) { throw "STATUS_SCRIPT not found in native/src/hvm.rs" }
$scriptText = $m.Groups[1].Value
$raw = & ([scriptblock]::Create($scriptText))
$text = (($raw | Out-String).Trim())
if (-not $text) { throw "HVM status probe produced no output" }
$obj = $text | ConvertFrom-Json
if ($null -eq $obj.PSObject.Properties["vbs_status"]) { throw "vbs_status field missing" }
if ($null -eq $obj.PSObject.Properties["services_running"]) { throw "services_running field missing" }
Write-Host "PASS hvm-status-probe vbs_status=$($obj.vbs_status) hvci_enabled=$($obj.hvci_enabled) locked=$($obj.hvci_locked) launch_auto=$($obj.hypervisor_launch_auto)"
if ($obj.error) { Write-Host "query note: $($obj.error)" }