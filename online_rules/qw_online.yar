// QW 特征库 · 在线 YARA 规则（随 GitHub 源在线更新，编译校验后热加载）
// 只用纯字符串特征，不依赖外部模块

rule QW_Online_CredDump_LSASS
{
    meta:
        author = "QWGuard online"
        desc = "疑似转储 LSASS 凭据"
        severity = 8
    strings:
        $a = "lsass.exe" ascii nocase
        $b = "MiniDumpWriteDump" ascii nocase
        $c = "comsvcs.dll" ascii nocase
        $d = "SeDebugPrivilege" ascii nocase
    condition:
        filesize < 8MB and 2 of them
}

rule QW_Online_ReverseShell_PS
{
    meta:
        author = "QWGuard online"
        desc = "PowerShell 反弹 Shell"
        severity = 8
    strings:
        $a = "Net.WebClient" ascii nocase
        $b = "Net.Sockets.TCPClient" ascii nocase
        $c = "Invoke-Expression" ascii nocase
        $d = "DownloadString" ascii nocase
        $e = "FromBase64String" ascii nocase
    condition:
        filesize < 2MB and $a and ($b or $c) and ($d or $e)
}

rule QW_Online_Cryptomining_Stratum
{
    meta:
        author = "QWGuard online"
        desc = "内置矿池地址的挖矿程序"
        severity = 8
    strings:
        $a = "stratum+tcp://" ascii nocase
        $b = "stratum+ssl://" ascii nocase
        $c = "stratum+tcps://" ascii nocase
        $d = "--donate-level" ascii nocase
        $e = "xmrig" ascii nocase
    condition:
        filesize < 40MB and ($a or $b or $c) and ($d or $e)
}

rule QW_Online_Ransomware_Note
{
    meta:
        author = "QWGuard online"
        desc = "勒索信特征文案"
        severity = 9
    strings:
        $a = "your files are encrypted" ascii nocase
        $b = "decrypt your files" ascii nocase
        $c = "send bitcoin" ascii nocase
        $d = "bitcoin address" ascii nocase
        $e = "all your files" ascii nocase
    condition:
        filesize < 1MB and 3 of them
}

rule QW_Online_UAC_Bypass_Script
{
    meta:
        author = "QWGuard online"
        desc = "UAC 绕过 / 自提权脚本"
        severity = 7
    strings:
        $a = "fodhelper.exe" ascii nocase
        $b = "eventvwr.exe" ascii nocase
        $c = "computerdefaults.exe" ascii nocase
        $d = "HKCU:\\Software\\Classes\\ms-settings\\shell\\open\\command" ascii nocase
        $e = "DelegateExecute" ascii nocase
    condition:
        filesize < 1MB and ($a or $b or $c) and ($d or $e)
}

rule QW_Online_Disable_Security
{
    meta:
        author = "QWGuard online"
        desc = "关闭防火墙 / 安全中心"
        severity = 7
    strings:
        $a = "netsh advfirewall set" ascii nocase
        $b = "state off" ascii nocase
        $c = "sc stop WinDefend" ascii nocase
        $d = "sc config WinDefend" ascii nocase
        $e = "wscsvc" ascii nocase
    condition:
        filesize < 1MB and $a and ($b or $c or $d or $e)
}