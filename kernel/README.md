# QWGuard 内核防护驱动（x64 / WDM）

`qwguard_kernel.sys` 是纯内核态 WDM 驱动，提供：

- 进程创建回调（`PsSetCreateProcessNotifyRoutineEx2`）：记录每个新建进程（PID、父 PID、镜像路径、是否被拦截）。
- 内核态拦截：用户态通过 IOCTL 下发“文件名子串”黑名单（最多 32 条），命中时把 `CreationStatus` 置为 `STATUS_ACCESS_DENIED`，进程创建在内核阶段直接被拒绝。
- 控制设备：`\Device\QWGuardKernel`（符号链接 `\DosDevices\QWGuardKernel`，用户态打开 `\\.\QWGuardKernel`）。

## IOCTL 约定（METHOD_BUFFERED）

| 功能 | CTL_CODE | 输入 | 输出 |
| --- | --- | --- | --- |
| 取进程事件 | `FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_READ_DATA` | 无 | `ULONG Count` + `QW_EVENT[Count]` |
| 下发拦截名单 | `FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, FILE_WRITE_DATA` | `QW_BLOCK_RULES`（`ULONG Count; WCHAR Names[32][64]`） | 无 |
| 取统计 | `FILE_DEVICE_UNKNOWN, 0x812, METHOD_BUFFERED, FILE_READ_DATA` | 无 | `QW_STATS`（共 32 字节） |
| 清空事件队列 | `FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, FILE_WRITE_DATA` | 无 | 无 |

结构体定义见 `qwguard_kernel.c`（x64 自然对齐：`QW_EVENT` 560 字节，`QW_STATS` 32 字节）。

## 安装（需要管理员 + 测试签名）

当前产物用 CI 生成的自签名证书签名，仅用于测试。加载前在目标机执行：

```powershell
bcdedit /set testsigning on
# 重启后
sc.exe create QWGuardKernel type= kernel binPath= C:\Windows\System32\drivers\qwguard_kernel.sys start= demand
copy qwguard_kernel.sys C:\Windows\System32\drivers\qwguard_kernel.sys
sc.exe start QWGuardKernel
```

正式分发需要 EV 代码签名证书 + Microsoft Hardware Dev Center 的 WHQL/Attestation 签名；未签名的普通驱动无法在默认开启 Secure Boot 的 Win10/11 上加载。

## 卸载

```powershell
sc.exe stop QWGuardKernel
sc.exe delete QWGuardKernel
bcdedit /set testsigning off
```