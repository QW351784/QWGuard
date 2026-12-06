# Windows x64 runtime sync patch

一个 Win64 单产物，同时支持：

- Windows 10 / 11：`SRWLOCK` + `CONDITION_VARIABLE`
- Windows XP / Win7 / Win8.1：`CRITICAL_SECTION` + 信号量

## 为什么需要它

如果直接静态导入 `AcquireSRWLockExclusive` / `SleepConditionVariableSRW`，XP 加载器会拒绝启动。
这里改用 `GetProcAddress` 动态取函数，XP 上根本不解析这些 API。

## 文件

- `mutex_windows7.rs`：替换 `library/std/src/sys/sync/mutex/windows7.rs`
- `condvar_windows7.rs`：替换 `library/std/src/sys/sync/condvar/windows7.rs`
- `test/`：最小压力测试工程，覆盖 Mutex / Condvar / RwLock

## 应用

Linux/macOS 构建机：

```bash
./apply-runtime-sync.sh
```

Windows 构建机：

```powershell
.\apply-runtime-sync.ps1
```

然后使用 nightly + `build-std`：

```bash
cargo +nightly build --release \
  --target x86_64-win7-windows-msvc \
  -Z build-std=std,panic_abort
```

GNU 交叉编译：

```bash
cargo +nightly build --release \
  --target x86_64-win7-windows-gnu \
  -Z build-std=std,panic_abort
```

## 验收

1. `objdump -p` / `dumpbin /imports` 中不能出现静态 `AcquireSRWLock*`、`ReleaseSRWLock*`、`SleepConditionVariable*`。
2. PE 子系统版本必须是 5.2。
3. 同一个 exe 在 XP 和 Win11 都能启动。
4. `test/` 压力测试无死锁。

## 注意

这套补丁只给 Windows x64 使用。ARM64、Linux、macOS 继续使用上游标准库，不应用本目录。
