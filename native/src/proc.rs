//! 子进程统一入口：一律隐藏控制台窗口
//!
//! 背景：本程序是 Windows GUI 应用（windows_subsystem = "windows"）。
//! 这种进程调 `std::process::Command::new("powershell")` / `reg` / `taskkill` 时，
//! 系统默认会给子进程分配一个新的控制台窗口 —— 用户看到的就是
//! 「启动瞬间蹦出好几个黑色 CMD 框，还没出字就自己关掉」。
//!
//! 修法只有一条：给每个子进程加 CREATE_NO_WINDOW 创建标志。
//! 33 处调用散在 8 个文件里，以前只有 runtime.rs 一处加了，
//! 所以这里收成一个 `cmd()` 入口，全项目统一走它。

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 创建子进程，Windows 下强制不弹控制台窗口
pub fn cmd<S: AsRef<std::ffi::OsStr>>(program: S) -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c
}

/// PowerShell 统一入口：参数组合只在这里写一次
pub fn ps(script: &str) -> Command {
    let mut c = cmd("powershell");
    c.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    c
}

/// 一次子进程执行结果
#[derive(Debug)]
#[allow(dead_code)] // 非 Windows 下只用到 stdout，其余字段留给调用方与测试
pub struct RunOut {
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// 带超时执行，并且**并发抽干 stdout/stderr**。
///
/// 以前是「循环 try_wait，超时再 kill，最后 wait_with_output」。
/// 这在输出超过管道缓冲区（Windows 约 4KB、Linux 64KB）时会死锁：
/// 子进程写满管道阻塞 → 永远不退出 → 只能等到超时被 kill，
/// 拿到的就是半截输出。硬件检测里一条 `Get-CimInstance` 的 JSON
/// 很容易超过 4KB，属于随时会踩的雷。
///
/// 现在每个管道各开一条线程读完再 join，主线程只负责等退出/超时。
pub fn run_with_timeout(mut c: Command, timeout: Duration) -> Result<RunOut, String> {
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().map_err(|e| format!("启动子进程失败: {e}"))?;

    let mut so = child.stdout.take().ok_or("拿不到子进程 stdout")?;
    let mut se = child.stderr.take().ok_or("拿不到子进程 stderr")?;
    let t_out = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = so.read_to_end(&mut v);
        v
    });
    let t_err = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = se.read_to_end(&mut v);
        v
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // 不能 join 读线程：kill 只杀得掉直接子进程，
                    // 它派生出来的孙子进程（powershell → CIM 查询）可能还握着管道，
                    // join 会把超时变成“再等孙子退出”。这里直接放手，线程会在
                    // 管道关闭时自行结束，调用方立刻拿到超时错误。
                    drop(t_out);
                    drop(t_err);
                    return Err(format!("子进程超时（{} 秒）", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(t_out);
                drop(t_err);
                return Err(format!("等待子进程失败: {e}"));
            }
        }
    };

    let stdout = t_out.join().unwrap_or_default();
    let stderr = t_err.join().unwrap_or_default();
    Ok(RunOut {
        success: status.success(),
        stdout,
        stderr,
    })
}

/// 跑一段 PowerShell 并解析 JSON；脚本自己输出 __ERR__ 开头表示失败
pub fn ps_json(script: &str) -> Result<serde_json::Value, String> {
    // 硬件检测最怕 PowerShell 卡住：8 秒硬超时，超时直接 kill 子进程。
    let out = run_with_timeout(ps(script), Duration::from_secs(8))?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if let Some(msg) = text.strip_prefix("__ERR__") {
        return Err(format!("命令执行失败:{msg}"));
    }
    if text.is_empty() {
        return Err("命令没有输出".into());
    }
    serde_json::from_str(&text).map_err(|e| format!("解析失败: {e}"))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn drains_output_larger_than_pipe_buffer() {
        // 8MB 输出：旧实现会在 64KB 管道缓冲写满时卡死，直到超时。
        let mut c = Command::new("sh");
        c.args(["-c", "head -c 8388608 /dev/zero | tr '\\0' 'x'"]);
        let out = run_with_timeout(c, Duration::from_secs(20)).expect("不应超时");
        assert!(out.success);
        assert_eq!(out.stdout.len(), 8 * 1024 * 1024);
    }

    #[test]
    fn kills_on_timeout_and_reports_it() {
        let mut c = Command::new("sh");
        c.args(["-c", "sleep 5"]);
        let t0 = Instant::now();
        let err = run_with_timeout(c, Duration::from_millis(200)).unwrap_err();
        assert!(err.contains("超时"), "错误文案应说明超时: {err}");
        assert!(t0.elapsed() < Duration::from_secs(3), "应该及时返回");
    }

    #[test]
    fn captures_nonzero_exit() {
        let mut c = Command::new("sh");
        c.args(["-c", "echo bad >&2; exit 3"]);
        let out = run_with_timeout(c, Duration::from_secs(5)).unwrap();
        assert!(!out.success);
        assert_eq!(out.stderr, b"bad\n");
    }
}
