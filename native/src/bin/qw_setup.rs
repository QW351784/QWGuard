#![cfg_attr(windows, windows_subsystem = "windows")]
//! 单文件安装器外壳（Rust SFX）：
//! CI 把 Flutter 的 Release 目录打成 payload.zip 追加到本 exe 末尾，
//! 尾部 24 字节是 [offset u64][size u64]["QWPAY1!!"]。
//! 运行后解压到临时目录，再拉起 QWGuard.exe --setup 走 Flutter 安装界面。
use std::env;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::process::Command;

const MAGIC: &[u8; 8] = b"QWPAY1!!";

#[cfg(windows)]
fn is_elevated() -> bool {
    // whoami /groups 里高完整性 SID 不随系统语言变化。
    if let Ok(o) = Command::new("whoami")
        .args(["/groups"])
        .creation_flags(0x08000000) // CREATE_NO_WINDOW
        .output()
    {
        let t = String::from_utf8_lossy(&o.stdout);
        return t.contains("S-1-16-12288") || t.contains("S-1-16-16384");
    }
    false
}

#[cfg(windows)]
fn relaunch_elevated() -> bool {
    let Ok(exe) = env::current_exe() else {
        return false;
    };
    let mut args: Vec<String> = env::args().skip(1).collect();
    if !args.iter().any(|a| a == "--elevated") {
        args.push("--elevated".to_string());
    }
    let list = args
        .iter()
        .map(|a| format!("'{}'", a.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "Start-Process -FilePath '{}' -ArgumentList @({}) -Verb RunAs",
        exe.display().to_string().replace('\'', "''"),
        list
    );
    Command::new("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
        .creation_flags(0x08000000)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn main() {
    #[cfg(windows)]
    {
        if !is_elevated() {
            // 安装器自己先拿管理员，再把 QWGuard.exe --setup 拉起来；
            // 这样 Program Files 写入、创建快捷方式、注册表都不用半路再弹 UAC。
            if env::args().any(|a| a == "--elevated") || !relaunch_elevated() {
                let p = env::temp_dir().join("qw_setup_error.txt");
                let _ = fs::write(
                    p,
                    "没有拿到管理员权限，安装器已停止。请重新运行并在 UAC 弹窗里点“是”。",
                );
            }
            return;
        }
    }
    if let Err(e) = run() {
        let p = env::temp_dir().join("qw_setup_error.txt");
        let _ = fs::write(p, format!("{e}"));
    }
}

/// 在 %TEMP% 下建一个**不可预测**的解包目录。
///
/// 旧实现用 `QWGuardSetup-<pid>`：安装器是提权运行的，临时目录名却能提前算出来，
/// 低权限用户只要抢先在同名位置放一个目录联接点，提权进程就会把 payload
/// 解到攻击者指定的地方（典型的“可预测临时路径 → 任意文件写”）。
/// 现在每次取 16 字节系统随机数，重名就重试，最多 16 次。
fn unique_temp_dir() -> std::io::Result<std::path::PathBuf> {
    use std::path::PathBuf;
    let base = env::temp_dir();
    for _ in 0..16 {
        let mut r = [0u8; 16];
        getrandom::getrandom(&mut r)
            .map_err(|e| std::io::Error::other(format!("取随机数失败: {e}")))?;
        let mut name = String::from("QWGuardSetup-");
        for b in r {
            name.push_str(&format!("{b:02x}"));
        }
        let p: PathBuf = base.join(name);
        match fs::create_dir(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("无法创建临时解包目录"))
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let exe = env::current_exe()?;
    let mut f = File::open(&exe)?;
    let len = f.metadata()?.len();
    if len < 1024 {
        return Err("setup 没有附带 payload".into());
    }
    f.seek(SeekFrom::End(-24))?;
    let mut tr = [0u8; 24];
    f.read_exact(&mut tr)?;
    if &tr[16..24] != MAGIC {
        return Err("找不到 payload 标记".into());
    }
    let off = u64::from_le_bytes(tr[0..8].try_into()?);
    let size = u64::from_le_bytes(tr[8..16].try_into()?);
    // 尾部标记只说明“这里本该是 payload”，不代表 off/size 合理。
    // 截断的安装包会让 off+size 越界，必须先拦住，而不是让 zip 解析器去猜。
    if off < 1024 || size == 0 || off.saturating_add(size) > len {
        return Err("安装包 payload 范围损坏（可能下载不完整）".into());
    }

    let tmp = unique_temp_dir()?;

    // 先把 payload 切出来存成独立 zip：不能直接对“exe+trailer”开 ZipArchive，
    // 尾部多出 24 字节会让中央目录偏移对不上。
    let zip_path = tmp.join("payload.zip");
    {
        let mut src = File::open(&exe)?;
        src.seek(SeekFrom::Start(off))?;
        let mut take = src.take(size);
        let mut out = File::create(&zip_path)?;
        std::io::copy(&mut take, &mut out)?;
        out.flush()?;
    }

    let mut za = zip::ZipArchive::new(File::open(&zip_path)?)?;
    za.extract(&tmp)?;
    // 这个 170MB 的临时 zip 不能留着：安装器是按“自己所在目录”整目录复制的，
    // 留着会被一起拷进安装目录，白占一份空间。
    let _ = fs::remove_file(&zip_path);

    let setup = tmp.join("QWGuard.exe");
    if !setup.exists() {
        return Err("payload 里没有 QWGuard.exe".into());
    }
    // 自动更新时由主程序带 --silent 拉起：安装向导不显示到前台，
    // 直接把同一套安装流程在后台走完。--dir= 用来覆盖默认推荐目录，
    // 保证覆盖升级装回原来的位置，而不是另装一份。
    let silent = env::args().any(|a| a == "--silent");
    let dir_arg = env::args().find(|a| a.starts_with("--dir="));
    let asset_arg = env::args().find(|a| a.starts_with("--asset-time="));
    let mut cmd = Command::new(&setup);
    cmd.arg("--setup").current_dir(&tmp);
    if silent {
        cmd.arg("--silent");
    }
    if let Some(d) = dir_arg {
        cmd.arg(d);
    }
    if let Some(a) = asset_arg {
        cmd.arg(a);
    }
    let mut child = cmd.spawn()?;
    // 等安装向导退出后再清临时目录：
    // - 立即删会把正在运行的 QWGuard.exe 抽掉；
    // - 不删则 170MB 解包目录一直躺在 %TEMP%，下次升级再叠一份。
    // SFX 本身没有窗口，等几分钟只是一条后台进程，不打扰用户。
    let _ = child.wait();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}
