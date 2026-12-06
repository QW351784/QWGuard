//! 跨模块共用的小工具：时间戳、系统关键路径判定
//!
//! 以前这两件事在 4 个文件里各写了一份，而且 Windows 版的分段判断写错了
//! （把 RootDir 当成第一段，导致 C:\Windows 其实没被拦住）。

use std::path::Path;

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 系统关键位置：清理 / 粉碎 / 下载落盘都走这一套。
///
/// 不再用 `Path::components()` 判断：那套逻辑只在 Windows 上把 `\` 当分隔符，
/// 同一个字符串换个平台（单元测试就在 Linux 上跑）会被当成一整段，
/// `C:\Windows\System32` 反而判不出来。这里统一先把分隔符归一化再按段比。
pub(crate) fn is_protected(p: &Path) -> bool {
    let t = p.to_string_lossy().replace('\\', "/");
    let t = t.trim_end_matches('/').to_lowercase();
    if t.is_empty() {
        return true;
    }
    if t == "/" {
        return true;
    }

    let mut segs: Vec<&str> = t.split('/').filter(|s| !s.is_empty()).collect();
    // 去掉盘符段；只有盘符本身就是盘根
    if let Some(f) = segs.first() {
        if f.len() == 2 && f.ends_with(':') {
            if segs.len() == 1 {
                return true;
            }
            segs.remove(0);
        }
    }
    let Some(first) = segs.first().copied() else {
        return true;
    };
    let second = segs.get(1).copied().unwrap_or("");

    // POSIX 侧：/etc /usr /bin … 整层拒绝；/home 只拦到「/home」和「/home/用户」这一层，
    // 用户目录里面的东西照常可以清理。Windows 上不会有前导斜杠，这段自然跳过。
    if t.starts_with('/') {
        const POSIX_GUARD: [&str; 10] = [
            "etc", "usr", "bin", "sbin", "boot", "lib", "lib64", "dev", "proc", "sys",
        ];
        if POSIX_GUARD.contains(&first) {
            return true;
        }
        if (first == "home" && segs.len() <= 2) || first == "root" {
            return true;
        }
    }

    // 系统目录里的「垃圾子目录」放行：清理规则本身就会扫它们，
    // 不能因为父目录叫 Windows 就全拦掉。
    let allowed_system_junk = match first {
        "windows" => matches!(second, "temp" | "prefetch"),
        "programdata" => {
            second == "microsoft" && segs.get(2) == Some(&"windows") && segs.get(3) == Some(&"wer")
        }
        _ => false,
    };
    if allowed_system_junk {
        return false;
    }
    if matches!(
        first,
        "windows"
            | "program files"
            | "program files (x86)"
            | "programdata"
            | "$recycle.bin"
            | "system volume information"
            | "boot"
            | "efi"
            | "recovery"
            | "perflogs"
            | "esd"
    ) {
        return true;
    }
    // C:\Users 整层与 C:\Users\xxx 这一层本身
    first == "users" && segs.len() <= 2
}

/// 符号链接 / Windows 联接点 / 挂载点，统一判一遍。
///
/// 遍历、删除、统计都必须用这个而不是 `is_symlink()`：
/// 只要有一个指向 `C:\Windows` 的联接点，递归就会穿出边界。
pub(crate) fn is_link(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink() || is_reparse(meta)
}

/// Windows 的 junction / mount point 也是 reparse point，但 `is_symlink()` 认不出来。
/// 清理和扫描都必须跳过它们，否则别人在 Temp 里放一个指向 C:\Windows 的联接点，
/// 递归删除就会穿过去。
pub(crate) fn is_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        return meta.file_attributes() & 0x400 != 0;
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}
