//! 跨模块共用的小工具：时间戳、系统关键路径判定
//!
//! 以前这两件事在 4 个文件里各写了一份，而且 Windows 版的分段判断写错了
//! （把 RootDir 当成第一段，导致 C:\Windows 其实没被拦住）。

use std::path::{Component, Path};

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn macos_is_protected(t: &str) -> bool {
    // macOS 系统卷与用户主目录根禁止整目录清理；允许规则明确指向的
    // ~/Library/Caches、~/Library/Logs、~/.Trash、/private/tmp 子目录。
    if matches!(
        t,
        "/"
            | "/system"
            | "/library"
            | "/applications"
            | "/private"
            | "/users"
            | "/volumes"
            | "/usr"
            | "/bin"
            | "/sbin"
            | "/etc"
            | "/var"
            | "/private/etc"
            | "/private/var"
    ) {
        return true;
    }
    if t.starts_with("/system/")
        || t.starts_with("/applications/")
        || t.starts_with("/usr/")
        || t.starts_with("/bin/")
        || t.starts_with("/sbin/")
        || (t.starts_with("/private/") && !t.starts_with("/private/tmp"))
    {
        return true;
    }
    if let Some(rest) = t.strip_prefix("/users/") {
        // /Users/<name> 整层主目录
        if !rest.contains('/') {
            return true;
        }
        // 用户资料目录与 Library 根、Application Support、Containers 不可整体删除；
        // Caches 根允许由清理规则清空其中内容（wipe 会保留目录本身）。
        if t.ends_with("/library")
            || t.ends_with("/library/application support")
            || t.ends_with("/library/containers")
            || t.ends_with("/documents")
            || t.ends_with("/desktop")
            || t.ends_with("/downloads")
            || t.ends_with("/pictures")
            || t.ends_with("/music")
            || t.ends_with("/movies")
        {
            return true;
        }
    }
    false
}

/// 系统关键位置：清理 / 粉碎都走这一套，避免两边判得不一样。
pub(crate) fn is_protected(p: &Path) -> bool {
    let t = p
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_lowercase();
    if matches!(
        t.as_str(),
        "c:" | "c:\\windows" | "/" | "/etc" | "/usr" | "/bin" | "/home"
    ) {
        return true;
    }
    if cfg!(target_os = "macos") {
        return macos_is_protected(&t);
    }
    if !cfg!(windows) {
        return false;
    }

    // 只看 Normal 段：Prefix("C:") / RootDir 都不是目录名
    let mut normals: Vec<String> = Vec::new();
    let mut first = String::new();
    for c in p.components() {
        if let Component::Normal(s) = c {
            let s = s.to_string_lossy().to_uppercase();
            if first.is_empty() {
                first = s.clone();
            }
            normals.push(s);
        }
    }
    if first.is_empty() {
        return true; // 盘根 / 空路径
    }
    let second = normals.get(1).map(String::as_str).unwrap_or("");
    // 系统目录里的「垃圾子目录」放行，其余一律拒绝：
    // 清理规则本身就会扫 Prefetch / WER，不能因为父目录叫 Windows 就全拦掉。
    let third = normals.get(2).map(String::as_str).unwrap_or("");
    let allowed_system_junk = match first.as_str() {
        // 仅放行明确属于清理规则里的系统垃圾子目录，其它 Windows 目录依旧拒绝
        "WINDOWS" => {
            matches!(second, "TEMP" | "PREFETCH" | "LOGS")
                || (second == "SOFTWAREDISTRIBUTION" && third == "DOWNLOAD")
        }
        "PROGRAMDATA" => {
            (normals.get(1).map(String::as_str) == Some("MICROSOFT")
                && normals.get(2).map(String::as_str) == Some("WINDOWS")
                && normals.get(3).map(String::as_str) == Some("WER"))
                || second == "PACKAGE CACHE"
        }
        // 回收站本身是用户确认后才清理的标准清理项
        "$RECYCLE.BIN" => true,
        _ => false,
    };
    if allowed_system_junk {
        return false;
    }
    let guarded = matches!(
        first.as_str(),
        "WINDOWS"
            | "PROGRAM FILES"
            | "PROGRAM FILES (X86)"
            | "PROGRAMDATA"
            | "$RECYCLE.BIN"
            | "SYSTEM VOLUME INFORMATION"
            | "BOOT"
            | "EFI"
            | "RECOVERY"
            | "PERFLOGS"
            | "ESD"
    );
    if guarded {
        return true;
    }
    // C:\Users\xxx 整层用户目录
    first == "USERS" && normals.len() <= 2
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


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_protected_paths() {
        assert!(macos_is_protected("/"));
        assert!(macos_is_protected("/system"));
        assert!(macos_is_protected("/system/library"));
        assert!(macos_is_protected("/applications/safari.app"));
        assert!(macos_is_protected("/users"));
        assert!(macos_is_protected("/users/alice"));
        assert!(macos_is_protected("/users/alice/library"));
        assert!(macos_is_protected("/users/alice/library/application support"));
        assert!(macos_is_protected("/users/alice/documents"));
        assert!(macos_is_protected("/private/etc"));
        assert!(!macos_is_protected("/users/alice/library/caches"));
        assert!(!macos_is_protected("/users/alice/library/caches/homebrew"));
        assert!(!macos_is_protected("/users/alice/library/logs"));
        assert!(!macos_is_protected("/users/alice/.trash"));
        assert!(!macos_is_protected("/private/tmp"));
    }
}
