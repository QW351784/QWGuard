//! 工具合集补齐：进程管理（列表/结束进程）与磁盘分析（卷 + 顶层占用 + 大文件）。
//! 进程结束前做系统关键进程保护；磁盘分析只读统计，不改动文件。

use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use sysinfo::{Disks, Pid, System};

fn is_critical_pid(pid: u32, name: &str, self_pid: u32) -> bool {
    if pid == 0 || pid == 1 || pid == self_pid {
        return true;
    }
    if cfg!(windows) && pid <= 4 {
        return true;
    }
    matches!(
        name.to_ascii_lowercase().as_str(),
        "system"
            | "registry"
            | "memory compression"
            | "idle"
            | "secure system"
            | "kernel_task"
            | "launchd"
            | "init"
            | "systemd"
    )
}

/// 进程列表（CPU% 为短采样，内存 MB；系统关键项和 QWGuard 自身标 protected）。
pub fn process_list() -> Value {
    let mut sys = System::new_all();
    // cpu_usage 需要两次采样，120ms 足够排个序，避免把 UI 长时间卡住
    std::thread::sleep(Duration::from_millis(120));
    sys.refresh_processes();
    let self_pid = std::process::id();
    let total = sys.processes().len();
    let mut rows: Vec<Value> = sys
        .processes()
        .iter()
        .map(|(pid, p)| {
            let pid_u = pid.as_u32();
            let name = p.name().to_string();
            let mem_mb = (p.memory() as f64 / 1_048_576.0 * 10.0).round() / 10.0;
            let cpu = (p.cpu_usage() as f64 * 10.0).round() / 10.0;
            json!({
                "pid": pid_u,
                "name": name,
                "exe": p.exe().map(|x| x.to_string_lossy().to_string()).unwrap_or_default(),
                "command": p.cmd().join(" ").chars().take(400).collect::<String>(),
                "cpu": cpu,
                "memory_mb": mem_mb,
                "parent": p.parent().map(|x| x.as_u32()).unwrap_or(0),
                "status": format!("{:?}", p.status()),
                "protected": is_critical_pid(pid_u, &name, self_pid),
            })
        })
        .collect();
    rows.sort_by(|a, b| {
        let ca = a["cpu"].as_f64().unwrap_or(0.0);
        let cb = b["cpu"].as_f64().unwrap_or(0.0);
        let ma = a["memory_mb"].as_f64().unwrap_or(0.0);
        let mb = b["memory_mb"].as_f64().unwrap_or(0.0);
        cb.partial_cmp(&ca)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| mb.partial_cmp(&ma).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| {
                a["pid"]
                    .as_u64()
                    .unwrap_or(0)
                    .cmp(&b["pid"].as_u64().unwrap_or(0))
            })
    });
    let truncated = rows.len() > 250;
    rows.truncate(250);
    json!({
        "self_pid": self_pid,
        "total": total,
        "truncated": truncated,
        "cpu_count": sys.cpus().len(),
        "memory_total_mb": (sys.total_memory() as f64 / 1_048_576.0 * 10.0).round() / 10.0,
        "memory_used_mb": (sys.used_memory() as f64 / 1_048_576.0 * 10.0).round() / 10.0,
        "items": rows,
    })
}

/// 结束指定 PID；系统关键进程与 QWGuard 自身永远拒绝。
pub fn process_kill(pid: u32, force: bool) -> Result<Value, String> {
    if pid == 0 {
        return Err("PID 无效".into());
    }
    let self_pid = std::process::id();
    let mut sys = System::new_all();
    let Some(proc) = sys.process(Pid::from_u32(pid)) else {
        return Err("进程不存在或已退出".into());
    };
    let name = proc.name().to_string();
    if is_critical_pid(pid, &name, self_pid) {
        return Err("受保护的系统/自身进程，禁止结束".into());
    }
    #[cfg(unix)]
    let killed = proc
        .kill_with(if force {
            sysinfo::Signal::Kill
        } else {
            sysinfo::Signal::Term
        })
        .unwrap_or(false);
    #[cfg(not(unix))]
    let killed = {
        let _ = force;
        proc.kill()
    };
    if !killed {
        return Err("结束进程失败（可能需要管理员权限）".into());
    }
    Ok(json!({
        "pid": pid,
        "name": name,
        "force": force,
        "killed": true,
    }))
}

fn expand_input(raw: &str) -> PathBuf {
    let t = raw.trim();
    if t.is_empty() {
        return std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("."));
    }
    if let Some(p) = crate::expand(t) {
        return p;
    }
    PathBuf::from(t)
}

fn top_entries(root: &Path, limit: usize) -> (Vec<Value>, u64, u64) {
    let mut entries: Vec<(String, String, bool, u64, u64)> = Vec::new();
    let Ok(rd) = fs::read_dir(root) else {
        return (Vec::new(), 0, 0);
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(md) = fs::symlink_metadata(&p) else { continue };
        if md.file_type().is_symlink() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().to_string();
        let mut files = 0u64;
        let mut bytes = 0u64;
        let is_dir = md.is_dir();
        if is_dir {
            crate::walk_stat(&p, &mut files, &mut bytes, 0);
        } else {
            files = 1;
            bytes = md.len();
        }
        entries.push((name, p.to_string_lossy().to_string(), is_dir, bytes, files));
    }
    entries.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.0.cmp(&b.0)));
    let total_bytes: u64 = entries.iter().map(|x| x.3).sum();
    let total_files: u64 = entries.iter().map(|x| x.4).sum();
    entries.truncate(limit);
    let items = entries
        .into_iter()
        .map(|(name, path, is_dir, bytes, files)| {
            let pct = if total_bytes > 0 {
                (bytes as f64 * 1000.0 / total_bytes as f64).round() / 10.0
            } else {
                0.0
            };
            json!({
                "name": name,
                "path": path,
                "is_dir": is_dir,
                "size_bytes": bytes,
                "files": files,
                "percent": pct,
            })
        })
        .collect();
    (items, total_bytes, total_files)
}

fn largest_files(root: &Path, min_bytes: u64, limit: usize) -> Vec<Value> {
    let mut out: Vec<(String, u64)> = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        if seen > 60_000 || out.len() >= limit * 6 {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(ft) = ent.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.starts_with('.') || matches!(name.as_str(), "node_modules" | "target" | "Windows" | "System32" | "AppData") {
                    continue;
                }
                if stack.len() < 64 {
                    stack.push(p);
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            seen += 1;
            let Ok(md) = ent.metadata() else { continue };
            if md.len() >= min_bytes {
                out.push((p.to_string_lossy().to_string(), md.len()));
            }
        }
    }
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out.truncate(limit);
    out.into_iter()
        .map(|(path, bytes)| {
            json!({
                "path": path,
                "name": Path::new(&path).file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default(),
                "size_bytes": bytes,
            })
        })
        .collect()
}

/// 磁盘分析：卷容量 + 指定目录一级条目占用（默认 HOME）+ 最大文件。
pub fn disk_analyze(raw_path: &str) -> Result<Value, String> {
    let root = expand_input(raw_path);
    if !root.is_dir() {
        return Err("目录不存在".into());
    }
    let disks = Disks::new_with_refreshed_list();
    let mut volumes = Vec::new();
    for d in disks.list() {
        let total = d.total_space();
        if total == 0 {
            continue;
        }
        let avail = d.available_space();
        let used = total.saturating_sub(avail);
        let pct = (used as f64 * 1000.0 / total as f64).round() / 10.0;
        volumes.push(json!({
            "name": d.name().to_string_lossy().to_string(),
            "mount": d.mount_point().to_string_lossy().to_string(),
            "fs": d.file_system().to_string_lossy().to_string(),
            "total_bytes": total,
            "available_bytes": avail,
            "used_bytes": used,
            "percent": pct,
        }));
    }
    volumes.sort_by(|a, b| {
        b["total_bytes"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["total_bytes"].as_u64().unwrap_or(0))
    });
    let (entries, total_bytes, total_files) = top_entries(&root, 40);
    let large = largest_files(&root, 10 * 1_048_576, 20);
    Ok(json!({
        "platform": std::env::consts::OS,
        "path": root.to_string_lossy().to_string(),
        "volumes": volumes,
        "total_bytes": total_bytes,
        "total_files": total_files,
        "entries": entries,
        "large_files": large,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_pid_guard_protects_self_and_init() {
        assert!(is_critical_pid(0, "idle", 999));
        assert!(is_critical_pid(1, "whatever", 999));
        assert!(is_critical_pid(999, "qwguard", 999));
        assert!(is_critical_pid(50, "systemd", 999));
        assert!(!is_critical_pid(1234, "myapp", 999));
    }

    #[test]
    fn process_list_includes_self_and_flags_it() {
        let v = process_list();
        let self_pid = v["self_pid"].as_u64().unwrap();
        let items = v["items"].as_array().unwrap();
        let me = items.iter().find(|x| x["pid"].as_u64() == Some(self_pid));
        assert!(me.is_some(), "process list must include current process");
        assert_eq!(me.unwrap()["protected"].as_bool(), Some(true));
        assert!(process_kill(self_pid as u32, true).is_err());
    }

    #[test]
    fn disk_analyze_ranks_top_level_entries() {
        let dir = std::env::temp_dir().join(format!(
            "qw_disk_analyze_test_{}_{}",
            std::process::id(),
            crate::util::now_millis()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("big")).unwrap();
        fs::create_dir_all(dir.join("small")).unwrap();
        fs::write(dir.join("big/a.bin"), vec![0u8; 4096]).unwrap();
        fs::write(dir.join("small/b.bin"), vec![0u8; 64]).unwrap();
        fs::write(dir.join("root.bin"), vec![0u8; 1024]).unwrap();
        let v = disk_analyze(&dir.to_string_lossy()).unwrap();
        let entries = v["entries"].as_array().unwrap();
        assert_eq!(entries[0]["name"].as_str(), Some("big"));
        assert_eq!(entries[0]["is_dir"].as_bool(), Some(true));
        assert_eq!(entries[0]["size_bytes"].as_u64(), Some(4096));
        assert_eq!(v["total_files"].as_u64(), Some(3));
        assert!(v["total_bytes"].as_u64().unwrap() >= 5184);
        assert!(v["volumes"].is_array());
        let _ = fs::remove_dir_all(&dir);
    }
}
