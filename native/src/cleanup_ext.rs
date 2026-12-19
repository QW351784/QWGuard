//! 清理规则扩展：winapp2.ini 兼容解析 + 通配路径展开。
//!
//! 参考 360 垃圾清理 / 火绒 sysclean 的「规则库驱动」做法：清理逻辑不写死，
//! 规则文件可以独立维护。这里实现一个保守的子集：
//!   - 只处理 `FileKeyN=目录|文件通配符|参数`（支持 RECURSE / REMOVEDIRS 标记）
//!   - 带 `ExcludeKeyN` 的条目整条跳过（宁可少清，不能误删）
//!   - 扫描只返回精确匹配到的文件路径，仍走原有 `execute_cleanup` 的系统目录护栏
//!   - 支持 `%ENV%`、`~`、`*`、`?` 通配符；不修改注册表

use std::fs;
use std::path::{Path, PathBuf};

const MAX_INI_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SECTIONS: usize = 800;
const MAX_KEYS_PER_SECTION: usize = 80;
const MAX_RECURSE_DEPTH: usize = 10;
const MAX_FILES_PER_KEY: usize = 200;

pub(crate) fn rules_dir() -> PathBuf {
    crate::ext::cfg_dir().join("rules")
}

pub(crate) fn winapp2_path() -> PathBuf {
    rules_dir().join("winapp2.ini")
}

fn has_wildcard(s: &str) -> bool {
    s.contains('*') || s.contains('?')
}

/// 展开 `%VAR%` / `~/` / `$HOME/`；与 crate::expand 不同，这里不要求路径存在，
/// 因为通配符路径在展开前通常不存在。
pub(crate) fn expand_vars(raw: &str) -> Option<String> {
    let mut s = raw.trim().trim_matches('"').to_string();
    if s.is_empty() {
        return None;
    }
    while let Some(start) = s.find('%') {
        let Some(rel) = s[start + 1..].find('%') else {
            break;
        };
        let end = start + 1 + rel;
        let name = &s[start + 1..end];
        let val = std::env::var(name).ok()?;
        s = format!("{}{}{}", &s[..start], val, &s[end + 1..]);
    }
    if let Some(rest) = s.strip_prefix("~/") {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .ok()?;
        s = format!("{}/{}", home, rest);
    } else if let Some(rest) = s.strip_prefix("$HOME/") {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .ok()?;
        s = format!("{}/{}", home, rest);
    }
    Some(s)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*.*" {
        return true;
    }
    let p: Vec<char> = pattern.chars().flat_map(|c| c.to_lowercase()).collect();
    let t: Vec<char> = text.chars().flat_map(|c| c.to_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// 展开可能带 `*` / `?` 的路径，返回存在的匹配路径（最多 200 条）。
pub(crate) fn expand_any(raw: &str) -> Vec<PathBuf> {
    let Some(expanded) = expand_vars(raw) else {
        return Vec::new();
    };
    if !has_wildcard(&expanded) {
        let p = PathBuf::from(&expanded);
        return if p.exists() { vec![p] } else { Vec::new() };
    }
    let norm = expanded.replace('\\', "/");
    let (root, rest): (PathBuf, &str) = if norm.len() >= 2 && norm.as_bytes()[1] == b':' {
        (PathBuf::from(format!("{}\\", &norm[..2])), &norm[2..])
    } else if norm.starts_with('/') {
        (PathBuf::from("/"), &norm[1..])
    } else {
        (PathBuf::from("."), norm.as_str())
    };
    let parts: Vec<&str> = rest.split('/').filter(|x| !x.is_empty()).collect();
    let mut cur = vec![root];
    for (idx, part) in parts.iter().enumerate() {
        let mut next = Vec::new();
        if *part == "." {
            next = cur;
        } else if *part == ".." {
            for p in cur {
                if let Some(parent) = p.parent() {
                    next.push(parent.to_path_buf());
                }
            }
        } else if has_wildcard(part) {
            for base in cur.iter() {
                let Ok(rd) = fs::read_dir(base) else { continue };
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    if !wildcard_match(part, &name) {
                        continue;
                    }
                    let p = e.path();
                    let last = idx + 1 == parts.len();
                    if last || p.is_dir() {
                        next.push(p);
                    }
                    if next.len() >= 400 {
                        break;
                    }
                }
            }
        } else {
            for base in cur {
                let p = base.join(part);
                if p.exists() {
                    next.push(p);
                }
            }
        }
        cur = next;
        if cur.is_empty() {
            break;
        }
    }
    cur.truncate(200);
    cur
}

#[derive(Debug, Clone)]
struct FileKey {
    dir_pattern: String,
    file_pattern: String,
    recurse: bool,
}

#[derive(Debug, Clone)]
struct Section {
    name: String,
    default_checked: bool,
    excluded: bool,
    keys: Vec<FileKey>,
}

fn decode_text(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        return String::from_utf8_lossy(&bytes[3..]).to_string();
    }
    String::from_utf8_lossy(bytes).to_string()
}

fn parse_sections(text: &str) -> Vec<Section> {
    let mut out: Vec<Section> = Vec::new();
    let mut cur: Option<Section> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(s) = cur.take() {
                if !s.name.is_empty() && !s.keys.is_empty() {
                    out.push(s);
                }
            }
            if out.len() >= MAX_SECTIONS {
                break;
            }
            cur = Some(Section {
                name: line.trim_matches(['[', ']']).trim().to_string(),
                default_checked: false,
                excluded: false,
                keys: Vec::new(),
            });
            continue;
        }
        let Some(section) = cur.as_mut() else { continue };
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let k = key.trim().to_ascii_lowercase();
        let v = value.trim();
        if k == "default" {
            section.default_checked = matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
        } else if k == "section" {
            if v.to_ascii_lowercase().contains("does not exist") {
                section.excluded = true;
            }
        } else if k.starts_with("excludekey") {
            // 规则带排除项时不猜测语义：整条跳过，防止把用户想保留的文件清掉
            section.excluded = true;
        } else if (k == "filekey" || k.starts_with("filekey")) && section.keys.len() < MAX_KEYS_PER_SECTION {
            if k != "filekey" && !k["filekey".len()..].chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let parts: Vec<&str> = v.split('|').collect();
            let dir_pattern = parts.first().map(|x| x.trim()).unwrap_or("");
            if dir_pattern.is_empty() {
                continue;
            }
            let file_pattern = parts
                .get(1)
                .map(|x| x.trim())
                .filter(|x| !x.is_empty())
                .unwrap_or("*.*")
                .to_string();
            let flags = parts.get(2).map(|x| x.to_ascii_uppercase()).unwrap_or_default();
            let recurse = flags.contains("RECURSE") || file_pattern.contains('\\') || file_pattern.contains('/');
            // 文件名部分只取最后一段；通配匹配只看文件名
            let file_pattern = file_pattern
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&file_pattern)
                .to_string();
            section.keys.push(FileKey {
                dir_pattern: dir_pattern.to_string(),
                file_pattern,
                recurse,
            });
        }
    }
    if let Some(s) = cur {
        if !s.name.is_empty() && !s.keys.is_empty() {
            out.push(s);
        }
    }
    out
}

fn collect_files(dir: &Path, pattern: &str, recurse: bool, depth: usize, out: &mut Vec<PathBuf>) {
    if out.len() >= MAX_FILES_PER_KEY || depth > MAX_RECURSE_DEPTH {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if out.len() >= MAX_FILES_PER_KEY {
            return;
        }
        let p = e.path();
        let Ok(md) = fs::symlink_metadata(&p) else { continue };
        if md.file_type().is_symlink() || crate::util::is_reparse(&md) {
            continue;
        }
        if md.is_dir() {
            if recurse {
                collect_files(&p, pattern, recurse, depth + 1, out);
            }
        } else if md.is_file() {
            let name = e.file_name().to_string_lossy().to_string();
            if wildcard_match(pattern, &name) {
                out.push(p);
            }
        }
    }
}

fn scan_sections(sections: &[Section], limit: usize) -> Vec<(String, String, String, u64, bool, String)> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    'sections: for (si, sec) in sections.iter().enumerate() {
        if sec.excluded {
            continue;
        }
        let mut idx = 0usize;
        for key in &sec.keys {
            let dirs = expand_any(&key.dir_pattern);
            for d in dirs {
                let mut files = Vec::new();
                if d.is_file() {
                    let name = d.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
                    if wildcard_match(&key.file_pattern, &name) {
                        files.push(d.clone());
                    }
                } else if d.is_dir() {
                    collect_files(&d, &key.file_pattern, key.recurse, 0, &mut files);
                }
                for f in files {
                    let s = f.to_string_lossy().to_string();
                    if crate::is_protected(&s) || !seen.insert(s.clone()) {
                        continue;
                    }
                    let Ok(md) = fs::symlink_metadata(&f) else { continue };
                    if !md.is_file() || md.len() == 0 {
                        continue;
                    }
                    out.push((
                        format!("winapp2:{si}:{idx}"),
                        format!("winapp2 · {}", sec.name),
                        s,
                        md.len(),
                        sec.default_checked,
                        "winapp2.ini".into(),
                    ));
                    idx += 1;
                    if out.len() >= limit {
                        break 'sections;
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| b.3.cmp(&a.3));
    out
}

/// 扫描 `rules/winapp2.ini`，返回与内置清理项同结构的数据。
/// 不论文件是否合法都静默跳过：清理扫描不能因为第三方规则写坏而失败。
pub(crate) fn scan_winapp2(limit: usize) -> Vec<(String, String, String, u64, bool, String)> {
    let path = winapp2_path();
    let Ok(md) = fs::metadata(&path) else {
        return Vec::new();
    };
    if !md.is_file() || md.len() == 0 || md.len() > MAX_INI_BYTES {
        return Vec::new();
    }
    let Ok(bytes) = fs::read(&path) else {
        return Vec::new();
    };
    let text = decode_text(&bytes);
    let sections = parse_sections(&text);
    scan_sections(&sections, limit)
}

/// 导入 winapp2.ini：先解析校验（至少一条可执行 FileKey），再原子写入规则目录。
/// 返回 `(有效分区数, FileKey 条数)`。
pub(crate) fn import_winapp2(src: &str) -> Result<(usize, usize), String> {
    let p = Path::new(src.trim());
    let md = fs::metadata(p).map_err(|e| format!("读不了规则文件: {e}"))?;
    if !md.is_file() {
        return Err("只能导入单个 ini 文件".into());
    }
    if md.len() > MAX_INI_BYTES {
        return Err("规则文件超过 16MB 上限".into());
    }
    let bytes = fs::read(p).map_err(|e| format!("读取失败: {e}"))?;
    let text = decode_text(&bytes);
    let sections = parse_sections(&text);
    if sections.is_empty() {
        return Err("没有解析到有效的 [分区] + FileKey 规则".into());
    }
    let keys: usize = sections.iter().map(|s| s.keys.len()).sum();
    let dir = rules_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("创建规则目录失败: {e}"))?;
    crate::write_atomic(&winapp2_path(), &text).map_err(|e| format!("写入规则失败: {e}"))?;
    Ok((sections.len(), keys))
}

pub(crate) fn winapp2_status() -> serde_json::Value {
    let path = winapp2_path();
    let text = fs::read(&path).map(|b| decode_text(&b)).unwrap_or_default();
    let sections = parse_sections(&text);
    serde_json::json!({
        "path": path.to_string_lossy(),
        "exists": path.exists(),
        "sections": sections.len(),
        "file_keys": sections.iter().map(|s| s.keys.len()).sum::<usize>(),
    })
}

/// 360 cleancfg.xml 里维护了一份「清理前应关闭的浏览器/播放器进程」清单。
/// 这里做轻量版本：只提示当前正在运行的常见缓存占用程序，不强行结束进程。
pub(crate) fn running_busy_apps() -> Vec<String> {
    const NAMES: &[&str] = &[
        "chrome.exe", "msedge.exe", "firefox.exe", "360chrome.exe", "qqbrowser.exe",
        "sogouexplorer.exe", "ucbrowser.exe", "2345explorer.exe", "opera.exe",
        "brave.exe", "vivaldi.exe", "maxthon.exe", "qq.exe", "wechat.exe",
        "qqplayer.exe", "qqlive.exe", "stormplayer.exe", "youkudesktop.exe",
        "qiyiclient.exe", "potplayer.exe", "vlc.exe", "steam.exe",
    ];
    let mut sys = sysinfo::System::new_all();
    sys.refresh_processes();
    let mut out: Vec<String> = sys
        .processes()
        .values()
        .filter_map(|p| {
            let n = p.name().to_ascii_lowercase();
            if NAMES.contains(&n.as_str()) {
                Some(n)
            } else {
                None
            }
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("qw_cleanup_test_{}_{}_{}", tag, std::process::id(), crate::util::now_millis()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn wildcard_basics() {
        assert!(wildcard_match("*.*", "abc"));
        assert!(wildcard_match("*.log", "a.LOG"));
        assert!(wildcard_match("cache?", "Cache1"));
        assert!(!wildcard_match("*.log", "a.log.txt"));
    }

    #[test]
    fn expand_wildcard_dirs() {
        let root = tmp_dir("glob");
        let a = root.join("Profile 1");
        ts_create_dir(&a);
        fs::write(a.join("x.log"), b"12").unwrap();
        let pat = format!("{}/Profile *", root.to_string_lossy());
        let got = expand_any(&pat);
        assert!(got.iter().any(|p| p == &a));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_winapp2_subset() {
        let t = r#"
[Test App]
Default=TRUE
FileKey1=%TMP%\test|*.log|RECURSE
ExcludeKey1=FILE|%TMP%\test\keep.log
[Other]
FileKey1=/tmp/x|*.tmp
"#;
        let secs = parse_sections(t);
        assert_eq!(secs.len(), 2);
        assert!(secs[0].default_checked);
        assert!(secs[0].excluded);
        assert!(secs[0].keys[0].recurse);
        assert_eq!(secs[1].keys[0].dir_pattern, "/tmp/x");
    }

    #[test]
    fn scan_matches_nested_files() {
        let root = tmp_dir("scan");
        let sub = root.join("sub");
        ts_create_dir(&sub);
        let a = root.join("a.log");
        let b = sub.join("b.log");
        let c = sub.join("c.txt");
        fs::write(&a, b"12345").unwrap();
        fs::write(&b, b"1234567").unwrap();
        fs::write(&c, b"xx").unwrap();
        let sec = Section {
            name: "T".into(),
            default_checked: false,
            excluded: false,
            keys: vec![FileKey {
                dir_pattern: root.to_string_lossy().to_string(),
                file_pattern: "*.log".into(),
                recurse: true,
            }],
        };
        let hits = scan_sections(&[sec], 50);
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().any(|x| x.2 == a.to_string_lossy()));
        assert!(hits.iter().any(|x| x.2 == b.to_string_lossy()));
        let _ = fs::remove_dir_all(&root);
    }

    fn ts_create_dir(p: &Path) {
        fs::create_dir_all(p).unwrap();
    }
}