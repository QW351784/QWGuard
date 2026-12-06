//! PYAS 进程类驱动规则的“用户态翻译器”。
//!
//! 原规则是内核 minifilter 回调用的：`Initiator` / `Target` / `CommandLine` /
//! `Operations`，命中后由驱动阻断或结束进程。QWGuard 没有自己的内核驱动，
//! 所以这里只做**只读行为审计**：
//! - 读取 `Rules_Driver_P1.json`；
//! - 只取 `Category = Process` 且带 `Target` 的规则；
//! - 枚举当前进程，匹配可执行路径、命令行、父进程；
//! - 命中只报告，不结束进程、不删除文件。
//!
//! 规则来源优先级：
//! 1. `config.json` 的 `pyas_rules_path`；
//! 2. `%APPDATA%\QWGuard\pyas\Rules_Driver_P1.json`；
//! 3. 本机已安装的 PYAS；
//! 4. 编译进二进制的规则副本（保证没装 PYAS 也能审计）。

use crate::ext::{cfg_dir, load_config};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use sysinfo::System;

#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
struct Rule {
    #[serde(default)]
    name: String,
    #[serde(default)]
    code: u32,
    #[serde(default)]
    kill: bool,
    #[serde(default)]
    category: String,
    #[serde(default)]
    initiator: Vec<String>,
    #[serde(default)]
    initiator_exclude: Vec<String>,
    #[serde(default)]
    target: Vec<String>,
    #[serde(default)]
    command_line: Vec<String>,
    #[serde(default)]
    operations: Vec<String>,
}

#[derive(Deserialize)]
struct Pack {
    #[serde(rename = "DynamicRules", default)]
    rules: Vec<Rule>,
}

#[derive(Serialize, Clone, Debug)]
pub struct AuditHit {
    pub rule: String,
    pub code: u32,
    pub kill: bool,
    pub pid: u32,
    pub process: String,
    pub exe: String,
    pub command: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct AuditReport {
    pub source: String,
    pub rules_total: usize,
    pub process_rules: usize,
    pub processes: usize,
    pub hits: Vec<AuditHit>,
    pub message: String,
}

impl AuditReport {
    pub fn json(&self) -> Value {
        json!({
            "source": self.source,
            "rules_total": self.rules_total,
            "process_rules": self.process_rules,
            "processes": self.processes,
            "hits": self.hits,
            "message": self.message,
        })
    }
}

const EMBEDDED: &str = include_str!("../assets/pyas/Rules_Driver_P1.json");

fn configured_path() -> Option<PathBuf> {
    load_config()
        .get("pyas_rules_path")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(p) = configured_path() {
        out.push(p);
    }
    out.push(cfg_dir().join("pyas").join("Rules_Driver_P1.json"));
    for key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(base) = std::env::var(key) {
            for sub in ["PYAS", "PYAS Security"] {
                out.push(
                    Path::new(&base)
                        .join(sub)
                        .join("Plugins")
                        .join("Rules")
                        .join("Rules_Driver_P1.json"),
                );
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join("pyas").join("Rules_Driver_P1.json"));
        }
    }
    out
}

fn parse_pack(text: &str) -> Option<Vec<Rule>> {
    serde_json::from_str::<Pack>(text).ok().map(|p| p.rules)
}

fn load_pack() -> (Vec<Rule>, String) {
    for p in candidates() {
        if !p.is_file() {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(&p) {
            if let Some(rules) = parse_pack(&text) {
                return (rules, p.to_string_lossy().to_string());
            }
        }
    }
    if let Some(rules) = parse_pack(EMBEDDED) {
        return (rules, "内置规则包".into());
    }
    (Vec::new(), "未找到规则包".into())
}

/// 简单 glob：`*` 任意长度，`?` 单个字符，大小写不敏感。
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let mut memo = vec![vec![None; t.len() + 1]; p.len() + 1];

    fn rec(
        p: &[char],
        t: &[char],
        i: usize,
        j: usize,
        memo: &mut Vec<Vec<Option<bool>>>,
    ) -> bool {
        if let Some(v) = memo[i][j] {
            return v;
        }
        let ans = if i == p.len() {
            j == t.len()
        } else {
            match p[i] {
                '*' => {
                    rec(p, t, i + 1, j, memo)
                        || (j < t.len() && rec(p, t, i, j + 1, memo))
                }
                '?' => j < t.len() && rec(p, t, i + 1, j + 1, memo),
                c => j < t.len() && t[j] == c && rec(p, t, i + 1, j + 1, memo),
            }
        };
        memo[i][j] = Some(ans);
        ans
    }
    rec(&p, &t, 0, 0, &mut memo)
}

fn normalize_pattern(p: &str) -> String {
    p.replace("\\Device\\HarddiskVolume*", "*")
        .replace("\\Device\\HarddiskVolume", "*")
        .replace("\\\\?\\", "")
}

fn path_match(pattern: &str, full: &str, name: &str) -> bool {
    let p = normalize_pattern(pattern);
    glob_match(&p, full)
        || (!name.is_empty() && glob_match(&p, name))
        // `*\Windows\...` 对 `C:\Windows\...` 已经能匹配；
        // 这里再兜一层去掉开头的 `*`，兼容部分只写相对路径的规则。
        || (p.starts_with("*\\") && glob_match(&p[1..], full))
}

fn collect_processes() -> (System, usize) {
    let mut sys = System::new_all();
    sys.refresh_processes();
    let n = sys.processes().len();
    (sys, n)
}

/// 只读规则包状态，不枚举进程。
pub fn status() -> AuditReport {
    let (rules, source) = load_pack();
    let process_rules = rules
        .iter()
        .filter(|r| r.category.eq_ignore_ascii_case("Process"))
        .filter(|r| !r.target.is_empty())
        .count();
    AuditReport {
        source,
        rules_total: rules.len(),
        process_rules,
        message: format!("规则包共 {} 条，可审计进程规则 {} 条", rules.len(), process_rules),
        ..Default::default()
    }
}

/// 只读审计当前进程，返回命中；不会结束任何进程。
pub fn audit() -> AuditReport {
    let (rules, source) = load_pack();
    let process_rules: Vec<Rule> = rules
        .iter()
        .filter(|r| r.category.eq_ignore_ascii_case("Process"))
        .filter(|r| !r.target.is_empty())
        .cloned()
        .collect();

    let mut report = AuditReport {
        source,
        rules_total: rules.len(),
        process_rules: process_rules.len(),
        ..Default::default()
    };

    if process_rules.is_empty() {
        report.message = "规则包里没有可审计的进程规则".into();
        return report;
    }

    let (sys, processes) = collect_processes();
    report.processes = processes;
    let self_pid = std::process::id();
    let mut hits = Vec::new();

    'outer: for (pid, p) in sys.processes() {
        if pid.as_u32() == self_pid {
            continue;
        }
        let exe = p
            .exe()
            .map(|x| x.to_string_lossy().to_string())
            .unwrap_or_default();
        let name = p.name().to_string();
        if exe.is_empty() && name.is_empty() {
            continue;
        }
        let cmd = {
            let parts: Vec<String> = p
                .cmd()
                .iter()
                .map(|x| x.to_string())
                .collect();
            if parts.is_empty() {
                exe.clone()
            } else {
                parts.join(" ")
            }
        };
        let parent_exe = p
            .parent()
            .and_then(|pp| sys.process(pp))
            .and_then(|pp| pp.exe())
            .map(|x| x.to_string_lossy().to_string())
            .unwrap_or_default();

        for rule in &process_rules {
            // 只审计“执行”类规则；没有 Operations 的按执行处理。
            if !rule.operations.is_empty()
                && !rule
                    .operations
                    .iter()
                    .any(|o| o.eq_ignore_ascii_case("Execute"))
            {
                continue;
            }
            if !rule
                .target
                .iter()
                .any(|pat| path_match(pat, &exe, &name))
            {
                continue;
            }
            if !rule.command_line.is_empty()
                && !rule
                    .command_line
                    .iter()
                    .any(|pat| glob_match(&normalize_pattern(pat), &cmd))
            {
                continue;
            }
            if !rule.initiator.is_empty()
                && !rule
                    .initiator
                    .iter()
                    .any(|pat| path_match(pat, &parent_exe, ""))
            {
                continue;
            }
            if !rule.initiator_exclude.is_empty()
                && rule
                    .initiator_exclude
                    .iter()
                    .any(|pat| path_match(pat, &parent_exe, ""))
            {
                continue;
            }

            hits.push(AuditHit {
                rule: rule.name.clone(),
                code: rule.code,
                kill: rule.kill,
                pid: pid.as_u32(),
                process: name.clone(),
                exe: exe.clone(),
                command: cmd.clone(),
            });
            if hits.len() >= 50 {
                break 'outer;
            }
        }
    }

    report.hits = hits;
    report.message = format!(
        "PYAS 进程规则 {} 条，审计 {} 个进程，命中 {} 条{}",
        report.process_rules,
        report.processes,
        report.hits.len(),
        if report.hits.is_empty() {
            ""
        } else {
            "（仅报告，不自动结束进程）"
        }
    );
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_basic() {
        assert!(glob_match("*\\cmd.exe", "C:\\Windows\\System32\\cmd.exe"));
        assert!(glob_match("*rd /s /q C:\\*", "cmd.exe rd /s /q C:\\Windows"));
        assert!(!glob_match("*mountvol* /S*", "mountvol C:"));
        assert!(glob_match("*mountvol* /S*", "mountvol.exe C: /S"));
    }

    #[test]
    fn embedded_pack_parses() {
        let (rules, _) = load_pack();
        assert_eq!(rules.len(), 20);
        assert!(rules.iter().any(|r| r.name == "Attack_Command_Block_EFI_Mount"));
    }

    #[test]
    fn only_process_rules_are_counted() {
        let (rules, _) = load_pack();
        let n = rules
            .iter()
            .filter(|r| r.category.eq_ignore_ascii_case("Process") && !r.target.is_empty())
            .count();
        assert!(n >= 5);
    }
}
