//! 注册表清理：只清「高置信度无效项」——启动项 / App Paths 指向的本地程序已不存在。
//! 清理前逐个导出 .reg 备份并写 manifest；导出失败的项绝不删除。
//! 非 Windows 平台直接返回“仅支持 Windows”，解析与判定逻辑保持纯函数可单测。

use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;

#[derive(Clone, Debug, PartialEq)]
struct Candidate {
    id: String,
    category: String,
    source: String,
    key: String,
    name: String,
    value: String,
    value_type: String,
    delete_kind: String,
    target: String,
    reason: String,
}

fn expand_vars(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('"').to_string();
    while let Some(start) = s.find('%') {
        let Some(rel) = s[start + 1..].find('%') else { break };
        let end = start + 1 + rel;
        match std::env::var(&s[start + 1..end]) {
            Ok(val) => s = format!("{}{}{}", &s[..start], val, &s[end + 1..]),
            Err(_) => break,
        }
    }
    s
}

/// 从注册表命令/路径值提取本地绝对可执行/文件路径；含未展开变量或相对命令时返回 None（保守跳过）。
fn command_target(raw: &str) -> Option<String> {
    let expanded = expand_vars(raw);
    let s = expanded.trim();
    if s.is_empty() || s.contains('%') {
        return None;
    }
    let path = if let Some(rest) = s.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").trim().to_string()
    } else {
        let low = s.to_ascii_lowercase();
        let exts = [".exe", ".dll", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".msi"];
        let mut end_at = None;
        for ext in exts {
            if let Some(i) = low.find(ext) {
                let end = i + ext.len();
                let boundary = low
                    .as_bytes()
                    .get(end)
                    .map(|c| c.is_ascii_whitespace() || *c == b',' || *c == b'"')
                    .unwrap_or(true);
                if boundary {
                    end_at = Some(end_at.map(|e: usize| e.min(end)).unwrap_or(end));
                }
            }
        }
        match end_at {
            Some(end) => s[..end].trim().to_string(),
            None => s.split_whitespace().next().unwrap_or("").trim().to_string(),
        }
    };
    if path.len() >= 3 && path.as_bytes()[1] == b':' && (path.as_bytes()[2] == b'\\' || path.as_bytes()[2] == b'/') {
        Some(path)
    } else if path.starts_with('/') {
        Some(path)
    } else {
        None
    }
}

fn parse_candidates(text: &str) -> Vec<Candidate> {
    let trimmed = text.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
        return Vec::new();
    };
    let list = match v {
        Value::Array(a) => a,
        Value::Object(_) => vec![v],
        _ => Vec::new(),
    };
    let field = |item: &Value, key: &str| -> String {
        item.get(key)
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    list.into_iter()
        .filter_map(|item| {
            let value = field(&item, "value");
            let key = field(&item, "key");
            let name = field(&item, "name");
            if value.is_empty() || key.is_empty() || name.is_empty() {
                return None;
            }
            let category = field(&item, "category");
            let delete_kind = if field(&item, "delete_kind") == "key" || category == "App Paths" {
                "key".to_string()
            } else {
                "value".to_string()
            };
            Some(Candidate {
                id: String::new(),
                category: if category.is_empty() { "注册表项".into() } else { category },
                source: field(&item, "source"),
                key,
                name,
                value,
                value_type: {
                    let t = field(&item, "value_type");
                    if t.is_empty() { "REG_SZ".to_string() } else { t }
                },
                delete_kind,
                target: String::new(),
                reason: String::new(),
            })
        })
        .collect()
}

fn fill_target_and_id(c: &mut Candidate) {
    c.target = command_target(&c.value).unwrap_or_default();
    c.reason = if c.category == "App Paths" {
        "App Paths 指向的路径不存在".to_string()
    } else {
        "启动项指向的程序不存在".to_string()
    };
    let key = format!("{}|{}|{}", c.key.to_ascii_lowercase(), c.name.to_ascii_lowercase(), c.value.to_ascii_lowercase());
    c.id = format!("{:x}", md5::compute(key));
}

fn filter_missing(candidates: Vec<Candidate>, exists: impl Fn(&str) -> bool) -> Vec<Candidate> {
    let mut out = Vec::new();
    for mut c in candidates {
        fill_target_and_id(&mut c);
        if !c.target.is_empty() && !exists(&c.target) {
            out.push(c);
        }
    }
    out.sort_by(|a, b| a.category.cmp(&b.category).then_with(|| a.key.cmp(&b.key)).then_with(|| a.name.cmp(&b.name)));
    out
}

fn candidate_json(c: &Candidate) -> Value {
    json!({
        "id": c.id,
        "category": c.category,
        "source": c.source,
        "key": c.key,
        "name": c.name,
        "value": c.value,
        "value_type": c.value_type,
        "delete_kind": c.delete_kind,
        "target": c.target,
        "reason": c.reason,
    })
}

#[cfg(windows)]
fn scan_windows() -> Result<Value, String> {
    let script = r#"
$ErrorActionPreference='SilentlyContinue'
$out = @()
$runKeys = @(
  @{ Path='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Reg='HKCU\Software\Microsoft\Windows\CurrentVersion\Run'; Source='HKCU Run' },
  @{ Path='HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'; Reg='HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce'; Source='HKCU RunOnce' },
  @{ Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'; Reg='HKLM\Software\Microsoft\Windows\CurrentVersion\Run'; Source='HKLM Run' },
  @{ Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'; Reg='HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce'; Source='HKLM RunOnce' }
)
foreach ($entry in $runKeys) {
  if (-not (Test-Path -LiteralPath $entry.Path)) { continue }
  $rk = Get-Item -LiteralPath $entry.Path
  $props = Get-ItemProperty -LiteralPath $entry.Path
  foreach ($p in $props.PSObject.Properties) {
    if ($p.Name -like 'PS*') { continue }
    $v = $p.Value
    if ($null -eq $v -or -not ($v -is [string]) -or $v.Trim().Length -eq 0) { continue }
    $kind = 'REG_SZ'
    try { $kind = $rk.GetValueKind($p.Name).ToString() } catch {}
    $out += [pscustomobject]@{
      key=$entry.Reg; name=$p.Name; value=$v; value_type=$kind;
      source=$entry.Source; category='启动项'; delete_kind='value'
    }
  }
}
$appRoots = @(
  @{ Path='HKCU:\Software\Microsoft\Windows\CurrentVersion\App Paths'; Reg='HKCU\Software\Microsoft\Windows\CurrentVersion\App Paths'; Source='HKCU App Paths' },
  @{ Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\App Paths'; Reg='HKLM\Software\Microsoft\Windows\CurrentVersion\App Paths'; Source='HKLM App Paths' },
  @{ Path='HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths'; Reg='HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths'; Source='HKLM WOW64 App Paths' }
)
foreach ($root in $appRoots) {
  if (-not (Test-Path -LiteralPath $root.Path)) { continue }
  Get-ChildItem -LiteralPath $root.Path -ErrorAction SilentlyContinue | ForEach-Object {
    $sub = $_.PSChildName
    $props = Get-ItemProperty -LiteralPath $_.PSPath
    $v = $props.'(default)'
    if ($null -ne $v -and "$v".Trim().Length -gt 0) {
      $out += [pscustomobject]@{
        key=($root.Reg + '\' + $sub); name='(Default)'; value="$v"; value_type='REG_SZ';
        source=$root.Source; category='App Paths'; delete_kind='key'
      }
    }
  }
}
if ($out.Count -eq 0) { '[]' } else { $out | ConvertTo-Json -Compress -Depth 4 }
"#;
    let o = crate::proc::ps(script)
        .output()
        .map_err(|e| format!("调用 PowerShell 失败：{e}"))?;
    let text = String::from_utf8_lossy(&o.stdout).to_string();
    if !o.status.success() && text.trim().is_empty() {
        return Err(format!("读取注册表失败：{}", String::from_utf8_lossy(&o.stderr).trim()));
    }
    let all = parse_candidates(&text);
    let total = all.len();
    let invalid = filter_missing(all, |p| Path::new(p).exists());
    let items: Vec<Value> = invalid.iter().take(200).map(candidate_json).collect();
    Ok(json!({
        "platform": "windows",
        "scanned": total,
        "total": invalid.len(),
        "items": items,
    }))
}

#[cfg(not(windows))]
fn scan_windows() -> Result<Value, String> {
    Err("仅支持 Windows".into())
}

pub fn scan() -> Result<Value, String> {
    scan_windows()
}

#[cfg(windows)]
fn safe_file_name(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect::<String>()
        .chars()
        .take(60)
        .collect()
}

#[cfg(windows)]
pub fn clean(req_json: &str) -> Result<Value, String> {
    let req: Value = serde_json::from_str(req_json).map_err(|e| format!("请求解析失败：{e}"))?;
    let ids: Vec<String> = req
        .get("ids")
        .and_then(|x| x.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    if ids.is_empty() {
        return Err("请选择要清理的项目".into());
    }
    let dry_run = req.get("dry_run").and_then(|x| x.as_bool()).unwrap_or(false);
    let scan_v = scan_windows()?;
    let all: Vec<Candidate> = {
        // 重新跑一次解析保证候选值来自当前扫描，且只允许删除 id 命中的项
        let text_items = scan_v["items"].as_array().cloned().unwrap_or_default();
        let mut list = Vec::new();
        for it in text_items {
            let id = it["id"].as_str().unwrap_or("").to_string();
            if !ids.iter().any(|x| x == &id) {
                continue;
            }
            list.push(Candidate {
                id,
                category: it["category"].as_str().unwrap_or("").to_string(),
                source: it["source"].as_str().unwrap_or("").to_string(),
                key: it["key"].as_str().unwrap_or("").to_string(),
                name: it["name"].as_str().unwrap_or("").to_string(),
                value: it["value"].as_str().unwrap_or("").to_string(),
                value_type: it["value_type"].as_str().unwrap_or("REG_SZ").to_string(),
                delete_kind: it["delete_kind"].as_str().unwrap_or("value").to_string(),
                target: it["target"].as_str().unwrap_or("").to_string(),
                reason: it["reason"].as_str().unwrap_or("").to_string(),
            });
        }
        list
    };
    if all.is_empty() {
        return Err("未找到要清理的项目，请重新扫描".into());
    }
    if dry_run {
        return Ok(json!({
            "dry_run": true,
            "would_delete": all.len(),
            "items": all.iter().map(candidate_json).collect::<Vec<_>>(),
        }));
    }
    let base = crate::qw_state_dir()
        .ok_or_else(|| "无法定位用户数据目录".to_string())?
        .join("registry_backups")
        .join(format!("reg_{}", crate::util::now_millis()));
    std::fs::create_dir_all(&base).map_err(|e| format!("创建备份目录失败：{e}"))?;
    let manifest_path = base.join("manifest.json");
    let _ = std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&json!({
            "created_at": crate::util::now_millis(),
            "items": all.iter().map(candidate_json).collect::<Vec<_>>(),
        }))
        .unwrap_or_default(),
    );
    let mut exported: HashMap<String, bool> = HashMap::new();
    let mut deleted = 0usize;
    let mut failed: Vec<Value> = Vec::new();
    for (idx, c) in all.iter().enumerate() {
        let backup_ok = if let Some(ok) = exported.get(&c.key) {
            *ok
        } else {
            let file = base.join(format!("{}_{}.reg", idx, safe_file_name(&c.key)));
            let ok = crate::proc::cmd("reg")
                .args(["export", &c.key, &file.to_string_lossy(), "/y"])
                .output()
                .map(|o| o.status.success() && file.is_file())
                .unwrap_or(false);
            exported.insert(c.key.clone(), ok);
            ok
        };
        if !backup_ok {
            failed.push(json!({"id": c.id, "name": c.name, "error": "备份 .reg 失败，未删除"}));
            continue;
        }
        let result = if c.delete_kind == "key" {
            crate::proc::cmd("reg").args(["delete", &c.key, "/f"]).output()
        } else {
            crate::proc::cmd("reg")
                .args(["delete", &c.key, "/v", &c.name, "/f"])
                .output()
        };
        match result {
            Ok(o) if o.status.success() => deleted += 1,
            Ok(o) => failed.push(json!({
                "id": c.id,
                "name": c.name,
                "error": format!("删除失败：{}", String::from_utf8_lossy(&o.stderr).trim()),
            })),
            Err(e) => failed.push(json!({"id": c.id, "name": c.name, "error": format!("调用 reg 失败：{e}")})),
        }
    }
    Ok(json!({
        "deleted": deleted,
        "failed": failed,
        "backup_dir": base.to_string_lossy(),
        "backup_manifest": manifest_path.to_string_lossy(),
    }))
}

#[cfg(not(windows))]
pub fn clean(_req_json: &str) -> Result<Value, String> {
    Err("仅支持 Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_filter_missing_targets_only() {
        let sample = r#"[
          {"key":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","name":"Gone","value":"\"C:\\NoSuchDir\\gone.exe\" --silent","value_type":"REG_SZ","source":"HKCU Run","category":"启动项","delete_kind":"value"},
          {"key":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","name":"Alive","value":"C:\\Tools\\alive.exe","value_type":"REG_SZ","source":"HKCU Run","category":"启动项","delete_kind":"value"},
          {"key":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\ghost.exe","name":"(Default)","value":"C:\\Program Files\\Ghost\\ghost.exe","value_type":"REG_SZ","source":"HKLM App Paths","category":"App Paths","delete_kind":"key"},
          {"key":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","name":"Var","value":"%NO_SUCH_ENV_VAR%\\app.exe","value_type":"REG_EXPAND_SZ","source":"HKCU Run","category":"启动项","delete_kind":"value"}
        ]"#;
        let parsed = parse_candidates(sample);
        assert_eq!(parsed.len(), 4);
        let missing = filter_missing(parsed, |p| p == "C:\\Tools\\alive.exe");
        assert_eq!(missing.len(), 2);
        let gone = missing.iter().find(|x| x.name == "Gone").unwrap();
        assert!(!gone.id.is_empty());
        assert_eq!(gone.delete_kind, "value");
        assert_eq!(gone.target, "C:\\NoSuchDir\\gone.exe");
        let app = missing.iter().find(|x| x.name == "(Default)").unwrap();
        assert_eq!(app.delete_kind, "key");
        assert!(missing.iter().all(|x| x.name != "Alive" && x.name != "Var"));
    }

    #[test]
    fn command_target_requires_absolute_path() {
        assert_eq!(command_target("\"C:\\A B\\x.exe\" /q").as_deref(), Some("C:\\A B\\x.exe"));
        assert_eq!(command_target("C:\\A B\\x.exe -k").as_deref(), Some("C:\\A B\\x.exe"));
        assert_eq!(command_target("notepad.exe"), None);
        assert_eq!(command_target("%MISSING_VAR_XYZ%\\a.exe"), None);
    }
}
