//! 云查杀：只查 SHA-256，默认不传文件。
//!
//! 支持三类服务：
//! - `virustotal`：VirusTotal v3 `/files/{sha256}`，用 `x-apikey`；
//! - `pyas`：PYAS 云查杀 `/api/report/{sha256}`，可回退到 `/api/rescan/{sha256}`；
//! - `generic`：`GET {endpoint}/{sha256}`，同时带 `Authorization: Bearer` 和 `X-API-Key`。
//!
//! 设计原则：
//! 1. 默认关闭，必须用户显式开、显式填 Key；
//! 2. 只发哈希，不发文件名、路径、文件内容；
//! 3. 结果缓存 24 小时，避免重复请求；
//! 4. 任何网络错误都只记一笔，不让整轮查杀失败。

use crate::engines;
use crate::ext::{cfg_dir, load_config};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CACHE_TTL_SECS: u64 = 24 * 60 * 60;
const MAX_CACHE_ENTRIES: usize = 5000;

#[derive(Clone, Debug)]
pub struct CloudCfg {
    pub enabled: bool,
    pub provider: String,
    pub endpoint: String,
    pub api_key: String,
    pub scope: String,
    pub max_files: usize,
    pub timeout_secs: u64,
}

impl CloudCfg {
    fn from_value(v: &Value) -> Self {
        let s = |k: &str, d: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .unwrap_or_else(|| d.to_string())
        };
        // 默认 PYAS 云查杀（逆向自 PYAS 的云端接口：/api/report/{sha256}，404 时 rescan + processing_status）
        let provider = match s("cloud_provider", "pyas").to_lowercase().as_str() {
            "virustotal" => "virustotal".to_string(),
            "generic" => "generic".to_string(),
            _ => "pyas".to_string(),
        };
        let default_endpoint = match provider.as_str() {
            "virustotal" => "https://www.virustotal.com/api/v3",
            "pyas" => "https://pyas-security.com",
            _ => "",
        };
        let scope = match s("cloud_scope", "executables").to_lowercase().as_str() {
            "suspicious" => "suspicious".to_string(),
            "all" => "all".to_string(),
            "off" => "off".to_string(),
            _ => "executables".to_string(),
        };
        Self {
            enabled: v.get("cloud_enabled").and_then(|x| x.as_bool()).unwrap_or(false),
            provider,
            endpoint: s("cloud_endpoint", default_endpoint)
                .trim_end_matches('/')
                .to_string(),
            api_key: s("cloud_api_key", ""),
            scope,
            max_files: v
                .get("cloud_max_files")
                .and_then(|x| x.as_u64())
                .unwrap_or(40)
                .clamp(1, 200) as usize,
            timeout_secs: v
                .get("cloud_timeout_secs")
                .and_then(|x| x.as_u64())
                .unwrap_or(8)
                .clamp(3, 30),
        }
    }

    pub fn configured(&self) -> bool {
        if self.endpoint.is_empty() {
            return false;
        }
        // VT/PYAS 必须有 Key；generic 允许内网无认证服务。
        self.provider == "generic" || !self.api_key.is_empty()
    }

    fn ready(&self) -> bool {
        self.enabled && self.scope != "off" && self.configured()
    }
}

pub fn config() -> CloudCfg {
    CloudCfg::from_value(&load_config())
}

#[derive(Clone, Debug, Serialize)]
pub struct CloudHit {
    pub file: String,
    pub hash: String,
    pub verdict: String,
    pub threat: String,
    pub score: i32,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct CloudReport {
    pub enabled: bool,
    pub configured: bool,
    pub total: usize,
    pub queried: usize,
    pub hits: Vec<CloudHit>,
    pub errors: usize,
    pub skipped: String,
    pub message: String,
}

impl CloudReport {
    pub fn json(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "configured": self.configured,
            "total": self.total,
            "queried": self.queried,
            "hits": self.hits,
            "errors": self.errors,
            "skipped": self.skipped,
            "message": self.message,
        })
    }
}

#[derive(Clone, Debug)]
struct Verdict {
    malicious: bool,
    suspicious: bool,
    score: i32,
    threat: String,
    status: String,
}

impl Verdict {
    fn clean() -> Self {
        Self { malicious: false, suspicious: false, score: 0, threat: String::new(), status: "clean".into() }
    }
    fn unknown() -> Self {
        Self { malicious: false, suspicious: false, score: 0, threat: String::new(), status: "unknown".into() }
    }
    fn is_hit(&self) -> bool {
        self.malicious || self.suspicious
    }
    fn label(&self) -> String {
        if !self.threat.is_empty() {
            return self.threat.clone();
        }
        if self.malicious {
            "Cloud.Malicious".into()
        } else if self.suspicious {
            "Cloud.Suspicious".into()
        } else {
            String::new()
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct CacheEntry {
    malicious: bool,
    suspicious: bool,
    score: i32,
    threat: String,
    status: String,
    ts: u64,
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn cache_path() -> PathBuf {
    cfg_dir().join("cloud_cache.json")
}

fn load_cache() -> HashMap<String, CacheEntry> {
    let mut out = HashMap::new();
    let Ok(text) = fs::read_to_string(cache_path()) else { return out };
    let Ok(v) = serde_json::from_str::<Value>(&text) else { return out };
    let Some(obj) = v.as_object() else { return out };
    let cutoff = now_secs().saturating_sub(CACHE_TTL_SECS);
    for (k, val) in obj {
        if k.len() != 64 {
            continue;
        }
        if let Ok(e) = serde_json::from_value::<CacheEntry>(val.clone()) {
            if e.ts >= cutoff {
                out.insert(k.clone(), e);
            }
        }
    }
    out
}

fn cache() -> &'static Mutex<HashMap<String, CacheEntry>> {
    static C: OnceLock<Mutex<HashMap<String, CacheEntry>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(load_cache()))
}

fn cache_get(hash: &str) -> Option<Verdict> {
    let g = cache().lock().ok()?;
    let e = g.get(hash)?;
    if now_secs().saturating_sub(e.ts) > CACHE_TTL_SECS {
        return None;
    }
    Some(Verdict {
        malicious: e.malicious,
        suspicious: e.suspicious,
        score: e.score,
        threat: e.threat.clone(),
        status: e.status.clone(),
    })
}

fn cache_put(hash: &str, v: &Verdict) {
    if let Ok(mut g) = cache().lock() {
        if g.len() > MAX_CACHE_ENTRIES {
            g.clear();
        }
        g.insert(hash.to_string(), CacheEntry {
            malicious: v.malicious,
            suspicious: v.suspicious,
            score: v.score,
            threat: v.threat.clone(),
            status: v.status.clone(),
            ts: now_secs(),
        });
    }
}

fn save_cache() {
    let text = {
        let Ok(g) = cache().lock() else { return };
        let mut all: Vec<(&String, &CacheEntry)> = g.iter().collect();
        all.sort_by_key(|(_, e)| std::cmp::Reverse(e.ts));
        let map: serde_json::Map<String, Value> = all
            .into_iter()
            .take(MAX_CACHE_ENTRIES)
            .filter_map(|(k, e)| serde_json::to_value(e).ok().map(|v| (k.clone(), v)))
            .collect();
        Value::Object(map).to_string()
    };
    let _ = crate::write_atomic(&cache_path(), &text);
}

fn agent(timeout_secs: u64) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_secs))
        .build()
}

fn headers(req: ureq::Request, cfg: &CloudCfg) -> ureq::Request {
    let req = req.set("Accept", "application/json").set("User-Agent", "QWGuard-Cloud/1.3");
    if cfg.api_key.is_empty() {
        req
    } else {
        req.set("X-API-Key", &cfg.api_key)
            .set("Authorization", &format!("Bearer {}", cfg.api_key))
    }
}

fn http_get(agent: &ureq::Agent, cfg: &CloudCfg, url: &str) -> Result<(u16, Value), String> {
    match headers(agent.get(url), cfg).call() {
        Ok(resp) => {
            let code = resp.status();
            let text = resp.into_string().map_err(|e| format!("读取响应失败: {e}"))?;
            let v = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
            Ok((code, v))
        }
        Err(ureq::Error::Status(code, resp)) => {
            let text = resp.into_string().unwrap_or_default();
            let v = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
            Ok((code, v))
        }
        Err(e) => Err(format!("网络请求失败: {e}")),
    }
}

fn http_post_empty(agent: &ureq::Agent, cfg: &CloudCfg, url: &str) -> Result<u16, String> {
    match headers(agent.post(url), cfg)
        .set("Content-Type", "application/json")
        .send_string("{}")
    {
        Ok(resp) => Ok(resp.status()),
        Err(ureq::Error::Status(code, _)) => Ok(code),
        Err(e) => Err(format!("网络请求失败: {e}")),
    }
}

fn hash_url(cfg: &CloudCfg, hash: &str) -> String {
    let base = cfg.endpoint.trim_end_matches('/');
    match cfg.provider.as_str() {
        "virustotal" => format!("{base}/files/{hash}"),
        "pyas" => format!("{base}/api/report/{hash}"),
        _ => {
            if cfg.endpoint.contains("{hash}") {
                cfg.endpoint.replace("{hash}", hash)
            } else {
                format!("{base}/{hash}")
            }
        }
    }
}

fn query_hash(agent: &ureq::Agent, cfg: &CloudCfg, hash: &str) -> Result<Verdict, String> {
    let (code, body) = http_get(agent, cfg, &hash_url(cfg, hash))?;

    if code == 401 || code == 403 {
        return Err("云查杀认证失败：API Key 无效或没有权限".into());
    }
    if code == 429 {
        return Err("云查杀请求过多，已被限流".into());
    }
    if code == 404 {
        if cfg.provider == "pyas" {
            // 没有报告就触发一次重扫，再轮询处理状态；最多 3 次、每次 1 秒。
            let base = cfg.endpoint.trim_end_matches('/');
            let _ = http_post_empty(agent, cfg, &format!("{base}/api/rescan/{hash}"));
            for _ in 0..3 {
                std::thread::sleep(Duration::from_secs(1));
                let (c, b) = http_get(agent, cfg, &format!("{base}/api/processing_status/{hash}"))?;
                if c == 200 {
                    let v = parse_generic(&b);
                    if v.status != "unknown" && v.status != "processing" {
                        return Ok(v);
                    }
                }
            }
            let (c, b) = http_get(agent, cfg, &hash_url(cfg, hash))?;
            if c == 200 {
                return Ok(parse_generic(&b));
            }
        }
        return Ok(Verdict::unknown());
    }
    if !(200..300).contains(&code) {
        return Err(format!("云查杀返回 HTTP {code}"));
    }

    Ok(match cfg.provider.as_str() {
        "virustotal" => parse_virustotal(&body),
        _ => parse_generic(&body),
    })
}

fn parse_virustotal(v: &Value) -> Verdict {
    let a = &v["data"]["attributes"];
    let stats = &a["last_analysis_stats"];
    let malicious = stats["malicious"].as_u64().unwrap_or(0) as i32;
    let suspicious = stats["suspicious"].as_u64().unwrap_or(0) as i32;
    let label = a["popular_threat_classification"]["suggested_threat_label"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    let score = (malicious * 12 + suspicious * 6).clamp(0, 100);
    Verdict {
        malicious: malicious > 0,
        suspicious: suspicious > 0,
        score,
        threat: if label.is_empty() {
            if malicious > 0 { format!("VirusTotal.{malicious} engines") } else { String::new() }
        } else {
            format!("VirusTotal.{label}")
        },
        status: if malicious > 0 {
            "malicious".into()
        } else if suspicious > 0 {
            "suspicious".into()
        } else {
            "clean".into()
        },
    }
}

fn num_at(v: &Value, keys: &[&str]) -> Option<i64> {
    for k in keys {
        if let Some(n) = v.get(*k).and_then(|x| x.as_i64()) {
            return Some(n);
        }
        if let Some(s) = v.get(*k).and_then(|x| x.as_str()) {
            if let Ok(n) = s.trim().parse::<i64>() {
                return Some(n);
            }
        }
    }
    None
}

fn str_at(v: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = v.get(*k).and_then(|x| x.as_str()) {
            let s = s.trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn bool_at(v: &Value, keys: &[&str]) -> Option<bool> {
    for k in keys {
        if let Some(b) = v.get(*k).and_then(|x| x.as_bool()) {
            return Some(b);
        }
        if let Some(n) = v.get(*k).and_then(|x| x.as_i64()) {
            return Some(n != 0);
        }
        if let Some(s) = v.get(*k).and_then(|x| x.as_str()) {
            let s = s.trim().to_lowercase();
            if matches!(s.as_str(), "true" | "yes" | "1" | "malicious" | "infected" | "detected") {
                return Some(true);
            }
            if matches!(s.as_str(), "false" | "no" | "0" | "clean" | "benign" | "safe") {
                return Some(false);
            }
        }
    }
    None
}

/// 通用解析：兼容 VT 风格、PYAS 风格和大多数“verdict/score/threat”接口。
fn parse_generic(v: &Value) -> Verdict {
    let root = v.get("data").unwrap_or(v);
    let attrs = root.get("attributes").unwrap_or(root);

    let mut malicious = bool_at(root, &["malicious", "infected", "detected", "is_malicious"])
        .or_else(|| bool_at(attrs, &["malicious", "infected", "detected", "is_malicious"]))
        .unwrap_or(false);
    let mut suspicious = bool_at(root, &["suspicious", "is_suspicious"])
        .or_else(|| bool_at(attrs, &["suspicious", "is_suspicious"]))
        .unwrap_or(false);

    let status = str_at(root, &["verdict", "status", "result", "classification"])
        .or_else(|| str_at(attrs, &["verdict", "status", "result", "classification"]))
        .unwrap_or_default()
        .to_lowercase();
    if matches!(status.as_str(), "malicious" | "infected" | "threat" | "detected" | "bad") {
        malicious = true;
    } else if matches!(status.as_str(), "suspicious" | "warning" | "unknown") {
        suspicious = suspicious || status == "suspicious";
    }

    let mut score = num_at(root, &["score", "risk_score", "threat_score", "confidence"])
        .or_else(|| num_at(attrs, &["score", "risk_score", "threat_score", "confidence"]))
        .unwrap_or(0);
    if score > 0 && score <= 10 {
        score *= 10; // 兼容 0-10 分制
    }
    let score = score.clamp(0, 100) as i32;
    if score >= 70 {
        malicious = true;
    } else if score >= 40 {
        suspicious = true;
    }

    // 有些接口把命中数放在 stats / last_analysis_stats 里
    if let Some(stats) = attrs.get("last_analysis_stats").or_else(|| root.get("last_analysis_stats")) {
        let m = stats.get("malicious").and_then(|x| x.as_u64()).unwrap_or(0);
        let s = stats.get("suspicious").and_then(|x| x.as_u64()).unwrap_or(0);
        if m > 0 {
            malicious = true;
        }
        if s > 0 {
            suspicious = true;
        }
    }

    let threat = str_at(root, &["threat", "threat_name", "signature", "name", "label"])
        .or_else(|| str_at(attrs, &["threat", "threat_name", "signature", "name", "label"]))
        .or_else(|| {
            root.get("threats")
                .and_then(|x| x.as_array())
                .and_then(|a| a.first())
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();

    if malicious {
        Verdict { malicious: true, suspicious, score: score.max(70), threat, status: "malicious".into() }
    } else if suspicious {
        Verdict { malicious: false, suspicious: true, score: score.max(40), threat, status: "suspicious".into() }
    } else if status == "clean" || status == "benign" || status == "safe" || status == "undetected" {
        Verdict::clean()
    } else {
        Verdict::unknown()
    }
}

fn is_pe(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            matches!(
                e.to_ascii_lowercase().as_str(),
                "exe" | "dll" | "sys" | "scr" | "ocx" | "cpl" | "com" | "pif"
            )
        })
        .unwrap_or(false)
}

/// 扫描线程决定一个文件要不要进云查杀候选。
/// executables：只收 PE；suspicious：只收本地引擎已判可疑的；all：所有非空文件。
pub fn should_collect(path: &Path, suspicious: bool) -> bool {
    let cfg = config();
    if !cfg.ready() {
        return false;
    }
    match cfg.scope.as_str() {
        "suspicious" => suspicious,
        "all" => true,
        "executables" => is_pe(path),
        _ => false,
    }
}

pub fn candidate_limit() -> usize {
    config().max_files
}

// ---- 实时进度 ----
static CLOUD_RUNNING: AtomicBool = AtomicBool::new(false);
static CLOUD_TOTAL: AtomicU64 = AtomicU64::new(0);
static CLOUD_DONE: AtomicU64 = AtomicU64::new(0);
static CLOUD_HITS: AtomicU64 = AtomicU64::new(0);
static CLOUD_CUR: Mutex<String> = Mutex::new(String::new());

fn begin(total: usize) {
    CLOUD_RUNNING.store(true, Ordering::Relaxed);
    CLOUD_TOTAL.store(total as u64, Ordering::Relaxed);
    CLOUD_DONE.store(0, Ordering::Relaxed);
    CLOUD_HITS.store(0, Ordering::Relaxed);
    if let Ok(mut g) = CLOUD_CUR.lock() {
        g.clear();
    }
}

fn finish() {
    CLOUD_RUNNING.store(false, Ordering::Relaxed);
}

pub fn progress_json() -> Value {
    let total = CLOUD_TOTAL.load(Ordering::Relaxed);
    let done = CLOUD_DONE.load(Ordering::Relaxed);
    json!({
        "enabled": config().ready(),
        "running": CLOUD_RUNNING.load(Ordering::Relaxed),
        "total": total,
        "done": done,
        "hits": CLOUD_HITS.load(Ordering::Relaxed),
        "current": CLOUD_CUR.lock().map(|s| s.clone()).unwrap_or_default(),
    })
}

fn scan_one(agent: &ureq::Agent, cfg: &CloudCfg, path: &Path) -> Result<Option<CloudHit>, String> {
    let file = path.to_string_lossy().to_string();
    let Some(hash) = engines::cached_sha256(path) else {
        return Err(format!("计算哈希失败: {file}"));
    };
    if let Some(v) = cache_get(&hash) {
        return Ok(if v.is_hit() {
            let threat = v.label();
            Some(CloudHit { file, hash, verdict: v.status, threat, score: v.score })
        } else {
            None
        });
    }
    let v = query_hash(agent, cfg, &hash)?;
    cache_put(&hash, &v);
    Ok(if v.is_hit() {
        let threat = v.label();
        Some(CloudHit { file, hash, verdict: v.status, threat, score: v.score })
    } else {
        None
    })
}

pub fn scan_paths(paths: &[PathBuf]) -> CloudReport {
    let cfg = config();
    let mut report = CloudReport {
        enabled: cfg.enabled,
        configured: cfg.configured(),
        ..Default::default()
    };
    if !cfg.enabled {
        report.skipped = "disabled".into();
        report.message = "云查杀未启用".into();
        begin(0);
        finish();
        return report;
    }
    if !cfg.configured() {
        report.skipped = "not_configured".into();
        report.message = "云查杀已开启，但接口地址或 API Key 未配置".into();
        begin(0);
        finish();
        return report;
    }
    if cfg.scope == "off" {
        report.skipped = "scope_off".into();
        report.message = "云查杀范围已设为关闭".into();
        begin(0);
        finish();
        return report;
    }

    let mut seen = std::collections::HashSet::new();
    let files: Vec<PathBuf> = paths
        .iter()
        .filter(|p| p.is_file())
        .filter(|p| seen.insert(p.to_string_lossy().to_string()))
        .take(cfg.max_files)
        .cloned()
        .collect();

    report.total = files.len();
    begin(files.len());
    if files.is_empty() {
        report.message = "没有需要云查杀的文件".into();
        finish();
        return report;
    }

    // 全程复用同一个 ureq Agent（共享连接池与 TLS 配置），避免每个哈希重建 TLS 栈
    let agent = agent(cfg.timeout_secs);
    let threads = 8.min(files.len()).max(1);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(|i| format!("qw-cloud-{i}"))
        .build();

    let results: Vec<Result<Option<CloudHit>, String>> = if let Ok(pool) = pool {
        let agent_ref = &agent;
        pool.install(|| {
            use rayon::prelude::*;
            files
                .par_iter()
                .map(|p| {
                    if let Ok(mut g) = CLOUD_CUR.lock() {
                        *g = p.to_string_lossy().to_string();
                    }
                    let r = scan_one(agent_ref, &cfg, p);
                    CLOUD_DONE.fetch_add(1, Ordering::Relaxed);
                    if r.as_ref().map(|x| x.is_some()).unwrap_or(false) {
                        CLOUD_HITS.fetch_add(1, Ordering::Relaxed);
                    }
                    r
                })
                .collect()
        })
    } else {
        files
            .iter()
            .map(|p| {
                let r = scan_one(&agent, &cfg, p);
                CLOUD_DONE.fetch_add(1, Ordering::Relaxed);
                r
            })
            .collect()
    };

    for r in results {
        match r {
            Ok(Some(hit)) => report.hits.push(hit),
            Ok(None) => {}
            Err(_) => report.errors += 1,
        }
    }
    report.queried = report.total;
    report.message = format!(
        "云查杀查询 {} 个文件，命中 {}，错误 {}",
        report.queried,
        report.hits.len(),
        report.errors
    );
    save_cache();
    finish();
    report
}

pub fn scan_single(path: &Path) -> Result<(bool, Vec<String>), String> {
    let cfg = config();
    if !cfg.enabled {
        return Err("云查杀未启用".into());
    }
    if !cfg.configured() {
        return Err("云查杀未配置接口地址或 API Key".into());
    }
    let agent = agent(cfg.timeout_secs);
    let hit = scan_one(&agent, &cfg, path)?;
    save_cache();
    Ok(match hit {
        Some(h) => (true, vec![h.threat]),
        None => (false, Vec::new()),
    })
}

/// 设置页“测试连接”：用一个全 0 哈希探路。
/// 200/404 都说明网络和认证通过；401/403 说明 Key 不对。
/// 清除本地云查杀缓存（哈希 -> 判定）；下次扫描会重新向云端口查。
pub fn clear_cache() -> Result<usize, String> {
    let n = {
        let mut g = cache().lock().map_err(|_| "缓存锁异常".to_string())?;
        let n = g.len();
        g.clear();
        n
    };
    let p = cache_path();
    if p.exists() {
        fs::remove_file(&p).map_err(|e| format!("删除缓存文件失败: {e}"))?;
    }
    Ok(n)
}

pub fn test() -> Result<String, String> {
    let cfg = config();
    if cfg.endpoint.is_empty() {
        return Err("接口地址为空".into());
    }
    if !cfg.configured() {
        return Err("API Key 未配置".into());
    }
    let agent = agent(cfg.timeout_secs.min(10));
    let fake = "0".repeat(64);
    let (code, _) = http_get(&agent, &cfg, &hash_url(&cfg, &fake))?;
    match code {
        200 | 404 => Ok(format!("连接正常（HTTP {code}，认证通过）")),
        401 | 403 => Err("认证失败：API Key 无效或没有权限".into()),
        429 => Err("连接正常，但已被限流（HTTP 429）".into()),
        _ => Err(format!("服务返回 HTTP {code}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vt_parse_malicious() {
        let v = json!({
            "data": {"attributes": {
                "last_analysis_stats": {"malicious": 12, "suspicious": 2},
                "popular_threat_classification": {"suggested_threat_label": "trojan.emotet"}
            }}
        });
        let r = parse_virustotal(&v);
        assert!(r.malicious);
        assert_eq!(r.score, 100);
        assert!(r.threat.contains("emotet"));
    }

    #[test]
    fn generic_parse_clean() {
        let v = json!({"data": {"verdict": "clean", "score": 0}});
        let r = parse_generic(&v);
        assert!(!r.is_hit());
        assert_eq!(r.status, "clean");
    }

    #[test]
    fn generic_parse_pyas_like() {
        let v = json!({"data": {"status": "malicious", "threat": "Trojan.Win32.Test", "score": 88}});
        let r = parse_generic(&v);
        assert!(r.malicious);
        assert_eq!(r.label(), "Trojan.Win32.Test");
    }

    #[test]
    fn generic_unknown_not_clean() {
        let r = parse_generic(&json!({"data": {"status": "processing"}}));
        assert_eq!(r.status, "unknown");
        assert!(!r.is_hit());
    }

    #[test]
    fn config_clamps() {
        let c = CloudCfg::from_value(&json!({
            "cloud_enabled": true,
            "cloud_provider": "pyas",
            "cloud_max_files": 999,
            "cloud_timeout_secs": 1
        }));
        assert_eq!(c.max_files, 200);
        assert_eq!(c.timeout_secs, 3);
        assert_eq!(c.endpoint, "https://pyas-security.com");
        assert!(!c.configured());
    }
}
