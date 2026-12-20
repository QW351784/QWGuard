//! 云查杀：只查 SHA-256，默认不传文件。
//!
//! 支持三类服务：
//! - `virustotal`：VirusTotal v3 `/files/{sha256}`，用 `x-apikey`；
//! - `pyas`：PYAS 云查杀 `/api/report/{sha256}`，可回退到 `/api/rescan/{sha256}`；
//! - `generic`：`GET {endpoint}/{sha256}`，同时带 `Authorization: Bearer` 和 `X-API-Key`。
//! - `private`：POST `{endpoint}/api/v1/query`（或直接填完整 URL），JSON 只含 sha256，
//!   带 `X-QW-Timestamp` 与 `X-QW-Signature: HMAC-SHA256(secret, "timestamp.sha256")`。
//!
//! 设计原则：
//! 1. 默认关闭，必须用户显式开、显式填 Key；
//! 2. 只发哈希，不发文件名、路径、文件内容；
//! 3. 结果缓存 24 小时，避免重复请求；
//! 4. 任何网络错误都只记一笔，不让整轮查杀失败。

use crate::engines;
use crate::ext::{cfg_dir, load_config};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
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
    /// 多源聚合：把 PYAS / VirusTotal / 通用接口合并成一套云查杀判定。
    pub multi_enabled: bool,
    pub vt_key: String,
    pub pyas_key: String,
    pub generic_endpoint: String,
    pub generic_key: String,
    /// 私有云协议 HMAC 签名密钥；留空时回退使用 api_key。
    pub private_secret: String,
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
            "private" => "private".to_string(),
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
            multi_enabled: v
                .get("cloud_multi_enabled")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            vt_key: s("cloud_vt_key", ""),
            pyas_key: s("cloud_pyas_key", ""),
            generic_endpoint: s("cloud_generic_endpoint", "")
                .trim_end_matches('/')
                .to_string(),
            generic_key: s("cloud_generic_key", ""),
            private_secret: s("cloud_private_secret", ""),
        }
    }

    pub fn configured(&self) -> bool {
        if self.multi_enabled {
            return !self.backends().is_empty();
        }
        // VT/PYAS 必须有 Key；generic 允许内网无认证服务。
        !self.endpoint.is_empty() && (self.provider == "generic" || !self.api_key.is_empty())
    }

    fn backend(&self, provider: &str, endpoint: String, key: String) -> Self {
        let ep = if endpoint.is_empty() {
            match provider {
                "virustotal" => "https://www.virustotal.com/api/v3".to_string(),
                "pyas" => "https://pyas-security.com".to_string(),
                _ => String::new(),
            }
        } else {
            endpoint.trim_end_matches('/').to_string()
        };
        Self {
            enabled: self.enabled,
            provider: provider.to_string(),
            endpoint: ep,
            api_key: key,
            scope: self.scope.clone(),
            max_files: self.max_files,
            timeout_secs: self.timeout_secs,
            multi_enabled: false,
            vt_key: String::new(),
            pyas_key: String::new(),
            generic_endpoint: String::new(),
            generic_key: String::new(),
            private_secret: self.private_secret.clone(),
        }
    }

    /// 返回本次要查询的云查杀后端列表；多源模式做去重。
    fn backends(&self) -> Vec<Self> {
        let mut out: Vec<Self> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        let mut push = |b: Self| {
            if b.endpoint.is_empty() || (b.provider != "generic" && b.api_key.is_empty()) {
                return;
            }
            let sig = format!("{}|{}|{}", b.provider, b.endpoint, b.api_key);
            if seen.iter().any(|x| x == &sig) {
                return;
            }
            seen.push(sig);
            out.push(b);
        };
        if self.multi_enabled {
            if !self.vt_key.is_empty() {
                push(self.backend("virustotal", String::new(), self.vt_key.clone()));
            }
            if !self.pyas_key.is_empty() {
                push(self.backend("pyas", String::new(), self.pyas_key.clone()));
            }
            if !self.generic_endpoint.is_empty() {
                push(self.backend(
                    "generic",
                    self.generic_endpoint.clone(),
                    self.generic_key.clone(),
                ));
            }
            // 主服务商也参与（用户原来的单源配置不丢）
            push(self.backend(&self.provider, self.endpoint.clone(), self.api_key.clone()));
        } else {
            push(self.backend(&self.provider, self.endpoint.clone(), self.api_key.clone()));
        }
        out
    }

    fn configured_backends(&self) -> Vec<Self> {
        self.backends()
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
    /// 多源明细：`provider:verdict`，例如 `pyas:malicious`、`virustotal:clean`。
    pub providers: Vec<String>,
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
    pub multi: bool,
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
            "multi": self.multi,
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
    providers: Vec<String>,
}

impl Verdict {
    fn clean() -> Self {
        Self { malicious: false, suspicious: false, score: 0, threat: String::new(), status: "clean".into(), providers: Vec::new() }
    }
    fn unknown() -> Self {
        Self { malicious: false, suspicious: false, score: 0, threat: String::new(), status: "unknown".into(), providers: Vec::new() }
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
    #[serde(default)]
    providers: Vec<String>,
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
        providers: e.providers.clone(),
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
            providers: v.providers.clone(),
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
        "private" => format!("{}/api/v1/query", cfg.endpoint.trim_end_matches('/')),
        _ => {
            if cfg.endpoint.contains("{hash}") {
                cfg.endpoint.replace("{hash}", hash)
            } else {
                format!("{base}/{hash}")
            }
        }
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 私有云协议请求：POST JSON {sha256, client, version, ts}，HMAC-SHA256 签名 timestamp.sha256。
fn private_http(agent: &ureq::Agent, cfg: &CloudCfg, hash: &str) -> Result<(u16, Value), String> {
    let url = if cfg.endpoint.contains("/api/") {
        cfg.endpoint.clone()
    } else {
        format!("{}/api/v1/query", cfg.endpoint.trim_end_matches('/'))
    };
    let ts = now_secs().to_string();
    let secret = if cfg.private_secret.is_empty() { &cfg.api_key } else { &cfg.private_secret };
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).map_err(|_| "HMAC 密钥无效".to_string())?;
    mac.update(format!("{ts}.{hash}").as_bytes());
    let sig = hex_bytes(&mac.finalize().into_bytes());
    let body = json!({"sha256": hash, "client": "QWGuard", "version": "1.4.0", "ts": ts}).to_string();
    let req = headers(agent.post(&url), cfg)
        .set("Content-Type", "application/json")
        .set("X-QW-Timestamp", &ts)
        .set("X-QW-Signature", &sig);
    match req.send_string(&body) {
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

fn query_private(agent: &ureq::Agent, cfg: &CloudCfg, hash: &str) -> Result<Verdict, String> {
    let (code, body) = private_http(agent, cfg, hash)?;
    if code == 401 || code == 403 {
        return Err("私有云认证失败：API Key 或 HMAC 签名无效".into());
    }
    if code == 429 {
        return Err("私有云请求过多，已被限流".into());
    }
    if code == 404 {
        return Ok(Verdict::unknown());
    }
    if !(200..300).contains(&code) {
        return Err(format!("私有云返回 HTTP {code}"));
    }
    Ok(parse_generic(&body))
}

fn query_hash(agent: &ureq::Agent, cfg: &CloudCfg, hash: &str) -> Result<Verdict, String> {
    if cfg.provider == "private" {
        return query_private(agent, cfg, hash);
    }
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

/// 多源云查杀聚合：把各服务商的独立判定合并成一个最终结论。
/// 规则偏保守，宁可疑不可误杀：两家以上 malicious 才直接 malicious；
/// 仅一家恶意而另一家 clean 时降为 suspicious，提示用户确认。
fn aggregate_verdicts(mut verdicts: Vec<(String, Verdict)>) -> Verdict {
    verdicts.retain(|(_, v)| v.status != "unknown");
    if verdicts.is_empty() {
        return Verdict::unknown();
    }
    let mut providers = Vec::new();
    let mut mal = 0usize;
    let mut sus = 0usize;
    let mut clean = 0usize;
    let mut best_score = 0i32;
    let mut threat = String::new();
    for (provider, v) in &verdicts {
        providers.push(format!("{provider}:{}", v.status));
        if v.malicious {
            mal += 1;
        } else if v.suspicious {
            sus += 1;
        } else if v.status == "clean" {
            clean += 1;
        }
        best_score = best_score.max(v.score);
        if threat.is_empty() && !v.threat.is_empty() {
            threat = v.threat.clone();
        }
    }
    let (malicious, suspicious, status, score) = if mal >= 2 {
        (true, sus > 0, "malicious", best_score.max(70))
    } else if mal == 1 {
        if clean >= 1 {
            // 多源分歧：不直接判毒，交给查杀页让用户确认
            (false, true, "suspicious", best_score.min(60).max(40))
        } else {
            (true, sus > 0, "malicious", best_score.max(70))
        }
    } else if sus >= 1 {
        (false, true, "suspicious", best_score.max(40))
    } else {
        (false, false, "clean", 0)
    };
    if suspicious && threat.is_empty() {
        threat = "Cloud.Disagreement".into();
    }
    Verdict {
        malicious,
        suspicious,
        score,
        threat,
        status: status.into(),
        providers,
    }
}

fn query_hash_multi(
    agent: &ureq::Agent,
    cfg: &CloudCfg,
    hash: &str,
) -> Result<Verdict, String> {
    let backends = cfg.configured_backends();
    if backends.is_empty() {
        return Err("多源云查杀没有可用的服务商配置".into());
    }
    let mut verdicts: Vec<(String, Verdict)> = Vec::new();
    let mut last_err = String::new();
    for b in &backends {
        match query_hash(agent, b, hash) {
            Ok(mut v) => {
                if v.providers.is_empty() {
                    v.providers = vec![format!("{}:{}", b.provider, v.status)];
                }
                verdicts.push((b.provider.clone(), v));
            }
            Err(e) => last_err = e,
        }
    }
    if verdicts.is_empty() {
        return Err(if last_err.is_empty() {
            "多源云查杀查询失败".into()
        } else {
            last_err
        });
    }
    Ok(aggregate_verdicts(verdicts))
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
    // 误杀抑制：VT 聚合几十家引擎，1~2 家报毒常是单引擎误报，先标「可疑」人工确认；
    // 3 家及以上报毒才直接判 malicious（可由用户确认后隔离）。
    let strong = malicious >= 3;
    let weak = malicious > 0 || suspicious > 0;
    let score = (malicious * 12 + suspicious * 6).clamp(0, 100);
    let mut out = Verdict {
        malicious: strong,
        suspicious: !strong && weak,
        score,
        threat: if label.is_empty() {
            if malicious > 0 {
                format!("VirusTotal.{malicious} engines")
            } else if suspicious > 0 {
                format!("VirusTotal.{suspicious} suspicious engines")
            } else {
                String::new()
            }
        } else {
            format!("VirusTotal.{label}")
        },
        status: if strong {
            "malicious".into()
        } else if weak {
            "suspicious".into()
        } else {
            "clean".into()
        },
        providers: Vec::new(),
    };
    if !strong && weak && out.score >= 40 {
        out.score = out.score.min(39);
    }
    out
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
        Verdict { malicious: true, suspicious, score: score.max(70), threat, status: "malicious".into(), providers: Vec::new() }
    } else if suspicious {
        Verdict { malicious: false, suspicious: true, score: score.max(40), threat, status: "suspicious".into(), providers: Vec::new() }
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
            Some(CloudHit {
                file,
                hash,
                verdict: v.status,
                threat,
                score: v.score,
                providers: v.providers,
            })
        } else {
            None
        });
    }
    let mut v = if cfg.multi_enabled {
        query_hash_multi(agent, cfg, &hash)?
    } else {
        let mut one = query_hash(agent, cfg, &hash)?;
        if one.providers.is_empty() {
            one.providers = vec![format!("{}:{}", cfg.provider, one.status)];
        }
        one
    };
    if v.providers.is_empty() {
        v.providers = vec![format!("{}:{}", cfg.provider, v.status)];
    }
    cache_put(&hash, &v);
    Ok(if v.is_hit() {
        let threat = v.label();
        Some(CloudHit {
            file,
            hash,
            verdict: v.status,
            threat,
            score: v.score,
            providers: v.providers,
        })
    } else {
        None
    })
}

pub fn scan_paths(paths: &[PathBuf]) -> CloudReport {
    let cfg = config();
    let mut report = CloudReport {
        enabled: cfg.enabled,
        configured: cfg.configured(),
        multi: cfg.multi_enabled,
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

fn probe_backend(agent: &ureq::Agent, cfg: &CloudCfg) -> Result<String, String> {
    if cfg.endpoint.is_empty() {
        return Err("接口地址为空".into());
    }
    if cfg.provider != "generic" && cfg.api_key.is_empty() {
        return Err("API Key 未配置".into());
    }
    let fake = "0".repeat(64);
    let (code, _) = if cfg.provider == "private" {
        private_http(agent, cfg, &fake)?
    } else {
        http_get(agent, cfg, &hash_url(cfg, &fake))?
    };
    match code {
        200 | 404 => Ok(format!("HTTP {code} 通过")),
        401 | 403 => Err("认证失败：API Key 无效或没有权限".into()),
        429 => Err("连接正常但被限流（HTTP 429）".into()),
        _ => Err(format!("服务返回 HTTP {code}")),
    }
}

pub fn test() -> Result<String, String> {
    let cfg = config();
    let agent = agent(cfg.timeout_secs.min(10));
    if cfg.multi_enabled {
        let backends = cfg.configured_backends();
        if backends.is_empty() {
            return Err("多源云查杀没有配置任何服务商".into());
        }
        let mut ok = Vec::new();
        let mut bad = Vec::new();
        for b in &backends {
            match probe_backend(&agent, b) {
                Ok(_) => ok.push(b.provider.clone()),
                Err(e) => bad.push(format!("{}: {e}", b.provider)),
            }
        }
        if bad.is_empty() {
            return Ok(format!("统一云查杀连接正常：{}", ok.join(" / ")));
        }
        if ok.is_empty() {
            return Err(format!("全部失败：{}", bad.join("；")));
        }
        return Ok(format!("部分可用：{}；失败：{}", ok.join(" / "), bad.join("；")));
    }
    if cfg.endpoint.is_empty() {
        return Err("接口地址为空".into());
    }
    if !cfg.configured() {
        return Err("API Key 未配置".into());
    }
    probe_backend(&agent, &cfg)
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
    fn vt_single_engine_is_suspicious_not_malicious() {
        let v = json!({"data": {"attributes": {"last_analysis_stats": {"malicious": 1, "suspicious": 0}}}});
        let r = parse_virustotal(&v);
        assert!(!r.malicious);
        assert!(r.suspicious);
        assert_eq!(r.status, "suspicious");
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
    fn multi_aggregate_requires_consensus() {
        let mal = Verdict { malicious: true, suspicious: false, score: 80, threat: "Trojan.Test".into(), status: "malicious".into(), providers: Vec::new() };
        let clean = Verdict::clean();
        let one = aggregate_verdicts(vec![("pyas".into(), mal.clone()), ("virustotal".into(), clean.clone())]);
        assert!(!one.malicious);
        assert!(one.suspicious);
        assert_eq!(one.status, "suspicious");
        let two = aggregate_verdicts(vec![("pyas".into(), mal.clone()), ("vt".into(), mal)]);
        assert!(two.malicious);
        assert_eq!(two.providers.len(), 2);
        let all_clean = aggregate_verdicts(vec![("pyas".into(), clean.clone()), ("vt".into(), clean)]);
        assert_eq!(all_clean.status, "clean");
    }

    #[test]
    fn multi_cfg_backends_dedup() {
        let c = CloudCfg::from_value(&json!({
            "cloud_enabled": true,
            "cloud_multi_enabled": true,
            "cloud_provider": "pyas",
            "cloud_api_key": "same",
            "cloud_pyas_key": "same",
            "cloud_vt_key": "vtkey",
            "cloud_generic_endpoint": "http://127.0.0.1:9999/query",
        }));
        assert!(c.configured());
        let bs = c.backends();
        assert!(bs.len() >= 3);
        assert_eq!(bs.iter().filter(|b| b.provider == "pyas").count(), 1);
    }

    #[test]
    fn private_provider_config() {
        let c = CloudCfg::from_value(&json!({
            "cloud_enabled": true,
            "cloud_provider": "private",
            "cloud_endpoint": "https://cloud.example.com",
            "cloud_api_key": "key",
            "cloud_private_secret": "secret"
        }));
        assert_eq!(c.provider, "private");
        assert!(c.configured());
        assert_eq!(c.private_secret, "secret");
        assert!(c.backends().iter().any(|b| b.provider == "private"));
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
