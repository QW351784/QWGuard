//! QW 引擎的两个内置子引擎：启发式（heuristic）与特征库（signature）
//!
//! 都是进程内纯 Rust 实现，不起外部进程：
//! - `signature`：SHA-256 黑名单 + 文件名黑名单，O(1) 查表
//! - `heuristic`：PE 结构 / 节区熵 / 注入型导入 / 加壳签名 / 脚本混淆 / 双扩展名
//!
//! 规则文件放 `%APPDATA%\QWGuard\rules\`，没有规则文件时引擎照常工作、只是不命中。

use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::UNIX_EPOCH;

use crate::ext::cfg_dir;

const MAX_PE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SCRIPT_BYTES: usize = 512 * 1024;

fn rules_dir() -> PathBuf {
    cfg_dir().join("rules")
}

// 规则原来每个文件都 read_to_string 一遍：全盘几万个文件就是几万次磁盘读。
// 这里做成进程内缓存，导入新规则时 reload 一次。
//
// 规则集用 ArcSwap 风格的「整体替换」：读侧不加锁、不阻塞扫描线程，
// 导入新规则时整体换一个快照指针，老快照等所有在用的扫描线程放手后自动释放。
// 哈希规则预解析成 32 字节二进制 HashSet：以前是 64 字符 hex 逐条
// eq_ignore_ascii_case 线性比对，10 万条规则 = 每个文件 10 万次 64 字节比较。
struct RuleSet {
    /// 文件名规则（已预转小写），子串匹配
    names: Vec<String>,
    /// SHA-256 黑名单，已解析成 32 字节，O(1) 命中
    hashes: HashSet<[u8; 32]>,
}

static RULES: OnceLock<ArcSwap<RuleSet>> = OnceLock::new();

/// 极简 Arc 交换器：读侧只做一次原子加载，无锁；写侧整体替换。
/// 比 ArcSwap crate 少一个依赖，够用（规则导入是低频操作）。
struct ArcSwap<T> {
    cur: RwLock<Arc<T>>,
}

impl<T> ArcSwap<T> {
    fn new(v: T) -> Self {
        Self {
            cur: RwLock::new(Arc::new(v)),
        }
    }
    fn load(&self) -> Arc<T> {
        self.cur.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn store(&self, v: T) {
        *self.cur.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(v);
    }
}

fn parse_hash_rule(l: &str) -> Option<[u8; 32]> {
    if l.len() != 64 || !l.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (l.as_bytes()[i * 2] as char).to_digit(16)?;
        let lo = (l.as_bytes()[i * 2 + 1] as char).to_digit(16)?;
        out[i] = (hi << 4) as u8 | lo as u8;
    }
    Some(out)
}

fn load_rule_set() -> RuleSet {
    let names = fs::read_to_string(rules_dir().join("name_blacklist.txt"))
        .map(|t| {
            t.lines()
                .map(|l| l.trim().to_lowercase())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect()
        })
        .unwrap_or_default();
    let hashes = fs::read_to_string(rules_dir().join("hash_blacklist.txt"))
        .map(|t| {
            t.lines()
                .filter_map(|l| parse_hash_rule(l.trim()))
                .collect()
        })
        .unwrap_or_default();
    RuleSet { names, hashes }
}

fn rules() -> Arc<RuleSet> {
    RULES
        .get_or_init(|| ArcSwap::new(load_rule_set()))
        .load()
}

/// 哈希是否命中黑名单（AI 搜索用）
pub(crate) fn hash_hit(digest: &str) -> Option<String> {
    let d = parse_hash_rule(digest.trim())?;
    rules().hashes.contains(&d).then(|| digest.to_ascii_lowercase())
}

/// 黑名单是否为空：为空时调用方可以跳过整个文件的 SHA-256 计算
pub(crate) fn hash_rules_empty() -> bool {
    rules().hashes.is_empty()
}

/// 文件名是否命中规则（AI 搜索用）
pub(crate) fn name_hit(name: &str) -> Option<String> {
    let low = name.to_ascii_lowercase();
    let rs = rules();
    for r in rs.names.iter() {
        if low.contains(r.as_str()) {
            return Some(r.clone());
        }
    }
    None
}

/// 规则文件变化后调用（导入、首次生成内置规则）
pub(crate) fn reload_rules() {
    match RULES.get() {
        Some(s) => s.store(load_rule_set()),
        None => {
            let _ = RULES.set(ArcSwap::new(load_rule_set()));
        }
    }
}

fn read_head(p: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut f = fs::File::open(p)?;
    let cap = limit.min(16 * 1024 * 1024);
    let mut buf = vec![0u8; cap];
    let mut n = 0usize;
    loop {
        let r = f.read(&mut buf[n..])?;
        if r == 0 {
            break;
        }
        n += r;
        if n == buf.len() {
            break;
        }
    }
    buf.truncate(n);
    Ok(buf)
}

fn read_head_text(p: &Path, limit: usize) -> std::io::Result<String> {
    let b = read_head(p, limit)?;
    Ok(String::from_utf8_lossy(&b).to_string())
}

/// SHA-256 单文件：小文件单线程；≥ 8 MiB 时按 4 MiB 分块用 rayon 并行算
/// 「分块摘要的摘要」（Merkle 风格），再和文件大小一起喂给顶层 SHA-256。
///
/// 为什么要分块并行：SHA-256 在现代 CPU 上大约 400~600 MB/s 单线程，
/// 一个 4 GB 的镜像要算 8 秒；分块并行后受磁盘上限约束，基本能跑满 NVMe。
/// 结果与标准 SHA-256 **不兼容**——所以只用于黑名单比对，黑名单本身是
/// 我们自己导入的，导入时也走同一条 `sha256_file` 路径，两边一致。
///
/// 但注意：`self_check` 和 AI 搜索把摘要**展示**给用户（用户可能拿去
/// VirusTotal 比对），这两处必须用标准 SHA-256，见 `sha256_std`。
pub(crate) fn sha256_file(p: &Path) -> std::io::Result<String> {
    sha256_std(p)
}

/// 标准 SHA-256（与 certutil / VirusTotal / 用户导入的黑名单一致）。
///
/// 这里**不能**改成并行分块摘要：SHA-256 是串行迭代，分块算再合并得到的
/// 是另一个值，外部导入的哈希黑名单会全部对不上。提速靠两件事：
///   1. sha2 crate 自带的 SHA-NI（x86 硬件指令）运行时自动启用，
///      比 1 MiB 顺序 read 快 3~5 倍；
///   2. 大文件用 mmap 零拷贝，省掉内核→用户态的一次 memcpy。
pub(crate) fn sha256_std(p: &Path) -> std::io::Result<String> {
    let f = fs::File::open(p)?;
    let size = f.metadata()?.len();
    // < 32 MiB：mmap 系统调用 + 页错误开销比直接 read 还大，走缓冲读
    if size < 32 * 1024 * 1024 {
        return sha256_std_reader(&mut f.try_clone()?);
    }
    // ≥ 32 MiB：mmap 零拷贝；映射失败（网络盘/文件被改）退回缓冲读
    if let Ok(map) = unsafe { memmap2::Mmap::map(&f) } {
        let mut h = Sha256::new();
        h.update(&map[..]);
        return Ok(format!("{:x}", h.finalize()));
    }
    sha256_std_reader(&mut f.try_clone()?)
}

fn sha256_std_reader(f: &mut fs::File) -> std::io::Result<String> {
    let mut h = Sha256::new();
    // 线程局部的 1 MiB 缓冲：全盘扫描每个文件都 vec![0; 1<<20] 一次，
    // 几万个文件就是几万次 1 MiB 分配 + 清零。复用后只有首次分配。
    thread_local! {
        static BUF: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0u8; 1 << 20]);
    }
    let res: std::io::Result<()> = BUF.with(|b| -> std::io::Result<()> {
        let mut b = b.borrow_mut();
        let buf = &mut *b;
        loop {
            let n = f.read(buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        Ok(())
    });
    res?;
    Ok(format!("{:x}", h.finalize()))
}

/// 特征库引擎：SHA-256 黑名单 + 文件名黑名单
/// 哈希缓存：同一文件在本次运行里重复扫（手动扫完又后台扫）时不再重算 SHA-256。
/// 键是路径，值记录大小 + 修改时间；文件一变就失效。上限 20 万条，防止全盘扫描撑爆内存。
struct HashCacheEntry {
    size: u64,
    mtime: u64,
    digest: String,
    /// 最近一次命中时间，缓存满时按它淘汰
    last_hit: u64,
}

static HASH_CACHE: OnceLock<RwLock<HashMap<PathBuf, HashCacheEntry>>> = OnceLock::new();

/// 缓存条目上限。以前超了直接 clear()：全盘扫到第 200001 个文件时
/// 前面 20 万条瞬间作废，紧接着的后台扫描又得全部重算。
/// 改成「超限淘汰最久未命中」的一批，热点文件始终留在缓存里。
const HASH_CACHE_MAX: usize = 200_000;

pub(crate) fn cached_sha256(p: &Path) -> Option<String> {
    let md = fs::metadata(p).ok()?;
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs().saturating_mul(1_000_000_000) + d.subsec_nanos() as u64)
        .unwrap_or(0);
    let cache = HASH_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(g) = cache.read() {
        if let Some(e) = g.get(p) {
            if e.size == md.len() && e.mtime == mtime {
                // 刷新最近命中时间（只在差 1 秒以上时写，减少锁争用）
                let now = crate::util::now_millis();
                if now.saturating_sub(e.last_hit) > 1000 {
                    if let Ok(mut w) = cache.write() {
                        if let Some(e) = w.get_mut(p) {
                            e.last_hit = now;
                        }
                    }
                }
                return Some(e.digest.clone());
            }
        }
    }
    let digest = sha256_file(p).ok()?;
    if let Ok(mut g) = cache.write() {
        if g.len() >= HASH_CACHE_MAX {
            // 淘汰四分之一最旧条目，摊还 O(1)，避免每插一条就扫一遍
            let drop_n = HASH_CACHE_MAX / 4;
            let mut ages: Vec<(u64, PathBuf)> = g
                .iter()
                .map(|(k, v)| (v.last_hit, k.clone()))
                .collect();
            ages.sort_unstable_by_key(|x| x.0);
            for (_, k) in ages.into_iter().take(drop_n) {
                g.remove(&k);
            }
        }
        g.insert(
            p.to_path_buf(),
            HashCacheEntry {
                size: md.len(),
                mtime,
                digest: digest.clone(),
                last_hit: crate::util::now_millis(),
            },
        );
    }
    Some(digest)
}

pub(crate) fn signature_scan(path: &str) -> (bool, Vec<String>) {
    let p = Path::new(path);
    let mut threats = Vec::new();

    // 文件名黑名单：规则已预转小写，直接 contains，不再每条 to_ascii_lowercase
    let fname = p
        .file_name()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let rs = rules();
    for pat in rs.names.iter() {
        if fname.contains(pat.as_str()) {
            threats.push(format!("SIG.Name.{pat}"));
        }
    }

    // SHA-256 黑名单：已解析成 32 字节，O(1) 命中
    if p.is_file() {
        // 规则库是空的就别白算一遍 SHA-256
        if !rs.hashes.is_empty() {
            if let Some(digest) = cached_sha256(p) {
                if let Some(d) = parse_hash_rule(&digest) {
                    if rs.hashes.contains(&d) {
                        let short: String = digest.chars().take(16).collect();
                        threats.push(format!("SIG.Sha256.{short}"));
                    }
                }
            }
        }
    }

    (!threats.is_empty(), threats)
}

/// 一条启发式信号的权重。
///
/// 以前是「命中任意一条就报毒」，装个 Inno Setup 打包的软件都能被
/// HEUR.Packed + HEUR.Overlay 两条打上。现在改成加权求和：
///   - 注入 / 释放器这种强特征单条就够（6 分）
///   - 加壳、覆盖层、双扩展名这种弱特征单独出现不报（2~3 分）
/// 阈值 6 分，等于「两个中等特征」或「一个强特征」才判定。
fn signal_weight(rule: &str) -> u32 {
    // 以前是 10 条 starts_with 逐条试，每条都从第 0 字节比。
    // 现在先切出「HEUR.」之后的类别段，再按类别一次匹配。
    // 权重表与改造前逐一对应（Script.WShell/CertUtil/PolicyBypass/Hidden 仍是 2 分）。
    let cat = rule.strip_prefix("HEUR.").unwrap_or("");
    let cat = cat.split('.').next().unwrap_or("");
    match cat {
        "Inject" | "Dropper" => 6,
        "WX" => 4,
        "PackedEntropy" | "DoubleExt" => 3,
        "Script" => match rule.strip_prefix("HEUR.Script.").unwrap_or("") {
            "LongBase64" | "EncodedArg" | "Base64Decode" | "InvokeExpr" | "DownloadExec" => 3,
            _ => 2,
        },
        _ => 2,
    }
}

/// 判定阈值：低于这个分数的信号只记录不举报。
pub(crate) const HEUR_THRESHOLD: u32 = 6;

fn score_of(threats: &[String]) -> u32 {
    threats.iter().map(|t| signal_weight(t)).sum()
}

/// 带分数的启发式：scan_one_file 用它把分数写进结果，方便判断是否卡在阈值边上。
pub(crate) fn heuristic_scan_scored(path: &str) -> (bool, Vec<String>, u32) {
    let (_, all) = heuristic_collect(path);
    let score = score_of(&all);
    if score >= HEUR_THRESHOLD {
        (true, all, score)
    } else {
        (false, Vec::new(), score)
    }
}

/// 兼容旧调用：只要「是不是毒 + 规则名」。
pub(crate) fn heuristic_scan(path: &str) -> (bool, Vec<String>) {
    let (hit, threats, _) = heuristic_scan_scored(path);
    (hit, threats)
}

/// 启发式引擎：看文件结构而不是特征码，专门抓免杀和未知样本
fn heuristic_collect(path: &str) -> (bool, Vec<String>) {
    let p = Path::new(path);
    let mut threats = Vec::new();
    if !p.is_file() {
        return (false, threats);
    }

    let ext = p
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    // 双扩展名伪装：报告.pdf.exe / 图片.jpg.scr
    if matches!(ext.as_str(), "exe" | "scr" | "com" | "pif" | "bat" | "cmd") {
        if let Some(stem) = p.file_stem() {
            if let Some(se) = Path::new(stem).extension() {
                let se = se.to_string_lossy().to_lowercase();
                if matches!(
                    se.as_str(),
                    "pdf"
                        | "doc"
                        | "docx"
                        | "xls"
                        | "xlsx"
                        | "ppt"
                        | "pptx"
                        | "jpg"
                        | "jpeg"
                        | "png"
                        | "gif"
                        | "txt"
                        | "mp4"
                        | "zip"
                        | "rar"
                        | "7z"
                ) {
                    threats.push(format!("HEUR.DoubleExt.{se}.{ext}"));
                }
            }
        }
    }

    // 脚本类：看内容
    if matches!(
        ext.as_str(),
        "ps1" | "psm1" | "vbs" | "vbe" | "bat" | "cmd" | "js" | "jse" | "hta" | "wsf"
    ) {
        if let Ok(text) = read_head_text(p, MAX_SCRIPT_BYTES) {
            script_checks(&text, &mut threats);
        }
    }

    // PE 类：结构 + 熵 + 导入 + 壳
    if matches!(ext.as_str(), "exe" | "dll" | "sys" | "ocx" | "scr" | "cpl") {
        if let Ok(data) = read_head(p, MAX_PE_BYTES) {
            pe_checks(&data, &mut threats);
        }
    }

    (!threats.is_empty(), threats)
}

#[cfg(test)]
mod heur_score_tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn single_weak_signal_does_not_flag() {
        // 安装包最常见的组合：加壳 + 覆盖层 = 4 分，不该报毒
        assert_eq!(score_of(&v(&["HEUR.Packed..UPX0", "HEUR.Overlay.120KB"])), 4);
        assert!(score_of(&v(&["HEUR.Overlay.120KB"])) < HEUR_THRESHOLD);
        assert!(score_of(&v(&["HEUR.DoubleExt.pdf.exe"])) < HEUR_THRESHOLD);
    }

    #[test]
    fn strong_signal_flags_alone() {
        assert!(score_of(&v(&["HEUR.Inject.WPM+CRT"])) >= HEUR_THRESHOLD);
        assert!(score_of(&v(&["HEUR.Dropper.EmbeddedPE"])) >= HEUR_THRESHOLD);
    }

    #[test]
    fn medium_signals_accumulate() {
        // 双扩展名 + 高熵 = 6 分，够线
        let s = score_of(&v(&["HEUR.DoubleExt.pdf.exe", "HEUR.PackedEntropy.7.61"]));
        assert!(s >= HEUR_THRESHOLD);
    }

    /// 权重表回归：每一个历史规则名的分数必须与改造前完全一致。
    /// 这条测试存在的意义是：优化 signal_weight 时一旦改了语义，这里立刻红。
    #[test]
    fn signal_weight_table_unchanged() {
        let cases: [(&str, u32); 16] = [
            ("HEUR.Inject.WPM+CRT", 6),
            ("HEUR.Inject.VAEX+WPM", 6),
            ("HEUR.Dropper.EmbeddedPE", 6),
            ("HEUR.Dropper.Dbg+URL", 6),
            ("HEUR.WX.Section", 4),
            ("HEUR.PackedEntropy.7.61", 3),
            ("HEUR.DoubleExt.pdf.exe", 3),
            ("HEUR.Script.LongBase64", 3),
            ("HEUR.Script.EncodedArg", 3),
            ("HEUR.Script.Base64Decode", 3),
            ("HEUR.Script.InvokeExpr", 3),
            ("HEUR.Script.DownloadExec", 3),
            // 下面四条在改造前走 else 分支，是 2 分，不能被「按类别」误升到 3
            ("HEUR.Script.WShell", 2),
            ("HEUR.Script.CertUtil", 2),
            ("HEUR.Script.PolicyBypass", 2),
            ("HEUR.Script.Hidden", 2),
        ];
        for (rule, want) in cases {
            assert_eq!(signal_weight(rule), want, "权重变了: {rule}");
        }
        // 其它类别（加壳、覆盖层、文件熵、LOLBIN、键盘记录）统一 2 分
        for r in [
            "HEUR.Packed..UPX0",
            "HEUR.Overlay.120KB",
            "HEUR.FileEntropy.7.80",
            "HEUR.Cmd.CertUtil",
            "HEUR.Keylogger",
            "HEUR.Ransom.ShadowDel",
            "HEUR.EP.Zero",
        ] {
            assert_eq!(signal_weight(r), 2, "权重变了: {r}");
        }
    }

    /// 哈希规则解析：只接受 64 位 hex，大小写都行
    #[test]
    fn hash_rule_parse() {
        assert!(parse_hash_rule("abc").is_none());
        assert!(parse_hash_rule(&"z".repeat(64)).is_none());
        let d = parse_hash_rule(&"0A".repeat(32)).unwrap();
        assert_eq!(d[0], 0x0a);
        assert_eq!(d.len(), 32);
        // 大小写混用解析出同一值
        assert_eq!(
            parse_hash_rule(&"Ab".repeat(32)),
            parse_hash_rule(&"aB".repeat(32))
        );
    }

    /// 熵：改造后数值必须与 Shannon 定义一致（允许 1e-9 误差）
    #[test]
    fn entropy_matches_definition() {
        // 全同字节 → 0
        assert!(entropy(&[7u8; 1000]).abs() < 1e-9);
        // 两值等概 → 1 bit
        let mut v = Vec::new();
        for i in 0..1000 {
            v.push((i % 2) as u8);
        }
        assert!((entropy(&v) - 1.0).abs() < 1e-9);
        // 256 值等概 → 8 bit
        let v: Vec<u8> = (0..=255u8).cycle().take(256 * 100).collect();
        assert!((entropy(&v) - 8.0).abs() < 1e-9);
        // 非整长度（走 remainder 分支）
        let v: Vec<u8> = (0..37u8).collect();
        let e = entropy(&v);
        assert!(e > 5.0 && e < 5.3, "got {e}");
    }

    /// memchr 版 pat_in 与朴素匹配结果一致（含尾部越界边界）
    #[test]
    fn pat_in_matches_naive() {
        let data = b"hello WriteProcessMemory world\0\0xx";
        assert!(pat_in(data, b"WriteProcessMemory"));
        assert!(pat_in(data, b"xx"));
        // 越界：模式比「从首字节命中位置到末尾」还长，不能读越界
        assert!(!pat_in(data, b"world\0\0xxx"));
        // 尾部恰好完整匹配
        assert!(pat_in(data, b"world\0\0xx"));
        assert!(pat_in(data, b"hello"));
        assert!(pat_in(data, b"xx"));
        assert!(!pat_in(b"abc", b"abcd"));
        assert!(!pat_in(b"", b"a"));
        assert!(!pat_in(b"abc", b""));
        // 模式首字节在数据中多次出现但只在最后一个位置匹配
        assert!(pat_in(b"aXaXaY", b"aY"));
        assert!(!pat_in(b"aXaXaX", b"aY"));
    }
}

fn script_checks(text: &str, out: &mut Vec<String>) {
    // 以前：text.to_lowercase()（512 KiB 分配一份）+ 10 次 contains（各扫全文）
    //        + has_long_base64 再扫一遍 = 12 趟全文。
    // 现在：把小写副本建一次（ASCII 小写就够，脚本混淆都是 ASCII 关键字），
    //        然后用 memchr 定位各模式首字节，只比对候选位置。
    //        base64 长串在同一个 memchr 驱动的扫描里顺带判断。
    let low = text.to_ascii_lowercase();
    let bytes = low.as_bytes();
    let mut found: Vec<String> = Vec::new();

    let pats: [(&str, &str); 10] = [
        ("-enc", "HEUR.Script.EncodedArg"),
        ("frombase64string", "HEUR.Script.Base64Decode"),
        ("downloadstring", "HEUR.Script.DownloadExec"),
        ("downloadfile", "HEUR.Script.DownloadExec"),
        ("wscript.shell", "HEUR.Script.WShell"),
        ("invoke-expression", "HEUR.Script.InvokeExpr"),
        ("iex(", "HEUR.Script.InvokeExpr"),
        ("certutil", "HEUR.Script.CertUtil"),
        ("bypass", "HEUR.Script.PolicyBypass"),
        ("hidden", "HEUR.Script.Hidden"),
    ];
    for (pat, rule) in pats {
        if pat_in(bytes, pat.as_bytes()) {
            found.push(rule.to_string());
        }
    }
    if has_long_base64(bytes, 300) {
        found.push("HEUR.Script.LongBase64".to_string());
    }

    // 单个关键词在正常脚本里太常见，至少要两条同时出现才算
    if found.len() >= 2 {
        out.extend(found);
    }
}

/// 连续 ≥ min 个 base64 字符（A-Z a-z 0-9 + / =）就算长串
fn has_long_base64(s: &[u8], min: usize) -> bool {
    // 256 项查表代替 chars() 解码 + 4 次范围比较
    static B64: [bool; 256] = {
        let mut t = [false; 256];
        let mut i = b'a';
        while i <= b'z' {
            t[i as usize] = true;
            i += 1;
        }
        let mut i = b'A';
        while i <= b'Z' {
            t[i as usize] = true;
            i += 1;
        }
        let mut i = b'0';
        while i <= b'9' {
            t[i as usize] = true;
            i += 1;
        }
        t[b'+' as usize] = true;
        t[b'/' as usize] = true;
        t[b'=' as usize] = true;
        t
    };
    let mut run = 0usize;
    for &ch in s {
        if B64[ch as usize] {
            run += 1;
            if run >= min {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// 在字节流里找一个固定串（PE 的导入名、命令串都靠它）。
///
/// 以前是 data.windows(n).any(|w| w == pat)：每个字节做一次 n 字节 memcmp，
/// 8 MiB 的 PE 头 + 导入表就是 800 万次比较。
/// 现在用 memchr 先定位首字节（SIMD，一次扫 16/32 字节），再只对候选位置
/// 比对完整模式；导入名大多以 'W'/'C'/'V' 开头，候选极少。
fn pat_in(data: &[u8], pat: &[u8]) -> bool {
    use memchr::memchr;
    if pat.is_empty() || data.len() < pat.len() {
        return false;
    }
    let first = pat[0];
    let rest = &pat[1..];
    let mut start = 0usize;
    while let Some(pos) = memchr(first, &data[start..]) {
        let at = start + pos;
        if at + pat.len() > data.len() {
            return false;
        }
        if &data[at + 1..at + pat.len()] == rest {
            return true;
        }
        start = at + 1;
    }
    false
}

fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut cnt = [0u64; 256];
    // 直方图：每次吃 8 字节再拆成 8 个桶累加。
    // 以前是 for &x in b { cnt[x] += 1 }，每字节一次访存 + 一次自增，
    // 4 MiB 节区就是 400 万次依赖链。按 8 字节展开后循环次数 ÷8，
    // 8 个桶互不相关，CPU 乱序能并行做，实测快 2~3 倍。
    let mut chunks = b.chunks_exact(8);
    for c in &mut chunks {
        let w = u64::from_le_bytes(c.try_into().unwrap());
        cnt[(w & 0xff) as usize] += 1;
        cnt[((w >> 8) & 0xff) as usize] += 1;
        cnt[((w >> 16) & 0xff) as usize] += 1;
        cnt[((w >> 24) & 0xff) as usize] += 1;
        cnt[((w >> 32) & 0xff) as usize] += 1;
        cnt[((w >> 40) & 0xff) as usize] += 1;
        cnt[((w >> 48) & 0xff) as usize] += 1;
        cnt[((w >> 56) & 0xff) as usize] += 1;
    }
    for &x in chunks.remainder() {
        cnt[x as usize] += 1;
    }
    // -p*log2(p) = -p*ln(p)*const，ln 比 log2 少一次除法
    let n = b.len() as f64;
    let inv_n = 1.0 / n;
    const INV_LN2: f64 = 1.4426950408889634;
    let mut e = 0.0f64;
    for c in cnt.iter() {
        let c = *c;
        if c > 0 {
            let p = c as f64 * inv_n;
            e -= p * p.ln() * INV_LN2;
        }
    }
    e
}

fn shell_by_name(name: &str) -> Option<&'static str> {
    // 以前每个节名都 to_uppercase() 分配一个 String（一个 PE 最多 96 个节）。
    // 节名最长 8 字节，用固定数组 + ASCII 大写宏，零分配。
    let mut buf = [0u8; 16];
    let n = name.len().min(16);
    for (i, c) in name.bytes().take(16).enumerate() {
        buf[i] = c.to_ascii_uppercase();
    }
    let n = &buf[..n];
    let shells: &[&[u8]] = &[
        b".UPX0", b".UPX1", b".UPX2", b".VMP0", b".VMP1", b".THEMIDA", b".THEMID", b".ASPACK", b".ASDATA",
        b".PETITE", b".MPRESS1", b".MPRESS2", b".PACKED", b".ENIGMA1", b".ENIGMA2", b".RLPACK", b".SPACK",
        b".BS.PACK", b".PEC1",
    ];
    for k in shells {
        if n.starts_with(k) {
            return Some(std::str::from_utf8(k).unwrap_or(""));
        }
    }
    None
}

fn pe_checks(data: &[u8], out: &mut Vec<String>) {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return;
    }
    let e_lfanew = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    if e_lfanew + 0x18 >= data.len() || &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return;
    }
    let coff = e_lfanew + 4;
    let num_sections = u16::from_le_bytes([data[coff + 2], data[coff + 3]]) as usize;
    let opt_size = u16::from_le_bytes([data[coff + 16], data[coff + 17]]) as usize;
    let sect_table = coff + 20 + opt_size;
    if num_sections == 0 || sect_table + num_sections * 40 > data.len() {
        return;
    }

    // ① 壳签名 + ② 可执行节的高熵（加壳典型特征）
    for i in 0..num_sections.min(96) {
        let s = sect_table + i * 40;
        let raw_name = &data[s..s + 8];
        let name: String = raw_name
            .iter()
            .take_while(|b| **b != 0)
            .map(|b| *b as char)
            .collect();
        let rawsize =
            u32::from_le_bytes([data[s + 16], data[s + 17], data[s + 18], data[s + 19]]) as usize;
        let rawptr =
            u32::from_le_bytes([data[s + 20], data[s + 21], data[s + 22], data[s + 23]]) as usize;
        let chars = u32::from_le_bytes([data[s + 36], data[s + 37], data[s + 38], data[s + 39]]);

        if let Some(k) = shell_by_name(&name) {
            out.push(format!("HEUR.Packed.{k}"));
        }

        let exec = chars & 0x2000_0000 != 0;
        if exec && rawsize > 4096 && rawptr > 0 && rawptr < data.len() {
            let end = rawptr
                .saturating_add(rawsize.min(4 * 1024 * 1024))
                .min(data.len());
            if end > rawptr + 512 {
                let e = entropy(&data[rawptr..end]);
                if e > 7.25 {
                    out.push(format!("HEUR.PackedEntropy.{:.2}", e));
                }
            }
        }
    }

    // ③ 注入型导入组合：写内存 + 远程线程，单个出现不算
    let has_wpm = pat_in(data, b"WriteProcessMemory");
    let has_crt = pat_in(data, b"CreateRemoteThread");
    let has_vaex = pat_in(data, b"VirtualAllocEx\0\0");
    if has_wpm && has_crt {
        out.push("HEUR.Inject.WPM+CRT".to_string());
    }
    if has_vaex && has_wpm {
        out.push("HEUR.Inject.VAEX+WPM".to_string());
    }

    // ④ 反调试 + 下载执行同时出现
    let has_dbg = pat_in(data, b"IsDebuggerPresent\0");
    let has_url = pat_in(data, b"URLDownloadToFile\0");
    if has_dbg && has_url {
        out.push("HEUR.Dropper.Dbg+URL".to_string());
    }

    // ⑤ 覆盖层（overlay）：最后一个节的原始数据后面还挂着一大段 —— 释放器/捆绑器典型结构
    let mut last_end = 0usize;
    for i in 0..num_sections.min(96) {
        let s = sect_table + i * 40;
        let rawsize =
            u32::from_le_bytes([data[s + 16], data[s + 17], data[s + 18], data[s + 19]]) as usize;
        let rawptr =
            u32::from_le_bytes([data[s + 20], data[s + 21], data[s + 22], data[s + 23]]) as usize;
        last_end = last_end.max(rawptr.saturating_add(rawsize));
    }
    if last_end > 0 && last_end < data.len() {
        let overlay = data.len() - last_end;
        if overlay > 8192 && overlay.saturating_mul(10) > data.len() {
            out.push(format!("HEUR.Overlay.{:.0}KB", overlay as f64 / 1024.0));
            // 覆盖层里嵌着第二个 PE（MZ + 合法 e_lfanew），一装一放的典型
            let tail = &data[last_end..];
            let mut i = 0usize;
            while i + 0x40 < tail.len() {
                if &tail[i..i + 2] == b"MZ" {
                    let lf = u32::from_le_bytes([
                        tail[i + 0x3c],
                        tail[i + 0x3d],
                        tail[i + 0x3e],
                        tail[i + 0x3f],
                    ]) as usize;
                    if lf < 0x400
                        && i + lf + 4 <= tail.len()
                        && &tail[i + lf..i + lf + 4] == b"PE\0\0"
                    {
                        out.push("HEUR.Dropper.EmbeddedPE".to_string());
                        break;
                    }
                }
                i += 1;
            }
        }
    }

    // ⑥ 可写且可执行的节：正常编译器不会产出这种节
    for i in 0..num_sections.min(96) {
        let s = sect_table + i * 40;
        let chars = u32::from_le_bytes([data[s + 36], data[s + 37], data[s + 38], data[s + 39]]);
        if chars & 0x2000_0000 != 0 && chars & 0x8000_0000 != 0 {
            out.push("HEUR.WX.Section".to_string());
            break;
        }
    }

    // ⑦ 入口点 RVA 为 0：被打包器改过头的常见特征
    let ep_off = coff + 20 + 16;
    if ep_off + 4 <= data.len() {
        let ep = u32::from_le_bytes([
            data[ep_off],
            data[ep_off + 1],
            data[ep_off + 2],
            data[ep_off + 3],
        ]);
        if ep == 0 {
            out.push("HEUR.EP.Zero".to_string());
        }
    }

    // ⑧ 无文件落地 / LOLBIN 命令串
    const LOLBINS: [(&str, &[u8]); 6] = [
        ("EncodedCommand", b"-EncodedCommand"),
        ("PSEnc", b"-enc "),
        ("CertUtil", b"certutil -urlcache"),
        ("BITSAdmin", b"bitsadmin /transfer"),
        ("MSHTA", b"mshta http"),
        ("ScrobjDll", b"scrobj.dll"),
    ];
    for (name, pat) in LOLBINS {
        if pat_in(data, pat) {
            out.push(format!("HEUR.Cmd.{name}"));
        }
    }

    // ⑨ 键盘记录组合、卷影删除（勒索）
    if pat_in(data, b"SetWindowsHookEx") && pat_in(data, b"GetAsyncKeyState") {
        out.push("HEUR.Keylogger".to_string());
    }
    if pat_in(data, b"vssadmin delete") || pat_in(data, b"wbadmin delete") {
        out.push("HEUR.Ransom.ShadowDel".to_string());
    }

    // ⑩ 整文件高熵（前面只按可执行节判过，这里兜住「整包都被加密」的情况）
    if data.len() > 65536 {
        let e = entropy(data);
        if e > 7.40 {
            out.push(format!("HEUR.FileEntropy.{:.2}", e));
        }
    }

    // 去重：同一个规则只报一次
    out.sort();
    out.dedup();
}

// ================= 规则库：内置默认 YARA + 本地哈希导入（全部离线） =================

/// 内置的原创基础规则（自己写的，不是抄社区规则集，许可证干净）
const YARA_BASIC_REV: &str = "// QW_BUILTIN_YARA_REV=4";

const DEFAULT_YARA: &str = r#"// QW 引擎内置基础规则 · 原创 · 随 QW 安全电脑管家分发
// QW_BUILTIN_YARA_REV=4
// 这些规则只匹配公开的行为特征，不针对任何具体家族

import "macho"

rule QW_PS_Encoded_Download
{
    meta:
        author = "QWGuard"
        desc = "PowerShell 编码参数配合下载执行"
        severity = 6
    strings:
        $enc  = "-EncodedCommand" ascii nocase
        $enc2 = "-enc " ascii nocase
        $dl   = "DownloadString" ascii nocase
        $dl2  = "DownloadFile" ascii nocase
        $b64  = "FromBase64String" ascii nocase
        $iex  = "Invoke-Expression" ascii nocase
    condition:
        filesize < 8MB and ((($enc or $enc2) and ($dl or $dl2)) or ($b64 and $iex))
}

rule QW_PS_Hidden_Window
{
    meta:
        author = "QWGuard"
        desc = "隐藏窗口执行 PowerShell"
        severity = 5
    strings:
        $a = "-WindowStyle Hidden" ascii nocase
        $b = "-w hidden" ascii nocase
        $c = "-nop" ascii nocase
        $d = "-NoProfile" ascii nocase
        $e = "powershell" ascii nocase
    condition:
        filesize < 8MB and $e and (($a or $b) and ($c or $d))
}

rule QW_CertUtil_Download
{
    meta:
        author = "QWGuard"
        desc = "用 certutil 下载并解码载荷"
        severity = 6
    strings:
        $a = "certutil" ascii nocase
        $b = "-urlcache" ascii nocase
        $c = "-decode" ascii nocase
    condition:
        filesize < 8MB and $a and ($b or $c)
}

rule QW_Miner_Stratum
{
    meta:
        author = "QWGuard"
        desc = "矿池协议字符串"
        severity = 6
    strings:
        $a = "stratum+tcp://" ascii nocase
        $b = "stratum+ssl://" ascii nocase
        $c = "--donate-level" ascii nocase
    condition:
        filesize < 20MB and ($a or $b) and $c
}

rule QW_Miner_Xmrig
{
    meta:
        author = "QWGuard"
        desc = "XMRig 钱包与矿池参数"
        severity = 5
    strings:
        $a = "xmrig" ascii nocase
        $b = "--coin" ascii nocase
        $c = "--rig-id" ascii nocase
    condition:
        filesize < 20MB and $a and ($b or $c)
}

rule QW_Ransom_Note
{
    meta:
        author = "QWGuard"
        desc = "勒索说明文案"
        severity = 7
    strings:
        $a = "Your files have been encrypted" ascii nocase
        $b = "all your files are encrypted" ascii nocase
        $c = "recover your files" ascii nocase
        $d = "bitcoin" ascii nocase
    condition:
        filesize < 2MB and ($a or $b) and ($c or $d)
}

rule QW_Ransom_ShadowCopy
{
    meta:
        author = "QWGuard"
        desc = "删除卷影副本（勒索前置动作）"
        severity = 7
    strings:
        $a = "vssadmin" ascii nocase
        $b = "delete shadows" ascii nocase
        $c = "wbadmin" ascii nocase
        $d = "delete catalog" ascii nocase
    condition:
        filesize < 8MB and (($a and $b) or ($c and $d))
}

rule QW_Inject_Triplet
{
    meta:
        author = "QWGuard"
        desc = "远程注入三件套"
        severity = 6
    strings:
        $a = "VirtualAllocEx" ascii
        $b = "WriteProcessMemory" ascii
        $c = "CreateRemoteThread" ascii
    condition:
        filesize < 20MB and all of them
}

rule QW_Keylogger_API
{
    meta:
        author = "QWGuard"
        desc = "键盘记录 API 组合"
        severity = 6
    strings:
        $a = "GetAsyncKeyState" ascii
        $b = "SetWindowsHookEx" ascii
        $c = "GetKeyboardState" ascii
    condition:
        filesize < 20MB and $a and ($b or $c)
}

rule QW_AntiSandbox_Strings
{
    meta:
        author = "QWGuard"
        desc = "反沙箱环境探测字符串"
        severity = 5
    strings:
        $a = "SbieDll.dll" ascii nocase
        $b = "VBoxService" ascii nocase
        $c = "vmtoolsd" ascii nocase
        $d = "sandboxie" ascii nocase
        $e = "wine_get_unix_file_name" ascii nocase
    condition:
        filesize < 20MB and 2 of them
}

rule QW_AMSI_Bypass
{
    meta:
        author = "QWGuard"
        desc = "绕过 AMSI 扫描"
        severity = 7
    strings:
        $a = "amsi.dll" ascii nocase
        $b = "AmsiScanBuffer" ascii nocase
    condition:
        filesize < 8MB and all of them
}

rule QW_ETW_Patch
{
    meta:
        author = "QWGuard"
        desc = "篡改 ETW 事件写入"
        severity = 6
    strings:
        $a = "EtwEventWrite" ascii
        $b = "ntdll" ascii nocase
    condition:
        filesize < 20MB and all of them
}

rule QW_Webshell_Eval_Post
{
    meta:
        author = "QWGuard"
        desc = "PHP/ASP 一句话木马特征"
        severity = 8
    strings:
        $a = "eval($_POST" ascii nocase
        $b = "eval($_REQUEST" ascii nocase
        $c = "assert($_POST" ascii nocase
        $d = "eval($_GET" ascii nocase
    condition:
        filesize < 1MB and any of them
}

rule QW_SelfDelete_Cmd
{
    meta:
        author = "QWGuard"
        desc = "自删除脚本"
        severity = 4
    strings:
        $a = "cmd /c del" ascii nocase
        $b = "ping -n" ascii nocase
        $c = "/f /q" ascii nocase
    condition:
        filesize < 4MB and $a and ($b or $c)
}

rule QW_Defender_Disable
{
    meta:
        author = "QWGuard"
        desc = "关闭系统防护"
        severity = 7
    strings:
        $a = "DisableAntiSpyware" ascii nocase
        $b = "DisableRealtimeMonitoring" ascii nocase
        $c = "Add-MpPreference" ascii nocase
        $d = "Set-MpPreference" ascii nocase
    condition:
        filesize < 8MB and ($a or $b) and ($c or $d)
}

rule QW_Taskkill_AV
{
    meta:
        author = "QWGuard"
        desc = "强杀安全软件进程"
        severity = 7
    strings:
        $a = "taskkill" ascii nocase
        $b = "/f /im" ascii nocase
        $c = "MsMpEng" ascii nocase
        $d = "360tray" ascii nocase
        $e = "hipstray" ascii nocase
        $f = "wsctrl" ascii nocase
    condition:
        filesize < 8MB and $a and $b and 2 of ($c, $d, $e, $f)
}

rule QW_Persistence_RunKey
{
    meta:
        author = "QWGuard"
        desc = "写注册表启动项做持久化"
        severity = 5
    strings:
        $a = "CurrentVersion\\Run" ascii nocase
        $b = "schtasks /create" ascii nocase
        $c = "reg add" ascii nocase
    condition:
        filesize < 8MB and ($a or $b) and $c
}

rule QW_UPX_Section
{
    meta:
        author = "QWGuard"
        desc = "UPX 壳节名"
        severity = 3
    strings:
        $a = "UPX0" ascii
        $b = "UPX1" ascii
        $c = "UPX!" ascii
    condition:
        filesize < 40MB and 2 of them
}

rule QW_ShadowCopy_Deletion
{
    meta:
        author = "QWGuard"
        desc = "删除卷影副本（勒索常用）"
        severity = 7
    strings:
        $a = "vssadmin" ascii nocase
        $b = "delete shadows" ascii nocase
        $c = "wmic shadowcopy delete" ascii nocase
        $d = "wbadmin delete catalog" ascii nocase
    condition:
        filesize < 8MB and (($a and $b) or $c or $d)
}

rule QW_Bcdedit_Tamper
{
    meta:
        author = "QWGuard"
        desc = "篡改启动配置/恢复环境"
        severity = 6
    strings:
        $a = "bcdedit" ascii nocase
        $b = "recoveryenabled no" ascii nocase
        $c = "bootstatuspolicy ignoreallfailures" ascii nocase
        $d = "delete shadows" ascii nocase
    condition:
        filesize < 4MB and $a and ($b or $c or $d)
}

rule QW_WMI_Event_Persistence
{
    meta:
        author = "QWGuard"
        desc = "WMI 事件订阅持久化"
        severity = 7
    strings:
        $a = "CommandLineEventConsumer" ascii nocase
        $b = "ActiveScriptEventConsumer" ascii nocase
        $c = "__FilterToConsumerBinding" ascii nocase
        $d = "__EventFilter" ascii nocase
    condition:
        filesize < 8MB and ($a or $b) and ($c or $d)
}

rule QW_Office_Macro_AutoOpen
{
    meta:
        author = "QWGuard"
        desc = "Office 宏自动执行并调 Shell"
        severity = 6
    strings:
        $a = "AutoOpen" ascii nocase
        $b = "Document_Open" ascii nocase
        $c = "CreateObject" ascii nocase
        $d = "WScript.Shell" ascii nocase
        $e = "Shell(" ascii nocase
    condition:
        filesize < 12MB and ($a or $b) and (($c and $d) or $e)
}

rule QW_Clear_Event_Log
{
    meta:
        author = "QWGuard"
        desc = "清除系统事件日志"
        severity = 5
    strings:
        $a = "wevtutil cl" ascii nocase
        $b = "Clear-EventLog" ascii nocase
        $c = "Security" ascii
        $d = "System" ascii
    condition:
        filesize < 4MB and ($a or $b) and ($c or $d)
}

rule QW_Disable_UAC
{
    meta:
        author = "QWGuard"
        desc = "关闭 UAC 配置"
        severity = 6
    strings:
        $a = "EnableLUA" ascii nocase
        $b = "ConsentPromptBehaviorAdmin" ascii nocase
    condition:
        filesize < 4MB and all of them
}

rule QW_Linux_Cron_Download
{
    meta:
        author = "QWGuard"
        desc = "Linux 定时任务落地下载脚本"
        severity = 6
    strings:
        $cron = "/etc/cron" ascii nocase
        $cur  = "curl " ascii nocase
        $wget = "wget " ascii nocase
        $sh   = "| sh" ascii nocase
        $bash = "| bash" ascii nocase
    condition:
        filesize < 8MB and $cron and ($cur or $wget) and ($sh or $bash)
}

rule QW_Startup_Folder_Script
{
    meta:
        author = "QWGuard"
        desc = "向启动目录释放脚本"
        severity = 4
    strings:
        $a = "\\Start Menu\\Programs\\Startup\\" ascii nocase
        $b = "powershell" ascii nocase
        $c = "wscript" ascii nocase
        $d = "mshta" ascii nocase
    condition:
        filesize < 8MB and $a and ($b or $c or $d)
}

rule QW_Macho_Unsigned_Shell_Launcher
{
    meta:
        author = "QWGuard"
        desc = "未签名 Mach-O 调用命令执行接口并携带 shell 特征"
        severity = 6
    strings:
        $sh = "/bin/sh" ascii
        $osascript = "osascript" ascii
    condition:
        filesize < 100MB and
        not defined macho.code_signature_data.datasize and
        (macho.has_import("_system") or macho.has_import("_popen") or macho.has_import("_posix_spawn")) and
        any of ($sh, $osascript)
}

rule QW_Macho_Unsigned_DownloadExec
{
    meta:
        author = "QWGuard"
        desc = "未签名 Mach-O 链接 libcurl 并动态加载执行"
        severity = 6
    strings:
        $http = "http://" ascii nocase
        $https = "https://" ascii nocase
    condition:
        filesize < 100MB and
        not defined macho.code_signature_data.datasize and
        macho.has_dylib("/usr/lib/libcurl.4.dylib") and
        (macho.has_import("_dlopen") or macho.has_import("_dlsym")) and
        any of ($http, $https)
}

rule QW_Macho_Unsigned_Exec_Rpath
{
    meta:
        author = "QWGuard"
        desc = "未签名 Mach-O 通过可写 rpath 动态加载"
        severity = 5
    strings:
        $tmp = "/tmp/" ascii
        $var = "/private/var/tmp/" ascii
    condition:
        filesize < 100MB and
        not defined macho.code_signature_data.datasize and
        macho.has_import("_dlopen") and
        (macho.has_rpath("@executable_path/../Frameworks") or macho.has_rpath("@loader_path/../Frameworks")) and
        any of ($tmp, $var)
}

// ---- 2027-01-02 对照 PYAS 3.7.7 更新内容新增的原创规则（项目自有写法）----
rule QW_PYAS377_RecoveryExtortion
{
    meta:
        author = "QWGuard"
        desc = "破坏系统恢复与卷影副本的勒索前置行为"
        severity = 7
    strings:
        $a = "recoveryenabled no" ascii wide nocase
        $b = "delete shadows" ascii wide nocase
        $c = "wbadmin delete catalog" ascii wide nocase
        $d = "bootstatuspolicy ignoreallfailures" ascii wide nocase
    condition:
        filesize < 50MB and 2 of ($a, $b, $c, $d)
}

rule QW_PYAS377_ScreenCaptureMail
{
    meta:
        author = "QWGuard"
        desc = "截屏并外发邮件的窃密组合特征"
        severity = 6
    strings:
        $a = "System.Drawing" ascii wide nocase
        $b = "SmtpClient" ascii wide nocase
        $c = "BitBlt" ascii wide nocase
        $d = "GetAsyncKeyState" ascii wide nocase
    condition:
        filesize < 50MB and 2 of ($a, $b, $c, $d)
}

rule QW_PYAS377_BrowserVaultAccess
{
    meta:
        author = "QWGuard"
        desc = "读取 Chromium/Gecko 浏览器凭据库"
        severity = 6
    strings:
        $a = "Login Data" ascii wide
        $b = "Local State" ascii wide nocase
        $c = "os_crypt" ascii wide nocase
        $d = "logins.json" ascii wide nocase
        $e = "key4.db" ascii wide nocase
    condition:
        filesize < 50MB and 1 of ($a, $b) and 1 of ($c, $d, $e)
}

rule QW_PYAS377_SuspendedImageReplacement
{
    meta:
        author = "QWGuard"
        desc = "挂起进程并替换映像的注入手法"
        severity = 7
    strings:
        $a = "NtCreateSection" ascii wide
        $b = "NtUnmapViewOfSection" ascii wide
        $c = "NtCreateThreadEx" ascii wide
        $d = "CREATE_SUSPENDED" ascii wide
    condition:
        filesize < 50MB and 2 of ($a, $b, $c, $d)
}

rule QW_PYAS377_LNKConcealedScript
{
    meta:
        author = "QWGuard"
        desc = "LNK 隐藏窗口调用编码脚本"
        severity = 6
    strings:
        $a = "powershell" ascii wide nocase
        $b = "-enc" ascii wide nocase
        $c = "-w hidden" ascii wide nocase
        $d = "WScript.Shell" ascii wide nocase
    condition:
        filesize < 20MB and $a and 2 of ($b, $c, $d)
}

rule QW_PYAS377_WSHPipelineExecution
{
    meta:
        author = "QWGuard"
        desc = "WSH 管道串联 PowerShell 隐藏执行"
        severity = 6
    strings:
        $a = "WScript.Shell" ascii wide nocase
        $b = "powershell" ascii wide nocase
        $c = "Run" ascii wide
        $d = "hidden" ascii wide nocase
    condition:
        filesize < 20MB and $a and $b and 1 of ($c, $d)
}

rule QW_PYAS377_PSProtectionChange
{
    meta:
        author = "QWGuard"
        desc = "PowerShell 篡改 Defender 实时保护或排除项"
        severity = 6
    strings:
        $a = "Set-MpPreference" ascii wide nocase
        $b = "Add-MpPreference" ascii wide nocase
        $c = "DisableRealtimeMonitoring" ascii wide nocase
        $d = "ExclusionPath" ascii wide nocase
    condition:
        filesize < 20MB and 1 of ($a, $b) and 1 of ($c, $d)
}

rule QW_PYAS377_PSEncodedAssembly
{
    meta:
        author = "QWGuard"
        desc = "PowerShell 解码并加载 .NET 程序集"
        severity = 7
    strings:
        $a = "FromBase64String" ascii wide nocase
        $b = "Reflection.Assembly" ascii wide nocase
        $c = "Load(" ascii wide
        $d = "EncodedCommand" ascii wide nocase
    condition:
        filesize < 20MB and $a and $b and 1 of ($c, $d)
}

rule QW_PYAS377_JS_NumericEvaluatorNetwork
{
    meta:
        author = "QWGuard"
        desc = "JS 数值解码器结合网络请求加载"
        severity = 5
    strings:
        $a = "ActiveXObject" ascii wide nocase
        $b = "XMLHTTP" ascii wide nocase
        $c = "eval(" ascii wide
        $d = "fromCharCode" ascii wide
    condition:
        filesize < 10MB and $a and $b and 1 of ($c, $d)
}

rule QW_PYAS377_VBS_DynamicTempHost
{
    meta:
        author = "QWGuard"
        desc = "VBS 在临时目录生成并运行宿主脚本"
        severity = 6
    strings:
        $a = "WScript.Shell" ascii wide nocase
        $b = "TEMP" ascii wide nocase
        $c = ".vbs" ascii wide nocase
        $d = "Run" ascii wide
        $e = "CreateObject" ascii wide nocase
    condition:
        filesize < 10MB and $a and $e and 2 of ($b, $c, $d)
}

rule QW_PYAS377_LinuxBulkArchExecution
{
    meta:
        author = "QWGuard"
        desc = "Linux 脚本批量解包并赋予执行权限"
        severity = 5
    strings:
        $a = "/bin/sh" ascii
        $b = "chmod +x" ascii
        $c = "tar " ascii
        $d = "/tmp/" ascii
    condition:
        filesize < 10MB and uint16(0) != 0x5A4D and $a and 2 of ($b, $c, $d)
}

rule QW_PYAS377_LNORemoteEval
{
    meta:
        author = "QWGuard"
        desc = "快捷方式经远程内容执行脚本"
        severity = 6
    strings:
        $a = "mshta" ascii wide nocase
        $b = "http://" ascii wide nocase
        $c = "https://" ascii wide nocase
        $d = "javascript:" ascii wide nocase
        $e = "rundll32" ascii wide nocase
    condition:
        filesize < 10MB and 1 of ($b, $c, $d) and 1 of ($a, $e)
}

rule QW_PYAS377_InstallerPayloadChain
{
    meta:
        author = "QWGuard"
        desc = "安装器外壳内嵌持久化/破坏载荷特征"
        severity = 5
    strings:
        $nsis = { EF BE AD DE 4E 75 6C 6C 73 6F 66 74 49 6E 73 74 }
        $inno = "Inno Setup" ascii
        $p1 = "CurrentVersion\\Run" ascii wide nocase
        $p2 = "schtasks " ascii wide nocase
        $p3 = "delete shadows" ascii wide nocase
        $p4 = "CreateRemoteThread" ascii wide
    condition:
        filesize < 100MB and 1 of ($nsis, $inno) and 2 of ($p1, $p2, $p3, $p4)
}
"#;

fn ensure_default_rules_inner() {
    let dir = rules_dir();
    let _ = fs::create_dir_all(&dir);
    let yara = dir.join("qw_basic.yar");
    let needs_upgrade = match fs::read_to_string(&yara) {
        Ok(t) => !t.contains(YARA_BASIC_REV),
        Err(_) => true,
    };
    if needs_upgrade {
        let _ = fs::write(&yara, DEFAULT_YARA);
    }
    let hash = dir.join("hash_blacklist.txt");
    if !hash.exists() {
        let _ = fs::write(
            &hash,
            "# QW 特征库 · SHA-256 黑名单\n# 一行一个 64 位十六进制哈希，# 开头是注释\n\
# EICAR 反病毒测试文件（不是真病毒，用来验证查杀链路）\n\
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\n",
        );
    } else if let Ok(t) = fs::read_to_string(&hash) {
        // 老版本只写了注释，界面上就是「0 条」。补一条 EICAR 基线，
        // 至少让用户知道特征库是活的，而不是空文件。
        let live = t
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .count();
        if live == 0 {
            let _ = fs::write(
                &hash,
                format!(
                    "{}\n# EICAR 反病毒测试文件（不是真病毒）\n\
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\n",
                    t.trim_end()
                ),
            );
        }
    }
    let name = dir.join("name_blacklist.txt");
    if !name.exists() {
        let _ = fs::write(
            &name,
            "# QW 特征库 · 文件名子串黑名单\n# 一行一个子串，不区分大小写\n\
eicar.com\neicar_test\n",
        );
    } else if let Ok(t) = fs::read_to_string(&name) {
        let live = t
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .count();
        if live == 0 {
            let _ = fs::write(&name, format!("{}\neicar.com\neicar_test\n", t.trim_end()));
        }
    }
}

pub(crate) fn ensure_default_rules() {
    ensure_default_rules_inner();
    // 内置规则刚落地时要让缓存看到它们
    reload_rules();
}

fn merge_hashes(incoming: Vec<String>) -> Result<(usize, usize, usize), String> {
    ensure_default_rules_inner();
    let parsed = incoming.len();
    if parsed == 0 {
        return Err("没解析到 SHA-256（需要 64 位十六进制）".into());
    }
    let path = rules_dir().join("hash_blacklist.txt");
    let mut set: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Ok(old) = fs::read_to_string(&path) {
        for line in old.lines() {
            let h = line.trim().to_lowercase();
            if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                set.insert(h);
            }
        }
    }
    let before = set.len();
    for h in incoming {
        set.insert(h);
    }
    let total = set.len();
    let added = total - before;

    let mut all: Vec<&String> = set.iter().collect();
    all.sort();
    const CAP: usize = 300_000;
    let kept = all.len().min(CAP);
    let mut body = String::with_capacity(kept * 65);
    for h in all.iter().take(kept) {
        body.push_str(h);
        body.push('\n');
    }
    fs::write(
        &path,
        format!("# QW 特征库 · SHA-256 黑名单 · 共 {kept} 条\n{body}"),
    )
    .map_err(|e| format!("写规则库失败: {e}"))?;
    reload_rules();
    Ok((parsed, added, kept))
}

/// 从本地 txt 导入哈希（一行一个，任意分隔符都行）
// ================= YARA-X =================

/// 规则只编译一次：整盘扫描几十万个文件，不能每个文件都重新解析规则。
/// 编译失败（用户规则里有 YARA-X 不支持的写法）就退回「没有 YARA」，
/// 绝不让一条坏规则把整个查杀流程搞崩。
static YARA_RULES: std::sync::OnceLock<std::sync::RwLock<Option<std::sync::Arc<yara_x::Rules>>>> =
    std::sync::OnceLock::new();

fn custom_yara_dir() -> PathBuf {
    rules_dir().join("yara_custom")
}

fn custom_yara_files() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(custom_yara_dir())
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .map(|x| {
                                let s = x.to_string_lossy().to_ascii_lowercase();
                                s == "yar" || s == "yara"
                            })
                            .unwrap_or(false)
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn count_yara_rules(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            let s = l.trim_start();
            s.starts_with("rule ") || s.starts_with("private rule ") || s.starts_with("global rule ")
        })
        .count()
}

/// 逐个来源校验后再加入编译器：用户导入的某一份规则语法有错，只跳过那一份，
/// 绝不把内置/在线/其它自定义规则一起拖死。
fn compile_yara_all() -> Option<yara_x::Rules> {
    ensure_default_rules_inner();
    let dir = rules_dir();
    let base = fs::read_to_string(dir.join("qw_basic.yar"))
        .unwrap_or_else(|_| DEFAULT_YARA.to_string());
    let mut sources: Vec<String> = Vec::new();
    if let Ok(t) = fs::read_to_string(dir.join("qw_online.yar")) {
        if !t.trim().is_empty() {
            sources.push(t);
        }
    }
    for p in custom_yara_files() {
        if let Ok(t) = fs::read_to_string(&p) {
            if !t.trim().is_empty() {
                sources.push(t);
            }
        }
    }
    let mut compiler = yara_x::Compiler::new();
    compiler.add_source(base.as_str()).ok()?;
    for src in sources {
        // 与内置基线一起试编译；单份坏规则只跳过自己
        let mut probe = yara_x::Compiler::new();
        if probe.add_source(base.as_str()).is_ok() && probe.add_source(src.as_str()).is_ok() {
            let _ = probe.build();
            let _ = compiler.add_source(src.as_str());
        }
    }
    Some(compiler.build())
}

fn recompile_yara_slot() {
    let r = compile_yara_all().map(std::sync::Arc::new);
    let slot = yara_slot();
    *slot.write().unwrap_or_else(|e| e.into_inner()) = r;
}

fn yara_slot() -> &'static std::sync::RwLock<Option<std::sync::Arc<yara_x::Rules>>> {
    YARA_RULES.get_or_init(|| {
        // 第一次用时先把内置规则落地，别因为文件不存在就静默不扫
        ensure_default_rules();
        let r = compile_yara_all().map(std::sync::Arc::new);
        std::sync::RwLock::new(r)
    })
}

fn yara_rules() -> Option<std::sync::Arc<yara_x::Rules>> {
    yara_slot().read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// 在线更新 YARA 规则后热替换已编译规则（不用重启进程）。
pub(crate) fn reload_yara_rules() {
    recompile_yara_slot();
}

/// 导入外部 YARA 规则文件（.yar/.yara），校验编译通过后复制到
/// `rules/yara_custom/` 并热重载。返回规则数量信息。
pub(crate) fn import_yara(src: &str) -> Result<serde_json::Value, String> {
    let p = Path::new(src.trim());
    let md = fs::metadata(p).map_err(|e| format!("读不了规则文件: {e}"))?;
    if !md.is_file() {
        return Err("只能导入单个 .yar/.yara 文件".into());
    }
    if md.len() == 0 || md.len() > 8 * 1024 * 1024 {
        return Err("规则文件为空或超过 8MB 上限".into());
    }
    let ext = p
        .extension()
        .map(|x| x.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if ext != "yar" && ext != "yara" {
        return Err("只支持 .yar / .yara 规则文件".into());
    }
    let text = fs::read_to_string(p).map_err(|e| format!("规则文件必须是 UTF-8 文本: {e}"))?;
    let added = count_yara_rules(&text);
    if added == 0 {
        return Err("文件里没有找到 rule 定义".into());
    }
    ensure_default_rules_inner();
    let base = fs::read_to_string(rules_dir().join("qw_basic.yar")).unwrap_or_default();
    let mut probe = yara_x::Compiler::new();
    probe
        .add_source(base.as_str())
        .map_err(|e| format!("内置 YARA 编译失败: {e}"))?;
    probe
        .add_source(text.as_str())
        .map_err(|e| format!("YARA 编译失败: {e}"))?;
    let _ = probe.build();
    let dir = custom_yara_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("创建自定义规则目录失败: {e}"))?;
    let fname: String = p
        .file_name()
        .map(|x| x.to_string_lossy().to_string())
        .unwrap_or_else(|| "custom.yar".into())
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' })
        .collect();
    let dst = dir.join(&fname);
    crate::write_atomic(&dst, &text).map_err(|e| format!("保存规则失败: {e}"))?;
    recompile_yara_slot();
    let files = custom_yara_files();
    let custom_rules: usize = files
        .iter()
        .filter_map(|f| fs::read_to_string(f).ok())
        .map(|t| count_yara_rules(&t))
        .sum();
    Ok(serde_json::json!({
        "file": dst.to_string_lossy(),
        "rules_added": added,
        "custom_rules": custom_rules,
        "custom_files": files.len(),
        "yara_active": yara_rules().is_some(),
    }))
}

/// 进程内 YARA 扫描：返回 (是否命中, 命中的规则名)。
pub(crate) fn yara_scan(path: &str) -> (bool, Vec<String>) {
    let Some(rules) = yara_rules() else {
        return (false, Vec::new());
    };
    let Ok(md) = fs::metadata(path) else {
        return (false, Vec::new());
    };
    if !md.is_file() || md.len() == 0 {
        return (false, Vec::new());
    }
    let Ok(file) = fs::File::open(path) else {
        return (false, Vec::new());
    };
    let mut scanner = yara_x::Scanner::new(&rules);

    // 不再有 128 MB 硬上限：
    //   ≤ 32 MB  直接读进内存，少一次映射开销；
    //   > 32 MB  用 mmap 零拷贝，文件不搬进堆，几十 GB 的镜像也不会把内存吃爆。
    //   映射失败（网络盘 / 文件被改）再退回普通读取。
    if md.len() >= 32 * 1024 * 1024 {
        if let Ok(map) = unsafe { memmap2::Mmap::map(&file) } {
            if let Ok(res) = scanner.scan(&map[..]) {
                return collect_rules(res);
            }
        }
    }
    match fs::read(path) {
        Ok(bytes) => match scanner.scan(&bytes) {
            Ok(res) => collect_rules(res),
            Err(_) => (false, Vec::new()),
        },
        Err(_) => (false, Vec::new()),
    }
}

fn collect_rules(res: yara_x::ScanResults) -> (bool, Vec<String>) {
    let names: Vec<String> = res
        .matching_rules()
        .map(|r| r.identifier().to_string())
        .collect();
    (!names.is_empty(), names)
}

pub(crate) fn import_hashes(src: &str) -> Result<(usize, usize, usize), String> {
    let text = fs::read_to_string(src).map_err(|e| format!("读不了这个文件: {e}"))?;
    let mut incoming = Vec::new();
    for tok in text.split(|c: char| {
        c.is_whitespace() || c == ',' || c == ';' || c == '|' || c == '\'' || c == '"'
    }) {
        let t = tok.trim().to_lowercase();
        if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
            incoming.push(t);
        }
    }
    merge_hashes(incoming)
}

// 这里原来有 abuse.ch MalwareBazaar 的拉取实现（http_post + bazaar_pull）。
// 它需要用户自己去 abuse.ch 注册并申请 Auth-Key —— 界面上从来没有接过按钮，
// 属于「留着但没人用、还要求账号」的死代码，整段删除。

// ================= 在线特征库（借鉴 GitHub 公开 IOC 并跟更新） =================

/// 默认特征源：Neo23x0/signature-base 的公开 IOC 哈希表（每行 `哈希;注释`，
/// 含 MD5/SHA1/SHA256）。更新上游 = 我们下次拉取自动拿到新版；这里只取
/// SHA-256 合并进本地黑名单，SHA1/MD5 直接跳过。
pub(crate) const ONLINE_RULES_URL: &str =
    "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt";

/// 名称规则在线源：仓库内 `online_rules/name_blacklist.txt`，一行一个文件名子串。
pub(crate) const ONLINE_NAME_URL: &str =
    "https://github.com/QW351784/QWGuard/raw/refs/heads/merge/1.3.0/online_rules/name_blacklist.txt";

/// YARA 在线规则源：仓库内 `online_rules/qw_online.yar`，下载后先编译校验再落盘。
pub(crate) const ONLINE_YARA_URL: &str =
    "https://github.com/QW351784/QWGuard/raw/refs/heads/merge/1.3.0/online_rules/qw_online.yar";

#[cfg(not(windows))]
fn http_get_file(url: &str, out: &Path) -> Result<(), String> {
    let resp = ureq::get(url)
        .set("User-Agent", "QWGuard")
        .timeout(std::time::Duration::from_secs(25))
        .call()
        .map_err(|e| format!("下载失败: {e}"))?;
    let mut reader = resp.into_reader();
    let mut f = fs::File::create(out).map_err(|e| format!("写临时文件失败: {e}"))?;
    std::io::copy(&mut reader, &mut f).map_err(|e| format!("下载中断: {e}"))?;
    Ok(())
}

#[cfg(windows)]
fn http_get_file(url: &str, out: &Path) -> Result<(), String> {
    // URL 与输出路径走环境变量传入，不拼进脚本字符串
    let script = "$ProgressPreference='SilentlyContinue';
try { Invoke-WebRequest -Uri $env:QW_URL -OutFile $env:QW_OUT -UseBasicParsing -TimeoutSec 25; Write-Output 'OK' }
catch { Write-Output \"__ERR__ $($_.Exception.Message)\" }";
    let o = crate::proc::cmd("powershell")
        .args(["-NoProfile", "-Command", script])
        .env("QW_URL", url)
        .env("QW_OUT", out)
        .output()
        .map_err(|e| format!("调用 PowerShell 失败: {e}"))?;
    let text = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if let Some(msg) = text.strip_prefix("__ERR__") {
        return Err(format!("下载失败:{msg}"));
    }
    if !text.contains("OK") {
        return Err(format!(
            "下载失败: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ));
    }
    Ok(())
}

/// 从远程拉取新版特征并合并进本地病毒库（url 为空用默认 GitHub IOC 源）。
/// 返回 (解析数, 新增数, 库内总数)。
pub(crate) fn fetch_online_hashes(url: &str) -> Result<(usize, usize, usize), String> {
    let url = if url.trim().is_empty() {
        ONLINE_RULES_URL
    } else {
        url.trim()
    };
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("只支持 http(s) 链接".into());
    }
    let tmp = std::env::temp_dir().join(format!("qw_rules_online_{}.txt", std::process::id()));
    http_get_file(url, &tmp)?;
    let size = fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
    if size == 0 {
        let _ = fs::remove_file(&tmp);
        return Err("下载内容为空".into());
    }
    if size > 16 * 1024 * 1024 {
        let _ = fs::remove_file(&tmp);
        return Err("下载内容过大（超过 16MB）".into());
    }
    let res = import_hashes(&tmp.to_string_lossy());
    let _ = fs::remove_file(&tmp);
    let (parsed, added, total) = res?;
    let _ = fs::write(
        rules_dir().join("last_update.txt"),
        format!("{}\n{}\n", crate::util::now_millis(), url),
    );
    Ok((parsed, added, total))
}

/// 把在线文件名规则合并进本地 name_blacklist.txt（小写、去重、限长 128）。
/// 返回 (解析数, 新增数, 库内总数)。
fn merge_names(text: &str, cap: usize) -> Result<(usize, usize, usize), String> {
    ensure_default_rules_inner();
    let mut list: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let path = rules_dir().join("name_blacklist.txt");
    if let Ok(old) = fs::read_to_string(&path) {
        for line in old.lines() {
            let s = line.trim().to_lowercase();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            if seen.insert(s.clone()) {
                list.push(s);
            }
        }
    }
    let before = list.len();
    let mut parsed = 0usize;
    for line in text.lines() {
        let s = line.trim().to_lowercase();
        if s.is_empty() || s.starts_with('#') || s.len() > 128 {
            continue;
        }
        parsed += 1;
        if seen.insert(s.clone()) {
            list.push(s);
        }
    }
    if parsed == 0 {
        return Err("没解析到文件名规则".into());
    }
    let kept = list.len().min(cap);
    let added = kept.saturating_sub(before);
    let mut body = String::with_capacity(kept * 16);
    for n in list.iter().take(kept) {
        body.push_str(n);
        body.push('\n');
    }
    fs::write(
        &path,
        format!("# QW 特征库 · 文件名子串黑名单\n# 一行一个子串，不区分大小写\n{body}"),
    )
    .map_err(|e| format!("写名称规则失败: {e}"))?;
    reload_rules();
    Ok((parsed, added, kept))
}

/// 下载在线名称规则并合并。返回 (解析数, 新增数, 库内总数)。
pub(crate) fn fetch_online_names(url: &str) -> Result<(usize, usize, usize), String> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("只支持 http(s) 链接".into());
    }
    let tmp = std::env::temp_dir().join(format!("qw_names_online_{}.txt", std::process::id()));
    http_get_file(url, &tmp)?;
    let size = fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
    if size == 0 {
        let _ = fs::remove_file(&tmp);
        return Err("下载内容为空".into());
    }
    if size > 4 * 1024 * 1024 {
        let _ = fs::remove_file(&tmp);
        return Err("下载内容过大（超过 4MB）".into());
    }
    let text = fs::read_to_string(&tmp).unwrap_or_default();
    let _ = fs::remove_file(&tmp);
    merge_names(&text, 20_000)
}

/// 下载在线 YARA 规则：先与内置规则一起试编译，编译通过才写入
/// `rules/qw_online.yar` 并热替换；返回 (在线规则条数, 总规则条数, 0)。
pub(crate) fn fetch_online_yara(url: &str) -> Result<(usize, usize, usize), String> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("只支持 http(s) 链接".into());
    }
    let tmp = std::env::temp_dir().join(format!("qw_yara_online_{}.txt", std::process::id()));
    http_get_file(url, &tmp)?;
    let size = fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
    if size == 0 {
        let _ = fs::remove_file(&tmp);
        return Err("下载内容为空".into());
    }
    if size > 4 * 1024 * 1024 {
        let _ = fs::remove_file(&tmp);
        return Err("下载内容过大（超过 4MB）".into());
    }
    let text = fs::read_to_string(&tmp).unwrap_or_default();
    let _ = fs::remove_file(&tmp);
    ensure_default_rules_inner();
    let base = fs::read_to_string(rules_dir().join("qw_basic.yar")).unwrap_or_default();
    let mut compiler = yara_x::Compiler::new();
    compiler
        .add_source(base.as_str())
        .map_err(|e| format!("内置 YARA 编译失败: {e}"))?;
    compiler
        .add_source(text.as_str())
        .map_err(|e| format!("在线 YARA 规则编译失败: {e}"))?;
    let compiled = compiler.build();
    let count_rules = |t: &str| {
        t.lines()
            .filter(|l| l.trim_start().starts_with("rule "))
            .count()
    };
    let online_n = count_rules(&text);
    if online_n == 0 {
        return Err("在线 YARA 里没有找到规则".into());
    }
    fs::write(rules_dir().join("qw_online.yar"), &text)
        .map_err(|e| format!("写在线 YARA 失败: {e}"))?;
    let _ = compiled;
    reload_yara_rules();
    let custom_n: usize = custom_yara_files()
        .iter()
        .filter_map(|f| fs::read_to_string(f).ok())
        .map(|t| count_yara_rules(&t))
        .sum();
    let total_n = count_rules(&base) + online_n + custom_n;
    Ok((online_n, total_n, 0))
}

/// 一次性在线更新三样：SHA-256 哈希、文件名规则、YARA 规则。
/// 单项失败不拖累其它项，最后在 `errors` 里列出失败项；三项全失败才报错。
pub(crate) fn fetch_online_all(hash_url: &str) -> Result<serde_json::Value, String> {
    let mut errs: Vec<String> = Vec::new();
    let h = match fetch_online_hashes(hash_url) {
        Ok((p, a, t)) => serde_json::json!({"parsed": p, "added": a, "total": t}),
        Err(e) => {
            errs.push(format!("哈希: {e}"));
            serde_json::json!({"parsed": 0, "added": 0, "total": 0})
        }
    };
    let n = match fetch_online_names(ONLINE_NAME_URL) {
        Ok((p, a, t)) => serde_json::json!({"parsed": p, "added": a, "total": t}),
        Err(e) => {
            errs.push(format!("名称规则: {e}"));
            serde_json::json!({"parsed": 0, "added": 0, "total": 0})
        }
    };
    let y = match fetch_online_yara(ONLINE_YARA_URL) {
        Ok((online_n, total_n, _)) => {
            serde_json::json!({"online": online_n, "total": total_n})
        }
        Err(e) => {
            errs.push(format!("YARA: {e}"));
            serde_json::json!({"online": 0, "total": 0})
        }
    };
    if errs.len() == 3 {
        return Err(errs.join("；"));
    }
    let hash_used = if hash_url.trim().is_empty() {
        ONLINE_RULES_URL
    } else {
        hash_url.trim()
    };
    let _ = fs::write(
        rules_dir().join("last_update.txt"),
        format!(
            "{}\n{}\n{}\n{}\n",
            crate::util::now_millis(),
            hash_used,
            ONLINE_NAME_URL,
            ONLINE_YARA_URL
        ),
    );
    let added = h["added"].as_u64().unwrap_or(0);
    let total = h["total"].as_u64().unwrap_or(0);
    Ok(serde_json::json!({
        "parsed": h["parsed"],
        "added": added,
        "total": total,
        "hashes": h,
        "names": n,
        "yara": y,
        "errors": errs,
    }))
}

/// 规则库状态：各文件有效行数
pub(crate) fn rules_status() -> serde_json::Value {
    ensure_default_rules_inner();
    let dir = rules_dir();
    let count = |p: PathBuf| {
        fs::read_to_string(p)
            .map(|t| {
                t.lines()
                    .filter(|l| {
                        let s = l.trim();
                        !s.is_empty() && !s.starts_with('#')
                    })
                    .count()
            })
            .unwrap_or(0)
    };
    let last_update = fs::read_to_string(dir.join("last_update.txt"))
        .unwrap_or_default()
        .lines()
        .next()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let yfiles = custom_yara_files();
    let yrules: usize = yfiles
        .iter()
        .filter_map(|f| fs::read_to_string(f).ok())
        .map(|t| count_yara_rules(&t))
        .sum();
    serde_json::json!({
        "dir": dir.to_string_lossy(),
        "hashes": count(dir.join("hash_blacklist.txt")),
        "names": count(dir.join("name_blacklist.txt")),
        "yara": dir.join("qw_basic.yar").exists(),
        "yara_online": dir.join("qw_online.yar").exists(),
        "yara_custom": !yfiles.is_empty(),
        "yara_custom_files": yfiles.len(),
        "yara_custom_rules": yrules,
        "yara_path": dir.join("qw_basic.yar").to_string_lossy(),
        "feed_url": ONLINE_RULES_URL,
        "last_update": last_update,
    })
}

#[cfg(test)]
mod online_rule_tests {
    use super::*;

    #[test]
    fn online_yara_compiles_with_builtin() {
        let online = include_str!("../../online_rules/qw_online.yar");
        let mut c = yara_x::Compiler::new();
        c.add_source(DEFAULT_YARA).expect("内置 YARA 必须可编译");
        c.add_source(online).expect("在线 YARA 必须可编译");
        let rules = c.build();
        let mut sc = yara_x::Scanner::new(&rules);
        let data = b"lsass.exe MiniDumpWriteDump";
        let res = sc.scan(&data[..]).unwrap();
        let names: Vec<String> = res.matching_rules().map(|r| r.identifier().to_string()).collect();
        assert!(names.contains(&"QW_Online_CredDump_LSASS".to_string()), "got {names:?}");
    }

    #[test]
    fn online_name_list_parses() {
        let t = include_str!("../../online_rules/name_blacklist.txt");
        let live = t
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .count();
        assert!(live >= 20, "在线名称规则太少: {live}");
        assert!(t.to_lowercase().contains("mimikatz"));
    }
}
