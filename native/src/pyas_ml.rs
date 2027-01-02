//! PYAS Pefile_General_T1 机学模型本地推理（不随仓库分发模型/特征表）。
//!
//! 用户通过 `pyas_import` 把 PYAS 的 `Pefile_General_T1.onnx` 和 `features.json`
//! 导入本机 `rules/pyas_model/` 后，本模块用纯 Rust 读取 LightGBM 导出的
//! `TreeEnsembleClassifier`（不依赖 ONNX Runtime），并按特征名提取 PE 特征做推理。

use serde_json::Value;
use std::ffi::c_char;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

fn model_dir() -> PathBuf {
    crate::ext::cfg_dir().join("rules").join("pyas_model")
}

fn model_path() -> PathBuf {
    model_dir().join("Pefile_General_T1.onnx")
}

fn features_path() -> PathBuf {
    model_dir().join("features.json")
}

pub fn available() -> bool {
    model_path().is_file() && features_path().is_file()
}

// ================= 极简 protobuf 解码（仅解析 ONNX 属性） =================

struct Pb<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Pb<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }
    fn eof(&self) -> bool {
        self.p >= self.b.len()
    }
    fn varint(&mut self) -> Option<u64> {
        let mut out = 0u64;
        let mut shift = 0u32;
        while self.p < self.b.len() {
            let c = self.b[self.p];
            self.p += 1;
            out |= ((c & 0x7f) as u64) << shift;
            if c & 0x80 == 0 {
                return Some(out);
            }
            shift += 7;
            if shift >= 64 {
                return None;
            }
        }
        None
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.varint()? as usize;
        let end = self.p.checked_add(n)?;
        if end > self.b.len() {
            return None;
        }
        let s = &self.b[self.p..end];
        self.p = end;
        Some(s)
    }
    fn skip(&mut self, wire: u8) -> Option<()> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => self.p = self.p.checked_add(8)?,
            2 => {
                let n = self.varint()? as usize;
                self.p = self.p.checked_add(n)?;
            }
            5 => self.p = self.p.checked_add(4)?,
            _ => return None,
        }
        if self.p > self.b.len() {
            return None;
        }
        Some(())
    }
    fn tag(&mut self) -> Option<(u32, u8)> {
        let t = self.varint()?;
        Some(((t >> 3) as u32, (t & 7) as u8))
    }
}

#[derive(Default, Clone)]
struct Attr {
    ints: Vec<i64>,
    floats: Vec<f32>,
    strings: Vec<Vec<u8>>,
    s: Vec<u8>,
    i: i64,
}

fn parse_attr(data: &[u8]) -> Option<(String, Attr)> {
    let mut pb = Pb::new(data);
    let mut name = String::new();
    let mut attr = Attr::default();
    while !pb.eof() {
        let (f, w) = pb.tag()?;
        match (f, w) {
            (1, 2) => name = String::from_utf8_lossy(pb.bytes()?).to_string(),
            (3, 0) => attr.i = pb.varint()? as i64,
            (4, 2) => attr.s = pb.bytes()?.to_vec(),
            (7, 2) => {
                let b = pb.bytes()?;
                let mut p = 0;
                while p + 4 <= b.len() {
                    attr.floats.push(f32::from_le_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]]));
                    p += 4;
                }
            }
            (7, 5) => {
                if pb.p + 4 <= pb.b.len() {
                    let b = &pb.b[pb.p..pb.p + 4];
                    attr.floats.push(f32::from_le_bytes([b[0], b[1], b[2], b[3]]));
                    pb.p += 4;
                } else {
                    return None;
                }
            }
            (8, 2) => {
                let b = pb.bytes()?;
                let mut q = Pb::new(b);
                while !q.eof() {
                    attr.ints.push(q.varint()? as i64);
                }
            }
            (8, 0) => attr.ints.push(pb.varint()? as i64),
            (9, 2) => attr.strings.push(pb.bytes()?.to_vec()),
            _ => pb.skip(w)?,
        }
    }
    Some((name, attr))
}

fn parse_node(data: &[u8]) -> Option<(String, HashMap<String, Attr>)> {
    let mut pb = Pb::new(data);
    let mut op = String::new();
    let mut attrs = HashMap::new();
    while !pb.eof() {
        let (f, w) = pb.tag()?;
        match (f, w) {
            (4, 2) => op = String::from_utf8_lossy(pb.bytes()?).to_string(),
            (5, 2) => {
                if let Some((name, a)) = parse_attr(pb.bytes()?) {
                    attrs.insert(name, a);
                }
            }
            _ => pb.skip(w)?,
        }
    }
    Some((op, attrs))
}

fn find_tree_node(data: &[u8]) -> Option<HashMap<String, Attr>> {
    // ModelProto.graph = 7; GraphProto.node = 1
    let mut pb = Pb::new(data);
    while !pb.eof() {
        let (f, w) = pb.tag()?;
        if f == 7 && w == 2 {
            let mut g = Pb::new(pb.bytes()?);
            while !g.eof() {
                let (gf, gw) = g.tag()?;
                if gf == 1 && gw == 2 {
                    if let Some((op, attrs)) = parse_node(g.bytes()?) {
                        if op == "TreeEnsembleClassifier" {
                            return Some(attrs);
                        }
                    }
                } else {
                    g.skip(gw)?;
                }
            }
        } else {
            pb.skip(w)?;
        }
    }
    None
}

// ================= 模型结构 =================

#[derive(Clone, Default)]
struct Node {
    feature: usize,
    threshold: f32,
    leq: bool,
    true_id: u32,
    false_id: u32,
    missing_true: bool,
    is_leaf: bool,
    leaf_weight: f32,
}

#[derive(Clone, Default)]
struct Tree {
    nodes: Vec<Node>,
}

struct Model {
    trees: Vec<Tree>,
    feature_names: Vec<String>,
    feature_index: HashMap<String, usize>,
}

fn attr_ints(a: &HashMap<String, Attr>, key: &str) -> Vec<i64> {
    a.get(key).map(|x| x.ints.clone()).unwrap_or_default()
}
fn attr_floats(a: &HashMap<String, Attr>, key: &str) -> Vec<f32> {
    a.get(key).map(|x| x.floats.clone()).unwrap_or_default()
}
fn attr_strings(a: &HashMap<String, Attr>, key: &str) -> Vec<String> {
    a.get(key)
        .map(|x| x.strings.iter().map(|s| String::from_utf8_lossy(s).to_string()).collect())
        .unwrap_or_default()
}

fn parse_model(model_bytes: &[u8], feature_names: Vec<String>) -> Result<Model, String> {
    let attrs = find_tree_node(model_bytes).ok_or_else(|| "ONNX 中未找到 TreeEnsembleClassifier 节点".to_string())?;
    let tree_ids = attr_ints(&attrs, "nodes_treeids");
    let node_ids = attr_ints(&attrs, "nodes_nodeids");
    let feat_ids = attr_ints(&attrs, "nodes_featureids");
    let trues = attr_ints(&attrs, "nodes_truenodeids");
    let falses = attr_ints(&attrs, "nodes_falsenodeids");
    let values = attr_floats(&attrs, "nodes_values");
    let missing = attr_ints(&attrs, "nodes_missing_value_tracks_true");
    let modes = attr_strings(&attrs, "nodes_modes");
    let n = tree_ids.len();
    if n == 0 || node_ids.len() != n || feat_ids.len() != n || trues.len() != n || falses.len() != n {
        return Err("TreeEnsembleClassifier 节点数组长度不一致".into());
    }
    // 叶子权重按 (tree,node) 索引（二分类只有 class 0 权重，logit 为叶权重之和）
    let cw_tree = attr_ints(&attrs, "class_treeids");
    let cw_node = attr_ints(&attrs, "class_nodeids");
    let cw_ids = attr_ints(&attrs, "class_ids");
    let cw_w = attr_floats(&attrs, "class_weights");
    let mut leaf_w: HashMap<(i64, i64), f32> = HashMap::new();
    for i in 0..cw_w.len().min(cw_tree.len()).min(cw_node.len()) {
        let cls = cw_ids.get(i).copied().unwrap_or(0);
        if cls == 0 {
            leaf_w.insert((cw_tree[i], cw_node[i]), cw_w[i]);
        }
    }
    let max_tree = tree_ids.iter().copied().max().unwrap_or(0);
    if max_tree < 0 || max_tree > 100_000 {
        return Err("模型树数量异常".into());
    }
    let mut raw_trees: Vec<HashMap<i64, Node>> = vec![HashMap::new(); (max_tree + 1) as usize];
    for i in 0..n {
        let tid = tree_ids[i];
        if tid < 0 || tid as usize >= raw_trees.len() {
            continue;
        }
        let mode = modes.get(i).map(|s| s.as_str()).unwrap_or("LEAF");
        let is_leaf = mode.eq_ignore_ascii_case("LEAF");
        let node = Node {
            feature: feat_ids[i].max(0) as usize,
            threshold: values.get(i).copied().unwrap_or(0.0),
            leq: !mode.to_ascii_uppercase().contains("LT"),
            true_id: trues[i].max(0) as u32,
            false_id: falses[i].max(0) as u32,
            missing_true: missing.get(i).copied().unwrap_or(0) != 0,
            is_leaf,
            leaf_weight: if is_leaf {
                leaf_w.get(&(tid, node_ids[i])).copied().unwrap_or(0.0)
            } else {
                0.0
            },
        };
        raw_trees[tid as usize].insert(node_ids[i], node);
    }
    let mut trees = Vec::with_capacity(raw_trees.len());
    for map in raw_trees {
        let max_id = map.keys().copied().max().unwrap_or(-1);
        if max_id < 0 || max_id > 100_000 {
            return Err("模型节点编号异常".into());
        }
        let mut nodes = vec![Node::default(); (max_id + 1) as usize];
        for (k, v) in map {
            nodes[k as usize] = v;
        }
        trees.push(Tree { nodes });
    }
    let feature_index = feature_names
        .iter()
        .enumerate()
        .map(|(i, n)| (n.clone(), i))
        .collect::<HashMap<_, _>>();
    Ok(Model { trees, feature_names, feature_index })
}

static MODEL_CACHE: OnceLock<Mutex<Option<(u64, u64, Arc<Model>)>>> = OnceLock::new();

fn load_model() -> Result<Arc<Model>, String> {
    let mp = model_path();
    let fp = features_path();
    let meta = fs::metadata(&mp).map_err(|e| format!("未找到 PYAS 机学模型: {e}"))?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let size = meta.len();
    let cache = MODEL_CACHE.get_or_init(|| Mutex::new(None));
    if let Some((mt, sz, m)) = cache.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        if *mt == mtime && *sz == size {
            return Ok(m.clone());
        }
    }
    let ft = fs::read_to_string(&fp).map_err(|e| format!("未找到 PYAS 特征表: {e}"))?;
    let names_val: Value = serde_json::from_str(&ft).map_err(|e| format!("特征表解析失败: {e}"))?;
    let names: Vec<String> = names_val
        .as_array()
        .ok_or_else(|| "features.json 不是数组".to_string())?
        .iter()
        .filter_map(|x| x.as_str().map(|s| s.to_string()))
        .collect();
    let bytes = fs::read(&mp).map_err(|e| format!("读取模型失败: {e}"))?;
    let model = Arc::new(parse_model(&bytes, names)?);
    *cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((mtime, size, model.clone()));
    Ok(model)
}

fn predict(model: &Model, features: &[f32]) -> f32 {
    let mut sum = 0.0f64;
    for tree in &model.trees {
        if tree.nodes.is_empty() {
            continue;
        }
        let mut id = 0usize;
        for _ in 0..128 {
            if id >= tree.nodes.len() {
                break;
            }
            let n = &tree.nodes[id];
            if n.is_leaf {
                sum += n.leaf_weight as f64;
                break;
            }
            let v = features.get(n.feature).copied().unwrap_or(0.0);
            let go = if v.is_nan() {
                n.missing_true
            } else if n.leq {
                v <= n.threshold
            } else {
                v < n.threshold
            };
            id = if go { n.true_id as usize } else { n.false_id as usize };
        }
    }
    (1.0 / (1.0 + (-sum).exp())) as f32
}

// ================= PE 特征提取 =================

fn r16(d: &[u8], o: usize) -> u16 {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).unwrap_or(0)
}
fn r32(d: &[u8], o: usize) -> u32 {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0)
}
fn r64(d: &[u8], o: usize) -> u64 {
    d.get(o..o + 8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
        .unwrap_or(0)
}

fn cstr(d: &[u8], off: usize) -> String {
    if off >= d.len() {
        return String::new();
    }
    let end = d[off..]
        .iter()
        .position(|&b| b == 0)
        .map(|x| off + x)
        .unwrap_or(d.len());
    String::from_utf8_lossy(&d[off..end]).to_string()
}

fn entropy_counts(counts: &[u64]) -> f64 {
    let n: u64 = counts.iter().sum();
    if n == 0 {
        return 0.0;
    }
    let nf = n as f64;
    let s: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let cf = c as f64;
            cf * cf.log2()
        })
        .sum();
    nf.log2() - s / nf
}

fn entropy(data: &[u8]) -> f64 {
    let mut c = [0u64; 256];
    for &b in data {
        c[b as usize] += 1;
    }
    entropy_counts(&c)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

#[derive(Clone, Default)]
struct Section {
    name: Vec<u8>,
    vsize: u32,
    vaddr: u32,
    raw_size: u32,
    raw_ptr: u32,
    chars: u32,
}

struct Pe<'a> {
    d: &'a [u8],
    machine: u16,
    num_sections: u16,
    timestamp: u32,
    ptr_sym: u32,
    num_sym: u32,
    size_opt: u16,
    file_chars: u16,
    is64: bool,
    magic: u16,
    major_linker: u8,
    minor_linker: u8,
    size_code: u32,
    size_init: u32,
    size_uninit: u32,
    entry: u32,
    base_of_code: u32,
    image_base: u64,
    sec_align: u32,
    file_align: u32,
    major_os: u16,
    minor_os: u16,
    major_img: u16,
    minor_img: u16,
    major_sub: u16,
    minor_sub: u16,
    size_image: u32,
    size_headers: u32,
    checksum: u32,
    subsystem: u16,
    dll_chars: u16,
    stack_res: u64,
    stack_commit: u64,
    heap_res: u64,
    heap_commit: u64,
    loader_flags: u32,
    num_rva: u32,
    dirs: Vec<(u32, u32)>,
    sections: Vec<Section>,
}

impl<'a> Pe<'a> {
    fn parse(d: &'a [u8]) -> Option<Self> {
        if d.len() < 64 || &d[0..2] != b"MZ" {
            return None;
        }
        let pe = r32(d, 0x3c) as usize;
        if pe + 24 > d.len() || &d[pe..pe + 4] != b"PE\0\0" {
            return None;
        }
        let coff = pe + 4;
        let machine = r16(d, coff);
        let num_sections = r16(d, coff + 2);
        let timestamp = r32(d, coff + 4);
        let ptr_sym = r32(d, coff + 8);
        let num_sym = r32(d, coff + 12);
        let size_opt = r16(d, coff + 16);
        let file_chars = r16(d, coff + 18);
        let opt = pe + 24;
        if opt + 2 > d.len() {
            return None;
        }
        let magic = r16(d, opt);
        let is64 = magic == 0x20b;
        if magic != 0x10b && magic != 0x20b {
            return None;
        }
        let mut p = Pe {
            d, machine, num_sections, timestamp, ptr_sym, num_sym, size_opt, file_chars,
            is64, magic, major_linker: 0, minor_linker: 0, size_code: 0, size_init: 0,
            size_uninit: 0, entry: 0, base_of_code: 0, image_base: 0, sec_align: 0,
            file_align: 0, major_os: 0, minor_os: 0, major_img: 0, minor_img: 0,
            major_sub: 0, minor_sub: 0, size_image: 0, size_headers: 0, checksum: 0,
            subsystem: 0, dll_chars: 0, stack_res: 0, stack_commit: 0, heap_res: 0,
            heap_commit: 0, loader_flags: 0, num_rva: 0, dirs: Vec::new(), sections: Vec::new(),
        };
        p.major_linker = *d.get(opt + 2)?;
        p.minor_linker = *d.get(opt + 3)?;
        p.size_code = r32(d, opt + 4);
        p.size_init = r32(d, opt + 8);
        p.size_uninit = r32(d, opt + 12);
        p.entry = r32(d, opt + 16);
        p.base_of_code = r32(d, opt + 20);
        let (dir_off, num_off) = if is64 {
            p.image_base = r64(d, opt + 24);
            (opt + 112, opt + 108)
        } else {
            p.image_base = r32(d, opt + 28) as u64;
            (opt + 96, opt + 92)
        };
        p.sec_align = r32(d, opt + 32);
        p.file_align = r32(d, opt + 36);
        p.major_os = r16(d, opt + 40);
        p.minor_os = r16(d, opt + 42);
        p.major_img = r16(d, opt + 44);
        p.minor_img = r16(d, opt + 46);
        p.major_sub = r16(d, opt + 48);
        p.minor_sub = r16(d, opt + 50);
        p.size_image = r32(d, opt + 56);
        p.size_headers = r32(d, opt + 60);
        p.checksum = r32(d, opt + 64);
        p.subsystem = r16(d, opt + 68);
        p.dll_chars = r16(d, opt + 70);
        if is64 {
            p.stack_res = r64(d, opt + 72);
            p.stack_commit = r64(d, opt + 80);
            p.heap_res = r64(d, opt + 88);
            p.heap_commit = r64(d, opt + 96);
            p.loader_flags = r32(d, opt + 104);
            p.num_rva = r32(d, opt + 108);
        } else {
            p.stack_res = r32(d, opt + 72) as u64;
            p.stack_commit = r32(d, opt + 76) as u64;
            p.heap_res = r32(d, opt + 80) as u64;
            p.heap_commit = r32(d, opt + 84) as u64;
            p.loader_flags = r32(d, opt + 88);
            p.num_rva = r32(d, opt + 92);
        }
        let ndirs = (p.num_rva as usize).min(16).min((d.len().saturating_sub(dir_off)) / 8);
        for i in 0..ndirs {
            p.dirs.push((r32(d, dir_off + i * 8), r32(d, dir_off + i * 8 + 4)));
        }
        let sec_base = opt + size_opt as usize;
        for i in 0..(num_sections as usize).min(256) {
            let o = sec_base + i * 40;
            if o + 40 > d.len() {
                break;
            }
            p.sections.push(Section {
                name: d[o..o + 8].to_vec(),
                vsize: r32(d, o + 8),
                vaddr: r32(d, o + 12),
                raw_size: r32(d, o + 16),
                raw_ptr: r32(d, o + 20),
                chars: r32(d, o + 36),
            });
        }
        Some(p)
    }
    fn dir(&self, i: usize) -> (u32, u32) {
        self.dirs.get(i).copied().unwrap_or((0, 0))
    }
    fn rva_to_off(&self, rva: u32) -> Option<usize> {
        if rva == 0 {
            return None;
        }
        for s in &self.sections {
            let span = s.vsize.max(s.raw_size);
            if rva >= s.vaddr && rva < s.vaddr.saturating_add(span) {
                let delta = rva - s.vaddr;
                if delta < s.raw_size {
                    let off = s.raw_ptr.checked_add(delta)? as usize;
                    if off < self.d.len() {
                        return Some(off);
                    }
                }
            }
        }
        // 有些 PE 的目录直接按文件偏移存放（例如证书表）
        if (rva as usize) < self.d.len() {
            Some(rva as usize)
        } else {
            None
        }
    }
}

struct ResInfo {
    ranges: Vec<(usize, usize)>,
    langs: HashSet<u32>,
    rcdata: usize,
    icons: usize,
    versions: Vec<(usize, usize)>,
}

fn parse_resources(pe: &Pe) -> ResInfo {
    let mut info = ResInfo { ranges: Vec::new(), langs: HashSet::new(), rcdata: 0, icons: 0, versions: Vec::new() };
    let (base_va, size) = pe.dir(2);
    if base_va == 0 || size == 0 {
        return info;
    }
    fn walk(pe: &Pe, base_va: u32, dir_rel: u32, level: usize, root_type: u32, info: &mut ResInfo, budget: &mut usize) {
        if *budget == 0 || level > 4 {
            return;
        }
        let Some(dir_off) = pe.rva_to_off(base_va.saturating_add(dir_rel)) else { return; };
        let d = pe.d;
        if dir_off + 16 > d.len() {
            return;
        }
        let total = r16(d, dir_off + 12) as usize + r16(d, dir_off + 14) as usize;
        for i in 0..total.min(4096) {
            if *budget == 0 {
                break;
            }
            *budget -= 1;
            let e = dir_off + 16 + i * 8;
            if e + 8 > d.len() {
                break;
            }
            let name_or_id = r32(d, e);
            let off_or_data = r32(d, e + 4);
            let is_dir = off_or_data & 0x8000_0000 != 0;
            let rel = off_or_data & 0x7fff_ffff;
            if level == 0 {
                let tid = if name_or_id & 0x8000_0000 == 0 { name_or_id } else { 0 };
                if tid == 10 {
                    // 由下一层计数
                }
                if is_dir {
                    if tid == 10 || tid == 3 {
                        // 先记录类型，在 level 1 计数
                    }
                    // 处理 level 1 前计数类型 10/3 的直接子项数
                    if tid == 10 || tid == 3 {
                        if let Some(o1) = pe.rva_to_off(base_va.saturating_add(rel)) {
                            if o1 + 16 <= d.len() {
                                let cnt = r16(d, o1 + 12) as usize + r16(d, o1 + 14) as usize;
                                if tid == 10 { info.rcdata += cnt; } else { info.icons += cnt; }
                            }
                        }
                    }
                    walk(pe, base_va, rel, level + 1, tid, info, budget);
                }
            } else if is_dir {
                walk(pe, base_va, rel, level + 1, root_type, info, budget);
            } else {
                // data entry: IMAGE_RESOURCE_DATA_ENTRY
                if name_or_id & 0x8000_0000 == 0 {
                    info.langs.insert(name_or_id);
                }
                let Some(de) = pe.rva_to_off(base_va.saturating_add(rel)) else { continue; };
                if de + 16 > d.len() {
                    continue;
                }
                let rva = r32(d, de);
                let sz = r32(d, de + 4) as usize;
                if let Some(start) = pe.rva_to_off(rva) {
                    let end = start.saturating_add(sz).min(d.len());
                    if start < end {
                        info.ranges.push((start, end));
                        if root_type == 16 {
                            info.versions.push((start, end));
                        }
                    }
                }
            }
        }
    }
    let mut budget = 20000usize;
    walk(pe, base_va, 0, 0, 0, &mut info, &mut budget);
    info
}

fn find_utf16_key(d: &[u8], key: &str) -> Option<usize> {
    let mut pat = Vec::with_capacity(key.len() * 2 + 2);
    for b in key.bytes() {
        pat.push(b);
        pat.push(0);
    }
    pat.push(0);
    pat.push(0);
    d.windows(pat.len()).position(|w| w == pat.as_slice()).map(|x| x + pat.len())
}

fn read_utf16_string_len(d: &[u8], mut p: usize) -> usize {
    // 跳过到 4 字节对齐（VS_VERSIONINFO 的 value 按 DWORD 对齐；允许 0-3 字节 0 填充）
    let mut pad = 0;
    while p < d.len() && d[p] == 0 && pad < 3 {
        p += 1;
        pad += 1;
    }
    let mut n = 0usize;
    while p + 2 <= d.len() {
        let c = u16::from_le_bytes([d[p], d[p + 1]]);
        if c == 0 {
            break;
        }
        n += 1;
        p += 2;
    }
    n
}

fn extract_features(data: &[u8], model: &Model) -> Option<Vec<f32>> {
    let pe = Pe::parse(data)?;
    let fsize = data.len();
    let mut v = vec![0f32; model.feature_names.len()];
    let idx = &model.feature_index;
    let mut set = |name: &str, val: f32| {
        if let Some(&i) = idx.get(name) {
            if i < v.len() {
                v[i] = if val.is_finite() { val } else { 0.0 };
            }
        }
    };

    // 全文件字节统计
    let mut byte_counts = [0u64; 256];
    for &b in data {
        byte_counts[b as usize] += 1;
    }
    let file_ent = entropy_counts(&byte_counts);
    set("FileSize", fsize as f32);
    set("FileEntropy", file_ent as f32);
    for i in 0..256 {
        set(&format!("ByteHist_{:02X}", i), (byte_counts[i] as f64 / fsize as f64) as f32);
    }

    // ByteEnt：2048 字节滑动窗口（1024 步长）
    let blocks = fsize / 1024;
    let mut ent_hist = [0f64; 256];
    if blocks >= 2 {
        let mut prev = [0u64; 256];
        for b in &data[0..1024] {
            prev[*b as usize] += 1;
        }
        for bi in 1..blocks {
            let mut cur = [0u64; 256];
            let start = bi * 1024;
            for b in &data[start..start + 1024] {
                cur[*b as usize] += 1;
            }
            let mut win = [0u64; 256];
            for i in 0..256 {
                win[i] = prev[i] + cur[i];
            }
            let e = entropy_counts(&win);
            let eb = ((e * 2.0) as i32).clamp(0, 15) as usize;
            for hi in 0..16 {
                let mut s = 0u64;
                for lo in 0..16 {
                    s += win[hi * 16 + lo];
                }
                ent_hist[eb * 16 + hi] += s as f64;
            }
            prev = cur;
        }
    }
    let ent_sum: f64 = ent_hist.iter().sum();
    if ent_sum > 0.0 {
        for i in 0..256 {
            set(&format!("ByteEnt_{:02X}", i), (ent_hist[i] / ent_sum) as f32);
        }
    }

    // 可打印字符串（长度 >= 5）
    let mut str_count = 0u64;
    let mut str_total = 0u64;
    let mut str_counts = [0u64; 256];
    let mut run_start: Option<usize> = None;
    for (i, &b) in data.iter().enumerate() {
        if (0x20..=0x7e).contains(&b) {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(s) = run_start.take() {
            let len = i - s;
            if len >= 5 {
                str_count += 1;
                str_total += len as u64;
                for &x in &data[s..i] {
                    str_counts[x as usize] += 1;
                }
            }
        }
    }
    if let Some(s) = run_start {
        let len = fsize - s;
        if len >= 5 {
            str_count += 1;
            str_total += len as u64;
            for &x in &data[s..] {
                str_counts[x as usize] += 1;
            }
        }
    }
    set("StringCount", str_count as f32);
    set("StringMeanLength", if str_count > 0 { (str_total as f64 / str_count as f64) as f32 } else { 0.0 });
    set("StringEntropy", entropy_counts(&str_counts) as f32);
    if str_total > 0 {
        for i in 0..95 {
            set(&format!("StringHist_{:02}", i), (str_counts[0x20 + i] as f64 / str_total as f64) as f32);
        }
    }

    // 节区
    let mut sec_ranges = Vec::new();
    let mut ents = Vec::new();
    let mut raw_sizes = Vec::new();
    let mut v_sizes = Vec::new();
    let (mut exec_sec, mut write_sec, mut read_sec, mut sec_exc) = (0i32, 0i32, 0i32, 0i32);
    let flags = [0x0000_0020u32, 0x0000_0040, 0x0000_0080, 0x0200_0000, 0x2000_0000, 0x4000_0000, 0x8000_0000];
    let mut flag_count = [0u32; 7];
    let mut flag_ent = [0f64; 7];
    let mut sec_hash = [0u32; 50];
    for s in &pe.sections {
        let start = (s.raw_ptr as usize).min(fsize);
        let end = start.saturating_add(s.raw_size as usize).min(fsize);
        sec_ranges.push((start, end));
        let se = if end > start { entropy(&data[start..end]) } else { 0.0 };
        ents.push(se);
        raw_sizes.push(s.raw_size as u32);
        v_sizes.push(s.vsize as u32);
        if s.chars & 0x2000_0000 != 0 { exec_sec += 1; }
        if s.chars & 0x8000_0000 != 0 { write_sec += 1; }
        if s.chars & 0x4000_0000 != 0 { read_sec += 1; }
        if s.raw_size.saturating_add(s.raw_ptr) as usize > fsize { sec_exc = 1; }
        let nm_end = s.name.iter().position(|&b| b == 0).unwrap_or(s.name.len());
        let hv = (crc32(&s.name[..nm_end]) % 50) as usize;
        sec_hash[hv] += 1;
        for (fi, &fl) in flags.iter().enumerate() {
            if s.chars & fl != 0 {
                flag_count[fi] += 1;
                flag_ent[fi] += se;
            }
        }
    }
    set("SectionCount", pe.sections.len() as f32);
    set("SectionMaxEntropy", ents.iter().cloned().fold(0.0f64, f64::max) as f32);
    set("SectionMinEntropy", ents.iter().cloned().fold(f64::INFINITY, f64::min).finite_or_zero() as f32);
    set("SectionMeanEntropy", if ents.is_empty() { 0.0 } else { (ents.iter().sum::<f64>() / ents.len() as f64) as f32 });
    set("SectionMaxRawSize", raw_sizes.iter().copied().max().unwrap_or(0) as f32);
    set("SectionMinRawSize", raw_sizes.iter().copied().min().unwrap_or(0) as f32);
    set("SectionMeanRawSize", if raw_sizes.is_empty() { 0.0 } else { raw_sizes.iter().map(|x| *x as f64).sum::<f64>() as f32 / raw_sizes.len() as f32 });
    set("SectionMaxVSize", v_sizes.iter().copied().max().unwrap_or(0) as f32);
    set("SectionMinVSize", v_sizes.iter().copied().min().unwrap_or(0) as f32);
    set("SectionMeanVSize", if v_sizes.is_empty() { 0.0 } else { v_sizes.iter().map(|x| *x as f64).sum::<f64>() as f32 / v_sizes.len() as f32 });
    set("ExecutableSections", exec_sec as f32);
    set("WritableSections", write_sec as f32);
    set("ReadableSections", read_sec as f32);
    set("SectionException", sec_exc as f32);
    for (fi, &fl) in flags.iter().enumerate() {
        set(&format!("Char_{:08X}_Count", fl), flag_count[fi] as f32);
        set(&format!("Char_{:08X}_MeanEntropy", fl), if flag_count[fi] > 0 { (flag_ent[fi] / flag_count[fi] as f64) as f32 } else { 0.0 });
    }
    for i in 0..50 {
        set(&format!("SectionHash_{:02}", i), sec_hash[i] as f32);
    }

    // 资源
    let res = parse_resources(&pe);
    let res_ents: Vec<f64> = res.ranges.iter().map(|&(s, e)| if e > s { entropy(&data[s..e]) } else { 0.0 }).collect();
    set("ResourceMaxEntropy", res_ents.iter().cloned().fold(0.0f64, f64::max) as f32);
    set("ResourceMinEntropy", res_ents.iter().cloned().fold(f64::INFINITY, f64::min).finite_or_zero() as f32);
    set("ResourceMeanEntropy", if res_ents.is_empty() { 0.0 } else { (res_ents.iter().sum::<f64>() / res_ents.len() as f64) as f32 });
    set("ResourceLangCount", res.langs.len() as f32);
    set("ResourceRCDataCount", res.rcdata as f32);
    set("IconCount", res.icons as f32);

    // 覆盖层
    let overlay_off = pe.sections.iter().map(|s| s.raw_ptr.saturating_add(s.raw_size) as usize).max().unwrap_or(fsize).min(fsize);
    if overlay_off < fsize && overlay_off > 0 {
        let ov = &data[overlay_off..];
        set("HasOverlay", 1.0);
        set("OverlaySize", ov.len() as f32);
        set("OverlayRatio", ov.len() as f64 as f32 / fsize as f32);
        set("OverlayEntropy", entropy(ov) as f32);
    }

    // PE 头字段
    set("Machine", pe.machine as f32);
    set("NumberOfSections", pe.num_sections as f32);
    set("TimeDateStamp", pe.timestamp as f32);
    set("PointerToSymbolTable", pe.ptr_sym as f32);
    set("NumberOfSymbols", pe.num_sym as f32);
    set("SizeOfOptionalHeader", pe.size_opt as f32);
    set("Characteristics", pe.file_chars as f32);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let bad_ts = pe.timestamp < 631_152_000 || pe.timestamp as u64 > now.saturating_add(2_592_000);
    set("HasInvalidTimestamp", if bad_ts { 1.0 } else { 0.0 });
    set("FileTimeException", if pe.timestamp == 0 { 1.0 } else { 0.0 });
    set("Is64Bit", if matches!(pe.machine, 0x8664 | 0xaa64 | 0x0200) { 1.0 } else { 0.0 });
    let is_dll = pe.file_chars & 0x2000 != 0;
    set("IsExe", if is_dll { 0.0 } else { 1.0 });
    set("IsDll", if is_dll { 1.0 } else { 0.0 });
    set("Magic", pe.magic as f32);
    set("MajorLinkerVersion", pe.major_linker as f32);
    set("MinorLinkerVersion", pe.minor_linker as f32);
    set("SizeOfCode", pe.size_code as f32);
    set("SizeOfInitializedData", pe.size_init as f32);
    set("SizeOfUninitializedData", pe.size_uninit as f32);
    set("AddressOfEntryPoint", pe.entry as f32);
    set("BaseOfCode", pe.base_of_code as f32);
    set("ImageBase", pe.image_base as f64 as f32);
    set("SectionAlignment", pe.sec_align as f32);
    set("FileAlignment", pe.file_align as f32);
    set("MajorOperatingSystemVersion", pe.major_os as f32);
    set("MinorOperatingSystemVersion", pe.minor_os as f32);
    set("MajorImageVersion", pe.major_img as f32);
    set("MinorImageVersion", pe.minor_img as f32);
    set("MajorSubsystemVersion", pe.major_sub as f32);
    set("MinorSubsystemVersion", pe.minor_sub as f32);
    set("SizeOfImage", pe.size_image as f32);
    set("SizeOfHeaders", pe.size_headers as f32);
    set("CheckSum", pe.checksum as f32);
    set("Subsystem", pe.subsystem as f32);
    set("DllCharacteristics", pe.dll_chars as f32);
    set("SizeOfStackReserve", pe.stack_res as f64 as f32);
    set("SizeOfStackCommit", pe.stack_commit as f64 as f32);
    set("SizeOfHeapReserve", pe.heap_res as f64 as f32);
    set("SizeOfHeapCommit", pe.heap_commit as f64 as f32);
    set("LoaderFlags", pe.loader_flags as f32);
    set("NumberOfRvaAndSizes", pe.num_rva as f32);
    set("IsDriver", if pe.subsystem == 1 { 1.0 } else { 0.0 });
    for i in 0..16 {
        let (va, sz) = pe.dir(i);
        set(&format!("DataDirectory_{}_VA", i), va as f32);
        set(&format!("DataDirectory_{}_Size", i), sz as f32);
    }
    let (_, exc_sz) = pe.dir(3);
    if exc_sz > 0 && matches!(pe.machine, 0x8664 | 0xaa64) {
        set("ExceptionCount", (exc_sz / 12) as f32);
    }
    set("TrustSigned", 0.0);

    // 入口点节区
    let mut ep_idx = -1i32;
    let mut ep_ex = 0.0f32;
    for (i, s) in pe.sections.iter().enumerate() {
        if pe.entry >= s.vaddr && pe.entry < s.vaddr.saturating_add(s.vsize) {
            ep_idx = i as i32;
            if s.chars & 0x2000_0000 != 0 { ep_ex = 1.0; }
            break;
        }
    }
    set("EntryPointSectionIndex", ep_idx as f32);
    set("EntryPointInExecutable", ep_ex);
    set("EntryPointInLastSection", if ep_idx >= 0 && ep_idx as usize == pe.sections.len().saturating_sub(1) { 1.0 } else { 0.0 });

    // 导入表
    let mut dlls: HashSet<String> = HashSet::new();
    let mut apis: HashSet<String> = HashSet::new();
    let mut import_count = 0u32;
    let mut import_funcs = 0u32;
    let (imp_va, _) = pe.dir(1);
    if imp_va != 0 {
        let mut off = pe.rva_to_off(imp_va).unwrap_or(0);
        for _ in 0..512 {
            if off + 20 > fsize { break; }
            let oft = r32(data, off);
            let name_rva = r32(data, off + 12);
            let ft = r32(data, off + 16);
            if oft == 0 && name_rva == 0 && ft == 0 { break; }
            import_count += 1;
            if name_rva != 0 {
                if let Some(no) = pe.rva_to_off(name_rva) {
                    let dll = cstr(data, no).to_ascii_lowercase();
                    if !dll.is_empty() { dlls.insert(dll); }
                }
            }
            let trva = if oft != 0 { oft } else { ft };
            if trva != 0 {
                if let Some(mut toff) = pe.rva_to_off(trva) {
                    let tw = if pe.is64 { 8 } else { 4 };
                    for _ in 0..10000 {
                        if toff + tw > fsize { break; }
                        let val = if pe.is64 { r64(data, toff) } else { r32(data, toff) as u64 };
                        if val == 0 { break; }
                        import_funcs += 1;
                        let high = if pe.is64 { 0x8000_0000_0000_0000u64 } else { 0x8000_0000u64 };
                        if val & high == 0 {
                            let nr = (val & 0x7fff_ffff) as u32;
                            if let Some(nop) = pe.rva_to_off(nr) {
                                if nop + 2 < fsize {
                                    let name = cstr(data, nop + 2);
                                    if !name.is_empty() { apis.insert(name); }
                                }
                            }
                        }
                        toff += tw;
                    }
                }
            }
            off += 20;
        }
    }
    set("ImportCount", import_count as f32);
    set("ImportFunctionCount", import_funcs as f32);
    let mut dll_hash = [0f32; 512];
    for d in &dlls {
        let h = (crc32(d.as_bytes()) % 512) as usize;
        dll_hash[h] += 1.0;
    }
    for i in 0..512 {
        set(&format!("DllHash_{:03}", i), dll_hash[i]);
    }
    let mut api_hash = [0f32; 4096];
    for a in &apis {
        let h = (crc32(a.as_bytes()) % 4096) as usize;
        api_hash[h] += 1.0;
    }
    for i in 0..4096 {
        set(&format!("ApiHash_{:04}", i), api_hash[i]);
    }
    // 导出表
    let (exp_va, exp_sz) = pe.dir(0);
    if exp_va != 0 && exp_sz > 0 {
        if let Some(o) = pe.rva_to_off(exp_va) {
            if o + 40 <= fsize {
                set("ExportCount", r32(data, o + 20) as f32);
            }
        }
    }
    // 调试目录
    let (dbg_va, dbg_sz) = pe.dir(6);
    if dbg_va != 0 && dbg_sz > 0 {
        set("DebugCount", (dbg_sz / 28) as f32);
    }
    // TLS 回调
    let (tls_va, tls_sz) = pe.dir(9);
    if tls_va != 0 && tls_sz > 0 {
        if let Some(o) = pe.rva_to_off(tls_va) {
            let cb = if pe.is64 { r64(data, o + 24) } else { r32(data, o + 12) as u64 };
            set("HasTlsCallbacks", if cb != 0 { 1.0 } else { 0.0 });
        }
    }
    // Load Config
    let (lc_va, lc_sz) = pe.dir(10);
    if lc_va != 0 && lc_sz > 0 {
        set("HasLoadConfig", 1.0);
        if let Some(o) = pe.rva_to_off(lc_va) {
            if pe.is64 {
                if r64(data, o + 128) != 0 { set("HasCFG", 1.0); }
                if r64(data, o + 96) != 0 { set("HasSEHTable", 1.0); }
            } else {
                if r32(data, o + 80) != 0 { set("HasCFG", 1.0); }
                if r32(data, o + 64) != 0 { set("HasSEHTable", 1.0); }
            }
        }
    }
    // 签名目录（Certificate Table 使用文件偏移）
    let (cert_off, cert_sz) = pe.dir(4);
    let (cert_off, cert_sz) = (cert_off as usize, cert_sz as usize);
    if cert_off > 0 && cert_sz > 0 && cert_off.saturating_add(cert_sz) <= fsize {
        set("HasSignature", 1.0);
        let mut cnt = 0u32;
        let mut cur = cert_off;
        let end = cert_off + cert_sz;
        while cur + 8 <= end {
            let len = r32(data, cur) as usize;
            if len < 8 || cur + len > end { break; }
            cnt += 1;
            cur = (cur + len + 7) & !7;
        }
        set("SignatureCount", cnt as f32);
    }

    // Rich header
    let pe_off = r32(data, 0x3c) as usize;
    let stub = &data[0..pe_off.min(fsize)];
    if let Some(rp) = stub.windows(4).rposition(|w| w == b"Rich") {
        set("HasRichHeader", 1.0);
        if let Some(dp) = stub[..rp].windows(4).rposition(|w| w == b"DanS") {
            if rp > dp + 16 {
                set("RichHeaderCount", ((rp - dp - 16) / 8) as f32);
            }
        }
    }

    // 版本资源：字符串长度 + VS_FIXEDFILEINFO FileFlags
    let string_keys = ["FileDescription", "FileVersion", "ProductName", "ProductVersion", "CompanyName", "LegalCopyright", "Comments", "InternalName", "LegalTrademarks", "SpecialBuild", "PrivateBuild"];
    for (s, e) in &res.versions {
        let vd = &data[*s..*e];
        if vd.len() >= 52 && r32(vd, 0) == 0xfeef04bd {
            let flags = r32(vd, 28);
            set("IsDebug", if flags & 0x1 != 0 { 1.0 } else { 0.0 });
            set("IsPreRelease", if flags & 0x2 != 0 { 1.0 } else { 0.0 });
            set("IsPatched", if flags & 0x4 != 0 { 1.0 } else { 0.0 });
            set("IsPrivateBuild", if flags & 0x8 != 0 { 1.0 } else { 0.0 });
            set("IsSpecialBuild", if flags & 0x20 != 0 { 1.0 } else { 0.0 });
        }
        for key in string_keys {
            if let Some(pos) = find_utf16_key(vd, key) {
                let len = read_utf16_string_len(vd, pos);
                if len > 0 {
                    set(&format!("{}Length", key), len as f32);
                }
            }
        }
    }

    Some(v)
}

trait FiniteOrZero {
    fn finite_or_zero(self) -> f64;
}
impl FiniteOrZero for f64 {
    fn finite_or_zero(self) -> f64 {
        if self.is_finite() { self } else { 0.0 }
    }
}

// ================= 对外接口 =================

/// 扫描单个 PE 文件，返回 (是否恶意, 概率, 命中描述)。模型/特征表缺失时返回错误。
pub fn scan_file(path: &str) -> Result<(bool, Vec<String>, f32), String> {
    let model = load_model()?;
    let data = fs::read(path).map_err(|e| format!("读取文件失败: {e}"))?;
    if data.is_empty() || data.len() > 512 * 1024 * 1024 {
        return Err("文件为空或过大（机学模型上限 512MB）".into());
    }
    let feats = extract_features(&data, &model).ok_or_else(|| "不是有效的 PE 文件（或解析失败）".to_string())?;
    let prob = predict(&model, &feats);
    let bad = prob > 0.5;
    let hits = if bad {
        vec![format!("ML.PYAS.Pefile_General_T1 ({:.4})", prob)]
    } else {
        Vec::new()
    };
    Ok((bad, hits, prob))
}

/// FFI：用本地导入的 PYAS 机学模型扫描 PE 文件。
#[no_mangle]
pub extern "C" fn pyas_ml_scan(path: *const c_char, buf: *mut u8, len: usize) -> i32 {
    let p = crate::cstr(path).unwrap_or_default();
    crate::ffi_guard!(buf, len, {
        if !available() {
            return crate::fail(buf, len, 1, "尚未导入 PYAS 机学模型（请先调用 pyas_import）");
        }
        match scan_file(&p) {
            Ok((bad, hits, prob)) => crate::ok(
                buf,
                len,
                if bad { "机学判定为恶意" } else { "机学判定为正常" },
                serde_json::json!({
                    "engine": "pyas_ml",
                    "target": p,
                    "infected": bad,
                    "probability": prob,
                    "threats": hits,
                }),
            ),
            Err(e) => crate::fail(buf, len, 2, &e),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protobuf_varint_and_attr_parse() {
        // 手工构造一个 AttributeProto: name="ints" + ints packed [1, 2, 300]
        let mut attr = vec![0x0a, 4, b'i', b'n', b't', b's', 0x42, 4];
        // field 8 wire 2 packed varints: 1, 2, 300 (0xac 0x02)
        let mut packed = vec![0x01, 0x02, 0xac, 0x02];
        attr.append(&mut packed);
        let (name, a) = parse_attr(&attr).unwrap();
        assert_eq!(name, "ints");
        assert_eq!(a.ints, vec![1, 2, 300]);
    }

    #[test]
    fn crc32_matches_zlib_reference() {
        assert_eq!(crc32(b"kernel32.dll"), 0x6ae6_9f02);
    }

    #[test]
    #[ignore]
    fn real_model_zero_vector_and_pe_probe() {
        let model = match load_model() {
            Ok(m) => m,
            Err(_) => return, // 本机未导入模型时跳过
        };
        let zero = vec![0f32; model.feature_names.len()];
        let p = predict(&model, &zero);
        assert!((p - 0.0000472068).abs() < 1e-5, "zero prob={p}");
        if let Ok(pe) = std::env::var("PYAS_TEST_PE") {
            let data = fs::read(&pe).unwrap();
            let feats = extract_features(&data, &model).unwrap();
            let mut fmap = serde_json::Map::new();
            for (i, n) in model.feature_names.iter().enumerate() {
                if feats[i] != 0.0 {
                    fmap.insert(n.clone(), serde_json::json!(feats[i]));
                }
            }
            let out = serde_json::json!({"prob": predict(&model, &feats), "features": fmap});
            let dst = std::env::var("PYAS_PROBE_OUT").unwrap_or_else(|_| "/tmp/features_rust.json".into());
            fs::write(dst, serde_json::to_string(&out).unwrap()).unwrap();
        }
    }
}
