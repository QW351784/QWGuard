//! GPU 加速查杀（wgpu 计算着色器：字节直方图 + 分段 FNV-1a 指纹）
//! 与 GPU 烤机压力测试；无可用显卡时自动回退 CPU 并行实现并如实标注。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 单次 GPU 扫描缓冲上限（与上层单文件读取上限 8MB 对齐）
const MAX_SCAN_BYTES: usize = 8 * 1024 * 1024;
const SEG_WORDS: u32 = 1024;
const MAX_SCAN_SEGS: u32 = ((MAX_SCAN_BYTES / 4) as u32 + SEG_WORDS - 1) / SEG_WORDS;

/// 每张显卡复用的扫描工作区：着色器管线、绑定组与缓冲只建一次，
/// 之后每个文件只写参数/数据再派发，省掉每文件重编译与分配的大头开销。
struct ScanWorkspace {
    pipeline: wgpu::ComputePipeline,
    bind_group: wgpu::BindGroup,
    data_buf: wgpu::Buffer,
    params_buf: wgpu::Buffer,
    segs_buf: wgpu::Buffer,
    hist_buf: wgpu::Buffer,
}

pub struct GpuCtx {
    pub device: wgpu::Device,
    pub queue: wgpu::Queue,
    pub name: String,
    scan: std::sync::Mutex<ScanWorkspace>,
}

fn make_ctx(device: wgpu::Device, queue: wgpu::Queue, name: String) -> Result<GpuCtx, String> {
    let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
        label: Some("scan-shader"),
        source: wgpu::ShaderSource::Wgsl(SCAN_WGSL.into()),
    });
    let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
        label: Some("scan-pipeline"),
        layout: None,
        module: &module,
        entry_point: "scan_kernel",
    });
    let data_buf = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("scan-data"),
        size: MAX_SCAN_BYTES as u64,
        usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    let params_buf = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("scan-params"),
        size: 16,
        usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    let segs_buf = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("scan-segs"),
        size: (MAX_SCAN_SEGS as u64) * 4,
        usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
        mapped_at_creation: false,
    });
    let hist_buf = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("scan-hist"),
        size: 256 * 4,
        usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
        mapped_at_creation: false,
    });
    let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("scan-bg"),
        layout: &pipeline.get_bind_group_layout(0),
        entries: &[
            wgpu::BindGroupEntry { binding: 0, resource: params_buf.as_entire_binding() },
            wgpu::BindGroupEntry { binding: 1, resource: data_buf.as_entire_binding() },
            wgpu::BindGroupEntry { binding: 2, resource: segs_buf.as_entire_binding() },
            wgpu::BindGroupEntry { binding: 3, resource: hist_buf.as_entire_binding() },
        ],
    });
    Ok(GpuCtx {
        device,
        queue,
        name,
        scan: std::sync::Mutex::new(ScanWorkspace {
            pipeline,
            bind_group,
            data_buf,
            params_buf,
            segs_buf,
            hist_buf,
        }),
    })
}

/// 极简 block_on：wgpu 的原生 future 不依赖唤醒器，轮询即可完成。
fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn clone(_: *const ()) -> RawWaker {
        raw()
    }
    fn noop(_: *const ()) {}
    fn raw() -> RawWaker {
        static V: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        RawWaker::new(std::ptr::null(), &V)
    }
    let waker = unsafe { Waker::from_raw(raw()) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = Box::pin(fut);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

/// 单张 GPU 适配器的能力（后端 / 类型 / 计算特性 / 工作组上限）。
pub struct GpuCap {
    pub name: String,
    pub backend: String,
    pub device_type: String,
    pub driver: String,
    pub driver_info: String,
    pub vendor: u32,
    pub device: u32,
    pub features: Vec<String>,
    pub max_invocations: u32,
    pub max_wg_x: u32,
    pub max_storage_buffers: u32,
    pub max_workgroups: u32,
}

fn caps_of(a: &wgpu::Adapter) -> GpuCap {
    let i = a.get_info();
    let f = format!("{:?}", a.features());
    let features: Vec<String> = f
        .split(" | ")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "empty")
        .collect();
    let l = a.limits();
    GpuCap {
        name: i.name,
        backend: format!("{:?}", i.backend),
        device_type: format!("{:?}", i.device_type),
        driver: i.driver,
        driver_info: i.driver_info,
        vendor: i.vendor,
        device: i.device,
        features,
        max_invocations: l.max_compute_invocations_per_workgroup,
        max_wg_x: l.max_compute_workgroup_size_x,
        max_storage_buffers: l.max_storage_buffers_per_shader_stage,
        max_workgroups: l.max_compute_workgroups_per_dimension,
    }
}

fn type_rank(t: &str) -> u8 {
    match t {
        "DiscreteGpu" => 0,
        "VirtualGpu" => 1,
        "IntegratedGpu" => 2,
        _ => 3,
    }
}

/// 枚举全部图形后端（DX12 / Vulkan / Metal / GLES）上的全部硬件适配器（独显 + 核显 + 双显卡），
/// 同一物理卡的不同后端只保留一张，独显排最前。
pub fn enumerate_caps() -> Vec<GpuCap> {
    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor::default());
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<GpuCap> = Vec::new();
    for a in instance.enumerate_adapters(wgpu::Backends::all()) {
        let c = caps_of(&a);
        if c.device_type == "Cpu" {
            continue;
        }
        if !seen.insert(c.name.to_lowercase()) {
            continue;
        }
        out.push(c);
    }
    out.sort_by_key(|c| type_rank(&c.device_type));
    out
}

/// 初始化全部可用硬件 GPU（不设张数上限），多显卡时每张卡各建一个设备并行计算。
pub fn init_all() -> Vec<GpuCtx> {
    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor::default());
    let mut seen = std::collections::HashSet::new();
    let mut adapters: Vec<wgpu::Adapter> = Vec::new();
    for a in instance.enumerate_adapters(wgpu::Backends::all()) {
        let info = a.get_info();
        if format!("{:?}", info.device_type) == "Cpu" {
            continue;
        }
        if !seen.insert(info.name.to_lowercase()) {
            continue;
        }
        adapters.push(a);
    }
    adapters.sort_by_key(|a| type_rank(&format!("{:?}", a.get_info().device_type)));
    let mut out = Vec::new();
    for a in adapters.into_iter() {
        let info = a.get_info();
        let name = format!("{} [{:?}]", info.name, info.backend);
        if let Ok((device, queue)) = block_on(a.request_device(
            &wgpu::DeviceDescriptor {
                label: Some("qwguard-gpu"),
                ..Default::default()
            },
            None,
        )) {
            if let Ok(ctx) = make_ctx(device, queue, name) {
                out.push(ctx);
            }
        }
    }
    if out.is_empty() {
        if let Ok(g) = init() {
            out.push(g);
        }
    }
    out
}

pub fn init() -> Result<GpuCtx, String> {
    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor::default());
    let adapter = block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
        power_preference: wgpu::PowerPreference::HighPerformance,
        compatible_surface: None,
        force_fallback_adapter: false,
    }))
    .ok_or_else(|| "未找到可用 GPU 适配器（虚拟机/无显卡驱动）".to_string())?;
    let info = adapter.get_info();
    let (device, queue) = block_on(adapter.request_device(
        &wgpu::DeviceDescriptor {
            label: Some("qwguard-gpu"),
            ..Default::default()
        },
        None,
    ))
    .map_err(|e| format!("GPU 设备初始化失败：{e}"))?;
    make_ctx(device, queue, format!("{} [{:?}]", info.name, info.backend))
}

const SCAN_WGSL: &str = r#"
struct Params {
    nwords: u32,
    seg_words: u32,
    nsegs: u32,
    _pad: u32,
};
@group(0) @binding(0) var<uniform> params: Params;
@group(0) @binding(1) var<storage, read> data: array<u32>;
@group(0) @binding(2) var<storage, read_write> segs: array<u32>;
@group(0) @binding(3) var<storage, read_write> hist: array<atomic<u32>>;

@compute @workgroup_size(256)
fn scan_kernel(@builtin(global_invocation_id) gid: vec3<u32>) {
    let tid = gid.x;
    if (tid >= params.nwords) { return; }
    let w = data[tid];
    atomicAdd(&hist[w & 255u], 1u);
    atomicAdd(&hist[(w >> 8u) & 255u], 1u);
    atomicAdd(&hist[(w >> 16u) & 255u], 1u);
    atomicAdd(&hist[(w >> 24u) & 255u], 1u);
    if (tid % params.seg_words == 0u) {
        let seg = tid / params.seg_words;
        let end = min(tid + params.seg_words, params.nwords);
        var h: u32 = 2166136261u;
        var i: u32 = tid;
        loop {
            if (i >= end) { break; }
            h = (h ^ data[i]) * 16777619u;
            i = i + 1u;
        }
        segs[seg] = h;
    }
}
"#;

const BURN_WGSL: &str = r#"
struct Params { n: u32, iters: u32, _a: u32, _b: u32 };
@group(0) @binding(0) var<uniform> params: Params;
@group(0) @binding(1) var<storage, read_write> out: array<f32>;
@compute @workgroup_size(256)
fn burn_kernel(@builtin(global_invocation_id) gid: vec3<u32>) {
    let tid = gid.x;
    if (tid >= params.n) { return; }
    var a: f32 = f32(tid) * 0.000001 + 1.0;
    var b: f32 = 1.000003;
    var c: f32 = 0.000002;
    var i: u32 = 0u;
    loop {
        if (i >= params.iters) { break; }
        a = a * b + c;
        b = b * 0.999999 + a * 0.000001;
        i = i + 1u;
    }
    out[tid] = a + b;
}
"#;

pub struct ScanOut {
    pub hist: [u32; 256],
    pub fnv: u32,
    pub nbytes: usize,
}

/// 在 GPU 上扫描一段字节：返回字节直方图与分段 FNV-1a 指纹。
/// 复用每张卡预建好的管线与工作区缓冲，只做参数/数据写入与派发。
pub fn gpu_scan_bytes(g: &GpuCtx, bytes: &[u8]) -> Result<ScanOut, String> {
    if bytes.len() > MAX_SCAN_BYTES {
        return Err(format!(
            "文件超过 GPU 单次扫描上限 {} MB",
            MAX_SCAN_BYTES / 1024 / 1024
        ));
    }
    let nwords = ((bytes.len() + 3) / 4).max(1) as u32;
    let mut padded = Vec::with_capacity(nwords as usize * 4);
    padded.extend_from_slice(bytes);
    padded.resize(nwords as usize * 4, 0);
    let seg_words = SEG_WORDS;
    let nsegs = (nwords + seg_words - 1) / seg_words;
    let params: [u32; 4] = [nwords, seg_words, nsegs, 0];

    let ws = g
        .scan
        .lock()
        .map_err(|_| "GPU 扫描工作区锁失效".to_string())?;
    g.queue.write_buffer(&ws.params_buf, 0, bytemuck_bytes(&params));
    g.queue.write_buffer(&ws.data_buf, 0, &padded);
    g.queue.write_buffer(&ws.hist_buf, 0, &[0u8; 256 * 4]);
    let mut enc = g
        .device
        .create_command_encoder(&wgpu::CommandEncoderDescriptor { label: Some("scan-enc") });
    {
        let mut pass = enc.begin_compute_pass(&wgpu::ComputePassDescriptor {
            label: Some("scan-pass"),
            timestamp_writes: None,
        });
        pass.set_pipeline(&ws.pipeline);
        pass.set_bind_group(0, &ws.bind_group, &[]);
        let wg = (nwords + 255) / 256;
        pass.dispatch_workgroups(wg, 1, 1);
    }
    g.queue.submit(Some(enc.finish()));

    let segs = read_back_u32(g, &ws.segs_buf, nsegs)?;
    let hist = read_back_u32(g, &ws.hist_buf, 256)?;
    drop(ws);
    let mut hist_arr = [0u32; 256];
    hist_arr.copy_from_slice(&hist[..256]);
    // 主机端把分段指纹按顺序混入整文件 FNV-1a 风格 32 位指纹
    let mut h: u32 = 2166136261;
    for s in segs {
        for b in s.to_le_bytes() {
            h ^= b as u32;
            h = h.wrapping_mul(16777619);
        }
    }
    Ok(ScanOut { hist: hist_arr, fnv: h, nbytes: bytes.len() })
}

fn bytemuck_bytes(v: &[u32]) -> &[u8] {
    unsafe { std::slice::from_raw_parts(v.as_ptr() as *const u8, v.len() * 4) }
}

fn read_back_u32(g: &GpuCtx, src: &wgpu::Buffer, count: u32) -> Result<Vec<u32>, String> {
    let size = count as u64 * 4;
    let staging = g.device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("readback"),
        size,
        usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
        mapped_at_creation: false,
    });
    let mut enc = g
        .device
        .create_command_encoder(&wgpu::CommandEncoderDescriptor { label: Some("copy-enc") });
    enc.copy_buffer_to_buffer(src, 0, &staging, 0, size);
    g.queue.submit(Some(enc.finish()));
    let slice = staging.slice(..);
    let (tx, rx) = std::sync::mpsc::channel();
    slice.map_async(wgpu::MapMode::Read, move |r| {
        let _ = tx.send(r);
    });
    g.device.poll(wgpu::Maintain::Wait);
    let _ = rx.recv();
    let view = slice.get_mapped_range();
    let mut out = vec![0u32; count as usize];
    for (i, c) in view.chunks_exact(4).enumerate() {
        out[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    drop(view);
    staging.unmap();
    Ok(out)
}

/// 香农熵（0~8），用于判断加壳/加密/压缩文件。
pub fn shannon(hist: &[u32; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let t = total as f64;
    let mut e = 0.0f64;
    for &c in hist.iter() {
        if c > 0 {
            let p = c as f64 / t;
            e -= p * p.log2();
        }
    }
    e
}

/// GPU 烤机：计算着色器循环 FMA，返回 (dispatch 次数, GFLOPS 估算, 耗时秒)
pub fn gpu_burn(g: &GpuCtx, seconds: u64) -> Result<(u64, f64, f64), String> {
    use wgpu::util::DeviceExt;
    let n: u32 = 1 << 19; // 524288 线程
    let iters: u32 = 4096;
    let params: [u32; 4] = [n, iters, 0, 0];
    let params_buf = g
        .device
        .create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("burn-params"),
            contents: bytemuck_bytes(&params),
            usage: wgpu::BufferUsages::UNIFORM,
        });
    let out_buf = g.device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("burn-out"),
        size: n as u64 * 4,
        usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
        mapped_at_creation: false,
    });
    let module = g
        .device
        .create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("burn-shader"),
            source: wgpu::ShaderSource::Wgsl(BURN_WGSL.into()),
        });
    let pipeline = g
        .device
        .create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
            label: Some("burn-pipeline"),
            layout: None,
            module: &module,
            entry_point: "burn_kernel",
        });
    let bind_group = g.device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("burn-bg"),
        layout: &pipeline.get_bind_group_layout(0),
        entries: &[
            wgpu::BindGroupEntry { binding: 0, resource: params_buf.as_entire_binding() },
            wgpu::BindGroupEntry { binding: 1, resource: out_buf.as_entire_binding() },
        ],
    });
    let start = Instant::now();
    let mut dispatches: u64 = 0;
    while start.elapsed() < Duration::from_secs(seconds.max(1)) {
        let mut enc = g
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor { label: Some("burn-enc") });
        {
            let mut pass = enc.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("burn-pass"),
                timestamp_writes: None,
            });
            pass.set_pipeline(&pipeline);
            pass.set_bind_group(0, &bind_group, &[]);
            pass.dispatch_workgroups((n + 255) / 256, 1, 1);
        }
        g.queue.submit(Some(enc.finish()));
        g.device.poll(wgpu::Maintain::Wait);
        dispatches += 1;
    }
    let el = start.elapsed().as_secs_f64().max(0.001);
    // 每线程每次迭代约 4 次浮点运算（2 乘 2 加），按 2 FLOP 保守估算
    let flops = dispatches as f64 * n as f64 * iters as f64 * 2.0;
    Ok((dispatches, flops / el / 1e9, el))
}

/// CPU 烤机：多线程 FMA 循环，返回 (总运算次数, 耗时秒)
pub fn cpu_burn(seconds: u64, threads: usize) -> (u64, f64) {
    let start = Instant::now();
    let deadline = start + Duration::from_secs(seconds.max(1));
    let total = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();
    for t in 0..threads.max(1) {
        let total = Arc::clone(&total);
        handles.push(std::thread::spawn(move || {
            let mut a = 1.000001f64 + t as f64 * 1e-6;
            let b = 0.9999999f64;
            let c = 1e-7f64;
            let mut local: u64 = 0;
            while Instant::now() < deadline {
                for _ in 0..4096 {
                    a = a * b + c;
                    a = a * b + c;
                }
                local += 4096 * 2;
            }
            total.fetch_add(local, Ordering::Relaxed);
            // 防止优化掉
            std::hint::black_box(a);
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    (total.load(Ordering::Relaxed), start.elapsed().as_secs_f64().max(0.001))
}

/// 内存带宽压测：多线程读写 128MB 缓冲区，返回 GB/s
pub fn mem_burn(seconds: u64) -> f64 {
    let size = 128 * 1024 * 1024usize;
    let mut buf = vec![1u8; size];
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 16);
    let deadline = Instant::now() + Duration::from_secs(seconds.max(1));
    let bytes_done = Arc::new(AtomicU64::new(0));
    let chunk = size / threads;
    let buf_ref: &[u8] = &buf;
    std::thread::scope(|s| {
        for t in 0..threads {
            let counter = Arc::clone(&bytes_done);
            let slice = &buf_ref[t * chunk..(t + 1) * chunk];
            s.spawn(move || {
                let mut acc: u64 = 0;
                let mut local = 0u64;
                while Instant::now() < deadline {
                    for &b in slice.iter().step_by(64) {
                        acc = acc.wrapping_add(b as u64);
                    }
                    local += slice.len() as u64;
                }
                counter.fetch_add(local, Ordering::Relaxed);
                std::hint::black_box(acc);
            });
        }
    });
    // 只读步进 64 字节，按实际触碰字节计（缓存行）
    let touched = bytes_done.load(Ordering::Relaxed);
    let el = seconds.max(1) as f64;
    // 回写一次让缓冲区保持可变引用使用
    buf[0] = buf[0].wrapping_add(1);
    std::hint::black_box(&buf);
    touched as f64 / el / 1e9
}