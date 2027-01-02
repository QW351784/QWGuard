//! Win7 兼容构建的 GPU 模块桩：不引入 wgpu / DX12，也不静态导入 d3dcompiler_47.dll。
//! GPU 加速查杀与烤机如实报告不可用，由上层自动回退 CPU 并行实现。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct GpuCtx {
    pub name: String,
}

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

pub struct ScanOut {
    pub hist: [u32; 256],
    pub fnv: u32,
    pub nbytes: usize,
}

const NO_GPU: &str = "Windows 7 兼容版未启用 GPU 计算着色器（不使用 d3dcompiler_47.dll），已回退 CPU 并行";

pub fn enumerate_caps() -> Vec<GpuCap> {
    Vec::new()
}

pub fn init_all() -> Vec<GpuCtx> {
    Vec::new()
}

pub fn init() -> Result<GpuCtx, String> {
    Err(NO_GPU.to_string())
}

pub fn gpu_scan_bytes(_g: &GpuCtx, _bytes: &[u8]) -> Result<ScanOut, String> {
    Err(NO_GPU.to_string())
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

pub fn gpu_burn(_g: &GpuCtx, _seconds: u64) -> Result<(u64, f64, f64), String> {
    Err(NO_GPU.to_string())
}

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
            std::hint::black_box(a);
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    (total.load(Ordering::Relaxed), start.elapsed().as_secs_f64().max(0.001))
}

/// 内存带宽压测：多线程读 128MB 缓冲区，返回 GB/s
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
    let touched = bytes_done.load(Ordering::Relaxed);
    let el = seconds.max(1) as f64;
    buf[0] = buf[0].wrapping_add(1);
    std::hint::black_box(&buf);
    touched as f64 / el / 1e9
}
