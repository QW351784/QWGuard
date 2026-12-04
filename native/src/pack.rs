//! 安装包 payload 打包：把 Release 目录压成 ZIP（Zstd 级别 22）。
//!
//! 以前用 PowerShell `Compress-Archive`，底层是 Deflate，同样的 DLL
//! 只能压到 2.5 倍左右；换 Zstd 19 能到 3.5 倍上下，解压还比 lzma 快。
//! 19 → 22 是同一套算法里最后一点余量：只多花打包时间，解压速度不变。
//! 这里只负责写，读仍交给 `zip::ZipArchive`（qw_setup 里照旧 extract）。

use std::fs::{self, File};
use std::path::Path;
use zip::write::SimpleFileOptions;
use zip::CompressionMethod;

/// 返回（原始字节数，文件数）
pub fn pack_dir(src: &Path, out: &Path) -> Result<(u64, usize), String> {
    if let Some(dir) = out.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let f = File::create(out).map_err(|e| format!("创建 {} 失败: {e}", out.display()))?;
    let mut zw = zip::ZipWriter::new(f);
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Zstd)
        .compression_level(Some(22))
        .unix_permissions(0o644);

    let mut count = 0usize;
    let mut raw = 0u64;
    let mut stack = vec![src.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = fs::read_dir(&dir).map_err(|e| format!("读取 {} 失败: {e}", dir.display()))?;
        for e in rd.flatten() {
            let p = e.path();
            let meta = fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            // 联接点/符号链接一律跳过：安装包里不该出现指向包外的入口
            if crate::util::is_link(&meta) {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let rel = p
                .strip_prefix(src)
                .map_err(|_| "路径不在源目录内".to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let mut fh = File::open(&p).map_err(|e| format!("打开 {} 失败: {e}", p.display()))?;
            zw.start_file(rel, opts).map_err(|e| e.to_string())?;
            std::io::copy(&mut fh, &mut zw).map_err(|e| format!("写入失败: {e}"))?;
            count += 1;
            raw += meta.len();
        }
    }
    zw.finish().map_err(|e| e.to_string())?;
    Ok((raw, count))
}
