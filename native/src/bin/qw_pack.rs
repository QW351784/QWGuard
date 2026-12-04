//! 构建期工具：把 Flutter 的 Release 目录打成 payload.zip（Zstd）。
//! 不进安装包，只给 build_installer.ps1 / CI 用。
use std::path::PathBuf;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() != 2 {
        eprintln!("用法：qw_pack <源目录> <输出.zip>");
        std::process::exit(2);
    }
    let src = PathBuf::from(&a[0]);
    let out = PathBuf::from(&a[1]);
    match toolkit_native::pack::pack_dir(&src, &out) {
        Ok((raw, n)) => {
            let zipped = std::fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
            println!(
                "打包完成：{n} 个文件，原始 {:.1} MB → {:.1} MB（{:.1} 倍）",
                raw as f64 / 1048576.0,
                zipped as f64 / 1048576.0,
                raw as f64 / zipped.max(1) as f64
            );
        }
        Err(e) => {
            eprintln!("打包失败：{e}");
            std::process::exit(1);
        }
    }
}
