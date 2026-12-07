fn main() {
    // CI 里先构建 native，再用 QW_CORE_DIR 指过去；本地默认走相对路径。
    let dir = std::env::var("QW_CORE_DIR")
        .unwrap_or_else(|_| "../../native/target/release".to_string());
    println!("cargo:rustc-link-search=native={dir}");
    println!("cargo:rustc-link-lib=dylib=toolkit_native");
    // 让产物能直接带着 libtoolkit_native.so 运行。
    println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN");
    println!("cargo:rerun-if-changed={dir}/libtoolkit_native.so");
}
