#!/usr/bin/env bash
# 给 rust-src 的 std 打上 XP 动态解析补丁（Mutex/Condvar 走 GetProcAddress 双路径），供 -Z build-std 使用
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="${RUST_SRC:-$(rustc --print sysroot)/lib/rustlib/src/rust/library}"
MUTEX="$SRC/std/src/sys/sync/mutex/windows7.rs"
CONDVAR="$SRC/std/src/sys/sync/condvar/windows7.rs"
cp "$HERE/../windows7-runtime/mutex_windows7.rs" "$MUTEX"
cp "$HERE/../windows7-runtime/condvar_windows7.rs" "$CONDVAR"
echo "已应用 XP x64 std 运行时双路径补丁到 $SRC"
