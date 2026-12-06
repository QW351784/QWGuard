#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SYSROOT="$("${RUSTC:-rustc}" +nightly --print sysroot)"
DEST="$SYSROOT/lib/rustlib/src/rust/library/std/src/sys/sync"

test -f "$DEST/mutex/windows7.rs" || {
  echo "缺少 rust-src，请先执行: rustup component add rust-src --toolchain nightly" >&2
  exit 1
}

cp "$HERE/mutex_windows7.rs" "$DEST/mutex/windows7.rs"
cp "$HERE/condvar_windows7.rs" "$DEST/condvar/windows7.rs"
echo "runtime sync patch applied: $DEST"
