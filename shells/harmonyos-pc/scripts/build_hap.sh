#!/usr/bin/env bash
# 一键导出 QWGuard 鸿蒙 PC（OpenHarmony API 23 / arm64）签名 HAP。
# 依赖: OpenHarmony SDK 6.1.x（含 23/native、23/ets、23/toolchains、23/previewer）、
#       Rust + aarch64-unknown-linux-ohos target、Node.js、JDK 11+、Python 3。
# 可通过环境变量覆盖: OHOS_SDK_HOME、OHOS_API_LEVEL、QWGUARD_OHOS_SKIP_RUST=1。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$ROOT/../.." && pwd)"
SDK_ROOT="${OHOS_SDK_HOME:-/home/user/ohos-sdk/ohos-sdk/linux}"
API_LEVEL="${OHOS_API_LEVEL:-23}"
NATIVE_DIR="${SDK_ROOT}/${API_LEVEL}/native"
TOOLCHAIN_BIN="${NATIVE_DIR}/llvm/bin"

if [ ! -d "$TOOLCHAIN_BIN" ]; then
  echo "OHOS native SDK not found: $TOOLCHAIN_BIN" >&2
  echo "Set OHOS_SDK_HOME to an extracted OpenHarmony SDK root (with <api>/native)." >&2
  exit 1
fi

export PATH="$HOME/.cargo/bin:$TOOLCHAIN_BIN:$PATH"
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"

if [ "${QWGUARD_OHOS_SKIP_RUST:-0}" != "1" ]; then
  if command -v rustup >/dev/null 2>&1 && ! rustup target list --installed 2>/dev/null | grep -q '^aarch64-unknown-linux-ohos$'; then
    rustup target add aarch64-unknown-linux-ohos
  fi
  export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_OHOS_LINKER="${TOOLCHAIN_BIN}/aarch64-unknown-linux-ohos-clang"
  export CC_aarch64_unknown_linux_ohos="${TOOLCHAIN_BIN}/aarch64-unknown-linux-ohos-clang"
  export AR_aarch64_unknown_linux_ohos="${TOOLCHAIN_BIN}/llvm-ar"
  (cd "$REPO/native" && cargo build --release --lib --locked --target aarch64-unknown-linux-ohos)
fi

RUST_LIB="$REPO/native/target/aarch64-unknown-linux-ohos/release/libtoolkit_native.so"
if [ ! -f "$RUST_LIB" ]; then
  echo "missing Rust OHOS library: $RUST_LIB" >&2
  exit 1
fi

printf 'sdk.dir=%s\n' "$SDK_ROOT" > "$ROOT/local.properties"

# hvigor 6.26 的 fs-extra 在 Node 26 上会触发 recursive 选项报错，优先用 Node 20/22。
if [ -n "${QWGUARD_OHOS_NODE:-}" ]; then
  NODE_BIN="$QWGUARD_OHOS_NODE"
elif [ -x /opt/nodejs/20/bin/node ]; then
  NODE_BIN=/opt/nodejs/20/bin/node
elif [ -x /opt/nodejs/22/bin/node ]; then
  NODE_BIN=/opt/nodejs/22/bin/node
else
  NODE_BIN="$(command -v node)"
fi
NODE_DIR="$(dirname "$NODE_BIN")"
if [ -x "$NODE_DIR/npm" ]; then
  NPM_BIN="$NODE_DIR/npm"
else
  NPM_BIN="$(command -v npm)"
fi
echo "hvigor node: $($NODE_BIN --version) ($NODE_BIN)"

HVIGOR_JS="$ROOT/node_modules/@ohos/hvigor/bin/hvigor.js"
if [ ! -f "$HVIGOR_JS" ]; then
  echo "installing hvigor CLI packages locally (not committed)..."
  (cd "$ROOT" && "$NPM_BIN" install --no-save --no-package-lock --no-audit --no-fund \
    --registry=https://repo.harmonyos.com/npm/ \
    @ohos/hvigor@6.26.22 @ohos/hvigor-ohos-plugin@6.26.22)
fi

(cd "$ROOT" && "$NODE_BIN" "$HVIGOR_JS" --mode module \
  -p product=default -p module=entry@default -p buildMode=release \
  assembleHap --no-daemon)

UNSIGNED="$ROOT/entry/build/default/outputs/default/entry-default-unsigned.hap"
if [ ! -f "$UNSIGNED" ]; then
  echo "HAP not produced: $UNSIGNED" >&2
  exit 1
fi

OUT_DIR="$ROOT/dist"
mkdir -p "$OUT_DIR"
"$ROOT/scripts/sign_hap.sh" "$UNSIGNED" "$OUT_DIR/QWGuard-1.4.0-ohos-arm64-signed.hap"