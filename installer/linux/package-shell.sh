#!/usr/bin/env bash
# 多编程语言版 Linux GTK4 壳打包（x86 32 位 / x64 / arm64 通用）。
# 用法：package-shell.sh <qwguard-gtk4 二进制> <libtoolkit_native.so> <version> <deb_arch> <out_dir>
set -euo pipefail

BIN="${1:?binary}"
CORE="${2:?core so}"
VERSION="${3:?version}"
DEB_ARCH="${4:?deb arch (amd64|arm64|i386)}"
OUT="${5:?out dir}"

[ -f "$BIN" ] || { echo "missing binary: $BIN" >&2; exit 1; }
[ -f "$CORE" ] || { echo "missing core lib: $CORE" >&2; exit 1; }
mkdir -p "$OUT"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---------- tar.gz（解压即用） ----------
BUNDLE="$WORK/QWGuard-Linux-${DEB_ARCH}-${VERSION}"
mkdir -p "$BUNDLE"
cp "$BIN" "$BUNDLE/qwguard-gtk4"
cp "$CORE" "$BUNDLE/libtoolkit_native.so"
chmod 755 "$BUNDLE/qwguard-gtk4"
cat > "$BUNDLE/qwguard.sh" <<'WRAP'
#!/bin/sh
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
export LD_LIBRARY_PATH="$HERE:${LD_LIBRARY_PATH:-}"
exec "$HERE/qwguard-gtk4" "$@"
WRAP
chmod 755 "$BUNDLE/qwguard.sh"
TAR="$OUT/QWGuard-MultiLang-Linux-${DEB_ARCH}-${VERSION}.tar.gz"
tar -C "$WORK" -I "gzip -9" -cf "$TAR" "QWGuard-Linux-${DEB_ARCH}-${VERSION}"
echo "tar: $TAR ($(stat -c%s "$TAR") bytes)"

# ---------- deb ----------
ROOT="$WORK/debroot"
mkdir -p "$ROOT/DEBIAN" "$ROOT/usr/lib/qwguard" "$ROOT/usr/bin" "$ROOT/usr/share/applications"
cp "$BIN" "$ROOT/usr/lib/qwguard/qwguard-gtk4"
cp "$CORE" "$ROOT/usr/lib/qwguard/libtoolkit_native.so"
chmod 755 "$ROOT/usr/lib/qwguard/qwguard-gtk4"
cat > "$ROOT/usr/bin/qwguard-gtk4" <<'WRAP'
#!/bin/sh
HERE=/usr/lib/qwguard
export LD_LIBRARY_PATH="$HERE:${LD_LIBRARY_PATH:-}"
exec "$HERE/qwguard-gtk4" "$@"
WRAP
chmod 755 "$ROOT/usr/bin/qwguard-gtk4"
cat > "$ROOT/usr/share/applications/qwguard-gtk4.desktop" <<'DESK'
[Desktop Entry]
Type=Application
Name=QW 安全电脑管家（多编程语言版）
Comment=Rust 核心 + GTK4 原生界面
Exec=qwguard-gtk4
Terminal=false
Categories=System;Utility;
DESK

INSTALLED_KB="$(du -sk "$ROOT/usr" | cut -f1)"
cat > "$ROOT/DEBIAN/control" <<CTRL
Package: qwguard-gtk4
Version: $VERSION
Section: utils
Priority: optional
Architecture: $DEB_ARCH
Installed-Size: $INSTALLED_KB
Maintainer: QWGuard <qw@local>
Depends: libgtk-4-1, libc6
Description: QW 安全电脑管家（多编程语言版 GTK4 原生壳）
 Rust 核心 + GTK4 原生界面，支持 32 位 x86 与 64 位桌面。
CTRL

DEB="$OUT/QWGuard-MultiLang-Linux-${DEB_ARCH}-${VERSION}.deb"
dpkg-deb --root-owner-group -Zxz -z9 --build "$ROOT" "$DEB" >/dev/null
echo "deb: $DEB ($(stat -c%s "$DEB") bytes)"
