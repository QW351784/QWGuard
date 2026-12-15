#!/usr/bin/env bash
# Linux 打包：把 Flutter bundle 打成 tar.gz + deb。
# 用法：package.sh <bundle_dir> <version> <deb_arch> <out_dir>
set -euo pipefail

BUNDLE="${1:?bundle dir}"
VERSION="${2:?version}"
DEB_ARCH="${3:?deb arch (amd64|arm64)}"
OUT="${4:?out dir}"

[ -d "$BUNDLE" ] || { echo "no bundle: $BUNDLE" >&2; exit 1; }
mkdir -p "$OUT"

NAME="qwguard"
APP="QWGuard"

# ---------- tar.gz ----------
TAR="$OUT/QWGuard-Linux-${DEB_ARCH}-${VERSION}.tar.gz"
tar -C "$(dirname "$BUNDLE")" -I "gzip -9" -cf "$TAR" "$(basename "$BUNDLE")"
echo "tar: $TAR ($(stat -c%s "$TAR") bytes)"

# ---------- deb ----------
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
mkdir -p "$ROOT/DEBIAN" "$ROOT/usr/lib/$NAME" "$ROOT/usr/bin" \
         "$ROOT/usr/share/applications" "$ROOT/usr/share/icons/hicolor/256x256/apps"

cp -a "$BUNDLE"/. "$ROOT/usr/lib/$NAME/"

cat > "$ROOT/usr/bin/qwguard" <<'WRAP'
#!/bin/sh
# 让 Flutter 的 lib/ 和 Rust 的 .so 都能被找到
HERE=/usr/lib/qwguard
export LD_LIBRARY_PATH="$HERE/lib:${LD_LIBRARY_PATH:-}"
exec "$HERE/system_toolbox" "$@"
WRAP
chmod 755 "$ROOT/usr/bin/qwguard"

if [ -f "$BUNDLE/data/flutter_assets/assets/icon/app_icon.png" ]; then
  cp "$BUNDLE/data/flutter_assets/assets/icon/app_icon.png" \
     "$ROOT/usr/share/icons/hicolor/256x256/apps/qwguard.png" || true
fi

cat > "$ROOT/usr/share/applications/qwguard.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=QW 安全电脑管家
Comment=硬件检测与系统清理工具箱
Exec=qwguard
Icon=qwguard
Terminal=false
Categories=System;Utility;
DESK

INSTALLED_KB="$(du -sk "$ROOT" | cut -f1)"
cat > "$ROOT/DEBIAN/control" <<CTRL
Package: $NAME
Version: $VERSION
Section: utils
Priority: optional
Architecture: $DEB_ARCH
Installed-Size: $INSTALLED_KB
Maintainer: QWGuard <qw@local>
Depends: libgtk-3-0, libblkid1, liblzma5
Description: QW 安全电脑管家
 跨平台硬件检测、系统清理与安全工具箱（Rust 核心 + Flutter UI）。
CTRL

DEB="$OUT/QWGuard-Linux-${DEB_ARCH}-${VERSION}.deb"
dpkg-deb --root-owner-group -Zxz -z9 --build "$ROOT" "$DEB" >/dev/null
echo "deb: $DEB ($(stat -c%s "$DEB") bytes)"