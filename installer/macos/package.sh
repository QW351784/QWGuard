#!/usr/bin/env bash
# macOS 打包：.app 打成 zip + dmg。
# 用法：package.sh <app_path> <version> <arch> <out_dir>
set -euo pipefail

APP="${1:?app path (xxx.app)}"
VERSION="${2:?version}"
ARCH="${3:?arch (x64|arm64)}"
OUT="${4:?out dir}"

[ -d "$APP" ] || { echo "no app bundle: $APP" >&2; exit 1; }
mkdir -p "$OUT"

BASE="QWGuard-macOS-${ARCH}-${VERSION}"
ZIP="$OUT/${BASE}.zip"
ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"
echo "zip: $ZIP ($(stat -f%z "$ZIP") bytes)"

DMG="$OUT/${BASE}.dmg"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
cp -a "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
if command -v hdiutil >/dev/null 2>&1; then
  hdiutil create -volname "QWGuard" -srcfolder "$STAGE" -ov -format UDZO -imagekey zlib-level=9 "$DMG" >/dev/null
  echo "dmg: $DMG ($(stat -f%z "$DMG") bytes)"
else
  echo "hdiutil 不可用，跳过 dmg" >&2
fi