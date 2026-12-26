#!/usr/bin/env bash
# 用 OpenHarmony SDK 自带的调试/发布签名材料给 HAP 签名（本地可验证，不需要 DevEco 登录）。
# 用法: sign_hap.sh <unsigned.hap> <output-signed.hap>
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <unsigned.hap> <output-signed.hap>" >&2
  exit 2
fi

mkdir -p "$(dirname "$2")"
IN_HAP="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
OUT_HAP="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
SDK_ROOT="${OHOS_SDK_HOME:-/home/user/ohos-sdk/ohos-sdk/linux}"
API_LEVEL="${OHOS_API_LEVEL:-23}"
TOOLS_DIR="${SDK_ROOT}/${API_LEVEL}/toolchains/lib"
TEMPLATE="${TOOLS_DIR}/UnsgnedReleasedProfileTemplate.json"
KEYSTORE="${TOOLS_DIR}/OpenHarmony.p12"
SIGN_TOOL="${TOOLS_DIR}/hap-sign-tool.jar"
PROFILE_CERT="${TOOLS_DIR}/OpenHarmonyProfileRelease.pem"

if [ ! -f "$SIGN_TOOL" ] || [ ! -f "$TEMPLATE" ] || [ ! -f "$KEYSTORE" ]; then
  echo "OpenHarmony signing tools not found under $TOOLS_DIR" >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
BUNDLE_NAME="${QWGUARD_OHOS_BUNDLE:-com.qwguard.pc}"
VERSION_NAME="${QWGUARD_VERSION_NAME:-1.4.0}"
VERSION_CODE="${QWGUARD_VERSION_CODE:-1040000}"

python3 - "$TEMPLATE" "$WORK/profile.json" "$BUNDLE_NAME" "$VERSION_NAME" "$VERSION_CODE" "$WORK/template_app.pem" <<'PY'
import json, sys, time
template, out_profile, bundle, ver_name, ver_code, cert_out = sys.argv[1:7]
d = json.load(open(template, encoding="utf-8"))
d["bundle-info"]["bundle-name"] = bundle
d["version-name"] = ver_name
d["version-code"] = int(ver_code)
d["validity"] = {
    "not-before": int(time.time()) - 3600,
    "not-after": int(time.time()) + 10 * 365 * 86400,
}
json.dump(d, open(out_profile, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
open(cert_out, "w", encoding="utf-8").write(d["bundle-info"]["distribution-certificate"])
PY

# 应用签名证书链：模板里的 CA 签发叶子证书 + Application CA + Root CA
keytool -exportcert -rfc -alias "openharmony application ca" \
  -keystore "$KEYSTORE" -storetype PKCS12 -storepass 123456 \
  -file "$WORK/ca.pem" >/dev/null 2>&1
keytool -exportcert -rfc -alias "openharmony application root ca" \
  -keystore "$KEYSTORE" -storetype PKCS12 -storepass 123456 \
  -file "$WORK/root.pem" >/dev/null 2>&1
cat "$WORK/template_app.pem" "$WORK/ca.pem" "$WORK/root.pem" > "$WORK/app_chain.pem"

java -jar "$SIGN_TOOL" sign-profile \
  -keyAlias "openharmony application profile release" \
  -signAlg "SHA256withECDSA" -mode "localSign" \
  -profileCertFile "$PROFILE_CERT" \
  -inFile "$WORK/profile.json" \
  -keystoreFile "$KEYSTORE" -keyPwd 123456 -keystorePwd 123456 \
  -outFile "$WORK/profile.p7b" >/dev/null

java -jar "$SIGN_TOOL" sign-app \
  -keyAlias "openharmony application release" \
  -signAlg "SHA256withECDSA" -mode "localSign" \
  -appCertFile "$WORK/app_chain.pem" \
  -profileFile "$WORK/profile.p7b" \
  -inFile "$IN_HAP" \
  -keystoreFile "$KEYSTORE" -keyPwd 123456 -keystorePwd 123456 \
  -outFile "$OUT_HAP" >/dev/null

java -jar "$SIGN_TOOL" verify-app \
  -inFile "$OUT_HAP" \
  -outCertChain "$WORK/verify.cer" -outProfile "$WORK/verify.p7b" >/dev/null 2>&1
echo "signed HAP: $OUT_HAP"
ls -lh "$OUT_HAP"