#!/bin/sh
# Refresh the Xray core embedded into hy2tui (official XTLS/Xray-core builds).
# Each zip is checked against the release's .dgst (SHA2-256) before use.
# Run where GitHub is reachable (or PROXY=socks5h://127.0.0.1:1080), then:
#   cargo build --release
set -e
cd "$(dirname "$0")"
B=https://github.com/XTLS/Xray-core/releases/latest/download
C="curl -fL --retry 10 --retry-all-errors ${PROXY:+--proxy $PROXY}"
VER=$(curl -fsSI ${PROXY:+--proxy $PROXY} "$B/Xray-linux-64.zip" | grep -io 'download/v[0-9.]*/' | head -1 | sed 's#download/v##; s#/##')
: > XRAY_SHA256SUMS
for pair in "Xray-linux-64.zip:xray-linux-amd64" "Xray-linux-arm64-v8a.zip:xray-linux-arm64"; do
  zip=${pair%%:*}; out=${pair##*:}
  $C -o "$zip" "$B/$zip"
  $C -o "$zip.dgst" "$B/$zip.dgst"
  want=$(grep -i '^SHA2-256=' "$zip.dgst" | sed 's/^[^=]*= *//' | tr 'A-F' 'a-f')
  [ "$(sha256sum "$zip" | cut -d' ' -f1)" = "$want" ] || { echo "checksum mismatch: $zip"; exit 1; }
  python3 -c "import sys,zipfile; open(sys.argv[2],'wb').write(zipfile.ZipFile(sys.argv[1]).read('xray'))" "$zip" "$out"
  echo "$(sha256sum "$out" | cut -d' ' -f1)  $out" >> XRAY_SHA256SUMS
  xz -9e -f "$out"
  rm -f "$zip" "$zip.dgst"
done
echo "${VER:-unknown}" > XRAY_VERSION
echo "embedded Xray updated to $(cat XRAY_VERSION)"
