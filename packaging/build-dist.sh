#!/usr/bin/env bash
# build-dist.sh — reproducible release build for popvpn-cli
# Output: ../../dist/popvpn-cli-<ver>-linux-x86_64/{popvpn-cli,xray,pvpn,README.md,LICENSE,popvpn-account.txt.example}
#         ../../dist/popvpn-cli-<ver>-linux-x86_64.tar.gz  +  SHA256SUMS
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUST="$(cd "$HERE/.." && pwd)"
ENG="$(cd "$RUST/.." && pwd)"
VER="$(awk -F'"' '/^version = /{print $2; exit}' "$RUST/Cargo.toml")"
TARGET="${TARGET:-x86_64-unknown-linux-musl}"
ARCH_LABEL="linux-x86_64-static"
[ "$TARGET" = "x86_64-unknown-linux-gnu" ] && ARCH_LABEL="linux-x86_64"
[ "$TARGET" = "aarch64-unknown-linux-gnu" ] && ARCH_LABEL="linux-aarch64"
NAME="popvpn-cli-${VER}-${ARCH_LABEL}"
DIST="$ENG/dist/$NAME"
XRAY_SRC="${XRAY_SRC:-$ENG/loot/data/tools/xray/xray}"

echo "[build] cargo build --release ($TARGET)"
cd "$RUST"
if [ "$TARGET" = "x86_64-unknown-linux-musl" ]; then
  # static musl build: host gcc is used as the C compiler for ring (musl self-contained links statically)
  CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-gcc}" \
    cargo build --release -j2 --offline --target "$TARGET"
elif [ "$TARGET" = "x86_64-unknown-linux-gnu" ]; then
  cargo build --release -j2 --offline
else
  cargo build --release -j2 --offline --target "$TARGET"
fi
BIN="$RUST/target/$TARGET/release/popvpn-cli"
[ -x "$BIN" ] || { echo "missing $BIN"; exit 1; }

echo "[dist] assembling $DIST"
rm -rf "$DIST"; mkdir -p "$DIST"
install -m 0755 "$BIN" "$DIST/popvpn-cli"
install -m 0755 "$HERE/pvpn" "$DIST/pvpn"
install -m 0755 "$XRAY_SRC" "$DIST/xray"
install -m 0644 "$(dirname "$XRAY_SRC")/geoip.dat" "$DIST/geoip.dat"
install -m 0644 "$(dirname "$XRAY_SRC")/geosite.dat" "$DIST/geosite.dat"
install -m 0644 "$HERE/README-dist.md" "$DIST/README.md"
cp "$RUST/LICENSE" "$DIST/LICENSE" 2>/dev/null || true
cat > "$DIST/popvpn-account.txt.example" <<'EOF'
email: you@example.com
password: your-password
EOF

cd "$ENG/dist"
tar czf "${NAME}.tar.gz" "$NAME"
sha256sum "${NAME}.tar.gz" > "${NAME}.tar.gz.sha256"
( cd "$NAME" && sha256sum popvpn-cli xray pvpn geoip.dat geosite.dat > SHA256SUMS )
cp "$NAME/SHA256SUMS" "${NAME}.SHA256SUMS"
echo "[done] $ENG/dist/${NAME}.tar.gz"
echo "[done] $ENG/dist/${NAME}.tar.gz.sha256"
cat "$ENG/dist/${NAME}.tar.gz.sha256"
