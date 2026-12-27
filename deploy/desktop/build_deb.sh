#!/usr/bin/env bash
# Build and verify an isolated Linux .deb package for Ara's 5 release binaries using dpkg-deb.
# Never installs into host /. Verifies package metadata, contents, and extracted SHA-256 digests.
# Pass --verify-harness (or ARA_VERIFY_HARNESS=1) on test-harness builds to also run
# `ara-desktop --offscreen-smoke` and `--verify-daemon-launch` on the extracted binaries.
set -euo pipefail

VERIFY_HARNESS="${ARA_VERIFY_HARNESS:-0}"
ARGS=()
for arg in "$@"; do
  if [[ "$arg" == "--verify-harness" ]]; then
    VERIFY_HARNESS="1"
  else
    ARGS+=("$arg")
  fi
done
set -- "${ARGS[@]}"

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "usage: $0 [--verify-harness] <release-dir> <out-deb> [version]" >&2
  exit 2
fi

if [[ -z "$1" || -z "$2" ]]; then
  echo "error: release-dir and out-deb must be non-empty" >&2
  exit 2
fi

RELEASE_DIR="$(cd -- "$1" && pwd)"
OUT_DEB="$2"
VERSION="${3:-0.2.7-rc.1}"

if [[ "$OUT_DEB" == -* ]]; then
  echo "error: out-deb must not start with '-': $OUT_DEB" >&2
  exit 2
fi

if [[ ! "$VERSION" =~ ^[0-9][A-Za-z0-9.+:~-]*$ ]]; then
  echo "error: invalid Debian version: $VERSION" >&2
  exit 2
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "error: dpkg-deb not found" >&2
  exit 1
fi

BINS=(
  ara-client
  ara-desktop
  ara-control
  ara-relayd
  ara-tcp-bridge
)

for bin in "${BINS[@]}"; do
  if [[ -L "$RELEASE_DIR/$bin" || ! -f "$RELEASE_DIR/$bin" ]]; then
    echo "error: missing or symlinked release binary: $RELEASE_DIR/$bin" >&2
    exit 1
  fi
done

WORK="$(mktemp -d -t ara-deb-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

STAGE="$WORK/pkg"
EXTRACT="$WORK/extract"
mkdir -p \
  "$STAGE/DEBIAN" \
  "$STAGE/opt/ara/bin" \
  "$STAGE/opt/ara/share/doc/ara" \
  "$STAGE/usr/bin" \
  "$STAGE/usr/share/applications" \
  "$STAGE/usr/share/icons/hicolor/scalable/apps" \
  "$EXTRACT"
chmod 0755 \
  "$STAGE" \
  "$STAGE/DEBIAN" \
  "$STAGE/opt" \
  "$STAGE/opt/ara" \
  "$STAGE/opt/ara/bin" \
  "$STAGE/opt/ara/share" \
  "$STAGE/opt/ara/share/doc" \
  "$STAGE/opt/ara/share/doc/ara" \
  "$STAGE/usr" \
  "$STAGE/usr/bin" \
  "$STAGE/usr/share" \
  "$STAGE/usr/share/applications" \
  "$STAGE/usr/share/icons" \
  "$STAGE/usr/share/icons/hicolor" \
  "$STAGE/usr/share/icons/hicolor/scalable" \
  "$STAGE/usr/share/icons/hicolor/scalable/apps"

for bin in "${BINS[@]}"; do
  install -m 0755 "$RELEASE_DIR/$bin" "$STAGE/opt/ara/bin/$bin"
  ln -s "/opt/ara/bin/$bin" "$STAGE/usr/bin/$bin"
done

cat > "$STAGE/usr/share/applications/ara.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Ara
Comment=Weak-network overlay networking and P2P file transfer
Exec=/usr/bin/ara-desktop
Icon=ara
Terminal=false
Categories=Network;FileTransfer;
EOF
chmod 0644 "$STAGE/usr/share/applications/ara.desktop"

cat > "$STAGE/usr/share/icons/hicolor/scalable/apps/ara.svg" <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect width="64" height="64" rx="14" fill="#181c24"/>
  <path d="M16 44L32 14L48 44" fill="none" stroke="#50afff" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M23 36H41" fill="none" stroke="#50dca0" stroke-width="5" stroke-linecap="round"/>
</svg>
EOF
chmod 0644 "$STAGE/usr/share/icons/hicolor/scalable/apps/ara.svg"

(
  cd "$STAGE/opt/ara/bin"
  sha256sum "${BINS[@]}" > "$STAGE/opt/ara/SHA256SUMS"
)
chmod 0644 "$STAGE/opt/ara/SHA256SUMS"

cat > "$STAGE/opt/ara/share/doc/ara/README.txt" <<EOF
Ara Suite $VERSION (Linux amd64 release bundle)
Binaries are installed under /opt/ara/bin/.
This bundle contains no pre-seeded keys, credentials, or active daemon state.
EOF
chmod 0644 "$STAGE/opt/ara/share/doc/ara/README.txt"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: ara-suite
Version: $VERSION
Section: net
Priority: optional
Architecture: amd64
Maintainer: Ara Engineering <noreply@localhost>
Depends: libc6 (>= 2.35), libgl1, libx11-6, libwayland-client0, libfontconfig1, libgtk-3-0 | zenity
Description: Ara overlay networking client, egui desktop, control plane, relay, and TCP bridge
 Installs ara-client, ara-desktop, ara-control, ara-relayd, and ara-tcp-bridge
 under /opt/ara/bin with SHA256SUMS verification metadata.
EOF
chmod 0644 "$STAGE/DEBIAN/control"

mkdir -p "$(dirname "$OUT_DEB")"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT_DEB"

dpkg-deb --info "$OUT_DEB"
dpkg-deb --contents "$OUT_DEB"
dpkg-deb -x "$OUT_DEB" "$EXTRACT"

(
  cd "$EXTRACT/opt/ara/bin"
  sha256sum -c "$EXTRACT/opt/ara/SHA256SUMS"
)

for bin in "${BINS[@]}"; do
  src_sha="$(sha256sum "$RELEASE_DIR/$bin" | awk '{print $1}')"
  ext_sha="$(sha256sum "$EXTRACT/opt/ara/bin/$bin" | awk '{print $1}')"
  if [[ "$src_sha" != "$ext_sha" ]]; then
    echo "error: digest mismatch after extraction for $bin" >&2
    exit 1
  fi
done

if [[ "$VERIFY_HARNESS" == "1" ]]; then
  SMOKE_JSON="$("$EXTRACT/opt/ara/bin/ara-desktop" --offscreen-smoke | tail -n 1)"
  echo "DEB_SMOKE=$SMOKE_JSON"
  python3 -c 'import json, sys; d = json.loads(sys.argv[1]); assert d.get("status") == "OK" and d.get("frames_rendered", 0) > 0 and d.get("idle_zero_damage_checks", 0) > 0, d' "$SMOKE_JSON"
  if [[ "$(id -u)" -ne 0 ]]; then
    mkdir -m 0700 "$WORK/desktop-state"
    LAUNCH_JSON="$("$EXTRACT/opt/ara/bin/ara-desktop" --verify-daemon-launch --state-dir "$WORK/desktop-state" | tail -n 1)"
    echo "DEB_LAUNCH=$LAUNCH_JSON"
    echo "$LAUNCH_JSON" | grep -Eq '"status"[[:space:]]*:[[:space:]]*"OK"' || { echo "error: daemon launch check failed" >&2; exit 1; }
    echo "$LAUNCH_JSON" | grep -Eq '"policy_revision"[[:space:]]*:[[:space:]]*1([[:space:]]*[,}])' || { echo "error: daemon launch policy_revision mismatch" >&2; exit 1; }
    if [[ -n "$(find "$WORK/desktop-state" -maxdepth 1 -name '*.sock' -print -quit)" ]]; then
      echo "error: daemon launch leaked Unix socket in state dir" >&2
      exit 1
    fi
  fi
fi
DEB_SHA="$(sha256sum "$OUT_DEB" | awk '{print $1}')"
DEB_BYTES="$(wc -c < "$OUT_DEB" | tr -d ' ')"
echo "DEB_VERIFIED path=$OUT_DEB bytes=$DEB_BYTES sha256=$DEB_SHA"
