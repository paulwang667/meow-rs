#!/usr/bin/env bash
# Cross-build meow-rs x86_64-unknown-linux-musl static PIE binaries on macOS arm64.
#
# Verified on 2026-12-25 with:
#   macOS arm64, rustc/cargo 1.98.1, musl-cross 0.9.9_2 (GCC 9.2.0),
#   cmake 4.4.3, clang 18.0.4 (Android NDK), rustup target x86_64-unknown-linux-musl.
#   Built meow, meow-controller, meow-cp-agent in 4m41s (static-pie, stripped).
#
# Why the extra headers and bindgen flags are required:
#   BoringSSL's vendored C build includes <linux/random.h>, <asm/types.h> and
#   <asm-generic/types.h>. The Homebrew musl-cross sysroot does not ship Linux
#   uapi/kernel headers, so we supply them from the target Linux host (or the
#   archived copy on the external disk). bindgen also needs --sysroot pointing
#   at the musl sysroot so clang can find <stdlib.h> and friends.
#
# Dependency archive (external disk /Volumes/ext-data/meow-cross-deps):
#   linux-headers/{linux,asm,asm-generic}  copied from Ubuntu 26.04 x86_64
#   linux-headers.tar.gz                   single-file backup of the same tree
#   dependencies.json                      versions, provenance and checksums
#
# Usage:
#   scripts/release/cross-build-linux-musl.sh --no-build
#   scripts/release/cross-build-linux-musl.sh --from-host ubuntu@43.160.212.118
#   scripts/release/cross-build-linux-musl.sh --out-dir /tmp/meow-linux-dist
#   scripts/release/cross-build-linux-musl.sh --headers-dir /path/to/linux-headers

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEFAULT_HEADERS_DIR="/Volumes/ext-data/meow-cross-deps/linux-headers"
HEADERS_DIR="${MEOW_CROSS_HEADERS_DIR:-$DEFAULT_HEADERS_DIR}"
OUT_DIR=""
FROM_HOST=""
NO_BUILD=0
GEO_STANDBY=0
PACKAGES="meow-app,meow-controller,meow-control-plane"
TARGET="x86_64-unknown-linux-musl"
REQUIRED_HEADERS=("linux/random.h" "asm/types.h" "asm-generic/types.h")

usage() {
  cat <<'EOF'
Usage: cross-build-linux-musl.sh [options]
  --headers-dir DIR     Linux uapi header tree (default: $MEOW_CROSS_HEADERS_DIR
                        or /Volumes/ext-data/meow-cross-deps/linux-headers)
  --from-host SSH_HOST  Read-only copy of headers from a Linux x86_64 host if
                        the local header tree is missing or incomplete
  --out-dir DIR         Copy built binaries here and print their SHA-256
  --packages LIST       Comma-separated cargo packages (default: meow-app,
                        meow-controller,meow-control-plane)
  --geo-standby         Only build the offline regional rehearsal kit into a new
                        --out-dir (local headers only, no release binaries)
  --no-build            Only validate toolchain and headers, then exit
  -h, --help            Show this help
EOF
}

while (($# > 0)); do
  case "$1" in
    --headers-dir) HEADERS_DIR="${2:-}"; shift 2 ;;
    --from-host) FROM_HOST="${2:-}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --packages) PACKAGES="${2:-}"; shift 2 ;;
    --geo-standby) GEO_STANDBY=1; shift ;;
    --no-build) NO_BUILD=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$HEADERS_DIR" ]] || { echo "empty --headers-dir" >&2; exit 2; }

log() { printf '[cross-build] %s\n' "$*"; }
die() { printf '[cross-build] ERROR: %s\n' "$*" >&2; exit 1; }

headers_complete() {
  local h
  for h in "${REQUIRED_HEADERS[@]}"; do
    [[ -f "$HEADERS_DIR/$h" ]] || return 1
  done
  return 0
}

check_toolchain() {
  local tool
  for tool in rustc cargo rustup cmake clang x86_64-linux-musl-gcc x86_64-linux-musl-g++; do
    command -v "$tool" >/dev/null 2>&1 || die "missing tool: $tool (install musl-cross via Homebrew and rustup target)"
  done
  rustup target list --installed 2>/dev/null | grep -qx "$TARGET" \
    || die "rust target $TARGET not installed; run: rustup target add $TARGET"
  SYSROOT="$(x86_64-linux-musl-gcc -print-sysroot)" \
    || die "cannot locate musl sysroot"
  [[ -f "$SYSROOT/include/stdlib.h" ]] \
    || die "musl sysroot missing stdlib.h: $SYSROOT"
  log "rustc=$(rustc --version)"
  log "musl-gcc=$(x86_64-linux-musl-gcc --version | head -1)"
  log "sysroot=$SYSROOT"
}

ensure_headers() {
  if headers_complete; then
    log "headers ok: $HEADERS_DIR"
    return 0
  fi
  if [[ -n "$FROM_HOST" ]]; then
    log "headers incomplete; fetching read-only from $FROM_HOST"
    mkdir -p "$HEADERS_DIR"
    ssh -o BatchMode=yes -o ConnectTimeout=10 "$FROM_HOST" \
      'tar -C /usr/include -cf - linux asm-generic' \
      | tar -C "$HEADERS_DIR" -xf -
    ssh -o BatchMode=yes -o ConnectTimeout=10 "$FROM_HOST" \
      'tar -C /usr/include/x86_64-linux-gnu -cf - asm' \
      | tar -C "$HEADERS_DIR" -xf -
  fi
  headers_complete || die "incomplete Linux uapi headers in $HEADERS_DIR; mount the external disk, pass --headers-dir, or use --from-host <linux-x86_64-ssh-host>"
  log "headers ok: $HEADERS_DIR"
}

if ((GEO_STANDBY)); then
  [[ -z "$FROM_HOST" && -n "$OUT_DIR" && ! -e "$OUT_DIR" && ! -L "$OUT_DIR" && "$NO_BUILD" = 0 ]] \
    || die "standby requires local headers and a new --out-dir"
fi
check_toolchain
ensure_headers

if ((NO_BUILD == 1)); then
  log "environment check passed (no build requested)"
  exit 0
fi

export CC_x86_64_unknown_linux_musl=x86_64-linux-musl-gcc
export CXX_x86_64_unknown_linux_musl=x86_64-linux-musl-g++
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=x86_64-linux-musl-gcc
export CFLAGS_x86_64_unknown_linux_musl="-I$HEADERS_DIR"
export CXXFLAGS_x86_64_unknown_linux_musl="-I$HEADERS_DIR"
export BINDGEN_EXTRA_CLANG_ARGS="--target=$TARGET --sysroot=$SYSROOT -I$HEADERS_DIR"

if ((GEO_STANDBY)); then
  umask 077
  cargo build --release --offline --locked --manifest-path "$REPO_ROOT/Cargo.toml" \
    --target "$TARGET" -p meow-controller --example geo_readonly -p meow-iroh --example geo_gateway_probe
  examples="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/$TARGET/release/examples"
  for bin in geo_readonly geo_gateway_probe; do
    info=$(x86_64-linux-musl-readelf -h -l -d "$examples/$bin")
    [[ "$info" == *"X86-64"* && "$info" != *"NEEDED"* && "$info" != *"INTERP"* ]] \
      || die "unexpected architecture or dynamic dependency: $bin"
  done
  python3 -B "$REPO_ROOT/deploy/controller/geo-lab/standby.py" "$OUT_DIR" --pack "$examples"
  exit 0
fi

PKG_ARGS=()
IFS=',' read -r -a pkg_list <<<"$PACKAGES"
for pkg in "${pkg_list[@]}"; do
  [[ -n "$pkg" ]] && PKG_ARGS+=(-p "$pkg")
done
((${#PKG_ARGS[@]} > 0)) || die "empty --packages"

log "building ${PKG_ARGS[*]} for $TARGET"
cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" \
  --target "$TARGET" "${PKG_ARGS[@]}" --bins

BIN_DIR="$REPO_ROOT/target/$TARGET/release"
for bin in meow meow-controller meow-cp-agent; do
  [[ -f "$BIN_DIR/$bin" ]] || die "expected binary missing: $BIN_DIR/$bin"
done

if [[ -n "$OUT_DIR" ]]; then
  mkdir -p "$OUT_DIR"
  for bin in meow meow-controller meow-cp-agent; do
    install -m 0755 "$BIN_DIR/$bin" "$OUT_DIR/$bin"
  done
  for bin in meow meow-controller meow-cp-agent; do
    file "$OUT_DIR/$bin"
    shasum -a 256 "$OUT_DIR/$bin"
  done
  log "copied binaries to $OUT_DIR"
else
  log "binaries ready in $BIN_DIR"
fi
