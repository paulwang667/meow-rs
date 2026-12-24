#!/usr/bin/env bash
# Sign a release directory containing macOS/Windows/Linux packages.
#
# Produces:
#   <dir>/release-manifest.json   canonical JSON with sha256 + size per artifact
#   <dir>/release-manifest.sig    base64 Ed25519 signature over the manifest bytes
#   <dir>/<artifact>.sha256       legacy per-artifact checksum sidecars
#   <dir>/release-public-key.pem  (only when --pubkey-out is given)
#
# The private key is an Ed25519 PEM key provided via --key PATH or the
# MEOW_RELEASE_SIGNING_KEY environment variable (PEM content or a file path).
# Never commit the private key or pass it on a command line in CI logs.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: sign-release.sh --dir <dist-dir> [--key <ed25519-private.pem>]
                       [--pubkey-out <path>] [--tag <vX.Y.Z>]

MEOW_RELEASE_SIGNING_KEY may hold either the PEM text or a path to the PEM file.
EOF
  exit 2
}

DIR=""
KEY=""
PUBKEY_OUT=""
TAG=""

while (($# > 0)); do
  case "$1" in
    --dir) DIR="${2:-}"; shift 2 ;;
    --key) KEY="${2:-}"; shift 2 ;;
    --pubkey-out) PUBKEY_OUT="${2:-}"; shift 2 ;;
    --tag) TAG="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown option: $1" >&2; usage ;;
  esac
done

[[ -n "$DIR" && -d "$DIR" ]] || usage
if [[ -z "$KEY" ]]; then
  KEY="${MEOW_RELEASE_SIGNING_KEY:-}"
fi
[[ -n "$KEY" ]] || { echo "missing Ed25519 signing key" >&2; exit 2; }

KEY_FILE="$(mktemp)"
trap 'rm -f "$KEY_FILE" "$DIR/.release-manifest.sig.bin"' EXIT
if [[ -f "$KEY" ]]; then
  cp "$KEY" "$KEY_FILE"
else
  printf '%s\n' "$KEY" > "$KEY_FILE"
fi
chmod 600 "$KEY_FILE"

# Fail closed if the key is not Ed25519.
openssl pkey -in "$KEY_FILE" -noout -text | grep -q 'ED25519' || {
  echo "signing key must be Ed25519" >&2
  exit 2
}

MANIFEST="$DIR/release-manifest.json"
python3 - "$DIR" "$TAG" > "$MANIFEST" <<'PY'
import datetime, hashlib, json, os, sys

root, tag = sys.argv[1], sys.argv[2]
exts = (".tar.gz", ".zip", ".ipk", ".apk")
files = []
for dirpath, dirnames, filenames in os.walk(root):
    dirnames.sort()
    for name in sorted(filenames):
        if not name.endswith(exts):
            continue
        full = os.path.join(dirpath, name)
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        with open(full, "rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        files.append({"name": rel, "sha256": digest, "size": os.path.getsize(full)})
        with open(full + ".sha256", "w", encoding="utf-8") as sidecar:
            sidecar.write(f"{digest}  {name}\n")
files.sort(key=lambda item: item["name"])
if not files:
    raise SystemExit("no release artifacts found in " + root)
manifest = {
    "schema": 1,
    "tag": tag or None,
    "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    "files": files,
}
sys.stdout.write(json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
PY

openssl pkeyutl -sign -rawin -inkey "$KEY_FILE" -in "$MANIFEST" \
  -out "$DIR/.release-manifest.sig.bin"
base64 < "$DIR/.release-manifest.sig.bin" | tr -d '\n' > "$DIR/release-manifest.sig"
printf '\n' >> "$DIR/release-manifest.sig"
rm -f "$DIR/.release-manifest.sig.bin"

if [[ -n "$PUBKEY_OUT" ]]; then
  openssl pkey -in "$KEY_FILE" -pubout -out "$PUBKEY_OUT"
fi

echo "signed $(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["files"]))' "$MANIFEST") artifacts in $DIR"
