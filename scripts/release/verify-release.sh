#!/usr/bin/env bash
# Verify a release directory signed by sign-release.sh.
#
# Checks, in order:
#   1. manifest.json is canonical JSON (rejects any formatting/key-order edits)
#   2. Ed25519 signature over the exact manifest bytes verifies with --pubkey
#   3. schema/tag/artifact-list invariants hold
#   4. every listed artifact exists with matching size and SHA-256
#   5. no unsigned release artifact exists in the directory
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: verify-release.sh --dir <dist-dir> --pubkey <ed25519-public.pem>
                         [--tag <vX.Y.Z>]
EOF
  exit 2
}

DIR=""
PUBKEY=""
TAG=""

while (($# > 0)); do
  case "$1" in
    --dir) DIR="${2:-}"; shift 2 ;;
    --pubkey) PUBKEY="${2:-}"; shift 2 ;;
    --tag) TAG="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown option: $1" >&2; usage ;;
  esac
done

[[ -n "$DIR" && -d "$DIR" && -n "$PUBKEY" && -f "$PUBKEY" ]] || usage
MANIFEST="$DIR/release-manifest.json"
SIG="$DIR/release-manifest.sig"
[[ -f "$MANIFEST" && -f "$SIG" ]] || { echo "missing release manifest or signature" >&2; exit 1; }

SIGBIN="$(mktemp)"
trap 'rm -f "$SIGBIN"' EXIT
base64 -d < "$SIG" > "$SIGBIN" 2>/dev/null || { echo "invalid base64 signature" >&2; exit 1; }

# Structural + canonical check before touching the signature.
python3 - "$MANIFEST" "$TAG" <<'PY'
import json, sys
path, expected_tag = sys.argv[1], sys.argv[2]
raw = open(path, "rb").read()
try:
    data = json.loads(raw)
except Exception as exc:
    raise SystemExit("invalid manifest JSON: " + str(exc))
if not isinstance(data, dict) or data.get("schema") != 1:
    raise SystemExit("unsupported manifest schema")
canonical = (json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()
if raw != canonical:
    raise SystemExit("manifest is not canonical JSON")
if expected_tag and data.get("tag") != expected_tag:
    raise SystemExit("manifest tag mismatch")
files = data.get("files")
if not isinstance(files, list) or not files:
    raise SystemExit("manifest has no artifacts")
names = [f.get("name") for f in files]
if names != sorted(names) or len(set(names)) != len(names):
    raise SystemExit("manifest artifact list is not sorted/unique")
for f in files:
    if not isinstance(f.get("name"), str) or not isinstance(f.get("size"), int) or f["size"] < 0:
        raise SystemExit("invalid artifact entry")
    if not isinstance(f.get("sha256"), str) or len(f["sha256"]) != 64:
        raise SystemExit("invalid artifact digest")
PY

openssl pkeyutl -verify -pubin -inkey "$PUBKEY" -rawin \
  -in "$MANIFEST" -sigfile "$SIGBIN" >/dev/null || {
  echo "release manifest signature verification FAILED" >&2
  exit 1
}

python3 - "$DIR" "$MANIFEST" <<'PY'
import hashlib, json, os, sys
root, manifest_path = sys.argv[1], sys.argv[2]
data = json.load(open(manifest_path, encoding="utf-8"))
listed = {f["name"]: f for f in data["files"]}
exts = (".tar.gz", ".zip", ".ipk", ".apk")
for name, item in listed.items():
    full = os.path.normpath(os.path.join(root, name))
    if not full.startswith(os.path.abspath(root)) or not os.path.isfile(full):
        raise SystemExit("missing artifact: " + name)
    if os.path.getsize(full) != item["size"]:
        raise SystemExit("artifact size mismatch: " + name)
    with open(full, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    if digest != item["sha256"]:
        raise SystemExit("artifact sha256 mismatch: " + name)
for dirpath, dirnames, filenames in os.walk(root):
    dirnames.sort()
    for name in sorted(filenames):
        if not name.endswith(exts):
            continue
        rel = os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/")
        if rel not in listed:
            raise SystemExit("unsigned artifact present: " + rel)
PY

echo "verified $(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["files"]))' "$MANIFEST") signed artifacts in $DIR"
