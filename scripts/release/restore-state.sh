#!/usr/bin/env bash
# Verify and restore a controller state backup produced by backup-state.sh.
#
# Usage:
#   restore-state.sh --archive <backup.tar.gz[.enc]> [--staging <dir>]
#                    [--passphrase-env VAR] [--verify-only]
#                    [--apply-to <billing-dir>] [--force]
#
# Always verifies canonical backup-manifest.json, SHA256SUMS, per-file sha256,
# size and 0600 mode before any file is written. --apply-to creates a rollback
# copy of existing files first, then atomically replaces them in place.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: restore-state.sh --archive <backup.tar.gz[.enc]> [--staging <dir>]
                        [--passphrase-env VAR] [--verify-only]
                        [--apply-to <billing-dir>] [--force]
EOF
  exit 2
}

ARCHIVE=""
STAGING=""
PASS_ENV=""
APPLY_TO=""
VERIFY_ONLY=false
FORCE=false

while (($# > 0)); do
  case "$1" in
    --archive) ARCHIVE="${2:-}"; shift 2 ;;
    --staging) STAGING="${2:-}"; shift 2 ;;
    --passphrase-env) PASS_ENV="${2:-}"; shift 2 ;;
    --apply-to) APPLY_TO="${2:-}"; shift 2 ;;
    --verify-only) VERIFY_ONLY=true; shift ;;
    --force) FORCE=true; shift ;;
    -h|--help) usage ;;
    *) echo "unknown option: $1" >&2; usage ;;
  esac
done

[[ -n "$ARCHIVE" && -f "$ARCHIVE" ]] || usage
if ! "$VERIFY_ONLY" && [[ -z "$APPLY_TO" ]]; then
  echo "use --verify-only or provide --apply-to" >&2
  exit 2
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
if [[ -n "$STAGING" ]]; then
  mkdir -p "$STAGING"
  STAGE="$(cd "$STAGING" && pwd)/restore"
  rm -rf "$STAGE"
  mkdir -m 700 "$STAGE"
else
  STAGE="$TMP/restore"
  mkdir -m 700 "$STAGE"
fi

TAR="$TMP/backup.tar.gz"
if [[ -n "$PASS_ENV" ]] || [[ "$ARCHIVE" == *.enc ]]; then
  PASS="${!PASS_ENV:-}"
  [[ -n "$PASS" ]] || { echo "passphrase env $PASS_ENV is empty" >&2; exit 2; }
  CIPHER="$TMP/cipher.bin"
  EXPECTED_MAC="$(python3 - "$ARCHIVE" "$CIPHER" <<'PY'
import base64, sys
with open(sys.argv[1], "rb") as src, open(sys.argv[2], "wb") as dst:
    header = src.readline()
    if not header.startswith(b"MEOW-BACKUP-1 "):
        raise SystemExit("unrecognized encrypted backup header")
    sys.stdout.write(header[len(b"MEOW-BACKUP-1 "):].strip().decode("ascii"))
    while True:
        chunk = src.read(1024 * 1024)
        if not chunk:
            break
        dst.write(chunk)
PY
)"
  ACTUAL_MAC="$(openssl dgst -sha256 -mac HMAC -macopt "key:$PASS" -binary "$CIPHER" | base64 | tr -d '\n')"
  [[ "$EXPECTED_MAC" == "$ACTUAL_MAC" ]] || { echo "encrypted backup HMAC mismatch" >&2; exit 1; }
  printf '%s' "$PASS" | openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -md sha256 \
    -in "$CIPHER" -out "$TAR" -pass fd:0
else
  cp "$ARCHIVE" "$TAR"
fi

tar -xzf "$TAR" -C "$STAGE"
chmod 700 "$STAGE"

python3 - "$STAGE" <<'PY'
import hashlib, json, os, stat, sys
stage = sys.argv[1]
mpath = os.path.join(stage, "backup-manifest.json")
raw = open(mpath, "rb").read()
try:
    data = json.loads(raw)
except Exception as exc:
    raise SystemExit("invalid backup manifest: " + str(exc))
if not isinstance(data, dict) or data.get("schema") != 1 or data.get("kind") != "meow-controller-state":
    raise SystemExit("unsupported backup manifest")
canonical = (json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()
if raw != canonical:
    raise SystemExit("backup manifest is not canonical JSON")
files = data.get("files")
if not isinstance(files, list) or not files:
    raise SystemExit("backup manifest has no files")
names = [f.get("name") for f in files]
if names != sorted(names) or len(set(names)) != len(names):
    raise SystemExit("backup manifest file list is not sorted/unique")
if "ledger.wal" not in names:
    raise SystemExit("backup missing required ledger.wal")
sums = {}
for line in open(os.path.join(stage, "SHA256SUMS"), encoding="utf-8"):
    digest, name = line.rstrip("\n").split("  ", 1)
    sums[name] = digest
if sorted(sums) != names:
    raise SystemExit("SHA256SUMS does not match manifest")
for item in files:
    name, digest, size, mode = item["name"], item["sha256"], item["size"], item["mode"]
    if name.startswith("/") or any(s in ("..", "") for s in name.split("/")) or mode != "600":
        raise SystemExit("unsafe backup entry: " + str(name))
    full = os.path.join(stage, name)
    if not os.path.isfile(full) or os.path.getsize(full) != size:
        raise SystemExit("backup size mismatch: " + name)
    with open(full, "rb") as f:
        actual = hashlib.file_digest(f, "sha256").hexdigest()
    if actual != digest or sums[name] != digest:
        raise SystemExit("backup sha256 mismatch: " + name)
    if stat.S_IMODE(os.stat(full).st_mode) != 0o600:
        raise SystemExit("backup file mode is not 0600: " + name)
PY

echo "backup verified: $(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["files"]))' "$STAGE/backup-manifest.json") files"

if "$VERIFY_ONLY"; then
  if [[ -n "$STAGING" ]]; then
    echo "verify-only: extracted copy kept at $STAGE"
  else
    echo "verify-only: archive integrity confirmed"
  fi
  exit 0
fi

APPLY_TO="$(cd "$APPLY_TO" && pwd)" || { echo "apply-to directory does not exist" >&2; exit 2; }
ROLLBACK="$APPLY_TO/.rollback-$(date -u +%Y%m%dT%H%M%SZ)-$$"
mkdir -m 700 "$ROLLBACK"

for name in $(python3 -c 'import json,sys; print(" ".join(f["name"] for f in json.load(open(sys.argv[1]))["files"]))' "$STAGE/backup-manifest.json"); do
  if [[ -e "$APPLY_TO/$name" && ! -f "$APPLY_TO/$name" ]]; then
    echo "refusing to overwrite non-regular path: $APPLY_TO/$name" >&2
    exit 1
  fi
  if [[ -f "$APPLY_TO/$name" ]]; then
    if ! "$FORCE"; then
      echo "existing state file $name found; pass --force to replace (saved in $ROLLBACK)" >&2
      exit 1
    fi
    cp -p "$APPLY_TO/$name" "$ROLLBACK/$name"
  fi
  TMP_FILE="$APPLY_TO/.$name.restore.$$"
  cp "$STAGE/$name" "$TMP_FILE"
  chmod 600 "$TMP_FILE"
  mv -f "$TMP_FILE" "$APPLY_TO/$name"
done

echo "restored state into $APPLY_TO; rollback copy in $ROLLBACK"
