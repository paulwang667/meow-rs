#!/usr/bin/env bash
# Atomically back up controller durable state (ledger.wal + 0600 JSON snapshots).
#
# Usage:
#   backup-state.sh --state-dir <billing-dir> --out <backup.tar.gz[.enc]>
#                   [--extra <file>]... [--passphrase-env MEOW_BACKUP_PASSPHRASE]
#
# State files are copied into a 0700 staging dir, checked for 0600 permissions,
# recorded in a canonical backup-manifest.json (sha256 + size + mode) and packed
# into a 0600 tar.gz. If the passphrase env var is set, the archive is encrypted
# with AES-256-CBC and HMAC-SHA256 (PBKDF2, 200k iterations) before atomic rename.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: backup-state.sh --state-dir <billing-dir> --out <backup.tar.gz[.enc]>
                       [--extra <file>]... [--passphrase-env VAR]
EOF
  exit 2
}

STATE_DIR=""
OUT=""
PASS_ENV=""
EXTRAS=()

while (($# > 0)); do
  case "$1" in
    --state-dir) STATE_DIR="${2:-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --passphrase-env) PASS_ENV="${2:-}"; shift 2 ;;
    --extra) EXTRAS+=("${2:-}"); shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown option: $1" >&2; usage ;;
  esac
done

[[ -n "$STATE_DIR" && -d "$STATE_DIR" && -n "$OUT" ]] || usage
STATE_DIR="$(cd "$STATE_DIR" && pwd)"
OUT_DIR="$(cd "$(dirname "$OUT")" && pwd)"
OUT_NAME="$(basename "$OUT")"
FINAL="$OUT_DIR/$OUT_NAME"

CORE_FILES=(
  "ledger.wal"
  "ownership.json"
  "identities.json"
  "rates.json"
  "authenticity.json"
  "invites.json"
  "accounts.json"
)

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
STAGE="$TMP/stage"
mkdir -m 700 "$STAGE"

copy_file() {
  local src="$1" name="$2"
  [[ -f "$src" ]] || return 0
  local mode
  # GNU stat -f can write filesystem details to stdout even on failure.
  if ! mode="$(stat -f '%Lp' "$src" 2>/dev/null)"; then
    mode="$(stat -c '%a' "$src")"
  fi
  if [[ "$mode" != "600" ]]; then
    echo "refusing to back up $name with mode $mode (expected 600)" >&2
    return 1
  fi
  cp -p "$src" "$STAGE/$name"
  chmod 600 "$STAGE/$name"
}

COPIED=()
for name in "${CORE_FILES[@]}"; do
  copy_file "$STATE_DIR/$name" "$name"
  [[ -f "$STATE_DIR/$name" ]] && COPIED+=("$name")
done
for extra in ${EXTRAS[@]+"${EXTRAS[@]}"}; do
  [[ -f "$extra" ]] || { echo "extra file not found: $extra" >&2; exit 2; }
  name="$(basename "$extra")"
  copy_file "$extra" "$name"
  COPIED+=("$name")
done
if [[ ! " ${COPIED[*]} " =~ " ledger.wal " ]]; then
  echo "missing required ledger.wal in $STATE_DIR" >&2
  exit 1
fi

python3 - "$STAGE" "${COPIED[@]}" > "$STAGE/backup-manifest.json" <<'PY'
import datetime, hashlib, json, os, sys
stage, names = sys.argv[1], sys.argv[2:]
files = []
for name in sorted(names):
    full = os.path.join(stage, name)
    with open(full, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    files.append({"name": name, "sha256": digest, "size": os.path.getsize(full), "mode": "600"})
manifest = {
    "schema": 1,
    "kind": "meow-controller-state",
    "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    "files": files,
}
sys.stdout.write(json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
PY
chmod 600 "$STAGE/backup-manifest.json"
python3 - "$STAGE" "${COPIED[@]}" > "$STAGE/SHA256SUMS" <<'PY'
import hashlib, os, sys
stage, names = sys.argv[1], sys.argv[2:]
for name in sorted(names):
    with open(os.path.join(stage, name), "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    sys.stdout.write(f"{digest}  {name}\n")
PY
chmod 600 "$STAGE/SHA256SUMS"

TAR="$TMP/backup.tar.gz"
tar -czf "$TAR" -C "$STAGE" backup-manifest.json SHA256SUMS "${COPIED[@]}"
chmod 600 "$TAR"

if [[ -n "$PASS_ENV" ]]; then
  PASS="${!PASS_ENV:-}"
  [[ -n "$PASS" ]] || { echo "passphrase env $PASS_ENV is empty" >&2; exit 2; }
  CIPHER="$TMP/cipher.bin"
  printf '%s' "$PASS" | openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -md sha256 \
    -in "$TAR" -out "$CIPHER" -pass fd:0
  MAC="$(openssl dgst -sha256 -mac HMAC -macopt "key:$PASS" -binary "$CIPHER" | base64 | tr -d '\n')"
  ENC="$TMP/backup.tar.gz.enc"
  { printf 'MEOW-BACKUP-1 %s\n' "$MAC"; cat "$CIPHER"; } > "$ENC"
  chmod 600 "$ENC"
  TAR="$ENC"
fi

TMP_OUT="$OUT_DIR/.$OUT_NAME.tmp.$$"
cp "$TAR" "$TMP_OUT"
chmod 600 "$TMP_OUT"
mv -f "$TMP_OUT" "$FINAL"
echo "backed up ${#COPIED[@]} state files to $FINAL"
