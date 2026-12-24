#!/usr/bin/env bash
# Self-contained backup/restore drill (P2-2). Uses synthetic 0600 state files in
# a temporary directory; never touches a live controller state directory.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

STATE="$TMP/state"
TARGET="$TMP/restored"
mkdir -m 700 "$STATE" "$TARGET"

printf 'WAL1\n{"seq":1,"kind":"credit","amount":100}\n' > "$STATE/ledger.wal"
printf '{"accounts":[]}\n' > "$STATE/accounts.json"
printf '{"links":[]}\n' > "$STATE/identities.json"
printf '{"edges":[]}\n' > "$STATE/ownership.json"
printf '{"rates":[]}\n' > "$STATE/rates.json"
printf '{"policies":[]}\n' > "$STATE/authenticity.json"
printf '{"invites":[]}\n' > "$STATE/invites.json"
chmod 600 "$STATE"/*

# 1. Plain backup + verify-only restore.
bash "$ROOT/scripts/release/backup-state.sh" --state-dir "$STATE" --out "$TMP/state.tar.gz"
bash "$ROOT/scripts/release/restore-state.sh" --archive "$TMP/state.tar.gz" --verify-only

# 2. Encrypted backup + restore into clean target, byte and mode equality.
export MEOW_DRILL_PASS="drill-passphrase-not-for-production"
bash "$ROOT/scripts/release/backup-state.sh" --state-dir "$STATE" \
  --out "$TMP/state.tar.gz.enc" --passphrase-env MEOW_DRILL_PASS
bash "$ROOT/scripts/release/restore-state.sh" --archive "$TMP/state.tar.gz.enc" \
  --passphrase-env MEOW_DRILL_PASS --apply-to "$TARGET"
for f in "$STATE"/*; do
  name="$(basename "$f")"
  cmp -s "$f" "$TARGET/$name" || { echo "restore byte mismatch: $name" >&2; exit 1; }
  mode="$(stat -f '%Lp' "$TARGET/$name" 2>/dev/null || stat -c '%a' "$TARGET/$name")"
  [[ "$mode" == "600" ]] || { echo "restore mode mismatch: $name ($mode)" >&2; exit 1; }
done

# 3. Refuse to overwrite an existing state file without --force.
if bash "$ROOT/scripts/release/restore-state.sh" --archive "$TMP/state.tar.gz" \
  --apply-to "$TARGET" 2>/dev/null; then
  echo "expected restore to refuse existing state" >&2
  exit 1
fi
bash "$ROOT/scripts/release/restore-state.sh" --archive "$TMP/state.tar.gz" \
  --apply-to "$TARGET" --force

# 4. Tampered archive must fail verification.
BAD="$TMP/tampered.tar.gz"
cp "$TMP/state.tar.gz" "$BAD"
python3 - "$BAD" <<'PY'
import gzip, io, sys
path = sys.argv[1]
with gzip.open(path, "rb") as f:
    payload = bytearray(f.read())
needle = b'{"accounts":[]}'
idx = payload.find(needle)
assert idx >= 0
payload[idx + 2] = ord('X')
with gzip.open(path, "wb") as f:
    f.write(payload)
PY
if bash "$ROOT/scripts/release/restore-state.sh" --archive "$BAD" --verify-only 2>/dev/null; then
  echo "expected tampered archive to be rejected" >&2
  exit 1
fi

# 5. Bad mode source must be rejected at backup time.
chmod 644 "$STATE/rates.json"
if bash "$ROOT/scripts/release/backup-state.sh" --state-dir "$STATE" \
  --out "$TMP/bad.tar.gz" 2>/dev/null; then
  echo "expected backup to reject 0644 state file" >&2
  exit 1
fi

echo "DRILL OK: backup, encrypted backup, restore, --force rollback, tamper rejection and 0600 guard"
