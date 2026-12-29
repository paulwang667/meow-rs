#!/usr/bin/env bash
# Refresh the website's privacy-safe network snapshot from the local controller.
#
# The controller exposes GET /api/v1/network/snapshot publicly on its HTTPS
# API host: it carries only coarse region-level counters, never endpoint ids,
# egress IPs, coordinates, or user identity. This script validates the response
# against a strict allowlist before atomically replacing the static JSON served
# by nginx. On any failure the existing file is left untouched (fail-closed).
#
# Usage:
#   deploy/controller/refresh-network-snapshot.sh \
#     [--api https://cp.ai4opc.com.cn/api/v1/network/snapshot] \
#     [--out /var/www/meow-site/network-snapshot.json]
set -euo pipefail

API="https://cp.ai4opc.com.cn/api/v1/network/snapshot"
OUT=""

while (($# > 0)); do
  case "$1" in
    --api) API="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$OUT" ]] || { echo "--out <path> is required" >&2; exit 2; }
command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }

OUT_DIR="$(dirname "$OUT")"
[[ -d "$OUT_DIR" ]] || { echo "output directory does not exist: $OUT_DIR" >&2; exit 1; }
TMP="$(mktemp "$OUT_DIR/.network-snapshot.XXXXXX.json")"
trap 'rm -f "$TMP"' EXIT

curl -fsS --max-time 8 --retry 2 --retry-delay 1 "$API" -o "$TMP"

python3 - "$TMP" "$OUT" <<'PY'
import json, os, re, sys

src, dst = sys.argv[1], sys.argv[2]
TOP_KEYS = {"updated_at", "online_edges", "active_regions", "relay_mode", "regions"}
REGION_KEYS = {"code", "label", "count"}
REGION_CODES = {"APAC", "EU", "NA", "OTHER"}
RELAY_MODES = {"official-n0", "self-hosted"}

def count(value):
    return type(value) is int and 0 <= value <= 1_000_000

with open(src, encoding="utf-8") as f:
    data = json.load(f)

if not isinstance(data, dict) or set(data) != TOP_KEYS:
    raise ValueError("unexpected top-level fields")
if not isinstance(data["updated_at"], str) or not re.match(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", data["updated_at"]
):
    raise ValueError("invalid updated_at")
if not count(data["online_edges"]) or not count(data["active_regions"]):
    raise ValueError("invalid counters")
if data["relay_mode"] not in RELAY_MODES:
    raise ValueError("invalid relay_mode")
regions = data["regions"]
if not isinstance(regions, list) or len(regions) < 3:
    raise ValueError("invalid regions")
seen = set()
active = 0
for item in regions:
    if not isinstance(item, dict) or set(item) != REGION_KEYS:
        raise ValueError("invalid region entry")
    if item["code"] not in REGION_CODES or item["code"] in seen:
        raise ValueError("invalid or duplicate region code")
    if not isinstance(item["label"], str) or not item["label"]:
        raise ValueError("invalid region label")
    if not count(item["count"]):
        raise ValueError("invalid region count")
    seen.add(item["code"])
    if item["count"] > 0:
        active += 1
if active != data["active_regions"] or data["active_regions"] > data["online_edges"]:
    raise ValueError("inconsistent aggregate counters")

canonical = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
with open(src, "w", encoding="utf-8") as f:
    f.write(canonical)
os.chmod(src, 0o644)
os.replace(src, dst)
PY
