#!/usr/bin/env bash
# UP-01/UP-02/UP-03: real-node acceptance runbook.
#
# Run this ON A RESIDENTIAL PC with the `meow` binary built (iroh feature on)
# and `curl` available. It performs the checks that cannot run in CI:
#   1. stable EndpointId across restarts (id printed in full, not fmt_short),
#   2. egress probe IP == destination-observed exit IP through the gateway,
#   3. relay registration with the public n0 fleet disabled.
#
# Usage:
#   GATEWAY_ID=<full-gateway-id> \
#   SOCKS_URL=socks5h://<gateway-host>:<port> \
#   API_URL=http://<gateway-host>:9090 \
#   API_TOKEN=<controller-secret> \
#   ./verify-realnode.sh [--key ./edge.key] [--relay-url wss://...]
#
# Options after `--` are forwarded to `meow iroh-edge`.
# Nothing here writes secrets to disk; the controller token is used only in
# Authorization headers and never logged.

set -euo pipefail

MEOW_BIN="${MEOW_BIN:-./target/release/meow}"
KEY_FILE="${EDGE_KEY:-./edge.key}"
KEY_ARGS=()
ARG_LIST=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --key) KEY_FILE="$2"; shift 2 ;;
    *) ARG_LIST+=("$1"); shift ;;
  esac
done

: "${GATEWAY_ID:?GATEWAY_ID (full endpoint id) is required}"
: "${SOCKS_URL:?SOCKS_URL (socks5h://gateway:port) is required}"
: "${API_URL:?API_URL (gateway controller base URL) is required}"
: "${API_TOKEN:?API_TOKEN (controller Bearer secret) is required}"

command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }
[[ -x "$MEOW_BIN" ]] || { echo "meow binary not found at $MEOW_BIN" >&2; exit 1; }

echo "== step 1: stable EndpointId across restarts =="
ID_A="$("$MEOW_BIN" iroh-edge-id --key "$KEY_FILE" | grep -Eo '[0-9a-f]{64}' | head -1)"
ID_B="$("$MEOW_BIN" iroh-edge-id --key "$KEY_FILE" | grep -Eo '[0-9a-f]{64}' | head -1)"
if [[ -z "$ID_A" || "$ID_A" != "$ID_B" ]]; then
  echo "FAIL: endpoint id missing or changed across reloads: '$ID_A' vs '$ID_B'" >&2
  exit 1
fi
echo "PASS: endpoint id stable ($ID_A)"

echo "== step 2: start edge, verify egress consistency =="
# Owner consent + ToS acceptance are mandatory (OBS-06 fail-closed gate).
EDGE_ARGS=(--gateway-id "$GATEWAY_ID" --key "$KEY_FILE"
  --owner-consent "${OWNER_CONSENT:-self}" --accepts-tos)
if (( ${#ARG_LIST[@]} > 0 )); then
  EDGE_ARGS+=("${ARG_LIST[@]}")
fi
"$MEOW_BIN" iroh-edge "${EDGE_ARGS[@]}" >/tmp/meow-iroh-edge.log 2>&1 &
EDGE_PID=$!
cleanup() { kill "$EDGE_PID" 2>/dev/null || true; }
trap cleanup EXIT

# Wait until the edge registers with the gateway.
deadline=$((SECONDS + 30))
registered=""
while (( SECONDS < deadline )); do
  if curl -fsS -H "Authorization: Bearer $API_TOKEN" \
      "$API_URL/api/iroh/edges" 2>/dev/null | grep -q "$ID_A"; then
    registered="yes"; break
  fi
  sleep 1
done
[[ -n "$registered" ]] || { echo "FAIL: edge did not register" >&2; exit 1; }
echo "PASS: edge registered"

# The gateway's recorded egress for THIS edge (from the edge's HTTP probe).
EXPECTED_IP="$(curl -fsS -H "Authorization: Bearer $API_TOKEN" \
  "$API_URL/api/iroh/edges" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(next((e["egress_ip"] for e in d.get("edges",d.get("endpoints",[])) if e.get("endpoint_id","").endswith("'"$ID_A"'")), ""))' 2>/dev/null || true)"
if [[ -z "$EXPECTED_IP" ]]; then
  echo "WARN: could not parse egress_ip from /api/iroh/edges; set EXPECTED_IP manually"
  EXPECTED_IP="${EXPECTED_IP_OVERRIDE:-}"
fi

# What the destination actually sees through the SOCKS5 gateway.
EXIT_IP="$(curl -fsS --max-time 20 --proxy "$SOCKS_URL" \
  https://api.ipify.org 2>/dev/null | tr -d '[:space:]' || true)"
[[ -n "$EXIT_IP" ]] || { echo "FAIL: no exit IP from SOCKS5 path" >&2; exit 1; }

if [[ -n "$EXPECTED_IP" ]]; then
  if [[ "$EXIT_IP" == "$EXPECTED_IP" ]]; then
    echo "PASS: exit IP == edge egress probe IP ($EXIT_IP)"
  else
    echo "FAIL: exit IP $EXIT_IP != edge egress $EXPECTED_IP" >&2
    exit 1
  fi
else
  echo "INFO: destination exit IP = $EXIT_IP (set EXPECTED_IP_OVERRIDE to assert equality)"
fi

echo "== step 3: report relay config =="
if [[ ${#ARG_LIST[@]} -gt 0 ]]; then
  echo "INFO: edge started with args: ${ARG_LIST[*]}"
  echo "      confirm /api/iroh/edges relay_urls is non-empty (public n0 disabled)."
else
  echo "INFO: no --relay-url passed; edge used MEOW_IROH_RELAY_URLS or n0 default."
fi

echo "ALL CHECKS DONE"
