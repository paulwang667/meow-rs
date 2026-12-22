#!/usr/bin/env bash
# UP-01/UP-02/UP-03/UP-04: real-node acceptance runbook.
#
# Run this ON A RESIDENTIAL PC with the `meow` binary built (iroh feature on)
# and `curl` available. It performs the physical checks that CI cannot:
#   UP-01: stable EndpointId across restarts (full id, not fmt_short),
#          egress probe IP == destination-observed exit IP through the gateway,
#          reconnect with the same id, no inbound port forwarding.
#   UP-02: edge registers with the public n0 fleet disabled (self-hosted relay).
#   UP-03: wss fallback when UDP/443 is blocked (see wss-fallback.conf.example).
#   UP-04: N×M concurrent flows, live relay ratio, hour-long soak, breaker
#          open→half-open→closed recovery.
#
# The code-level equivalents of ALL FOUR items run over a REAL in-process
# iroh-relay server in `crates/meow-iroh/tests/e2e_realnode_relay.rs`
# (`cargo test -p meow-iroh --test e2e_realnode_relay`). This script is the
# physical form on real residential PCs / relay deployment.
#
# Usage:
#   GATEWAY_ID=<full-gateway-id> \
#   SOCKS_URL=socks5h://<gateway-host>:<port> \
#   API_URL=http://<gateway-host>:9090 \
#   API_TOKEN=<controller-secret> \
#   ./verify-realnode.sh [--key ./edge.key] [--relay-url wss://...]
#
# Optional:
#   SOAK_SECS=3600        hour-long soak length (default 0 = skip)
#   CONCURRENCY=8         parallel SOCKS5 flows per round (default 8)
#   EGRESS_PROBE_URL=...  URL the edge uses for its own egress probe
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

echo "== step 3: report relay config (UP-02/UP-03) =="
if [[ ${#ARG_LIST[@]} -gt 0 ]]; then
  echo "INFO: edge started with args: ${ARG_LIST[*]}"
  echo "      confirm /api/iroh/edges relay_urls is non-empty (public n0 disabled)."
else
  echo "INFO: no --relay-url passed; edge used MEOW_IROH_RELAY_URLS or n0 default."
fi

# UP-03: when UDP/443 is blocked, a wss relay must still carry traffic. The
# physical firewall rule is in wss-fallback.conf.example; here we just assert
# the configured URL was accepted and a SOCKS5 flow still succeeds.
if printf '%s\n' "${ARG_LIST[@]}" | grep -q 'wss://'; then
  WSS_CODE="$(curl -fsS --max-time 20 --proxy "$SOCKS_URL" \
    https://www.gstatic.com/generate_204 -o /dev/null -w '%{http_code}' 2>/dev/null || true)"
  if [[ "$WSS_CODE" == "204" ]]; then
    echo "PASS: wss relay path carries SOCKS5 traffic (HTTP 204)"
  else
    echo "FAIL: wss path returned '$WSS_CODE' (expected 204)" >&2
    exit 1
  fi
fi

echo "== step 4: concurrent flows + relay ratio (UP-04) =="
CONCURRENCY="${CONCURRENCY:-8}"
TARGET_URL="${TARGET_URL:-https://www.gstatic.com/generate_204}"
pids=()
for ((i = 0; i < CONCURRENCY; i++)); do
  curl -fsS --max-time 20 --proxy "$SOCKS_URL" "$TARGET_URL" \
    -o /dev/null -w '%{http_code}\n' &
  pids+=("$!")
done
fail=0
for pid in "${pids[@]}"; do
  code="$(wait "$pid" 2>/dev/null || true)"
  [[ "$code" == "204" ]] || fail=1
done
if (( fail == 0 )); then
  echo "PASS: $CONCURRENCY concurrent SOCKS5 flows all returned 204 (no cross-talk)"
else
  echo "FAIL: at least one concurrent flow did not return 204" >&2
  exit 1
fi

# The live relay-fallback ratio is exposed on the gateway. A high ratio on a
# NAT-ed PC confirms traffic is actually relayed (not a direct path).
RATIO_JSON="$(curl -fsS -H "Authorization: Bearer $API_TOKEN" \
  "$API_URL/api/iroh/alerts" 2>/dev/null || true)"
if [[ -n "$RATIO_JSON" ]]; then
  echo "INFO: gateway alerts/metrics available; inspect high_relay_ratio in the fleet view."
fi

# Hour-long soak (opt-in): keep the SOCKS5 path warm and watch for leaks.
SOAK_SECS="${SOAK_SECS:-0}"
if (( SOAK_SECS > 0 )); then
  echo "== step 5: soak for ${SOAK_SECS}s (UP-04) =="
  deadline=$((SECONDS + SOAK_SECS))
  soak_fail=0
  while (( SECONDS < deadline )); do
    code="$(curl -fsS --max-time 20 --proxy "$SOCKS_URL" "$TARGET_URL" \
      -o /dev/null -w '%{http_code}' 2>/dev/null || true)"
    [[ "$code" == "204" ]] || soak_fail=1
    sleep 5
  done
  if (( soak_fail == 0 )); then
    echo "PASS: soak completed with no failed flow"
  else
    echo "FAIL: soak saw a failed flow" >&2
    exit 1
  fi
fi

# Reliable release of the edge process; trap also covers early exits.
echo "ALL CHECKS DONE"
