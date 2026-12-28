#!/usr/bin/env bash
# Issue a self-signed CA, controller/agent certificates and out-of-band
# secrets for the production control plane (SEC-04 / CP-04).
#
# All private keys and token files are created with mode 0600 in a 0700
# directory; no secret is ever embedded in controller.json or agent.json,
# printed to stdout, or added to git. The generated configs use absolute
# paths so the daemons can be started from any working directory.
#
# Usage:
#   ./issue-material.sh [--out-dir DIR] [--server-name FQDN]
#                       [--agent-id ID] [--api-listen ADDR]
#                       [--agent-listen ADDR] [--agent-server ADDR]
#                       [--kernel-base-url URL] [--billing-state-dir DIR]
#                       [--days N] [--force] [--rotate-ca]
#
# Under systemd ProtectSystem=strict, --billing-state-dir MUST point to a
# directory listed in ReadWritePaths (e.g. /var/lib/meow-controller/billing);
# billing state files under /etc/... are read-only and fail closed on write.
#
# Defaults issue a local/loopback-ready set under ./local with SAN
# localhost + 127.0.0.1. For a real deployment pass the public FQDN:
#   ./issue-material.sh --out-dir /etc/meow-controller \
#     --server-name cp.example.com --agent-listen 0.0.0.0:9092 \
#     --kernel-base-url http://127.0.0.1:9090
#
# Re-issue agent/server leaves and secrets while KEEPING the existing CA:
#   ./issue-material.sh --out-dir /etc/meow-controller \
#     --server-name cp.example.com --agent-id edge-2 --force
# Replace the root CA as well (invalidates all previously issued certs):
#   ./issue-material.sh --out-dir /etc/meow-controller --rotate-ca --force
#
# Remote gateway settlement (P2-1): the billing section references
# secrets/ingest.token. On each separately deployed gateway export before
# starting the kernel:
#   MEOW_BILLING_ENDPOINT=https://<server-name>:9091
#   MEOW_BILLING_TOKEN_FILE=<out-dir>/secrets/ingest.token
#   MEOW_BILLING_CA_CERT=<out-dir>/tls/ca.pem
#   MEOW_BILLING_SPOOL=/var/lib/meow/billing-spool.json
#
# Edge ownership & agreements (P2-2): ownership history is stored in
# billing/ownership.json (0600, created on first bind/seed). Manage owners
# through /api/v1/billing/edges with operator/admin tokens; revoked or
# unbound edges are excluded from gateway dispatch.
#
# Risk guardrails (P2-3): limits live in billing.risk (see controller.json),
# and the identity graph persists to billing/identities.json (0600). Manage
# links through /api/v1/billing/risk/identities with operator (link) and admin
# (unlink) tokens. New accounts/edges earn pending provider points until the
# T+1 trust window matures them.
#
# Differentiated pricing (P2-4): the versioned rate table and current tier/
# region/quality inputs persist to billing/rates.json (0600). Manage cards with
# admin tokens via GET/POST/PUT/DELETE /api/v1/billing/rates; pricing inputs
# use PUT /api/v1/billing/pricing/{tiers,regions,quality}/{id} (admin for
# tiers/regions, operator for quality). Defaults keep the P1 flat rate.
#
# Authenticity & compliance (P2-5): the offline network table
# (billing.authenticity.network_table_file, JSON version 1 CIDR -> ASN/kind)
# and compliance policy persist to billing/authenticity.json (0600). Gateways
# report edge egress IPs to POST /api/v1/billing/ingest/edges/{edge_id}/egress
# with the ingest token; datacenter/proxy/duplicate egress and unaccepted terms
# make an edge ineligible (no dispatch/credit). Review and terms/policy changes
# use /api/v1/billing/compliance/* (viewer read, operator terms, admin review,
# policy and revoke). blocked_domains is pushed to gateways and enforced before
# billing. Populate the generated networks.json before enabling billing; empty
# or unmatched prefixes classify as unknown (fail-closed). Set
# require_verification=false only for legacy deployments.
#
# Operations (P2-6): billing.reconcile_interval_secs (default 300) runs a
# periodic audit-vs-ledger reconcile; differences raise a
# billing_reconcile_drift alert on GET /api/v1/alerts and a drift audit record
# (report-only, never auto-adjusted). billing.report_interval_secs (default
# 3600) emits the previous UTC day's deterministic daily report once per day
# (audit billing.report.daily); fetch it on demand from
# GET /api/v1/billing/reports/daily?day=YYYY-MM-DD. Scrape
# /api/v1/billing/metrics/prometheus for pending/mature, risk/compliance
# rejections and ingest failures; gateway /api/iroh/metrics/prometheus exposes
# spool backlog and ingest error counters. See docs/runbooks/billing.md.
#
# One-step onboarding (P3): admin issues a one-time invite with
# POST /api/v1/billing/invites (high-entropy code returned once; only its
# SHA-256 digest is stored in billing.invites_file, 0600). The end user runs
# `meow iroh-join <invite-url-or-code> --accept [--install-service]`, which
# generates a stable edge key, calls the public POST /api/v1/billing/join with
# its EndpointId, and saves ~/.meow/edge.json (0600) plus a per-edge egress
# report token. BillingRuntimeConfig.invites_file defaults to invites.json
# next to ledger.wal. Revoke invites with POST .../invites/{code_hash}/revoke.
# Requires: openssl (3.x), POSIX sh utilities.

set -euo pipefail

OUT_DIR="$(cd "$(dirname "$0")" && pwd)/local"
SERVER_NAME="localhost"
AGENT_ID="edge-1"
API_LISTEN="127.0.0.1:9091"
AGENT_LISTEN="127.0.0.1:9092"
AGENT_SERVER=""
KERNEL_BASE_URL="http://127.0.0.1:9090"
BILLING_STATE_DIR=""
DAYS=825
FORCE=0
ROTATE_CA=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --server-name) SERVER_NAME="$2"; shift 2 ;;
    --agent-id) AGENT_ID="$2"; shift 2 ;;
    --api-listen) API_LISTEN="$2"; shift 2 ;;
    --agent-listen) AGENT_LISTEN="$2"; shift 2 ;;
    --agent-server) AGENT_SERVER="$2"; shift 2 ;;
    --kernel-base-url) KERNEL_BASE_URL="$2"; shift 2 ;;
    --billing-state-dir) BILLING_STATE_DIR="$2"; shift 2 ;;
    --days) DAYS="$2"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --rotate-ca) ROTATE_CA=1; FORCE=1; shift ;;
    -h|--help)
      sed -n '2,85p' "$0"
      exit 0
      ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }
[[ -n "$BILLING_STATE_DIR" ]] || BILLING_STATE_DIR="${OUT_DIR}/billing"
[[ "$DAYS" =~ ^[0-9]+$ ]] && (( DAYS > 0 )) || { echo "--days must be a positive integer" >&2; exit 2; }
[[ "$AGENT_ID" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "--agent-id contains unsafe characters" >&2; exit 2; }
[[ "$SERVER_NAME" =~ ^[A-Za-z0-9.:_-]+$ ]] || { echo "--server-name contains unsafe characters" >&2; exit 2; }

if [[ -z "$AGENT_SERVER" ]]; then
  # 0.0.0.0 / :: are bind addresses, not dial targets.
  AGENT_SERVER="${AGENT_LISTEN/0.0.0.0/127.0.0.1}"
  AGENT_SERVER="${AGENT_SERVER/\[::\]/[::1]}"
fi

mkdir -p "$OUT_DIR/secrets"
chmod 700 "$OUT_DIR" "$OUT_DIR/secrets"
umask 077

CA_PEM="$OUT_DIR/ca.pem"
CA_KEY="$OUT_DIR/ca.key"
SERVER_PEM="$OUT_DIR/server.pem"
SERVER_KEY="$OUT_DIR/server.key"
AGENT_PEM="$OUT_DIR/agent.pem"
AGENT_KEY="$OUT_DIR/agent.key"
CTRL_JSON="$OUT_DIR/controller.json"
AGENT_JSON="$OUT_DIR/agent.json"

if [[ -e "$CA_PEM" && -e "$CA_KEY" ]]; then
  if (( ROTATE_CA == 1 )); then
    echo "rotating root CA in $OUT_DIR (all existing certificates will be invalidated)"
  elif (( FORCE == 0 )); then
    echo "existing issuance in $OUT_DIR; pass --force to reissue leaves/secrets (keeping CA) or --rotate-ca" >&2
    exit 1
  else
    echo "keeping existing CA in $OUT_DIR"
  fi
elif [[ -e "$CA_PEM" || -e "$CA_KEY" ]]; then
  echo "incomplete CA material in $OUT_DIR; pass --rotate-ca to regenerate" >&2
  exit 1
fi

# --- Root CA (ECDSA P-256) -------------------------------------------------
if [[ ! -e "$CA_PEM" || "$ROTATE_CA" -eq 1 ]]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "$CA_KEY"
  openssl req -new -x509 -key "$CA_KEY" -sha256 -days "$(( DAYS * 2 ))" \
    -subj "/CN=meow-control-plane-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -out "$CA_PEM"
fi

# --- Controller server leaf (serverAuth, SAN) ------------------------------
if [[ "$SERVER_NAME" =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then
  SAN="IP:${SERVER_NAME},IP:127.0.0.1"
elif [[ "$SERVER_NAME" == "localhost" ]]; then
  SAN="DNS:localhost,IP:127.0.0.1"
else
  SAN="DNS:${SERVER_NAME},DNS:localhost,IP:127.0.0.1"
fi

openssl ecparam -name prime256v1 -genkey -noout -out "$SERVER_KEY"
openssl req -new -key "$SERVER_KEY" -subj "/CN=${SERVER_NAME}" \
  -out "$OUT_DIR/server.csr"
cat > "$OUT_DIR/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=${SAN}
authorityKeyIdentifier=keyid:always
EOF
openssl x509 -req -in "$OUT_DIR/server.csr" -CA "$CA_PEM" -CAkey "$CA_KEY" \
  -CAserial "$OUT_DIR/ca.srl" -CAcreateserial -days "$DAYS" -sha256 \
  -extfile "$OUT_DIR/server.ext" -out "$OUT_DIR/server.leaf.pem"
cat "$OUT_DIR/server.leaf.pem" "$CA_PEM" > "$SERVER_PEM"

# --- Agent client leaf (clientAuth) ----------------------------------------
openssl ecparam -name prime256v1 -genkey -noout -out "$AGENT_KEY"
openssl req -new -key "$AGENT_KEY" -subj "/CN=${AGENT_ID}" \
  -out "$OUT_DIR/agent.csr"
cat > "$OUT_DIR/agent.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=DNS:${AGENT_ID}
authorityKeyIdentifier=keyid:always
EOF
openssl x509 -req -in "$OUT_DIR/agent.csr" -CA "$CA_PEM" -CAkey "$CA_KEY" \
  -CAserial "$OUT_DIR/ca.srl" -CAcreateserial -days "$DAYS" -sha256 \
  -extfile "$OUT_DIR/agent.ext" -out "$OUT_DIR/agent.leaf.pem"
cat "$OUT_DIR/agent.leaf.pem" "$CA_PEM" > "$AGENT_PEM"

# --- Out-of-band secrets (0600, never in JSON) -----------------------------
for name in admin.token viewer.token "${AGENT_ID}.token" controller.token ingest.token; do
  openssl rand -hex 32 > "$OUT_DIR/secrets/$name"
  chmod 600 "$OUT_DIR/secrets/$name"
done

# Fail-closed offline network table placeholder; populate CIDR -> ASN/kind
# entries before enabling billing (see the header).
cat > "$OUT_DIR/networks.json" <<'EOF'
{
  "version": 1,
  "entries": []
}
EOF

# --- Filled-in runtime configs (absolute paths, no inline secrets) ---------
cat > "$CTRL_JSON" <<EOF
{
  "listen": "${API_LISTEN}",
  "https": {
    "enabled": true,
    "cert": "${SERVER_PEM}",
    "key": "${SERVER_KEY}",
    "min_tls_version": "tls13"
  },
  "agent_mtls": {
    "enabled": true,
    "listen": "${AGENT_LISTEN}",
    "ca_cert": "${CA_PEM}",
    "cert": "${SERVER_PEM}",
    "key": "${SERVER_KEY}",
    "server_name": "${SERVER_NAME}"
  },
  "tokens": [
    {
      "id": "admin-1",
      "name": "Ops admin",
      "role": "admin",
      "token": { "file": "$OUT_DIR/secrets/admin.token" }
    },
    {
      "id": "viewer-1",
      "name": "Read-only dashboard",
      "role": "viewer",
      "token": { "file": "$OUT_DIR/secrets/viewer.token" }
    }
  ],
  "kernel_endpoints": [
    {
      "instance_id": "${AGENT_ID}",
      "base_url": "${KERNEL_BASE_URL}",
      "secret": { "file": "$OUT_DIR/secrets/${AGENT_ID}.token" },
      "timeout_ms": 10000
    }
  ],
  "heartbeat_ttl_ms": 30000,
  "drift_interval_secs": 60,
  "health_sweep_interval_secs": 15,
  "maintenance_window": { "start_hour": 0, "end_hour": 24 },
  "billing": {
    "enabled": false,
    "wal_dir": "${BILLING_STATE_DIR}",
    "queue_capacity": 8192,
    "sweep_interval_secs": 60,
    "reconcile_interval_secs": 300,
    "report_interval_secs": 3600,
    "ingest_token": { "file": "$OUT_DIR/secrets/ingest.token" },
    "ownership_file": "$BILLING_STATE_DIR/ownership.json",
    "identities_file": "$BILLING_STATE_DIR/identities.json",
    "rates_file": "$BILLING_STATE_DIR/rates.json",
    "authenticity_file": "$BILLING_STATE_DIR/authenticity.json",
    "invites_file": "$BILLING_STATE_DIR/invites.json",
    "authenticity": {
      "require_verification": true,
      "terms_version": "residential-use-v1",
      "blocked_domains": [],
      "network_table_file": "$OUT_DIR/networks.json"
    },
    "risk": {
      "per_edge_daily_credit_cap": 1000000,
      "per_account_daily_reserve_cap": 1000000,
      "max_tunnel_billable_bytes": 17179869184,
      "max_concurrent_tunnels": 64,
      "velocity_window_ms": 60000,
      "max_settlements_per_window": 30,
      "circular_window_ms": 600000,
      "burst_bytes_threshold": 1073741824,
      "trust_freeze_ms": 86400000
    },
    "edge_owners": [],
    "grants": []
  }
}
EOF

cat > "$AGENT_JSON" <<EOF
{
  "instance_id": "${AGENT_ID}",
  "name": "Home PC 1",
  "server": "${AGENT_SERVER}",
  "tls": {
    "ca_cert": "${CA_PEM}",
    "cert": "${AGENT_PEM}",
    "key": "${AGENT_KEY}",
    "server_name": "${SERVER_NAME}"
  },
  "controller": {
    "base_url": "${KERNEL_BASE_URL}",
    "secret": { "file": "$OUT_DIR/secrets/controller.token" }
  },
  "tags": { "region": "ap-east", "role": "edge" },
  "heartbeat_interval_secs": 10,
  "metrics_interval_secs": 15,
  "reconnect_backoff_ms": 1000
}
EOF

# --- Self-check: chain validity, private key integrity, permissions --------
openssl verify -CAfile "$CA_PEM" "$OUT_DIR/server.leaf.pem" >/dev/null
openssl verify -CAfile "$CA_PEM" "$OUT_DIR/agent.leaf.pem" >/dev/null
openssl pkey -in "$CA_KEY" -noout -check >/dev/null
openssl pkey -in "$SERVER_KEY" -noout -check >/dev/null
openssl pkey -in "$AGENT_KEY" -noout -check >/dev/null
for f in "$CA_KEY" "$SERVER_KEY" "$AGENT_KEY" "$OUT_DIR/secrets/"*; do
  [[ "$(stat -f '%Lp' "$f" 2>/dev/null || stat -c '%a' "$f")" == "600" ]] || {
    echo "insecure permissions on $f" >&2; exit 1;
  }
done

# Intermediate CSR/ext/leaf files are not needed at runtime.
rm -f "$OUT_DIR/server.csr" "$OUT_DIR/server.ext" "$OUT_DIR/server.leaf.pem" \
      "$OUT_DIR/agent.csr" "$OUT_DIR/agent.ext" "$OUT_DIR/agent.leaf.pem"
chmod 600 "$CTRL_JSON" "$AGENT_JSON" "$OUT_DIR/ca.srl"

echo "Issued CA + certificates + secrets in $OUT_DIR"
echo "  CA fingerprint: $(openssl x509 -in "$CA_PEM" -noout -fingerprint -sha256)"
echo "  server SAN:     ${SAN}"
echo "  agent id:       ${AGENT_ID}"
echo "  controller:     $CTRL_JSON"
echo "  agent:          $AGENT_JSON"
echo "  secrets:        $OUT_DIR/secrets/ (0600)"
echo "Start: meow-controller --config $CTRL_JSON"
echo "       meow-cp-agent --config $AGENT_JSON"
