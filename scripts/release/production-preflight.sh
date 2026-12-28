#!/usr/bin/env bash
# Production release gate preflight (fail-closed).
#
# Checks the physical production-release inputs that cannot be verified by CI:
#   TLS/mTLS material matching the production FQDN, 0600 secrets, non-placeholder
#   production config, release signing key matching the pinned client public key,
#   backup passphrase, site canonical/og:url and legal-entity placeholders,
#   signed release verification, backup/restore drill output and G1 gate record.
#
# Never prints secret values. Any FAIL or BLOCKED exits 1.
#
# Usage:
#   MEOW_RELEASE_SIGNING_KEY=<pem-or-path> MEOW_BACKUP_PASSPHRASE=<pass> \
#   bash scripts/release/production-preflight.sh \
#     --controller-config /etc/meow-controller/controller.json \
#     --fqdn cp.example.com \
#     --site-dir platform-site \
#     --dist-dir dist --release-tag v0.30.0 --pubkey dist/release-public-key.pem \
#     --g1-results /secure/g1-gate-results.md \
#     --drill-log /secure/drill-backup-restore.log
set -uo pipefail

PINNED_RELEASE_PUBLIC_KEY_HEX="f14119d33a3d454b2bf7714c8749fd1779fb0aa58bf132c414e60bfccf555573"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

CONFIG=""
FQDN=""
SITE_DIR=""
DIST_DIR=""
RELEASE_TAG=""
PUBKEY=""
G1_RESULTS=""
DRILL_LOG=""

usage() {
  cat >&2 <<'EOF'
Usage: production-preflight.sh --controller-config <path> --fqdn <domain>
    [--site-dir <dir>] [--dist-dir <dir> --release-tag <tag> --pubkey <pem>]
    [--g1-results <path>] [--drill-log <path>]

Requires env: MEOW_RELEASE_SIGNING_KEY, MEOW_BACKUP_PASSPHRASE
EOF
  exit 2
}

while (($# > 0)); do
  case "$1" in
    --controller-config) CONFIG="${2:-}"; shift 2 ;;
    --fqdn) FQDN="${2:-}"; shift 2 ;;
    --site-dir) SITE_DIR="${2:-}"; shift 2 ;;
    --dist-dir) DIST_DIR="${2:-}"; shift 2 ;;
    --release-tag) RELEASE_TAG="${2:-}"; shift 2 ;;
    --pubkey) PUBKEY="${2:-}"; shift 2 ;;
    --g1-results) G1_RESULTS="${2:-}"; shift 2 ;;
    --drill-log) DRILL_LOG="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown option: $1" >&2; usage ;;
  esac
done

[[ -n "$CONFIG" && -n "$FQDN" ]] || usage
[[ -f "$CONFIG" ]] || { echo "config not found: $CONFIG" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 2; }
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 2; }

PASS_COUNT=0
FAIL_COUNT=0
BLOCKED_COUNT=0

report() {
  local status="$1" id="$2" detail="$3"
  printf '[%s] %s: %s\n' "$status" "$id" "$detail"
  case "$status" in
    PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
    BLOCKED) BLOCKED_COUNT=$((BLOCKED_COUNT + 1)) ;;
  esac
}

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

# --- 1. Parse production config without printing secrets --------------------
python3 - "$CONFIG" "$FQDN" > "$TMPDIR_WORK/config-facts" <<'PY'
import json, os, re, sys
cfg_path, fqdn = sys.argv[1], sys.argv[2]
data = json.load(open(cfg_path, encoding="utf-8"))
files, envs, domains = [], [], []

def walk(node):
    if isinstance(node, dict):
        if set(node.keys()) == {"file"} and isinstance(node["file"], str):
            files.append(node["file"])
        elif set(node.keys()) == {"env"} and isinstance(node["env"], str):
            envs.append(node["env"])
        for k, v in node.items():
            if isinstance(v, (str,)) and any(t in v for t in (".example", "REPLACE_WITH", "待填写")):
                domains.append(f"{k}={v}")
            walk(v)
    elif isinstance(node, list):
        for item in node:
            walk(item)

walk(data)
print("TLS_CERT=" + str(data.get("https", {}).get("cert", "")))
print("TLS_KEY=" + str(data.get("https", {}).get("key", "")))
print("MTLS_CA=" + str(data.get("agent_mtls", {}).get("ca_cert", "")))
print("MTLS_CERT=" + str(data.get("agent_mtls", {}).get("cert", "")))
print("MTLS_KEY=" + str(data.get("agent_mtls", {}).get("key", "")))
print("MTLS_SERVER_NAME=" + str(data.get("agent_mtls", {}).get("server_name", "")))
print("GATEWAY_ID=" + str(data.get("billing", {}).get("experience", {}).get("self_invite_gateway_id", "")))
print("PORTAL_ENDPOINT=" + str(data.get("billing", {}).get("consumption", {}).get("portal_endpoint", "")))
for f in sorted(set(files)):
    print("SECRET_FILE=" + f)
for e in sorted(set(envs)):
    print("SECRET_ENV=" + e)
for d in sorted(set(domains)):
    print("PLACEHOLDER=" + d)
PY

get_fact() {
  local key="$1"
  python3 - "$TMPDIR_WORK/config-facts" "$key" <<'PY'
import sys
key = sys.argv[2] + "="
for line in open(sys.argv[1], encoding="utf-8"):
    if line.startswith(key):
        sys.stdout.write(line[len(key):].rstrip("\n"))
        break
PY
}

all_facts() {
  local key="$1"
  python3 - "$TMPDIR_WORK/config-facts" "$key" <<'PY'
import sys
prefix = sys.argv[2] + "="
for line in open(sys.argv[1], encoding="utf-8"):
    if line.startswith(prefix):
        print(line[len(prefix):].rstrip("\n"))
PY
}

mode_of() {
  python3 - "$1" <<'PY'
import os, sys
try:
    print(f"{os.stat(sys.argv[1]).st_mode & 0o777:03o}")
except OSError:
    print("missing")
PY
}

cert_matches() {
  local cert="$1" name="$2"
  [[ -f "$cert" ]] || return 1
  openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1 || return 1
  openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null \
    | tr ',' '\n' | sed 's/^[[:space:]]*//' | cut -d: -f2- \
    | grep -ixF -- "$name" >/dev/null 2>&1 || return 1
}

# --- 2. TLS / mTLS material -------------------------------------------------
TLS_CERT="$(get_fact TLS_CERT)"
TLS_KEY="$(get_fact TLS_KEY)"
MTLS_CA="$(get_fact MTLS_CA)"
MTLS_CERT="$(get_fact MTLS_CERT)"
MTLS_KEY="$(get_fact MTLS_KEY)"
MTLS_NAME="$(get_fact MTLS_SERVER_NAME)"

for pair in "HTTPS_CERT:$TLS_CERT" "HTTPS_KEY:$TLS_KEY" "MTLS_CA:$MTLS_CA" "MTLS_CERT:$MTLS_CERT" "MTLS_KEY:$MTLS_KEY"; do
  id="${pair%%:*}"
  path="${pair#*:}"
  if [[ -z "$path" || ! -f "$path" ]]; then
    report FAIL "$id" "证书/私钥文件缺失"
  elif [[ "$(mode_of "$path")" != "600" ]]; then
    report FAIL "$id" "权限不是 0600（实测 $(mode_of "$path")）"
  else
    report PASS "$id" "文件存在且权限 0600"
  fi
done

if cert_matches "$TLS_CERT" "$FQDN" && cert_matches "$MTLS_CERT" "$MTLS_NAME"; then
  report PASS "TLS_SAN" "HTTPS 证书匹配 ${FQDN}、mTLS 证书匹配 ${MTLS_NAME} 且未过期"
else
  report FAIL "TLS_SAN" "HTTPS 证书需含 SAN ${FQDN}，mTLS 证书需含 SAN ${MTLS_NAME} 且未过期"
fi

# --- 3. Placeholder and production identity ---------------------------------
PLACEHOLDERS="$(all_facts PLACEHOLDER)"
if [[ -n "$PLACEHOLDERS" ]]; then
  count="$(printf '%s\n' "$PLACEHOLDERS" | wc -l | tr -d ' ')"
  report FAIL "CONFIG_PLACEHOLDER" "配置中仍有 $count 处 *.example / REPLACE_WITH / 待填写"
else
  report PASS "CONFIG_PLACEHOLDER" "配置无占位域名或待填字段"
fi

GATEWAY_ID="$(get_fact GATEWAY_ID)"
if [[ "$GATEWAY_ID" =~ ^[0-9a-f]{64}$ ]] && [[ "$GATEWAY_ID" != 0000000000000000000000000000000000000000000000000000000000000000 ]]; then
  report PASS "SELF_INVITE_GATEWAY_ID" "64-hex 网关 edge id 已填写"
else
  report FAIL "SELF_INVITE_GATEWAY_ID" "必须为真实 64-hex 网关 edge id"
fi

PORTAL_ENDPOINT="$(get_fact PORTAL_ENDPOINT)"
if [[ -n "$PORTAL_ENDPOINT" && "$PORTAL_ENDPOINT" != *.example ]]; then
  report PASS "PORTAL_ENDPOINT" "消费入口已指向正式域名"
else
  report FAIL "PORTAL_ENDPOINT" "消费入口仍是占位或为空"
fi

# --- 4. Secrets: 0600 files and required env vars ---------------------------
SECRET_FILE_COUNT=0
SECRET_FILE_BAD=0
while IFS= read -r path; do
  [[ -n "$path" ]] || continue
  SECRET_FILE_COUNT=$((SECRET_FILE_COUNT + 1))
  [[ -f "$path" && "$(mode_of "$path")" == "600" ]] || SECRET_FILE_BAD=$((SECRET_FILE_BAD + 1))
done < <(all_facts SECRET_FILE)
if (( SECRET_FILE_COUNT > 0 && SECRET_FILE_BAD == 0 )); then
  report PASS "SECRET_FILES" "$SECRET_FILE_COUNT 个文件引用均存在且权限 0600"
else
  report FAIL "SECRET_FILES" "$SECRET_FILE_COUNT 个文件引用中有 $SECRET_FILE_BAD 个缺失或权限非 0600"
fi

SECRET_ENV_COUNT=0
SECRET_ENV_MISSING=0
while IFS= read -r name; do
  [[ -n "$name" ]] || continue
  SECRET_ENV_COUNT=$((SECRET_ENV_COUNT + 1))
  [[ -n "${!name:-}" ]] || SECRET_ENV_MISSING=$((SECRET_ENV_MISSING + 1))
done < <(all_facts SECRET_ENV)
if (( SECRET_ENV_MISSING == 0 )); then
  report PASS "SECRET_ENVS" "$SECRET_ENV_COUNT 个环境变量引用均已设置"
else
  report FAIL "SECRET_ENVS" "$SECRET_ENV_COUNT 个环境变量中有 $SECRET_ENV_MISSING 个未设置"
fi

# --- 5. Release signing key pinned to the client ----------------------------
if [[ -z "${MEOW_RELEASE_SIGNING_KEY:-}" ]]; then
  report BLOCKED "RELEASE_SIGNING_KEY" "未设置 MEOW_RELEASE_SIGNING_KEY（正式包严禁无签名）"
else
  KEY_FILE="$TMPDIR_WORK/release.key"
  if [[ -f "$MEOW_RELEASE_SIGNING_KEY" ]]; then
    cp "$MEOW_RELEASE_SIGNING_KEY" "$KEY_FILE"
  else
    printf '%s\n' "$MEOW_RELEASE_SIGNING_KEY" > "$KEY_FILE"
  fi
  chmod 600 "$KEY_FILE"
  ACTUAL_PUB="$(openssl pkey -in "$KEY_FILE" -pubout -outform DER 2>/dev/null | python3 -c 'import sys; print(sys.stdin.buffer.read()[-32:].hex())' 2>/dev/null || true)"
  if [[ "$ACTUAL_PUB" == "$PINNED_RELEASE_PUBLIC_KEY_HEX" ]]; then
    report PASS "RELEASE_SIGNING_KEY" "Ed25519 私钥与客户端内置公钥指纹一致"
  else
    report FAIL "RELEASE_SIGNING_KEY" "私钥与内置公钥不一致（客户端会验签失败；轮换需随新版本客户端一起发布）"
  fi
  unset ACTUAL_PUB
fi

if [[ -n "${MEOW_BACKUP_PASSPHRASE:-}" ]]; then
  report PASS "BACKUP_PASSPHRASE" "已设置备份加密口令（不打印值）"
else
  report BLOCKED "BACKUP_PASSPHRASE" "未设置 MEOW_BACKUP_PASSPHRASE"
fi

# --- 6. Site canonical / og:url / legal placeholders ------------------------
if [[ -n "$SITE_DIR" ]]; then
  if [[ ! -d "$SITE_DIR" ]]; then
    report FAIL "SITE_DIR" "官网目录不存在：$SITE_DIR"
  else
    SITE_BAD="$(python3 - "$SITE_DIR" <<'PY'
import glob, os, sys
root = sys.argv[1]
bad = []
for path in sorted(glob.glob(os.path.join(root, "*.html"))):
    text = open(path, encoding="utf-8", errors="replace").read()
    head = text.split("</head>", 1)[0]
    for tag in ('rel="canonical"', 'property="og:url"'):
        if tag not in head or ".example" in head:
            bad.append(os.path.basename(path) + ":" + tag)
terms = open(os.path.join(root, "terms.html"), encoding="utf-8", errors="replace").read()
sec10 = terms.split("疑问、投诉与联系", 1)[-1]
for token in ("待填写", "@miaonode.example", "统一社会信用代码 / 备案信息：</strong>待填写"):
    if token in sec10:
        bad.append("terms.html:" + token)
print("\n".join(bad))
PY
)"
    if [[ -z "$SITE_BAD" ]]; then
      report PASS "SITE_METADATA" "各页 canonical/og:url 与第 10 节主体占位已替换"
    else
      report FAIL "SITE_METADATA" "待补项：$(printf '%s' "$SITE_BAD" | tr '\n' ';' | cut -c1-180)"
    fi
  fi
else
  report BLOCKED "SITE_METADATA" "未指定 --site-dir（官网绝对地址与主体公示未核验）"
fi

# --- 7. Signed release ------------------------------------------------------
if [[ -n "$DIST_DIR" && -f "$PUBKEY" ]]; then
  VERIFY_ARGS=(--dir "$DIST_DIR" --pubkey "$PUBKEY")
  [[ -n "$RELEASE_TAG" ]] && VERIFY_ARGS+=(--tag "$RELEASE_TAG")
  if bash "$ROOT/scripts/release/verify-release.sh" "${VERIFY_ARGS[@]}" >/dev/null 2>&1; then
    report PASS "SIGNED_RELEASE" "首个带签名 Release 校验通过"
  else
    report FAIL "SIGNED_RELEASE" "verify-release.sh 失败（清单/签名/产物不一致）"
  fi
else
  report BLOCKED "SIGNED_RELEASE" "未提供 --dist-dir 与 --pubkey（未核验带签名 Release）"
fi

# --- 8. Backup/restore drill & G1 gate --------------------------------------
if [[ -n "$DRILL_LOG" && -f "$DRILL_LOG" ]] && grep -q 'DRILL OK' "$DRILL_LOG"; then
  report PASS "BACKUP_DRILL" "真实环境备份恢复演练记录含 DRILL OK"
else
  report BLOCKED "BACKUP_DRILL" "未提供含 DRILL OK 的演练输出（运行 drill-backup-restore.sh）"
fi

if [[ -n "$G1_RESULTS" && -f "$G1_RESULTS" ]] && python3 - "$G1_RESULTS" <<'PY'
import sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
line = next((l for l in text.splitlines() if "**G1（A 组 + B 组 S3/S9/S10/S11）**" in l), "")
sys.exit(0 if "PASS" in line else 1)
PY
then
  report PASS "G1_GATE" "G1 真机闸门结果记录判定为 PASS"
else
  report BLOCKED "G1_GATE" "未提供判定 PASS 的 G1 真机结果记录（见 g1-consumer-gate.md）"
fi

# --- Summary ----------------------------------------------------------------
printf '\nSUMMARY: PASS=%d FAIL=%d BLOCKED=%d\n' "$PASS_COUNT" "$FAIL_COUNT" "$BLOCKED_COUNT"
if (( FAIL_COUNT == 0 && BLOCKED_COUNT == 0 )); then
  echo "GATE: PASS"
  exit 0
fi
echo "GATE: NOT PASSED (fail-closed)"
exit 1
