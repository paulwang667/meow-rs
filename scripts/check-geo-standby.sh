#!/usr/bin/env bash
# No installation, external peers, approvals, or live environment.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
lab=deploy/controller/geo-lab
(cd "$lab" && python3 -B -m unittest test_standby test_infrastructure)
cargo build --locked --offline -p meow-controller --example geo_readonly -p meow-iroh --example geo_gateway_probe
examples="${CARGO_TARGET_DIR:-target}/debug/examples"
if [[ $# -eq 0 ]]; then
  work=$(mktemp -d "${TMPDIR:-/tmp}/geo-kit.XXXXXXXX")
  trap 'rm -rf -- "$work"' EXIT
  kit="$work/kit"
elif [[ $# -eq 1 ]]; then
  kit="$1"
else
  echo "Usage: $0 [new-private-kit-directory]" >&2
  exit 2
fi
manifest=$(python3 -B "$lab/standby.py" "$kit" --pack "$examples")
echo "$manifest"
digest=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["kit_sha256"])' <<<"$manifest")
python3 -EsB "$kit/runner/drill.py" "$digest"
