#!/usr/bin/env bash
# Only temporary accounts, loopback peers and synthetic input. No running services needed.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo test --offline --locked -p meow-billing --example geo_review
cargo run --quiet --offline --locked -p meow-billing --example geo_review -- day docs/runbooks/geo-review-sample.json
bash scripts/check-geo-p2.sh
