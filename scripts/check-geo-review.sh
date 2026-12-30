#!/usr/bin/env bash
# Only temporary accounts, loopback peers and synthetic input. No running services needed.
set -euo pipefail
cd "$(dirname "$0")/.."
unset MEOW_GEO_REVIEW_DIR MEOW_GEO_PILOT_DIR MEOW_GEO_CHECK MEOW_TEST_REVIEW_CHILD
node --test crates/meow-controller/tests/console_ui_test.cjs
cargo test --offline --locked -p meow-controller --test e2e_accounts
cargo test --offline --locked -p meow-billing --example geo_review
cargo run --quiet --offline --locked -p meow-billing --example geo_review -- day docs/runbooks/geo-review-sample.json
bash scripts/check-geo-p2.sh
