#!/usr/bin/env bash
# Only temporary accounts, loopback peers and synthetic input. No running services needed.
set -euo pipefail
cd "$(dirname "$0")/.."
unset MEOW_TEST_SOAK MEOW_TEST_TENANT MEOW_TEST_SECONDS MEOW_TEST_AUDIT_MIRROR MEOW_GEO_WITNESS_SOCKET MEOW_GEO_REVIEW_DIR MEOW_GEO_PILOT_DIR MEOW_GEO_CHECK MEOW_TEST_REVIEW_CHILD
node --test crates/meow-controller/tests/console_ui_test.cjs
if [[ "$(uname -s)" == Darwin || "$(uname -s)" == Linux ]]; then
    cargo build --offline --locked -p meow-billing --example geo_witness --example geo_review
    export GEO_TEST_BIN="$(cd "${CARGO_TARGET_DIR:-target}/debug/examples" && pwd)"
    (cd deploy/controller/geo-audit && python3 -B -m unittest -v)
    MEOW_TEST_AUDIT_MIRROR=1 cargo test --offline --locked -p meow-controller --test e2e_accounts geo_review_controller -- --nocapture
    MEOW_TEST_AUDIT_MIRROR=1 cargo test --offline --locked -p meow-billing --test account_api review_multi_subject_capacity -- --nocapture
    python3 -B scripts/check-geo-witness.py "${CARGO_TARGET_DIR:-target}/debug/examples/geo_witness"
fi
cargo test --offline --locked -p meow-controller --test e2e_accounts
cargo test --offline --locked -p meow-billing --example geo_review
cargo run --quiet --offline --locked -p meow-billing --example geo_review -- day docs/runbooks/geo-review-sample.json
bash scripts/check-geo-p2.sh
