#!/usr/bin/env bash
# P2 acceptance. Offline Cargo cache and loopback sockets only.
set -euo pipefail
cd "$(dirname "$0")/.."
(
    cd deploy/controller/geo-shadow
    python3 -B -m unittest
)
node --test crates/meow-controller/tests/portal_ui_test.cjs

# Tests within a binary share process-global consumer auth and billing hooks.
test_suite() {
    cargo test --locked --offline "$@" -- --test-threads=1
}
test_suite -p meow-billing --lib --test account_api --test api
test_suite -p meow-iroh --lib --test e2e_geo_pilot --test e2e_geo_hello --test e2e_token_auth --test e2e_admission
test_suite -p meow-api --no-default-features --features iroh --lib iroh::tests
test_suite -p meow-controller --lib billing
