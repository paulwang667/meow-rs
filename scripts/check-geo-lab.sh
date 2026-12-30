#!/usr/bin/env bash
# No cloud credentials, external hosts, dispatch or billing.
set -euo pipefail
cd "$(dirname "$0")/../deploy/controller"
(cd geo-shadow && python3 -B -m unittest)
(cd geo-lab && python3 -B -m unittest -v)
