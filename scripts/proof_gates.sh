#!/usr/bin/env bash
set -euo pipefail
forge build --sizes --skip test > /tmp/sizes.txt
python3 scripts/check_sizes.py
! grep -RInE "function (removed-path|sendNFT|replaceStuck)|identityRecovery|impossible to lose|unhackable" src README.md
echo proof-gates-ok
grep -q ESTP9 ESTP9_ENGINE.md && grep -q NOT_DEPLOYED DEPLOYED_TRUTH.json
