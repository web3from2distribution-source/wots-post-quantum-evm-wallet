#!/usr/bin/env bash
set -euo pipefail
forge build --sizes --skip test > /tmp/sizes.txt
python3 scripts/check_sizes.py
! grep -RInE "function (swap|sendNFT|replaceStuck)|recoverySecret|impossible to lose|unhackable" src README.md
echo proof-gates-ok
