#!/usr/bin/env bash
set -euo pipefail
forge build --sizes --skip test > /tmp/sizes.txt
python3 scripts/check_sizes.py
! grep -RInE "function (s[w]ap|sendNFT|replaceStuck)|identityRecovery|impossible to lose|unhackable" src README.md
echo proof-gates-ok
grep -q ESTP9 ESTP9_ENGINE.md && grep -q NOT_DEPLOYED DEPLOYED_TRUTH.json
# 64A gate: no vendor or external verifier authority/attestation path in code
! grep -RInE 'StateIdAttestation64|third-party|isAttested|attestationHash|StateIdAttested' src test script
grep -q '64A only (supersedes 64A+B)' src/modules/RulingsModules.sol
grep -q 'no vendor at all' RULINGS_58_60.md
