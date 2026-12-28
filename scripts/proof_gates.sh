#!/usr/bin/env bash
set -euo pipefail
forge build --sizes --skip test > /tmp/sizes.txt
python3 scripts/check_sizes.py
python3 tests/test_legal_copy.py
python3 scripts/make_exact_match_packs.py --check
! grep -RInE "function (s[w]ap|sendNFT|replaceStuck)|identityRecovery|impossible to lose|unhackable" src README.md
echo proof-gates-ok
grep -q ESTP9 ESTP9_ENGINE.md && grep -q NOT_DEPLOYED DEPLOYED_TRUTH.json
! grep -RInE '0\.15[[:space:]]*/?[[:space:]]*GB[[:space:]]*/?[[:space:]]*month|1\.80|per[- ]month storage|monthly storage' src test README.md DEPLOY.md docs verification RULINGS_PROOF.md RULINGS_15_34_PROOF.md RULINGS_58_60.md RULINGS_65C_77A.md LOOPHOLES.md ESTP9_ENGINE.md
grep -q 'MICRO_USD_PER_GB_YEAR=450000' src/modules/RulingsModules.sol
grep -qi 'no refunds' README.md
grep -qi 'tax included' README.md
# 64A gate: no vendor or external verifier authority/attestation path in code
! grep -RInE 'StateIdAttestation64|third-party|isAttested|attestationHash|StateIdAttested' src test script
grep -q '64A only (supersedes 64A+B)' src/modules/RulingsModules.sol
grep -q 'NOT_DEPLOYED' verification/MANIFEST.json
