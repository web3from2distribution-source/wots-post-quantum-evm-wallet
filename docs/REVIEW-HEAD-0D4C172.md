# Smart contract review - exact HEAD 0d4c172

Reviewed HEAD: `0d4c172393220e5b53164cd71be5fd48e7de2fd7` (merge of PR #6,
R1A/R2A/R4). No deploy, gas, signing, contact, or spend was performed.

## Verdict

**NOT READY TO DEPLOY. Ready only as deployment-prep source.**

This is the intended truth, not a CI failure: `DEPLOYED_TRUTH.json` and the
main docs state `NOT_DEPLOYED`, and the source is `NOT_AUDITED`. Nothing in
this review authorizes deployment, real funds, or an audit/safety claim.

## Evidence at exact HEAD

| Check | Result |
| --- | --- |
| CI on main (merge commit) | proof-gates success, slither success |
| `forge test` | 40 passed, 0 failed, 0 skipped (5 suites) |
| `bash scripts/proof_gates.sh` | pass, incl. exact-match packs and R1A/R2A/R4 gate |
| EIP-170 sizes | 21 deploy artifacts gated; WalletDeployer 12,446, RegistryDeployer 11,005, StorkWalletFactory 4,521 runtime bytes; all deployable `src/` <= 24,576 (docs/CONTRACT-RUNTIME-SIZES.md) |
| Slither (`--fail-medium`, as CI) | exit 0; 29 contracts, 102 detectors, 47 results, none high/medium (fail-medium would have failed) |
| Manual dangerous-pattern scan | no `delegatecall`, `selfdestruct`, or `tx.origin` in `src/`/`script/`; value calls are in permit/entrypoint-gated paths reviewed in README security model |
| Deployment truth | `NOT_DEPLOYED`; historical factory flow archived old-generation only (R2A) |
| Legal | California governing-law state; counsel sets venue/arbitration later (R4) |

## Rulings (issues that block any future deploy)

- **REV-1 Audit freeze:** an independent audit must review a frozen commit
  hash; any contract change after audit restarts review. `NOT_AUDITED`
  remains until then.
- **REV-2 Counsel:** venue and arbitration are not chosen yet; counsel must
  set them before launch (R4). California governing law alone is not launch
  legal readiness.
- **REV-3 Slither residue:** 47 low/informational results must be triaged
  line-by-line in the audit package (accepted with rationale or fixed);
  `--fail-medium` green is not a clean bill.
- **REV-4 Size-gate ergonomics (fixed with this review):** standalone
  `check_sizes.py` after `forge test`/Slither could miss the script artifact
  because `out/` state changed; the checker now rebuilds with
  `forge build --sizes --skip test` when required artifacts are missing.
- **REV-5 Deploy ceremony:** any future deploy needs a new main-flow runbook
  in DEPLOY.md, updated `DEPLOYED_TRUTH.json`, fresh exact-match packs,
  key-ceremony evidence, and explicit authorization. The archived
  old-generation factory flow must not be followed.
- **REV-6 Immutability risk accepted explicitly:** no pause/rotate/kill
  switch; revocation is the only halt. Launch decision must record this.

## Ready verdict (bounded)

Ready to proceed to audit/legal prep at this HEAD. Not ready to deploy,
not ready for real funds, and not audited.
