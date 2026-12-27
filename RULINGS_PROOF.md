# Current proof and deployment-prep record

Applies to this working source generation only. Current status is
**NOT_DEPLOYED**, **NOT_AUDITED**, and **NOT_VERIFIED**. No deployment, gas,
signing, release, verification submission, audit commissioning, or legal
engagement was performed.

## Current local gates

- `forge build --sizes` plus `scripts/check_sizes.py` gates every deployable
  contract artifact from `src/` at EIP-170's 24,576-byte runtime limit.
- `python3 scripts/make_exact_match_packs.py --check` verifies that every
  standard-JSON source byte matches current `src/**/*.sol` and vendored
  OpenZeppelin source content, and verifies compiler settings/remapping and
  manifest hashes.
- `scripts/proof_gates.sh` also checks source claims, NOT_DEPLOYED status,
  pricing assertions, and trust-anchor boundaries.
- `.github/workflows/proof-gates.yml` runs size, pack, proof, unit/fuzz, and
  invariant-named test commands on pushes and pull requests.
- Exact command results for this change must be appended before the PR is
  opened; do not reuse stale results below or in earlier proof logs.

## Rulings inventory

See `RULINGS_15_34_PROOF.md` for the current implemented/remaining contract
inventory and `RULINGS_65C_77A.md` for later rulings. Earlier statements in
this file are superseded by those records. External UI/BAV repositories,
historical deployments, and prior audit or proof statements have not been
revalidated in this repository.

Exact-match PolygonScan/Sourcify submission remains blocked until a separately
approved deployment exists. No current address, deployed bytecode, or
verification result is claimed.
