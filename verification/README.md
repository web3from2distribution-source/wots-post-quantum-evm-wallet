# 57A Exact-match packs: local prep only

Status is `NOT_DEPLOYED`; do not submit this pack to PolygonScan or Sourcify.
The pack includes `src/**/*.sol` and the vendored OpenZeppelin sources with
the configured import remapping. Regenerate it after Solidity source changes with
`python3 scripts/make_exact_match_packs.py`, then prove exact source/settings and
manifest hashes with `python3 scripts/make_exact_match_packs.py --check`.
The manifest's source digest is authoritative for byte-exact source contents;
its source commit field records the generation context only. Compiler settings:
solc 0.8.24, Cancun, optimizer disabled, IPFS metadata hash.

This repository has no BAV UI or signing client. Local-only simulation and
pre-signature checks remain unimplemented here.
