# Stork rulings proof (11A) and verification prep (10A)

Proof applies only to the exact tree in the commit containing this file. Any code change makes it stale (11A). Prior deployed generation is NOT ruling-compliant and must not be described as verified or real-fund ready.

## Results at this tree (2026-12-26)
- forge test: 80 passed, 0 failed; forge build succeeded (lint warnings only).
- Sizes (runtime): DBPreceptPQWallet 17053, DBPreceptPermitRegistry 15812, StorkWalletFactory 40478, WOTSVerifier 2057 bytes.
- BLOCKER: factory exceeds 24576-byte EIP-170 limit; not deployable as-is. Needs separate-module/factory redesign decision (loophole 51).
- solc 0.8.24 (foundry.toml). Capture full settings before any deployment: forge config (optimizer, evm_version, bytecode_hash, remappings, libraries).
- Fuzz/invariant/mutant: not run; do not claim.

## Ruling status
1A+B present: successor precommitment; digest binds chain/wallet/userOpHash/index/current/next/next-commitment.
2A present: WOTS issuer with rotation/precommitment; no classical issuer EOA. MetaMask (50B) is never issuer/root.
3A present in source only: new generation plain source, not deployed.
4A site tranche: see stork-wallet repo.
5A present contract-side: syncState()/issuerSyncState(), SyncState/IssuerRotated events, replay digest sets.
6A present: permits pin spender/asset/recipient/cap/expiry at issuance; no first-use binding.
7B present: immutable free non-payable creation; no owner/fee setters.
8B site tranche. 9A PARTIAL/BLOCKER: standalone recovery-secret path remains pending Information Bank recovery policy (13C/14B/50A); do not claim complete.
10A prep only: exact-match PolygonScan verification required for every contract before real-fund onboarding/verified claims; Sourcify additional only. No submission made. Record constructor args for verifier(), registry(verifier,wallet,issuerPkHash,issuerSuccessorCommitment), wallet(entryPoint,verifier,registry,initialPkHash,successorCommitment,identityKeyHash), factory(entryPoint,verifier), plus deployed bytecode hash/size/margin at deployment time.
11A: this file; rerun compile/tests/size/settings for every HEAD and deployed bytecode.
12C: removed-path/NFT use excluded from launch core; NFT custody only; later modules via pinned permits, exact-match verification, proof. Existing removed-path/NFT code is non-launch.
13C/14B/50A+B: independent vaults, optional identity link (institutional tier requires link before funding/storage), BAV yearly subscription + per-data + gas for storage, recovery 7 of 21 roster incl. >=2 Body proofs, 25% biometric across 4 families; enrollment minimum open. Not implemented here; no operator custody/admin.
