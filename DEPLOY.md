# Deploying the WOTS Post-Quantum Wallet to Polygon

Complete Foundry project for the DBPrecept post-quantum ERC-4337 wallet.
Chain: **Polygon, chain ID 137, gas in POL.** No real funds until audited.

## Current flow - NOT_DEPLOYED (R2A)

The current deployment truth is `NOT_DEPLOYED` (see `DEPLOYED_TRUTH.json`).
That is the only current flow in this document: there is no current factory
deployment, wallet-pair creation, or live Stork/WOTS deployment to follow,
and no step here authorizes a deploy, gas spend, signing, or contact.

Before any future deployment flow can become current, it must be written
into this main flow together with an updated `DEPLOYED_TRUTH.json`, exact
contract runtime sizes (see `docs/CONTRACT-RUNTIME-SIZES.md`, gated by
`scripts/check_sizes.py`), and fresh verification packs. Until then, the
factory flow below is archived history only.

## REV-5A new main-flow deploy runbook / ceremony (future, gated, NOT authorized by this file)

Read this as baby-steps for a FUTURE ceremony only. Today: NOT_DEPLOYED, NOT_AUDITED. Do not deploy, spend gas, sign, contact anyone, or flip any truth file until every gate below is signed off in writing: REV-1 audit freeze on an exact commit, REV-2 counsel venue/arbitration, REV-3A Slither triage in docs/SLITHER_TRIAGE.md, REV-6 immutability acceptance in docs/IMMUTABILITY-EMERGENCY.md, and explicit deploy authorization naming the frozen commit hash. The archived old-generation factory flow in the Appendix must never be followed.

### Inputs: no testnet inputs, deploy-time only

- There are NO testnet inputs in this runbook: no Amoy addresses, no testnet keys, no testnet EntryPoint. script/Deploy.s.sol takes no env inputs; EntryPoint v0.7 is a code constant. If a step seems to need a testnet value, STOP - you are in the wrong flow.
- Deploy-time inputs are collected fresh at the ceremony, never committed, never pasted into chat/issues/PRs: (1) frozen commit hash, (2) Polygon mainnet RPC URL (chain ID 137), (3) deployer account via hardware wallet / cast account (never a raw private key in .env, shell history, or this repo), (4) PolygonScan API key for verification only, (5) issuer address and first wallet ceremony values (issuerPkHash, issuerSuccessorCommitment, initialPkHash, successorCommitment, identityOwner) generated offline at ceremony time.
- Two people minimum: Operator (runs commands) and Witness (reads each value back, checks the sheet). Either may call STOP at any step; a STOP ends the ceremony with no broadcast.

### Phase 0 - freeze and prove (no network writes)

1. git checkout <frozen-commit>; git status must be clean; record git rev-parse HEAD on the simulation sheet.
2. forge build --sizes; python3 scripts/check_sizes.py; forge test; bash scripts/proof_gates.sh; slither . --exclude-dependencies --fail-medium. All green, outputs saved to the ceremony folder.
3. python3 scripts/make_exact_match_packs.py (regenerate) then --check; record pack hashes. Confirm DEPLOYED_TRUTH.json still says NOT_DEPLOYED.
4. Confirm solc 0.8.24, optimizer/viaIR settings from foundry.toml, and runtime sizes match docs/CONTRACT-RUNTIME-SIZES.md.

### Phase 1 - deploy-time simulation sheet (fill every cell before broadcast)

| Field | Value (fill at ceremony) | Witness initials |
|---|---|---|
| Frozen commit hash | | |
| Chain ID from RPC (must be 137) | | |
| Deployer address / nonce / POL balance | | |
| EntryPoint constant in script | | |
| Simulated WOTSVerifier address | | |
| Simulated IdentityRecoveryEpoch / SigningQueue / StorageMandateLedger | | |
| Simulated WalletDeployer / RegistryDeployer | | |
| Simulated StorkWalletFactory address | | |
| Estimated total gas / max POL spend cap | | |
| Exact-match pack hashes | | |
| REV-1/2/3A/6 sign-off references | | |

5. Simulate only: forge script script/Deploy.s.sol:Deploy --rpc-url <polygon-rpc> (NO --broadcast). Paste simulated addresses + gas into the sheet. Witness re-runs simulation independently; addresses must match exactly or STOP.
6. Check deployer balance covers estimate x2 and is below the agreed cap; check nonce; check chain ID is 137 from a second RPC. Any mismatch = STOP.

### Phase 2 - broadcast (only with explicit authorization)

7. Operator reads the authorization aloud (commit, chain, deployer, cap). Witness confirms sheet complete.
8. forge script script/Deploy.s.sol:Deploy --rpc-url <polygon-rpc> --broadcast --account <deployer-account> --sender <deployer-address>. Sign only on the hardware device; verify the device shows Polygon / chain 137.
9. Record every tx hash and deployed address in the sheet immediately. If any tx fails or an address differs from simulation, STOP: do not create wallets, do not flip truth, write an incident note.

### Phase 3 - verify each contract on PolygonScan

10. For EACH deployed contract (WOTSVerifier, IdentityRecoveryEpoch, SigningQueue, StorageMandateLedger, WalletDeployer, RegistryDeployer, StorkWalletFactory, and later each wallet + registry pair): forge verify-contract <address> <path:Contract> --chain 137 --constructor-args <exact-args> with the ceremony API key, or upload the exact-match pack from verification/. One contract at a time; tick it off only when PolygonScan shows Verified with exact solc 0.8.24 and matching constructor args.
11. Read back immutables on PolygonScan for each: factory ENTRY_POINT_V07 / WOTS_VERIFIER / deployers / modules; wallet entryPoint / verifier / registry / modules / identityOwner. Any zero or mismatch = STOP, no funding.

### Phase 4 - smoke (tiny, reversible-first, no real funds)

12. Read-only smoke: factory getters, predicted wallet address vs createWallet return on a throwaway pair, registry issuer, wallet currentWotsPkHash/wotsIndex.
13. Create ONE smoke wallet pair through the factory with ceremony-generated hashes; verify wallet + registry on PolygonScan (Phase 3); fund with dust only; issue a tiny expiring permit; spend dust; revoke a second permit; run emergencyWithdraw of remaining dust to a fresh address (docs/IMMUTABILITY-EMERGENCY.md). Record every tx hash. Any failure = STOP, no announcement, no truth flip.

### Phase 5 - flip last

14. Only after Phases 0-4 pass: update DEPLOYED_TRUTH.json (status, chain 137, factory + module + deployer addresses, frozen commit, tx hashes, verification links), README current-generation section, and this file, in one PR titled with the frozen commit. The truth flip is the LAST step, never first, and never in the same commit as a contract change.
15. Announce only after that PR merges and CI is green on main. Keep the simulation sheet, sign-offs, and tx list with the audit package.

## Appendix - Historical factory flow (old generation, archived R2A)

Everything below this heading describes the old-generation Stork factory
flow and recorded historical deployment. It is retained for audit history
only, is not the current flow, and must not be followed as current
deployment instructions. The current truth above (`NOT_DEPLOYED`) controls.

### Live deployment (historical, old generation) — factory-based

The Stork Wallet factory is **live on Polygon mainnet** at `0x4a33F5ed8eB1B6A3c135b3d280D06163aa6F0e57` (deployed 2026-12-10). Wallet pair **#0 has been live since 2026-12-10 15:43 PST**. New wallet/registry pairs are created through the factory — do not deploy new direct wallet/registry pairs for production use. The direct-deploy script (`script/Deploy.s.sol`) and the deploy helper (`wots-wallet-deploy-helper.html`) are retained for the superseded direct-deploy flow only.

This codebase is still an **unaudited prototype** — use **test amounts only**. Do **NOT** hold real funds in these contracts until a formal independent security audit is completed.

The contracts are **fully immutable by design**: there is no `pause()`, no `rotateIssuer()`, no `rotateRecoveryKey()`, and no kill switch. The issuer can only `issue(...)` and `revoke(...)` permits.

> **Current source status: NOT_DEPLOYED; deployment-prep only.** Do not run
> broadcast, wallet-creation, signing, or gas-spending steps from this document.
> The dated live-deployment statements and operational walkthrough below are
> historical notes for an earlier generation and do not describe this split
> factory source tree. No current-generation address is claimed.
>
> Current split source order in `script/Deploy.s.sol`: `WOTSVerifier`,
> `IdentityRecoveryEpoch` (fixed 72-hour replacement delay), `SigningQueue`,
> `StorageMandateLedger`, `WalletDeployer`, `RegistryDeployer`, then
> `StorkWalletFactory(EntryPoint, verifier, walletDeployer, registryDeployer,
> identityModule, signingQueue, storageLedger)`. A later local-only
> `createWallet` call predicts the wallet address, deploys its registry first
> with `(verifier, predictedWallet, issuerPkHash, issuerSuccessorCommitment)`,
> then deploys the wallet with `(EntryPoint, verifier, registry, initialPkHash,
> successorCommitment, identityModule, signingQueue, storageLedger, owner)`.
> The factory integration test checks those addresses and immutable constructor
> values end-to-end. Keep all use local until deployment approval.

## What is in this package

| File | What it is |
| --- | --- |
| `src/StorkWalletFactory.sol` | Factory that creates wallet/registry pairs on Polygon. Live at `0x4a33F5ed8eB1B6A3c135b3d280D06163aa6F0e57`. |
| `src/WOTSVerifier.sol` | WOTS+ (Keccak-256) signature verifier. No constructor args. |
| `src/DBPreceptPermitRegistry.sol` | DBPrecept permit registry. The issuer can only `issue(...)` and `revoke(...)`. |
| `src/DBPreceptPQWallet.sol` | ERC-4337 v0.7 smart wallet. WOTS-only authorization. Supports NFT sends and removed-paths via permit-gated paths. |
| `test/DBPreceptPQWallet.t.sol` | Wallet tests (current version). |
| `test/DBPreceptNFTRemoved-path.t.sol` | NFT removed-path tests. |
| `test/DBPreceptPolRemoved-path.t.sol` | POL removed-path tests. |
| `test/WOTSVerifier.t.sol` | Verifier tests (current version). |
| `script/Deploy.s.sol` | Direct-deploy script for the three wallet contracts in one broadcast. Retained for the superseded direct-deploy flow; new wallets should be created via the factory. |
| `script/GenerateKeys.s.sol` | Generates the first WOTS keypair + recovery hash. |
| `foundry.toml`, `remappings.txt` | Foundry config, solc 0.8.24. |
| `README.md` | Project README. |
| `.env.example` | Template for deployment secrets. Copy to `.env`. |

## The parts that go on Polygon

The factory creates each wallet/registry pair. For each pair:

1. **WOTSVerifier** — deployed by the factory. No constructor arguments.
2. **DBPreceptPermitRegistry** — deployed by the factory. Its issuer is the address that called the factory (`msg.sender`), and it is bound to the pair's wallet.
3. **DBPreceptPQWallet** — deployed by the factory. Needs the EntryPoint, verifier, registry, first WOTS public-key hash, and recovery key hash.
4. **EntryPoint v0.7** — already live on Polygon at `0x0000000071727De22E5E9d8BAf0edAc6f37da032`. You do NOT deploy it. The wallet points at it.
5. **Key generation (off-chain)** — the first WOTS keypair and the identity recovery are generated before creating a pair. Their hashes go into the factory call. The secret key file is the keys to the wallet.

The factory deploys each pair deterministically (CREATE2) and records it by `pairId` (0-based). Pair #0 is the first pair created. Use `predictNextWalletAddress()` / `predictNextRegistryAddress()` before creating a pair, and `walletAddress(pairId)` / `registryAddress(pairId)` afterwards, to confirm the addresses.

## Prerequisites

- Foundry installed (`forge`, `cast`). https://getfoundry.sh
- A **dedicated wallet** funded with ~0.5 POL for gas to call the factory. The caller becomes the pair's issuer — this should be an address you control, because only the issuer can `issue(...)` permits (and `revoke(...)` them). There is no way to change the issuer afterwards: there is no `rotateIssuer()`.
- A Polygon RPC URL. Public node that worked 2026-12-07: `https://polygon-bor-rpc.publicnode.com`
- A PolygonScan API key (optional, for contract verification).

## Step 0 — Install and check the tests pass

```bash
cd wots-post-quantum-evm-wallet
forge test
```

Expect the tests to pass. If anything fails, stop — do not create a pair.

## Step 1 — Generate the first WOTS keypair and the recovery hash

Do this **offline, on a trusted machine, once** per pair.

```bash
# Generate two DIFFERENT random 32-byte values (do not reuse one for the other).
openssl rand -hex 32   # -> use as WOTS_SEED
openssl rand -hex 32   # -> use as RECOVERY_SECRET
```

Then generate the first WOTS public-key hash and the recovery key hash with `script/GenerateKeys.s.sol` (see `README.md`). Keep the WOTS secret key and the identity recovery offline and backed up — losing them loses the wallet. If the identity recovery leaks, anyone with it can call `replaceStuckOperation` and replace the WOTS key.

## Step 2 — Create a wallet pair through the factory

Check the factory first, then create the pair. The factory's `creationFee` defaults to 0 — confirm it before sending, and send that fee (if any) with the call.

```bash
FACTORY=0x4a33F5ed8eB1B6A3c135b3d280D06163aa6F0e57

# Confirm the fee and the next pair's predicted addresses.
cast call $FACTORY "creationFee()" --rpc-url $POLYGON_RPC_URL
cast call $FACTORY "nextPairId()" --rpc-url $POLYGON_RPC_URL
cast call $FACTORY "predictNextWalletAddress()" --rpc-url $POLYGON_RPC_URL
cast call $FACTORY "predictNextRegistryAddress()" --rpc-url $POLYGON_RPC_URL

# Create the pair. The caller becomes the pair's issuer.
# INITIAL_WOTS_PK_HASH and RECOVERY_KEY_HASH are the 32-byte hashes from Step 1.
cast send $FACTORY "createWallet(bytes32,bytes32)" $INITIAL_WOTS_PK_HASH $RECOVERY_KEY_HASH \
  --rpc-url $POLYGON_RPC_URL --private-key $PRIVATE_KEY
```

`createWallet` returns `(pairId, wallet, registry)`. Record all three, plus the transaction hash. The `pairId` is 0-based; pair #0 is already live.

## Step 3 — Verify the new pair

```bash
# Replace PAIR_ID, WALLET and REGISTRY with the values from Step 2.
cast call $FACTORY "walletAddress(uint256)" $PAIR_ID --rpc-url $POLYGON_RPC_URL
cast call $FACTORY "registryAddress(uint256)" $PAIR_ID --rpc-url $POLYGON_RPC_URL
cast call $WALLET "currentWotsPkHash()" --rpc-url $POLYGON_RPC_URL
cast call $WALLET "entryPoint()" --rpc-url $POLYGON_RPC_URL
cast call $REGISTRY "issuer()" --rpc-url $POLYGON_RPC_URL
cast call $REGISTRY "wallet()" --rpc-url $POLYGON_RPC_URL
```

Confirm:

- `walletAddress(PAIR_ID)` and `registryAddress(PAIR_ID)` match the addresses returned by `createWallet`.
- `currentWotsPkHash()` equals `INITIAL_WOTS_PK_HASH`.
- `issuer()` is the address that called the factory.
- `registry.wallet()` is the wallet address.
- `entryPoint()` is `0x0000000071727De22E5E9d8BAf0edAc6f37da032`.

If any check fails, stop — do not fund or use the wallet.

## Step 4 — Fund the wallet (test amounts only)

Send a small test amount of POL to the wallet address, and optionally a small amount of an ERC-20 such as USDC. Remember: unaudited prototype — test amounts only.

## Step 5 — Issue a permit

Only the issuer (the address that created the pair) can issue permits. Issue a bounded, expiring permit for the spender and asset you intend to use:

```bash
cast send $REGISTRY "issue(address,address,uint256,uint256)" $SPENDER $ASSET $CAP $EXPIRY \
  --rpc-url $POLYGON_RPC_URL --private-key $ISSUER_PRIVATE_KEY
```

`issue` returns the permit `nonce`. A permit can be revoked at any time by the issuer or the named spender via `revoke(nonce)`.

## Step 6 — First UserOperation, NFT sends, and removed-paths

Submit a UserOperation through the ERC-4337 EntryPoint v0.7, signed with the WOTS key for `INITIAL_WOTS_PK_HASH`, rotating to the next WOTS public-key hash. The wallet supports:

- POL and ERC-20 transfers via `executePermittedSpend` / `executePermittedTransfer` / `executePermittedBatch`.
- NFT sends via `executePermittedNFTTransfer(...)` / `sendNFT(...)`.
- Removed-paths via `executePermittedRemoved-path(...)`, `removed-pathExactPolForTokens(...)`, and `removed-pathExactTokensForPol(...)`.

All of these paths require a valid, unexpired, unrevoked DBPrecept permit for the asset being moved.

## What can go wrong

- **Wrong `pairId` / addresses:** always verify with `walletAddress(pairId)` / `registryAddress(pairId)` before funding.
- **Issuer key lost:** there is no `rotateIssuer()`. If the issuer key is lost, no new permits can ever be issued for that pair.
- **Recovery secret leaked:** anyone with it can call `replaceStuckOperation` and replace the WOTS key.
- **WOTS key reused:** each WOTS key is single-use. Reusing a key after signing is blocked on-chain; generate the next key before signing.
- **No pause or kill switch:** the contracts are fully immutable. A compromised issuer key or a bug cannot be stopped on-chain — only individual permits can be revoked via `revoke(nonce)`.

## Notes

- The factory is the deployed entry point for new wallets. `script/Deploy.s.sol` deploys the three wallet contracts directly in one broadcast and is retained for the superseded direct-deploy flow; it does not deploy the factory.
- The factory's `creationFee` defaults to 0 and its fee recipient / office roles are set at factory deployment. Check `creationFee()` before creating a pair.
- Keep `PRIVATE_KEY`, the WOTS secret key, and the identity recovery out of the repository and out of shared logs.

## Final checklist

- [ ] Tests pass (`forge test`).
- [ ] First WOTS keypair and recovery hash generated offline; secrets backed up offline.
- [ ] Factory address confirmed: `0x4a33F5ed8eB1B6A3c135b3d280D06163aa6F0e57` on Polygon (chain ID 137).
- [ ] Pair created via `createWallet`; `pairId`, wallet, and registry addresses recorded.
- [ ] Verification checks in Step 3 all pass.
- [ ] Wallet funded with test amounts only.
- [ ] Permit issued by the pair's issuer; first UserOperation succeeds.

### Recorded live deployment (historical, old generation) - former appendix: — Recorded live deployment

| Item | Value |
| --- | --- |
| Network | Polygon mainnet, chain ID 137 |
| Stork Wallet Factory | `0x4a33F5ed8eB1B6A3c135b3d280D06163aa6F0e57` |
| Factory deployed | 2026-12-10 |
| Wallet pair #0 live since | 2026-12-10 15:43 PST |
| EntryPoint v0.7 | `0x0000000071727De22E5E9d8BAf0edAc6f37da032` |
| Audit status | Unaudited — test amounts only |
