**Designed PQ-safe/recoverable, unaudited, NOT_DEPLOYED.** Limits, plain: design intent only, not proven and not guaranteed; no audit; not deployed; do not use with real funds; recovery is not guaranteed; only documented paths are supported and other asset actions are unsupported; costs are not stated as zero.

> **Current source generation: NOT_DEPLOYED (2026-12-27), deployment-prep only.** No deployment, gas spending, signing, release, grant, or audit/legal claim is authorized by this source tree. Dated deployment details retained below refer to legacy historical records, not the current split-factory generation. See `DEPLOY.md` and `docs/RULINGS-78A-80.md`.

> 49A plain source public; ESTP9 engine itself, very limited logic elsewhere. See ESTP9_ENGINE.md. NOT_DEPLOYED.
> Current contracts split factory creation across `WalletDeployer` and `RegistryDeployer`; local tests verify constructor/address wiring and the size gate covers deployable source artifacts. `RULINGS_15_34_PROOF.md` records implementation and remaining off-chain gaps. This source is unaudited, unverified, and NOT_DEPLOYED.
> WARNING (8B/3A/10A/11A/12C): Unaudited prototype, test amounts only. The deployed generation predates rulings 1-14/50 and is not ruling-compliant or exact-match verified for real funds. New-generation source in this tree is not deployed. Removed-path/NFT use is excluded from launch core (NFT custody only). MetaMask may only quick-create/open and pay gas/storage; it is never vault signing issuer or recovery root. See RULINGS_PROOF.md and LOOPHOLES.md.

# DBPrecept Post-Quantum EVM Vault (Polygon — Chain ID 137)

> **Historical deployment note:** Earlier documentation records a legacy Polygon factory at `0x4a33F5ed8eB1B6A3c135b3d280D06163aa6F0e57` and three legacy vault pairs in December 2026. These are not addresses or verification for the current split-factory source. Current source status remains **NOT_DEPLOYED**.

## What This Is & What Problem It Solves

Stork Wallet is a post-quantum vault for the EVM — built to be visited like a bank, not spent from like a pocket wallet. It secures funds that sit idle; every withdrawal is deliberate: a one-time WOTS+ key signs, burns, and rotates, under a bounded, expiring, revocable DBPrecept permit. That ceremony is the security. It is meant to be used as often as you would visit the bank — not for constant in-and-out movement, because every movement carries the WOTS+ verification cost.

This project implements that vault as a post-quantum smart contract vault for the EVM targeting **Polygon (chain ID 137)**, where gas is paid in **POL**.

## Current storage pricing (rulings 25A/76)

Storage is priced at **$0.45/GB/year**. Size rounds up to the next MB; the minimum charge is **$0.01**. No refunds; tax included. Renewal extends from the later of now or the existing paid-through date. The local ledger implements this pricing; no BAV UI/payment integration is included in this repository.

Standard Ethereum externally owned accounts (EOAs) rely on ECDSA signatures, which are vulnerable to cryptographic break if sufficiently capable quantum computers emerge. Inspired by the conservative hash-based one-time signature approach of PQSB without altering consensus rules, this vault uses **WOTS+ (Winternitz One-Time Signature)** with **Keccak-256** and **ERC-4337 (EntryPoint v0.7)** on Polygon, paired with **DBPrecept Standard** bounded, expiring, revocable permits. The contracts are **fully immutable by design**: there is no `pause()`, no `rotateIssuer()`, no `rotateRecoveryKey()`, and no kill switch.

## How It Works

1. **WOTS+ Verification & Checksum Endianness (`WOTSVerifier.sol`):**

   - Uses `Keccak-256`, Winternitz parameter `w = 16` (`MAX_STEP = 15`), `LEN1 = 64` 4-bit nibbles for the 256-bit digest, and `LEN2 = 3` nibbles for the checksum (`NUM_CHAINS = 67`).

   - **Checksum Endianness:** Each of the 64 message nibbles `digit` (`0..15`) contributes `MAX_STEP - digit` (`0..15`) to a 12-bit checksum (maximum `64 * 15 = 960`, well within `0x0FFF = 4095`). The checksum is packed and read in **big-endian nibble order** at the 3 checksum chains (`j = 0, 1, 2` at bit shifts `8, 4, 0`). Both signing and on-chain verification must use this exact big-endian nibble order.

   - Verifies an exact `2,144`-byte (`67 * 32`-byte) signature against a stored `pkHash` (`keccak256(abi.encode(bytes32[67]))`).

2. **One-Time Key & Key Rotation (`DBPreceptPQWallet.sol`):**

   - Each WOTS key pair is single-use.

   - `validateUserOp` verifies the WOTS+ signature over `userOpHash`, rejects previously seen signature digests, updates `currentWotsPkHash` to the supplied `nextPkHash`, increments `wotsIndex`, records `pendingOperationDigest`, and emits `KeyRotated` **before** execution—even if execution later reverts.

   - The smart account address remains constant across key rotations.

   - If an operation is validated/recorded as pending and stalls or fails to settle, `replaceStuckOperation` can clear the pending digest and install a new WOTS key hash using a `Keccak-256` identity recovery preimage without reusing the exposed main WOTS key.

   - **Removed paths: NFT sends and asset-exchange paths are excluded from the launch core and are unsupported. POL and ERC-20 transfers via executePermittedTransfer/executePermittedSpend/executePermittedBatch require a valid, unexpired, unrevoked DBPrecept permit.

3. **DBPrecept Permits & Asset Binding (`DBPreceptPermitRegistry.sol`):**

   - **Default-deny:** Funds (`POL` and ERC-20 tokens such as `USDC`) only move through `executePermittedSpend` -> `permitRegistry.usePermit` -> `executePermittedTransfer`.

   - **Permit fields & asset binding:** Each permit tracks `spender`, `boundAsset`, `cap`, `spent`, `expiry`, `nonce`, and `revoked`. On first use, `boundAsset` locks to `asset`, preventing a permit issued for one asset from being spent as another asset (`AssetMismatch`).

   - **Checks-effects-interactions:** `spent` is incremented before any POL or ERC-20 transfer executes, and `ValueTransferred` is emitted before the transfer call.

   - **Revocation:** Either the issuer or the named `spender` can irreversibly `revoke(nonce)`. The `issuer` can only `issue(...)` and `revoke(...)`.

   - **Immutability:** The contracts are fully immutable by design. There is no `pause()`, no `rotateIssuer()`, no `rotateRecoveryKey()`, and no kill switch.

## Local-only validation (do not deploy)

Run `forge build --sizes`, `python3 scripts/make_exact_match_packs.py --check`,
`bash scripts/proof_gates.sh`, and `forge test` locally. Do not broadcast the
script, submit verification, sign, or create wallets from this prep-only tree.

## Security Model & Honest Limits

***What it protects against:***

- Removes ECDSA from UserOperation authorization.

- Enforces single-use WOTS+ key rotation so reusing a one-time key after signing is blocked on-chain.

- Enforces bounded caps, expiries, asset binding, revocation, and named spenders.

***What it does NOT protect against:***

**Recovery:** standalone identity recovery removed from launch core (9A); identity recovery epoch only.

- Compromised off-chain WOTS secret keys or malicious/faulty `nextPkHash` values supplied off-chain if validation misses a case.

- External token/contract quirks, RPC/bundler censorship or delays, or protocol-level risks outside this vault.

- **No pause or kill switch:** Because the contracts are fully immutable, there is no way to halt permit issuance or spends after deployment. A compromised issuer key or a bug cannot be stopped on-chain — only individual permits can be revoked via `revoke(nonce)`.

## Limitations

- ***Signature size:*** 67 `bytes32` elements (`2,144` bytes raw signature payload), much larger than a 65-byte ECDSA signature.

- ***Gas cost:*** Hashing up to `15` Keccak-256 steps per chain across `67` chains consumes substantial gas—expect higher UserOperation costs than ECDSA wallets. That cost is part of why this is a vault for idle funds, visited like a bank, rather than an everyday spending wallet.

- ***One-time key ceremony:*** Every valid signature requires rotating to a fresh WOTS public key hash, with the key-file ceremony that goes with it. Deliberate, by design.

- ***Prototype / Audit Status:*** Current split-factory source is **NOT_DEPLOYED** and **NOT_AUDITED**. No real-fund, safety, or audit claim is made.

## Contract runtime sizes (R1A)

Exact runtime sizes for every deploy artifact are published in
[docs/CONTRACT-RUNTIME-SIZES.md](docs/CONTRACT-RUNTIME-SIZES.md) and gated in CI
by `scripts/check_sizes.py` (EIP-170, 24,576 bytes, for every deployable
`src/` contract, including both deployers and the factory). Current
deployment truth remains `NOT_DEPLOYED`.

| Contract | Runtime bytes |
| --- | ---: |
| WalletDeployer | 12,666 |
| RegistryDeployer | 11,005 |
| StorkWalletFactory | 4,521 |

## Appendix A - Historical legacy deployment and factory flow (old generation, archived R2A)

The dated Polygon deployment records in this section describe an earlier
generation. They are not addresses or deployment evidence for the current
split-factory source and do not change the current `NOT_DEPLOYED` status.
Do not use them to submit transactions or claim this source generation is live.

## Historical addresses recorded for the legacy generation (Polygon, Chain ID 137)

| Contract | Address |
| --- | --- |
| Stork Wallet Factory (`StorkWalletFactory.sol`) | `0x4a33F5ed8eB1B6A3c135b3d280D06163aa6F0e57` |

Historical repository records also list three legacy pairs and an earlier factory. None of these records describe the current split-factory generation; no current-generation pair is deployed.

REV-3A Slither triage: docs/SLITHER_TRIAGE.md. REV-5A deploy runbook/ceremony: DEPLOY.md (future, gated, no testnet inputs). REV-6 immutability/no-pause + withdraw-only emergency + exact UI copy: docs/IMMUTABILITY-EMERGENCY.md. NOT_DEPLOYED / NOT_AUDITED.
