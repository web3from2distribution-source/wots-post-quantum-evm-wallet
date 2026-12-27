> **Rulings 1-80 / NOT_DEPLOYED (2026-12-27):** 78A plain source public scrutiny only, ESTP9 separate. 79 dbprecept first. 80 grants/fintech HELD - no submit/outreach. Tim EVM replaces Luna (historical Luna mentions are history only); no Tim release. Hezuendama held as a later separate app. See `docs/RULINGS-78A-80.md`. This banner does not claim deployment readiness.

> 49A plain source public; ESTP9 engine itself, very limited logic elsewhere. See ESTP9_ENGINE.md. NOT_DEPLOYED.
> RULINGS 15-34/50/60: separated modules in src/modules/RulingsModules.sol, see RULINGS_15_34_PROOF.md. Old core removed-path/NFT use and standalone identity recovery are NON-LAUNCH contradictions (9A/12C); factory 40478B exceeds EIP-170, loophole51 open, modules not wired, not deploy-ready/audited/verified.
> WARNING (8B/3A/10A/11A/12C): Unaudited prototype, test amounts only. The deployed generation predates rulings 1-14/50 and is not ruling-compliant or exact-match verified for real funds. New-generation source in this tree is not deployed. Removed-path/NFT use is excluded from launch core (NFT custody only). MetaMask may only quick-create/open and pay gas/storage; it is never vault signing issuer or recovery root. See RULINGS_PROOF.md and LOOPHOLES.md.

# DBPrecept Post-Quantum EVM Vault (Polygon — Chain ID 137)

> **Status Notice:** The Stork Wallet factory is **deployed on Polygon mainnet** at `0x4a33F5ed8eB1B6A3c135b3d280D06163aa6F0e57` (2026-12-10), and **three vault pairs have been created through it** (`pairCount` 3, 2026-12-11; the test vault's first withdrawal is done). An earlier-generation pair #0, created by the previous factory, has been live since 2026-12-10 (15:43 PST). This codebase is still an **unaudited prototype** — use **test amounts only**. Do **NOT** hold real funds in these contracts until a formal independent security audit is completed.

## What This Is & What Problem It Solves

Stork Wallet is a post-quantum vault for the EVM — built to be visited like a bank, not spent from like a pocket wallet. It secures funds that sit idle; every withdrawal is deliberate: a one-time WOTS+ key signs, burns, and rotates, under a bounded, expiring, revocable DBPrecept permit. That ceremony is the security. It is meant to be used as often as you would visit the bank — not for constant in-and-out movement, because every movement carries the WOTS+ verification cost.

This project implements that vault as a post-quantum smart contract vault for the EVM targeting **Polygon (chain ID 137)**, where gas is paid in **POL**.

Standard Ethereum externally owned accounts (EOAs) rely on ECDSA signatures, which are vulnerable to cryptographic break if sufficiently capable quantum computers emerge. Inspired by the conservative hash-based one-time signature approach of PQSB without altering consensus rules, this vault uses **WOTS+ (Winternitz One-Time Signature)** with **Keccak-256** and **ERC-4337 (EntryPoint v0.7)** on Polygon, paired with **DBPrecept Standard** bounded, expiring, revocable permits. The contracts are **fully immutable by design**: there is no `pause()`, no `rotateIssuer()`, no `rotateRecoveryKey()`, and no kill switch.

## Deployed Addresses (Polygon Mainnet, Chain ID 137)

| Contract | Address |
| --- | --- |
| Stork Wallet Factory (`StorkWalletFactory.sol`) | `0x4a33F5ed8eB1B6A3c135b3d280D06163aa6F0e57` |

Three vault/registry pairs have been created through the current factory (`pairCount` 3, 2026-12-11). An earlier pair #0 — created by the previous factory (`0xaf0F8472A30383944D7948eaB7339859aCbC2517`), an older generation without NFT/removed-path support — has been live since **2026-12-10 15:43 PST**. New vault/registry pairs are created through the factory's `createWallet(...)`. The factory is the deployed entry point for new vaults; see `DEPLOY.md` for the factory-based deployment flow.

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

   - **NFT sends and removed-paths:** The vault also supports permit-gated NFT sends via `executePermittedNFTTransfer(...)` / `sendNFT(...)` and permit-gated removed-paths via `executePermittedRemoved-path(...)`, `removed-pathExactPolForTokens(...)`, and `removed-pathExactTokensForPol(...)`, alongside POL and ERC-20 transfers via `executePermittedTransfer(...)` / `executePermittedSpend(...)` / `executePermittedBatch(...)`. All of these paths require a valid, unexpired, unrevoked DBPrecept permit.

3. **DBPrecept Permits & Asset Binding (`DBPreceptPermitRegistry.sol`):**

   - **Default-deny:** Funds (`POL` and ERC-20 tokens such as `USDC`) only move through `executePermittedSpend` -> `permitRegistry.usePermit` -> `executePermittedTransfer`.

   - **Permit fields & asset binding:** Each permit tracks `spender`, `boundAsset`, `cap`, `spent`, `expiry`, `nonce`, and `revoked`. On first use, `boundAsset` locks to `asset`, preventing a permit issued for one asset from being spent as another asset (`AssetMismatch`).

   - **Checks-effects-interactions:** `spent` is incremented before any POL or ERC-20 transfer executes, and `ValueTransferred` is emitted before the transfer call.

   - **Revocation:** Either the issuer or the named `spender` can irreversibly `revoke(nonce)`. The `issuer` can only `issue(...)` and `revoke(...)`.

   - **Immutability:** The contracts are fully immutable by design. There is no `pause()`, no `rotateIssuer()`, no `rotateRecoveryKey()`, and no kill switch.

## How to Use (Factory-Deployed on Polygon Mainnet)

1. Install Foundry (`forge`) and OpenZeppelin contracts (`v5.x`).

2. Place `WOTSVerifier.sol`, `DBPreceptPermitRegistry.sol`, `DBPreceptPQWallet.sol`, and `StorkWalletFactory.sol` in `src/`, and `DBPreceptPQWallet.t.sol`, `DBPreceptNFTRemoved-path.t.sol`, `DBPreceptPolRemoved-path.t.sol`, and `WOTSVerifier.t.sol` in `test/`.

3. Run tests locally with `forge test` (with chain ID set to `137` in test setup).

4. The Stork Wallet factory is deployed on Polygon mainnet at `0x4a33F5ed8eB1B6A3c135b3d280D06163aa6F0e57`. Create new vault/registry pairs through the factory's `createWallet(...)` — see `DEPLOY.md` for the factory-based deployment flow. Three pairs exist on the current factory; the earlier-generation pair #0 has been live since 2026-12-10.

5. The vault supports NFT sends (`executePermittedNFTTransfer` / `sendNFT`) and removed-paths (`executePermittedRemoved-path`, `removed-pathExactPolForTokens`, `removed-pathExactTokensForPol`), all gated by DBPrecept permits.

6. This system is unaudited — use test amounts only. Do not hold real funds in these contracts until a formal independent security audit is complete.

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

- ***Prototype / Audit Status:*** **Deployed on Polygon mainnet**, **NOT audited**, and **NOT ready for real funds** without a formal audit. Use test amounts only.
