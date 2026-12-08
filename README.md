# DBPrecept Post-Quantum EVM Wallet (Polygon — Chain ID 137)

> **Status Notice:** This codebase is an **unaudited prototype** and is **NOT deployed** to Polygon mainnet or any testnet. Do **NOT** hold real funds in these contracts until a formal independent security audit is completed.

## What This Is & What Problem It Solves

This project implements a post-quantum smart contract wallet for the EVM targeting **Polygon (chain ID 137)**, where gas is paid in **POL**.

Standard Ethereum externally owned accounts (EOAs) rely on ECDSA signatures, which are vulnerable to cryptographic break if sufficiently capable quantum computers emerge. Inspired by the conservative hash-based one-time signature approach of PQSB without altering consensus rules, this wallet uses **WOTS+ (Winternitz One-Time Signature)** with **Keccak-256** and **ERC-4337 (EntryPoint v0.7)** on Polygon, paired with **DBPrecept Standard** bounded, expiring, revocable permits and a one-way kill switch.

## How It Works

1. **WOTS+ Verification & Checksum Endianness (`WOTSVerifier.sol`):**
   - Uses `Keccak-256`, Winternitz parameter `w = 16` (`MAX_STEP = 15`), `LEN1 = 64` 4-bit nibbles for the 256-bit digest, and `LEN2 = 3` nibbles for the checksum (`NUM_CHAINS = 67`).
   - **Checksum Endianness:** Each of the 64 message nibbles `digit` (`0..15`) contributes `MAX_STEP - digit` (`0..15`) to a 12-bit checksum (maximum `64 * 15 = 960`, well within `0x0FFF = 4095`). The checksum is packed and read in **big-endian nibble order** across the 3 checksum chains (`j = 0, 1, 2` at bit shifts `8, 4, 0`). Both signing and on-chain verification must use this exact big-endian nibble order.
   - Verifies an exact `2,144`-byte (`67 * 32`-byte) signature against a stored `pkHash` (`keccak256(abi.encode(bytes32[67]))`).
2. **One-Time Key & Key Rotation (`DBPreceptPQWallet.sol`):**
   - Each WOTS key pair is single-use.
   - `validateUserOp` verifies the WOTS+ signature over `userOpHash`, rejects previously seen signature digests, updates `currentWotsPkHash` to the supplied `nextPkHash`, increments `wotsIndex`, records `pendingOperationDigest`, and emits `KeyRotated` **before** execution—even if execution later reverts.
   - The smart account address remains constant across key rotations.
   - If an operation is validated/recorded as pending and stalls or fails to settle, `replaceStuckOperation` can clear the pending digest and install a new WOTS key hash using a `Keccak-256` recovery secret preimage without reusing the exposed main WOTS key.
3. **DBPrecept Permits, Asset Binding & One-Way Kill Switch (`DBPreceptPermitRegistry.sol`):**
   - **Default-deny:** Funds (`POL` and ERC-20 tokens such as `USDC`) only move through `executePermittedSpend` -> `permitRegistry.usePermit` -> `executePermittedTransfer`.
   - **Permit fields & asset binding:** Each permit tracks `spender`, `boundAsset`, `cap`, `spent`, `expiry`, `nonce`, and `revoked`. On first use, `boundAsset` locks to `asset`, preventing a permit used for one asset from being spent as another asset (`AssetMismatch`).
   - **Checks-effects-interactions:** `spent` is incremented before any POL or ERC-20 transfer executes, and `ValueTransferred` is emitted before the transfer call.
   - **Revocation & Issuer Rotation:** Either the issuer or the named `spender` can irreversibly `revoke(nonce)`. Only the current `issuer` can `issue(...)`, `rotateIssuer(...)`, or trigger `pause()`.
   - **One-way kill switch:** `pause()` permanently halts permit issuance and spends. There is no `unpause()`.

## How to Use (Local Build & Test Only)

1. Install Foundry (`forge`) and OpenZeppelin contracts (`v5.x`).
2. Place `WOTSVerifier.sol`, `DBPreceptPermitRegistry.sol`, and `DBPreceptPQWallet.sol` in `src/`, and `DBPreceptPQWallet.t.sol` in `test/`.
3. Run tests locally with `forge test` (with chain ID set to `137` in test setup).
4. Do not deploy to any network until Mr. Redd authorizes deployment and an audit is complete.

## Security Model & Honest Limits

* **What it protects against:**
  - Removes ECDSA from UserOperation authorization.
  - Enforces single-use WOTS+ key rotation so reusing a one-time key after signing is blocked on-chain.
  - Enforces bounded caps, expiries, asset binding, revocation, named spenders, and an irreversible one-way pause.
* **What it does NOT protect against:**
  - **Recovery-Secret Risk:** `replaceStuckOperation` and `rotateRecoveryKey` validate `keccak256(abi.encodePacked(recoverySecret)) == recoveryKeyHash`. If `recoverySecret` is leaked, stolen, or exposed in memory, logs, or calldata/submission paths, anyone who learns the preimage can clear a pending operation and rotate `currentWotsPkHash` to a key they control.
  - Compromised off-chain WOTS secret keys or malicious/faulty `nextPkHash` values supplied off-chain if key rotation is not properly managed.
  - External token/contract quirks, RPC/bundler censorship or delays, or protocol-level risks outside this codebase.

## Limitations

* **Signature size:** 67 `bytes32` elements (`2,144` bytes raw signature payload), much larger than a 65-byte ECDSA signature.
* **Gas cost:** Hashing up to `15` Keccak-256 steps per chain across `67` chains consumes substantial gas—feasible on low-fee **Polygon (chain ID 137)** paying in **POL**, but impractical on high-fee L1s.
* **One-time key operational overhead:** Every valid signature requires rotating to a fresh WOTS public key hash.
* **Prototype / Audit Status:** **NOT deployed**, **NOT audited**, and **NOT ready for real funds** without a full security audit.