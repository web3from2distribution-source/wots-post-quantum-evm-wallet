# Deploying the WOTS Post-Quantum Wallet to Polygon

Complete Foundry project for the DBPrecept post-quantum ERC-4337 wallet.
Chain: **Polygon, chain ID 137, gas in POL.** No real funds until audited.

## What is in this package (nothing altered)

| File | What it is |
|---|---|
| `src/WOTSVerifier.sol` | WOTS+ (Keccak-256) signature verifier. No constructor args. |
| `src/DBPreceptPermitRegistry.sol` | DBPrecept permit registry + one-way kill switch. |
| `src/DBPreceptPQWallet.sol` | ERC-4337 v0.7 smart wallet. WOTS-only authorization. |
| `test/DBPreceptPQWallet.t.sol` | 17 wallet tests (the fixed version, 25/25 with the verifier tests). |
| `test/WOTSVerifier.t.sol` | 8 verifier tests. |
| `script/Deploy.s.sol` | Deploys all three contracts in one broadcast. |
| `script/GenerateKeys.s.sol` | Generates the first WOTS keypair + recovery hash. |
| `foundry.toml`, `remappings.txt` | Foundry config, solc 0.8.24. |
| `README.md` | Project README (Gemini's corrected version). |
| `.env.example` | Template for deployment secrets. Copy to `.env`. |

## The parts that go on Polygon

There are **three contracts you deploy**, plus **one you reference** and **one off-chain step**:

1. **WOTSVerifier** — deploy. No constructor arguments.
2. **DBPreceptPermitRegistry** — deploy. Needs the issuer address and the wallet address.
3. **DBPreceptPQWallet** — deploy. Needs the EntryPoint, verifier, registry, first WOTS public-key hash, and recovery key hash.
4. **EntryPoint v0.7** — already live on Polygon at `0x0000000071727De22E5E9d8BAf0edAc6f37da032`. You do NOT deploy it. The wallet points at it. Verified on-chain 2026-12-07 (contract bytecode present at that address).
5. **Key generation (off-chain)** — the first WOTS keypair and the recovery secret are generated before deployment. Their hashes go into the wallet constructor. The secret key file is the keys to the wallet.

The chicken-and-egg: the registry needs the wallet address, and the wallet needs the registry address. `Deploy.s.sol` solves it by predicting the wallet address from the deployer's nonce (the deployer makes exactly 3 CREATEs in order: verifier, registry, wallet), then asserting the prediction was right. If the assert fails, stop — do not fund or use the wallet.

## Prerequisites

- Foundry installed (`forge`, `cast`). https://getfoundry.sh
- A **dedicated deployer wallet** (fresh EOA) funded with ~0.5 POL for gas. Use a fresh wallet so its nonce is predictable and nothing else moves it.
- An **issuer address** — the address that will issue permits and pause the registry. This should be an address Mr. Redd controls. It can be the same as the deployer, but keeping them separate is cleaner.
- A Polygon RPC URL. Public node that worked 2026-12-07: `https://polygon-bor-rpc.publicnode.com`
- A PolygonScan API key (optional, for contract verification).

## Step 0 — Install and check the tests pass

```bash
cd wots-wallet-deploy
forge test
```

Expect **25/25 passing** (17 wallet + 8 verifier). If anything fails, stop — do not deploy.

## Step 1 — Generate the first WOTS keypair and the recovery hash

Do this **offline, on a trusted machine, once**.

```bash
# Generate two DIFFERENT random 32-byte values (do not reuse one for the other).
openssl rand -hex 32   # -> use as WOTS_SEED
openssl rand -hex 32   # -> use as RECOVERY_SECRET

WOTS_SEED=0x<first value> RECOVERY_SECRET=0x<second value> \
  forge script script/GenerateKeys.s.sol
```

This prints two values and writes the secret key material to `keys/wots-key-0.json`:

- `INITIAL_WOTS_PK_HASH` — the public commitment of the first WOTS key. Goes in `.env`.
- `RECOVERY_KEY_HASH` — `keccak256(recoverySecret)`. Goes in `.env`.

**`keys/wots-key-0.json` is the keys to the wallet.** It holds the seed, all 67 secret nodes, the public-key hash, and the recovery secret. It is gitignored. Never commit it, never share it, never paste it anywhere. Back it up offline (encrypted USB, paper in a safe). If it is lost, the wallet's first key can never sign. If it leaks, anyone holding it can sign as the wallet's first key.

The script never prints the secret nodes — only the two hashes.

## Step 2 — Configure `.env`

```bash
cp .env.example .env
```

Fill in:

- `PRIVATE_KEY` — deployer private key, `0x`-prefixed. Never commit `.env`.
- `ISSUER` — the issuer address.
- `INITIAL_WOTS_PK_HASH` — from Step 1.
- `RECOVERY_KEY_HASH` — from Step 1.
- `POLYGON_RPC_URL` — your Polygon RPC endpoint.
- `POLYGONSCAN_API_KEY` — for verification (optional).

## Step 3 — Dry run (simulate, no broadcast)

```bash
source .env
forge script script/Deploy.s.sol --rpc-url $POLYGON_RPC_URL
```

This simulates the deployment without sending transactions. Check that the predicted wallet address looks right and no step reverts. If it fails here, fix it before broadcasting.

## Step 4 — Deploy to Polygon

```bash
source .env
forge script script/Deploy.s.sol \
  --rpc-url $POLYGON_RPC_URL \
  --broadcast \
  --verify \
  --etherscan-api-key $POLYGONSCAN_API_KEY
```

This deploys the three contracts in one broadcast and verifies the source on PolygonScan. Save the addresses it prints:

- `WOTSVerifier`
- `PermitRegistry`
- `PQWallet`

Gas: a dry run on 2026-12-07 estimated ~4.33M gas total for the three deploys (~2.5 POL at the high gas price the estimator used). Real Polygon gas is usually much lower, so expect roughly 0.2–0.5 POL in practice. Make sure the deployer wallet holds at least 1 POL to be safe.

The script asserts on-chain that the registry points at the wallet, the wallet points at the registry and verifier, the EntryPoint is the canonical v0.7, and the initial key hash and recovery hash match what you passed in. If any assert fails, the broadcast stops and you do not proceed.

If you skip `--verify` (no PolygonScan key), verify the contracts afterwards on PolygonScan with the flattened source or the standard JSON input.

## Step 5 — Verify the deployment on-chain

```bash
source .env
# Replace WALLET, REGISTRY, VERIFIER with the deployed addresses.
cast call $WALLET "currentWotsPkHash()" --rpc-url $POLYGON_RPC_URL
cast call $WALLET "wotsIndex()" --rpc-url $POLYGON_RPC_URL
cast call $WALLET "entryPoint()" --rpc-url $POLYGON_RPC_URL
cast call $WALLET "permitRegistry()" --rpc-url $POLYGON_RPC_URL
cast call $REGISTRY "wallet()" --rpc-url $POLYGON_RPC_URL
cast call $REGISTRY "issuer()" --rpc-url $POLYGON_RPC_URL
cast call $REGISTRY "paused()" --rpc-url $POLYGON_RPC_URL
```

Expect: `wotsIndex` is 0, `entryPoint` is `0x0000000071727De22E5E9d8BAf0edAc6f37da032`, `permitRegistry` is the registry address, `registry.wallet()` is the wallet address, `issuer` is your issuer address, `paused` is false. Also confirm all three contracts show as verified on PolygonScan.

## Step 6 — Fund the wallet (small test amount only)

The wallet needs POL to pay the EntryPoint prefund on each UserOp, plus whatever assets it will spend.

```bash
# Send a small amount of POL first (e.g. 0.1 POL) for gas/prefund.
cast send $WALLET --value 0.1ether --private-key $PRIVATE_KEY --rpc-url $POLYGON_RPC_URL
# Send a small amount of USDC for a first test spend (native USDC on Polygon:
# 0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359).
```

**Prototype warning:** this wallet is not audited. Fund only a small test amount until it has been scanned and audited. Do not put real funds in it yet.

## Step 7 — End-to-end test on Polygon

1. **Issue a permit** (as the issuer) for a test spender, a small cap, and a short expiry:
   `registry.issue(spender, cap, expiry)` — the issuer calls this directly.
2. **Build a UserOp** calling `wallet.executePermittedSpend(...)`, sign it with the first WOTS secret key (`sk0` from `keys/wots-key-0.json`), and set the next public-key hash to the second keypair's hash. (The test file's `_signWots` shows the exact signing math: big-endian checksum, 67 chains, 15 steps.)
3. **Submit it.** For a first test, call `EntryPoint.handleOps` directly from an EOA — no bundler needed. For production use, submit through a bundler (Pimlico, Alchemy, Stackup).
4. **Confirm** the spend landed, the permit's `remaining` dropped by the amount, and `wotsIndex` advanced to 1.

If any step fails, stop and diagnose before funding more.

## After deployment — scans and audits

Deployment is not the finish line. In order:

1. **Slither** (static analysis) on the three contracts. Fix or document every High/Medium.
2. **A second independent review** of the contracts (the Claude cross-review already discussed).
3. **A formal audit** by an independent auditor before the wallet holds real funds.
4. **A bug bounty / contest** only after the audit.

The wallet must not hold real funds until at least (1) and (2) are done, and ideally (3).

## Known limits (stated, not hidden)

- Prototype. Not deployed before this run, not audited, not ready for real funds.
- The recovery secret is a single point of failure: anyone who learns it can replace a stuck operation and install a key they control.
- The WOTS signature is 2,144 bytes; gas per UserOp is substantial (Polygon is chosen because it is affordable).
- `usedSignatureDigests` grows forever (necessary for replay protection as designed).
- Asset binding is first-use: the first spend locks the permit to that asset forever, so the owner must spend the intended asset first.
- `validateUserOp` rejects a zero next key but does not reject a next key equal to the current key or a previously used key — rotation discipline depends on the operator supplying a fresh key each time.
