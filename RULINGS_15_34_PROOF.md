# Current contracts/rulings inventory (NOT_DEPLOYED)

This is the current source-tree inventory, replacing the stale pre-split and
pre-65C size/status notes below. No deployment, gas spending, signing,
verification submission, release, audit, or legal engagement was performed.

## Implemented in this repository

- **51A / EIP-170:** `StorkWalletFactory` delegates creation to separate
  `WalletDeployer` and `RegistryDeployer` contracts. The factory passes the
  module addresses into each wallet, predicts the wallet address before
  deploying its registry, and records the pair only after creation succeeds.
  `test/StorkWalletFactory.t.sol` checks predicted addresses and the deployed
  wallet/registry immutables end-to-end. `scripts/check_sizes.py` gates every
  deployable artifact originating in `src/` at 24,576 runtime bytes.
- **61A / 65C enrollment:** current 21-slot maximum is Body 8, Device 8,
  Knowledge 1, Context 4. Vault creation requires at least 10 enrolled slots,
  including 3 Body, 2 Device, and 2 Context. The contract enforces family caps
  and the active-slot minimum before factory creation. Identity challenge state
  is per account and recovery entry points are identity-caller-gated.
- **Recovery state:** challenge-scoped proof counting, minimum seven proofs
  including two Body proofs, epoch rotation, frozen-state checks, and a fixed
  72-hour replacement/override delay are present in `IdentityRecoveryEpoch`.
- **25A / 76 price arithmetic:** $0.45 per GB/year, size rounded up to MB,
  $0.01 minimum, no refund path, and renewal starts at `max(now, paidUntil)`.
  The one-GB quote is 450,000 micro-USD; focused tests cover minimum, rounding,
  the exact one-GB price, and prospective renewal. Tax-included treatment is a
  documented policy; no tax engine, payment-token integration, prepaid-credit
  funding source, or jurisdiction logic is present.
- **Proof/pack gates:** CI builds, checks runtime sizes, runs Foundry tests,
  fuzz tests and the existing invariant-named tests, and checks the exact-match
  source pack against the working Solidity files.

## Rulings still partial or unimplemented here

- **64A / 66A-68A trust anchor:** `submitProof` accepts caller-supplied
  booleans; those are not proof of liveness, on-device review, or authentic
  State ID. Solidity cannot establish device-local ID-chip authenticity from
  these inputs. A trusted on-device verifier/attestation interface and its
  independent validation are absent; no vendor, external verifier, raw ID,
  video, or face data is added on-chain.
- **69A UI / BAV:** this repository contains no UI, app ABI client, or BAV
  application. Queue, storage ledger, and content policy contracts are passed
  as wallet immutables, but wallet flows do not invoke the queue or storage
  ledger, and wallet operations do not consult the identity module's frozen
  state. `BavContentVault` is not deployed by `script/Deploy.s.sol`. These
  integration/UI items remain open; do not claim a working product flow.
- **70A mutants:** no mutation-testing runner or mutant suite exists in this
  repository. Existing Foundry fuzz/invariant-named checks do not substitute
  for mutation testing.
- **71A audit:** no audit has been commissioned or performed. This is an
  approval-gated external activity, not a code task.
- **77A legal/terms:** jurisdiction, DMCA agent, and legal review remain open;
  no legal conclusion or outreach is represented here.
- **Cross-repository UI/BAV claims:** external app repositories and their
  behavior are outside this repository's scope and were not verified here.

**Verification record for this change:** populate only with actual local test,
fuzz, invariant, size, pack, and proof-gate command results before PR creation.
