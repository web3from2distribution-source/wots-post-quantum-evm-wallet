# Contract runtime sizes (R1A)

Current deployment truth: `NOT_DEPLOYED` (see `DEPLOYED_TRUTH.json`).

Exact deployed-bytecode (runtime) sizes from `forge build --sizes --skip test`,
gated by `scripts/check_sizes.py` in CI (proof-gates). Every deploy artifact is
included: `WalletDeployer`, `RegistryDeployer`, `StorkWalletFactory`, all other
`src/` contracts, and the `script/Deploy.s.sol` runner. Deployable `src/`
contracts must be at most 24,576 bytes (EIP-170). The forge script runner is
not deployed on-chain, so EIP-170 does not apply to it; it is required to be
present and is recorded here at its exact size so no deploy artifact is
silently excluded. Regenerate with `python3 scripts/check_sizes.py --write`.

| Source | Contract | Runtime bytes | EIP-170 margin | Gate |
| --- | --- | ---: | ---: | --- |
| `script/Deploy.s.sol` | Deploy | 54,792 | n/a | script runner, not deployed on-chain; exact size recorded |
| `src/DBPreceptPQWallet.sol` | DBPreceptPQWallet | 10,054 | 14,522 | deployable, <= 24,576 |
| `src/DBPreceptPQWallet.sol` | IIdentityEpoch | 0 | 24,576 | deployable, <= 24,576 |
| `src/DBPreceptPQWallet.sol` | IPermitRegistry | 0 | 24,576 | deployable, <= 24,576 |
| `src/DBPreceptPQWallet.sol` | ITokenMessengerV2 | 0 | 24,576 | deployable, <= 24,576 |
| `src/DBPreceptPQWallet.sol` | IWOTSVerifier | 0 | 24,576 | deployable, <= 24,576 |
| `src/DBPreceptPermitRegistry.sol` | DBPreceptPermitRegistry | 9,469 | 15,107 | deployable, <= 24,576 |
| `src/DBPreceptPermitRegistry.sol` | IDBPreceptSpendTarget | 0 | 24,576 | deployable, <= 24,576 |
| `src/StorkWalletFactory.sol` | IIdentityGate | 0 | 24,576 | deployable, <= 24,576 |
| `src/StorkWalletFactory.sol` | StorkWalletFactory | 4,521 | 20,055 | deployable, <= 24,576 |
| `src/WOTSVerifier.sol` | WOTSVerifier | 2,057 | 22,519 | deployable, <= 24,576 |
| `src/deployers/Deployers.sol` | RegistryDeployer | 11,005 | 13,571 | deployable, <= 24,576 |
| `src/deployers/Deployers.sol` | WalletDeployer | 12,446 | 12,130 | deployable, <= 24,576 |
| `src/modules/RulingsModules.sol` | BavContentVault | 5,071 | 19,505 | deployable, <= 24,576 |
| `src/modules/RulingsModules.sol` | EnrollmentGate61 | 537 | 24,039 | deployable, <= 24,576 |
| `src/modules/RulingsModules.sol` | IdentityRecoveryEpoch | 12,359 | 12,217 | deployable, <= 24,576 |
| `src/modules/RulingsModules.sol` | ReplacementDelay62 | 1,982 | 22,594 | deployable, <= 24,576 |
| `src/modules/RulingsModules.sol` | SessionPermitDigest | 85 | 24,491 | deployable, <= 24,576 |
| `src/modules/RulingsModules.sol` | SigningQueue | 4,224 | 20,352 | deployable, <= 24,576 |
| `src/modules/RulingsModules.sol` | StorageGrace63 | 436 | 24,140 | deployable, <= 24,576 |
| `src/modules/RulingsModules.sol` | StorageMandateLedger | 5,065 | 19,511 | deployable, <= 24,576 |
