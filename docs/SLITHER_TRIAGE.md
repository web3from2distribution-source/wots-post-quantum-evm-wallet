# Slither triage REV-3A (47 low/informational, line by line)

Baseline: reviewed HEAD 0d4c172, Slither 0.11.5, `slither . --exclude-dependencies`, 29 contracts, 102 detectors, 47 results, none high/medium. CI gate `.github/workflows/slither.yml` runs `--fail-medium`; that green is NOT a clean bill - this file is the audit-package triage REV-3 required. Every one of the 47 is listed in the table below with FIXED or ACCEPTED. Re-run after the fixes and record the new count in the PR; any new detector or any high/medium fails review.

## Fixed in code (REV-3A)

- missing-zero-check x4: wallet constructor now also rejects zero identityModule_, signingQueue_, storageLedger_, identityOwner_ (entryPoint/verifier/permitRegistry were already checked; factory already rejected zero modules/owner).
- pragma x1: every src/ and script/ file now pins exact `pragma solidity 0.8.24;` (was mixed ^0.8.24 / 0.8.24); foundry.toml already pins solc 0.8.24.
- too-many-digits x1: 1_000_000 / 450_000 / 10_000 underscore literals in RulingsModules (values unchanged; proof gate updated to match).
- cache-array-length x1: SigningQueue loop caches order.length in n.
- redundant-statements x1: removed no-op `accessible;` in IdentityRecoveryEpoch.submitProof. NOTE for auditor: accessible is an ABI-retained parameter and is NOT a gate; gates are liveness and onDeviceChecked only. Do not read it as an accessibility attestation.

## Accepted / false positives (rationale by detector)

- timestamp x22 ACCEPTED by design: expiries, deadlines, epoch and recovery delays are wall-clock semantics; windows are hours-to-days, so validator timestamp drift of seconds cannot flip an outcome except exactly at a boundary the user chose. No randomness, price, or ordering depends on block.timestamp.
- unindexed-event-address x5 ACCEPTED: indexing changes log topics and costs gas on every emit; indexers filter by emitting contract + topic0, then decode. No on-chain consumer reads logs.
- missing-inheritance x4 ACCEPTED false positive: the named interfaces are implemented structurally / via the EntryPoint and registry call surfaces; inheriting them would change the deployed ABI surface and is an audit-freeze decision, not a low-severity fix.
- low-level-calls x3 ACCEPTED by design: ERC-4337 execution and prefund payment require low-level call with value; destinations are permit/entrypoint-gated (see README security model), return values are checked, and there is no delegatecall anywhere in src/.
- naming-convention x2 ACCEPTED: ENTRY_POINT_V07 and WOTS_VERIFIER are public immutable getters; renaming changes the ABI. Constant-style names for immutables are intentional.
- reentrancy-benign x1 + reentrancy-events x1 ACCEPTED false positive: StorkWalletFactory.createWallet writes registry/wallet bookkeeping around deployer calls to its own immutable deployers; no value is held or sent, no user callback exists, and a re-entrant call can only create another pair for its own caller.
- assembly x1 ACCEPTED: isolated, reviewed inline assembly (returndata / hashing helper); no storage writes from assembly. Auditor to re-confirm at freeze.

Previously fixed/documented and still in force: arbitrary-send-eth in _payPrefund (EntryPoint guard), uninitialized-local counters, divide-before-multiply ceil-to-MB pricing, incorrect-equality sentinels - see git history of this file.

## The 47, line by line

| # | Impact | Detector | Finding (first line, as reported) | Disposition |
|---|---|---|---|---|
| 1 | Low | missing-zero-check | DBPreceptPQWallet.constructor(address,address,address,bytes32,bytes32,address,address,address,address).storageLedger_ (src/DBPreceptPQWallet.sol#185) lacks a zero-check on : | FIXED |
| 2 | Low | missing-zero-check | DBPreceptPQWallet.constructor(address,address,address,bytes32,bytes32,address,address,address,address).signingQueue_ (src/DBPreceptPQWallet.sol#185) lacks a zero-check on : | FIXED |
| 3 | Low | missing-zero-check | DBPreceptPQWallet.constructor(address,address,address,bytes32,bytes32,address,address,address,address).identityModule_ (src/DBPreceptPQWallet.sol#185) lacks a zero-check on : | FIXED |
| 4 | Low | missing-zero-check | DBPreceptPQWallet.constructor(address,address,address,bytes32,bytes32,address,address,address,address).identityOwner_ (src/DBPreceptPQWallet.sol#185) lacks a zero-check on : | FIXED |
| 5 | Low | reentrancy-benign | Reentrancy in StorkWalletFactory.createWallet(bytes32,bytes32,bytes32,bytes32) (src/StorkWalletFactory.sol#21-26): | ACCEPTED - see rationale |
| 6 | Low | reentrancy-events | Reentrancy in StorkWalletFactory.createWallet(bytes32,bytes32,bytes32,bytes32) (src/StorkWalletFactory.sol#21-26): | ACCEPTED - see rationale |
| 7 | Low | timestamp | IdentityRecoveryEpoch.enroll(bytes32) (src/modules/RulingsModules.sol#22) uses timestamp for comparisons | ACCEPTED - see rationale |
| 8 | Low | timestamp | SigningQueue.reserve(address,uint256,bytes32,uint256) (src/modules/RulingsModules.sol#8) uses timestamp for comparisons | ACCEPTED - see rationale |
| 9 | Low | timestamp | IdentityRecoveryEpoch.setMetamaskQuickOpen(bool) (src/modules/RulingsModules.sol#26) uses timestamp for comparisons | ACCEPTED - see rationale |
| 10 | Low | timestamp | ReplacementDelay62.execute() (src/modules/RulingsModules.sol#60) uses timestamp for comparisons | ACCEPTED - see rationale |
| 11 | Low | timestamp | IdentityRecoveryEpoch.applyReplacement(uint256) (src/modules/RulingsModules.sol#25) uses timestamp for comparisons | ACCEPTED - see rationale |
| 12 | Low | timestamp | SigningQueue.expire(bytes32) (src/modules/RulingsModules.sol#11) uses timestamp for comparisons | ACCEPTED - see rationale |
| 13 | Low | timestamp | SigningQueue._promote(address) (src/modules/RulingsModules.sol#9) uses timestamp for comparisons | ACCEPTED - see rationale |
| 14 | Low | timestamp | DBPreceptPermitRegistry.remaining(uint256) (src/DBPreceptPermitRegistry.sol#270-276) uses timestamp for comparisons | ACCEPTED - see rationale |
| 15 | Low | timestamp | DBPreceptPermitRegistry.isValid(uint256) (src/DBPreceptPermitRegistry.sol#278-283) uses timestamp for comparisons | ACCEPTED - see rationale |
| 16 | Low | timestamp | StorageMandateLedger._charge(uint256) (src/modules/RulingsModules.sol#17) uses timestamp for comparisons | ACCEPTED - see rationale |
| 17 | Low | timestamp | StorageMandateLedger.deletionEligible(address,uint256) (src/modules/RulingsModules.sol#20) uses timestamp for comparisons | ACCEPTED - see rationale |
| 18 | Low | timestamp | IdentityRecoveryEpoch.proposeReplacement(uint256,bytes32) (src/modules/RulingsModules.sol#25) uses timestamp for comparisons | ACCEPTED - see rationale |
| 19 | Low | timestamp | IdentityRecoveryEpoch.executeOverride(address,bytes32) (src/modules/RulingsModules.sol#34) uses timestamp for comparisons | ACCEPTED - see rationale |
| 20 | Low | timestamp | IdentityRecoveryEpoch._rotate(address,bytes32) (src/modules/RulingsModules.sol#31) uses timestamp for comparisons | ACCEPTED - see rationale |
| 21 | Low | timestamp | IdentityRecoveryEpoch.duressFreeze(address) (src/modules/RulingsModules.sol#35) uses timestamp for comparisons | ACCEPTED - see rationale |
| 22 | Low | timestamp | IdentityRecoveryEpoch.submitProof(address,uint256,bytes32,bool,bool,bool) (src/modules/RulingsModules.sol#30) uses timestamp for comparisons | ACCEPTED - see rationale |
| 23 | Low | timestamp | StorageMandateLedger.renewStorage(uint256,uint256,uint256) (src/modules/RulingsModules.sol#19) uses timestamp for comparisons | ACCEPTED - see rationale |
| 24 | Low | timestamp | DBPreceptPermitRegistry.issue(address,uint256,uint64,address,address,bytes) (src/DBPreceptPermitRegistry.sol#137-164) uses timestamp for comparisons | ACCEPTED - see rationale |
| 25 | Low | timestamp | IdentityRecoveryEpoch.startChallenge(address) (src/modules/RulingsModules.sol#27) uses timestamp for comparisons | ACCEPTED - see rationale |
| 26 | Low | timestamp | DBPreceptPermitRegistry._consumePermit(uint256,address,address,bytes32,uint256) (src/DBPreceptPermitRegistry.sol#191-209) uses timestamp for comparisons | ACCEPTED - see rationale |
| 27 | Low | timestamp | IdentityRecoveryEpoch.addSlot(uint256,IdentityRecoveryEpoch.Family,bytes32) (src/modules/RulingsModules.sol#24) uses timestamp for comparisons | ACCEPTED - see rationale |
| 28 | Low | timestamp | StorageMandateLedger.setMandate(uint256,uint256,uint256) (src/modules/RulingsModules.sol#16) uses timestamp for comparisons | ACCEPTED - see rationale |
| 29 | Informational | assembly | WOTSVerifier.verify(bytes32,bytes,bytes32) (src/WOTSVerifier.sol#40-85) uses assembly | ACCEPTED - see rationale |
| 30 | Informational | pragma | 6 different versions of Solidity are used: | FIXED |
| 31 | Informational | low-level-calls | Low level call in DBPreceptPQWallet.executePermittedTransfer(address,address,uint256) (src/DBPreceptPQWallet.sol#278-293): | ACCEPTED - see rationale |
| 32 | Informational | low-level-calls | Low level call in DBPreceptPQWallet.emergencyWithdraw(address,uint256) (src/DBPreceptPQWallet.sol#207): | ACCEPTED - see rationale |
| 33 | Informational | low-level-calls | Low level call in DBPreceptPQWallet._payPrefund(uint256) (src/DBPreceptPQWallet.sol#410-415): | ACCEPTED - see rationale |
| 34 | Informational | missing-inheritance | WOTSVerifier (src/WOTSVerifier.sol#25-87) should inherit from IWOTSVerifier (src/DBPreceptPQWallet.sol#13-19) | ACCEPTED - see rationale |
| 35 | Informational | missing-inheritance | DBPreceptPermitRegistry (src/DBPreceptPermitRegistry.sol#44-284) should inherit from IPermitRegistry (src/DBPreceptPQWallet.sol#21-33) | ACCEPTED - see rationale |
| 36 | Informational | missing-inheritance | DBPreceptPQWallet (src/DBPreceptPQWallet.sol#94-416) should inherit from IDBPreceptSpendTarget (src/DBPreceptPermitRegistry.sol#286-292) | ACCEPTED - see rationale |
| 37 | Informational | missing-inheritance | IdentityRecoveryEpoch (src/modules/RulingsModules.sol#21-35) should inherit from IIdentityEpoch (src/DBPreceptPQWallet.sol#94) | ACCEPTED - see rationale |
| 38 | Informational | naming-convention | Variable StorkWalletFactory.ENTRY_POINT_V07 (src/StorkWalletFactory.sol#5) is not in mixedCase | ACCEPTED - see rationale |
| 39 | Informational | naming-convention | Variable StorkWalletFactory.WOTS_VERIFIER (src/StorkWalletFactory.sol#5) is not in mixedCase | ACCEPTED - see rationale |
| 40 | Informational | redundant-statements | Redundant expression "accessible (src/modules/RulingsModules.sol#30)" inIdentityRecoveryEpoch (src/modules/RulingsModules.sol#21-35) | FIXED |
| 41 | Informational | too-many-digits | StorageMandateLedger.slitherConstructorConstantVariables() (src/modules/RulingsModules.sol#12-20) uses literals with too many digits: | FIXED |
| 42 | Informational | unindexed-event-address | Event StorageMandateLedger.Debited(address,uint256,bytes32,uint256) (src/modules/RulingsModules.sol#12) has address parameters but no indexed parameters | ACCEPTED - see rationale |
| 43 | Informational | unindexed-event-address | Event IdentityRecoveryEpoch.EpochRotated(address,uint256,bytes32) (src/modules/RulingsModules.sol#21) has address parameters but no indexed parameters | ACCEPTED - see rationale |
| 44 | Informational | unindexed-event-address | Event IdentityRecoveryEpoch.Enrolled(address,uint256) (src/modules/RulingsModules.sol#21) has address parameters but no indexed parameters | ACCEPTED - see rationale |
| 45 | Informational | unindexed-event-address | Event IdentityRecoveryEpoch.OverrideStarted(address,uint256) (src/modules/RulingsModules.sol#21) has address parameters but no indexed parameters | ACCEPTED - see rationale |
| 46 | Informational | unindexed-event-address | Event SigningQueue.Reserved(bytes32,address,SigningQueue.State) (src/modules/RulingsModules.sol#5) has address parameters but no indexed parameters | ACCEPTED - see rationale |
| 47 | Optimization | cache-array-length | Loop condition i < order.length (src/modules/RulingsModules.sol#9) should use cached array length instead of referencing `length` member of the storage array. | FIXED |

NOT_DEPLOYED / NOT_AUDITED: no deploy, gas, signing, verification submission, contact, or spend was performed for REV-3A. Any contract change after an audit freeze restarts review (REV-1).

Post-fix re-run (REV-3A branch): 40 results (47 - 4 zero-check - digits - cache - redundant); pragma detector still fires only from lib/ interface ranges (>=0.6.2 etc), own files are pinned 0.8.24 - ACCEPTED, none high/medium, --fail-medium exit 0. CI count in PR is authoritative.
