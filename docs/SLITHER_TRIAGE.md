# Slither triage (deploy-prep)

Gate: `.github/workflows/slither.yml` runs Foundry build/test, then Slither `--fail-medium`.

Fixed in code: `arbitrary-send-eth` in `DBPreceptPQWallet._payPrefund` (explicit `msg.sender == entryPoint` guard; destination is the immutable EntryPoint, amount is ERC-4337 `missingAccountFunds`), and all `uninitialized-local` counters in `RulingsModules.sol`.

Documented false positives by design (inline `slither-disable-next-line` at each site):

- `divide-before-multiply` in `quoteMicroUsd`: ceil-to-whole-MB then per-GB pricing is the exact pricing rule, pinned by `testQuoteRoundsUpToWholeMb`.
- `incorrect-equality` in `SigningQueue.reserve`: zero `bytes32` sentinel means no active job.
- `incorrect-equality` in `submitProof`: keccak256 hash equality is exact.

Remaining Slither output is Low/Informational only (e.g. timestamp, reentrancy-events/benign, missing-zero-check for optional modules, naming, solc-version). NOT_DEPLOYED: no deploy, signing, or verification submission.
