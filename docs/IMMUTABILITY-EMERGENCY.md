# REV-6 A+C: immutability / no-pause risk and withdraw-only emergency

Status: NOT_DEPLOYED, NOT_AUDITED. This document records the accepted risk explicitly; it does not authorize deploy, gas, signing, contact, spend, or any release.

## A. The risk, stated plainly

- The contracts are fully immutable: no pause(), no rotateIssuer(), no rotateRecoveryKey(), no kill switch, no upgrade, no delegatecall, no selfdestruct in src/ (gated in scripts/proof_gates.sh).
- If a bug, a compromised issuer key, or a bad permit is discovered after deployment, nobody - not the issuer, not the operator, not a court order to the operator - can halt the contracts, freeze a wallet, rotate the issuer, or patch code in place.
- The only halt that exists is per-permit: issuer or named spender revoke(nonce) on DBPreceptPermitRegistry, which is irreversible and stops only that permit. Already-issued unrevoked permits remain spendable until expiry or revocation.
- The only remedy for a contract bug is migration: deploy a new generation, move funds wallet by wallet with fresh WOTS ceremonies, and abandon the old addresses. Funds in a wallet whose keys are lost cannot be rescued by anyone.
- Launch decision must record acceptance of this section by name (REV-6) before any deploy ceremony (REV-5A). Silence is not acceptance.

## C. Withdraw-only emergency path

- emergencyWithdraw(asset, to, amount) on DBPreceptPQWallet is the emergency exit: EntryPoint-only (onlyEntryPoint), so it runs as a validated UserOperation, never as a direct EOA call, and it bypasses permit caps so exit is never blocked by a revoked/expired permit (exitNeverBlocked).
- It is withdraw-only in intent: use it to move POL/ERC-20 OUT to a fresh, user-controlled destination during an incident. It is not a pause, not a freeze, and does not stop anyone else.
- Emergency baby-steps: 1) revoke every live permit nonce you control; 2) prepare a fresh destination wallet/address and verify it out of band; 3) submit emergencyWithdraw for each asset via EntryPoint with a fresh single-use WOTS key (rotate nextPkHash as usual); 4) confirm balances at destination and zero/expected remainder at source on PolygonScan; 5) abandon the old wallet/permits, record tx hashes in the incident log; 6) never reuse a WOTS key or send funds back to the compromised generation.
- Limits: emergencyWithdraw cannot help if the WOTS keys are lost/compromised, if EntryPoint/bundler access is unavailable, or for assets with transfer restrictions. It does not recover NFTs or module state; plan those separately and do not promise them in UI copy.

## UI copy (exact, do not soften)

There is no pause button and no kill switch. These contracts cannot be changed, frozen, or upgraded after deployment - by us or by anyone. If something goes wrong, the only emergency action is to withdraw your funds to a new wallet. Permits can be revoked one by one, but already-issued permits stay valid until they expire or are revoked. If you lose your keys, nobody can recover your funds.

UI rules: show the copy above before first funding and before permit issuance, require an explicit acknowledgement checkbox (not pre-checked), never use the words safe, insured, guaranteed, audited, or recoverable for this source generation, and link this file. Any UI in another repo must copy this text verbatim; proof_gates.sh checks this file contains it.
