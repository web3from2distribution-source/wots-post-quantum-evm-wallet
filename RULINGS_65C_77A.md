# Rulings 65C-77A (WOTS cross-reference, NOT_DEPLOYED)

NOT_DEPLOYED: no deploy, gas, signing, verification submission, or Luna/Tim EVM release. Contract code is not changed by this record; any roster/ID enforcement in contracts is a partial requiring audit (71A) before deploy.

- **65C** supersedes brief 65A roster20 and the 58-60 composition. Current roster21 = Body8 + Device8 + Knowledge1 (PIN) + Context4. Added Device variable: second hardware security key, distinct credential/device; same key cannot count twice.
- **66A** Override-grade ID: issuer-signed mobile ID/ePassport chip verified on-device. Plastic scan weak enrollment Context only. No vendor.
- **67A/68A** On-device ID/face interfaces and biometric verifier adapter are not present in this repository. Any implementation in another repository is outside this scope and has not been verified here. The wallet's caller-supplied booleans are not a trusted adapter or authenticity proof; not deployed.
- **69A** This repository has no UI or BAV app source. Enrollment/queue/storage/content/migration/simulation UI panels remain unimplemented here.
- **70A** Mutant testing + true invariant handler in bav-information-bank proof workflow; surviving mutants reported plainly.
- **71A** Independent audit scope/package only; no contacting/spending/commissioning without Mr Redd approval.
- **76** Current storage price is $0.45/GB/year; round size up to MB, $0.01 minimum, no refund, tax included, renewal prospective from max(now, paid-through date). `RULINGS_15_34_PROOF.md` records the local ledger implementation and remaining integration boundary.
- **77A** Terms/legal prep DMCA/termination/governing law/tax; flag harmful/absolute language; no counsel contact/spend without approval; governing law/DMCA agent open.

Historical text in RULINGS_58_60.md and src/RulingsModules.sol comments is superseded where it states Body8/Device7/Knowledge2/Context4.
