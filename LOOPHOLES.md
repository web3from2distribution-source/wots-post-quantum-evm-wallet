# Current open/partial items (NOT_DEPLOYED)

This register replaces pre-split notes. The current implemented/remaining
inventory and test evidence are in `RULINGS_15_34_PROOF.md`.

51 Factory split, module-address propagation, constructor wiring tests, and a
runtime-size gate are implemented in source. Confirm green local size checks
before considering the source change complete; no deployment is authorized.
Risk: new deployment addresses/trust graph differ from earlier generations.

52 Recovery remains only partially integrated. The identity module enforces
enrollment and recovery-state rules, but the wallet's recovery behavior and
the trustworthiness of external proofs have not been independently validated.

53 POL-to-USDC internal-leg recipient/custody semantics require review; do not
claim a particular recipient outcome without a dedicated test and audit.

54 WOTS preflight/sync behavior needs a client implementation. This repository
has no UI or client code to require simulation or protect exposed one-time
signatures from reuse.

55 Legacy removed-path/NFT functions remain in wallet source. Their launch
scope is not resolved by this prep task; they are not evidence of a supported
or safe product feature.

56 Storage ledger enforces local pricing and records, but wallet flows do not
call it, `BavContentVault` is not deployed by the prep script, and no BAV UI,
payment, or document-vault workflow is present here.

57 Exact-match external verification is unsubmitted and must remain so while
current generation status is NOT_DEPLOYED.

58 Cross-factory/generation WOTS-key reuse and issuer-key reuse policy remain
client-level gaps; no global uniqueness registry is implemented.
