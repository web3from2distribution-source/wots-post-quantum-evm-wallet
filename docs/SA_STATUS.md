# SA status

**Designed PQ-safe/recoverable, unaudited, NOT_DEPLOYED.** Limits, plain: design intent only, not proven and not guaranteed; no audit; not deployed; do not use with real funds; recovery is not guaranteed; only documented paths are supported and other asset actions are unsupported; costs are not stated as zero.

## Adapters (SA4B)

| Adapter | Status | Notes |
|---|---|---|
| JsonRpcAdapter | PRODUCTION | HTTPS JSON-RPC, caller endpoint, no vendor keys/headers |
| PackFileAdapter | PRODUCTION | Real pack file load, missing/empty/malformed fails closed |
| GitSiblingAdapter | PRODUCTION | Sibling pins in tools/sibling_pins.json, full SHA required |
| OpaqueBiometricAdapter | PARTIAL | Opaque credential id + assertion hash only; raw/vendor biometric fields rejected; platform authenticator verification unavailable server-side, verify fails closed |

Remaining partials are labeled PARTIAL above; no raw biometric or vendor payload is accepted or stored.

## Gates (SA2A/SA3A)

Zero invariants/cases, blocked pack, stale pack, missing/empty/malformed pack: FAIL readiness (fail-closed). Bounded deterministic wallet/permit/recovery fuzz+invariant (seed 20261228) and mutation checks report plain PASS/FAIL in CI via tools/sa_checks.py.
| SA6B | PARTIAL | Real WebAuthn/passkey platform-UV verifier (ES256/EdDSA, attestation none), live vault/session/epoch/expiry-bound single-use challenge, hash-only receipts, no vendor/raw/on-chain raw; see docs/SA6B_BIOMETRIC.md for partials |
