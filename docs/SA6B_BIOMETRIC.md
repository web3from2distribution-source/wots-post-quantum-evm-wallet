# SA6B on-device biometric verifier (Stork / BAVIB / WOTS)

Status: PARTIAL, plain. Real WebAuthn/passkey verification is implemented and
tested; it is not deployed, not audited, and no live device ceremony has been
run in production. No deploy/gas/signing/contact/spend/Tim release.

## What is real
- `tools/webauthn_biometric.py` (stdlib only, no vendor): verifies WebAuthn
  assertions against a registered COSE public key (ES256 -7, EdDSA -8),
  checking RP ID hash, exact origin, UP+UV flags (UV = platform
  biometric/PIN gate, mandatory), sign-count rollback, and signature over
  `authenticatorData || SHA256(clientDataJSON)`.
- Live challenge: 32-byte nonce hashed with canonical binding
  {vault_id, session_id, epoch, expiry, purpose, rp_id}; single-use (popped
  before verification, consumed even on failure), TTL 10-600s (default 120s).
- Enrollment: attestation format `none` only; stores only the COSE public
  key + sign count keyed by SHA-256(credential_id).
- `tools/webauthn_biometric.js`: browser client requiring a user-verifying
  platform authenticator (`isUserVerifyingPlatformAuthenticatorAvailable`,
  `authenticatorAttachment: "platform"`, `userVerification: "required"`),
  failing closed where unavailable.
- Privacy: raw/vendor biometric fields are rejected recursively; receipts
  contain hashes only (credential/vault/session/challenge) plus a commitment
  hash. Nothing raw is retained or needed on-chain.
- `OpaqueBiometricAdapter(verifier=...)` in `tools/sa_checks.py` delegates to
  the verifier; without one it fails closed as before.

## Partials, plain
- Attestation formats other than `none` (packed/tpm/android-key/apple) and
  COSE algorithms other than ES256/EdDSA (e.g. RS256) are unsupported and
  rejected, not silently accepted.
- Synced passkeys often report sign_count 0; clone detection then has no
  signal (enforced whenever a non-zero counter is reported).
- Credential persistence, challenge transport/storage across processes,
  account recovery, RP/origin production configuration, and a live
  browser/device ceremony are deployment work, not done here.
- Pure-Python ES256/Ed25519 verification is not constant-time audited;
  review before any production reliance.

## Tests
`python3 -m unittest tests.test_webauthn_biometric -v` (also in CI):
software-authenticator registration/assertion, replay, binding mismatches
(vault/session/epoch/purpose), expiry, UV/UP/origin/RP/signature tampering,
sign-count rollback, raw/vendor rejection, RFC 8032 Ed25519 vector.
