# CV1-CV4 Context verifiers

Status: off-chain reference implementation, unaudited, partials plain.
No vendor, no raw biometric/location/document data, nothing on-chain.
No deployment, gas, signing, contact, or spend is authorized by this work.

| ID | Verifier | Slot | Roster weight | Counting weight | Grade |
|---|---|---|---:|---:|---|
| CV1A | Gait, sensor features | gait_motion | 8 | 8 with CV1B | context |
| CV1B | Gait, camera features | gait_motion | 8 | counted once with CV1A | context |
| CV2A | Touch dynamics | touch_dynamics | 8 | 8 | context |
| CV3A | Trusted-place beacon, cryptographic location | location_context | 5 | 0, supporting only, not counting | supporting_only |
| CV4B | State ID plastic scan | state_id_context | 5 | 5 | weak_context |

- CV1A+B: `verify_gait_pair` requires both sensor and camera samples
  bound to the same live challenge; the gait slot is credited once.
- CV2A: aggregate touch features only, extracted on-device.
- CV3A: an enrolled beacon signs a place commitment, beacon-id hash,
  live-challenge digest, and capture time (Ed25519). No coordinates are
  accepted. A valid proof is supporting evidence only: weight 0 and
  `counts_toward_context=False`, even though the roster weight is
  unchanged.
- CV4B: a plastic State ID scan is weak Context only and can never be
  override-grade. Ruling 66A is unchanged: override requires a separate
  issuer-signed proof verified against an enrolled issuer key
  (`verify_issuer_signed_id`); the plastic path rejects issuer-signed
  payloads so the two paths cannot be confused.
- Every path is live-challenge bound (vault, session, epoch, nonce,
  expiry, single use) and fail-closed on quality, liveness, device
  class, staleness, score, signature, or enrollment mismatch.
- Raw/vendor fields (video, image, coordinates, GPS, document number,
  MRZ/barcode payload, vendor) are rejected at extraction.

Partials, plain: behavioral matching here is a local cosine reference
model over aggregate features. It is not a proven biometric, has no
measured false-accept/false-reject rates, no sensor/camera/beacon/issuer
integration, no revocation or template-protection scheme, and no audit.
Thresholds are placeholders for evaluation, not security claims.

Code: `tools/cv_context.py`. Tests: `tests/test_cv_context.py`.
CI: `.github/workflows/cv-context.yml` (pinned actions).
