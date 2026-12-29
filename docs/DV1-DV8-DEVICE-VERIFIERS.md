# DV1-DV8 Device Verifiers

Designed PQ-safe/recoverable, unaudited, NOT_DEPLOYED. Original stdlib-only code in `tools/dv_devices.py`; no vendor SDK/name, raw identifier or signal, private material, or on-chain record is accepted. Off-chain only.

| Slot | Verifier | Gate |
|---|---|---|
| DV1C1 | Secure-enclave key, replaces passkey | Non-exportable enclave key, enclave attested, user presence; `passkey` rejected |
| DV2A+B | Hardware FIDO2 | A: attestation signature over device key + AAGUID commitment; B: assertion, RP binding, user verified/presence, counter increase |
| DV3C3 | Offline signer, replaces second key | Air-gapped, payload hash = live challenge hash, counter increase; `second_key` rejected |
| DV4A | NFC crypto | Dynamic tap, nonce hash, age <=30s, counter increase |
| DV5A+B | Attestation enclave | A: attestation signature; B: measurement commitment, secure boot, OS integrity, enclave attested |
| DV6A | UWB secure ranging | Secure ranging, nonce hash, distance <= enrolled max (default 3m), age <=5s |
| DV7A | Seal crypto / tamper | Seal commitment, intact + unopened, counter increase |
| DV8A | HBC crypto | Body-coupled channel, nonce hash, signal >= enrolled min (default 0.6), contact 1-60s |

Every proof is an Ed25519 signature (original RFC 8032-equation verifier) over domain-separated bytes binding slot, vault, session, epoch, nonce, issued/expiry, purpose, counter, and exact evidence. Challenges live <=300s and must be live at verification. Replay of slot+vault+session+epoch+nonce is rejected by the stateful `DeviceVerifier`; counters for DV2/DV3/DV4/DV7 must strictly increase. Unknown slots, extra/missing evidence, malformed values, raw/vendor fields, bad attestation, and bad signatures all fail closed with a reason.

## Partials, plain

- This verifies presented signatures/evidence; it does not call secure-enclave, FIDO2/WebAuthn, NFC, UWB, seal, or HBC platform/radio APIs, and does not prove hardware exists.
- DV2/DV5 attestation is an original Ed25519 attestation abstraction, not a parser for vendor/WebAuthn attestation formats or certificate chains; no vendor trust root is included.
- Enrollment, key ceremony, adapter authenticity, persistent replay/counter storage, revocation, and recovery integration are not implemented here.
- Pure-Python Ed25519 is for this prototype gate, not audited or side-channel hardened. Do not deploy, sign, spend, or rely on it for real funds.

Run: `python3 -m unittest discover -s tests -p "test_dv_devices.py" -v`
