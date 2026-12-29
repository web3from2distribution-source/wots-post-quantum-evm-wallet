# BV1-BV9 biometric gates (original, on-device, fail closed)

Implementation `tools/bv_biometrics.py`, tests `tests/test_bv_biometrics.py`.

- BV1B camera: YuNet detection + SFace embedding, open models on-device, pinned SHA-256 manifest required. Face is only a local gate; a verified WebAuthn **device** assertion (user-verified, RP/origin/challenge bound) is also required. Not Face-as-credential.
- BV2C1 camera: 21 hand landmarks to palm-normalized wrist-distance ratios.
- BV9A camera: hand-geometry measurements to mean-normalized ratios.
- BV3A camera/NIR camera: masked iris code, minimum unmasked bits.
- BV4B dedicated NIR only (760-940 nm, RGB rejected): palm-vein features.
- BV5A camera/wearable: PPG pulse-peak interval statistics; no live pulse, no pass.
- BV6A+B ECG sensor: morphology **and** RR rhythm, both required.
- BV7A bioimpedance sensor: multi-frequency log-magnitude and phase.
- BV8A EEG headset: delta/theta/alpha/beta/gamma log band-power ratios.

## Binding and privacy

Every attempt consumes its challenge (no replay/probing). The digest binds vault, session, epoch, expiry, purpose. Wrong binding, stale/expired, non-live, low quality, wrong device, or dimension mismatch deny. No vendor SDK/cloud, no network imports, no raw retention (raw buffer zeroed on every path), nothing biometric on-chain; gate token is a local challenge-bound HMAC. Templates are cancelable sign-flipped transforms under a device-local key, still sensitive: encrypted on-device vault only, delete on epoch rotation/revocation. A pass is a local gate only; it does not sign, spend, deploy, or release anything.

## Licenses checked (2026-12-29)

Against `opencv/opencv_zoo` model READMEs: YuNet MIT, SFace Apache-2.0, OpenCV Apache-2.0. No models or vendor code bundled; operator supplies pinned local model files/hashes. This module is original under this repository's license. Other modalities use no third-party models/SDKs; sensor firmware/drivers are the operator's license duty.

## Partials, plain

No hardware validation; capture drivers and presentation-attack detection are host duties, `live`/`quality` host-attested. No accuracy claim, no FAR/FRR/spoof/demographic testing; thresholds are starting points and BV5A/BV7A/BV8A are weak, never sole factors. BV1B does not bundle/run YuNet/SFace here and WebAuthn signature verification is the host platform's; this module binds that verified result and fails closed without it. Iris/palm-vein pixel extraction is host/device-side. Not audited/deployed; no signing/gas/spending/contact/release.

Run: `python3 -m unittest discover -s tests -p 'test_bv_biometrics.py' -v`
