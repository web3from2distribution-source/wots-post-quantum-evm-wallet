import math, sys, unittest
from dataclasses import replace
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from bv_biometrics import CaptureMeta, Verifier, WebAuthnProof, extract
NOW = 1_800_000_000.0
MANIFEST = {"detector": "YuNet", "recognizer": "SFace", "on_device": True, "detector_sha256": "a" * 64, "recognizer_sha256": "b" * 64}
PAYLOADS = {
    "BV1B": ("camera", {"embedding": [1.0] + [0.01 * i for i in range(127)], "model_manifest": MANIFEST}),
    "BV2C1": ("camera", {"landmarks": [(0, 0)] + [(i * 0.4, i * i * 0.05) for i in range(1, 21)]}),
    "BV9A": ("camera", {"measurements": [10 + i * 1.7 for i in range(14)]}),
    "BV3A": ("nir_camera", {"iris_code": [i % 3 == 0 for i in range(256)], "mask": [True] * 256}),
    "BV4B": ("dedicated_nir", {"wavelength_nm": 850, "vein_features": [math.sin(i) for i in range(128)]}),
    "BV5A": ("wearable", {"sample_rate_hz": 25, "ppg_samples": [math.sin(2 * math.pi * i / 25) for i in range(250)]}),
    "BV6A+B": ("ecg_sensor", {"ecg_morphology": [math.sin(i / 2) for i in range(32)], "rr_intervals_s": [0.8, 0.82, 0.79, 0.81] * 3}),
    "BV7A": ("bioimpedance_sensor", {"frequency_hz": [1000, 5000, 10000, 50000, 100000], "magnitude_ohm": [600, 550, 500, 450, 420], "phase_deg": [-5, -8, -10, -7, -4]}),
    "BV8A": ("eeg_headset", {"band_powers": [10, 6, 8, 4, 2]}),
}
class BVTests(unittest.TestCase):
    def setUp(self):
        self.v = Verifier(b"k" * 32, "vault-1", "session-1", 7, "example.com", "https://example.com")
    def attempt(self, modality, payload=None, device=None, challenge=None, now=NOW, live=True, webauthn="auto"):
        dev, default = PAYLOADS[modality]
        template = self.v.enroll(modality, extract(modality, bytearray(b"raw"), default))
        ch = challenge or self.v.issue(NOW)
        meta = CaptureMeta(device or dev, NOW, ch.digest, live, 0.9)
        proof = WebAuthnProof("cred-1", "example.com", "https://example.com", True, ch.digest, True) if webauthn == "auto" and modality == "BV1B" else None
        raw = bytearray(b"secret-raw-sample")
        decision = self.v.verify(template, modality, raw, default if payload is None else payload, meta, ch, now, proof)
        self.assertEqual(raw, bytearray(len(raw)))
        return decision, ch
    def test_all_nine_pass_live_bound(self):
        for modality in PAYLOADS:
            with self.subTest(modality=modality):
                self.assertTrue(self.attempt(modality)[0].allowed)
    def test_bv1_face_without_webauthn_device_denied(self):
        self.assertEqual(self.attempt("BV1B", webauthn=None)[0].reason, "webauthn_device_required")
    def test_bv4_rgb_camera_denied(self):
        self.assertEqual(self.attempt("BV4B", device="camera")[0].reason, "wrong_device")
    def test_bv6_both_parts_required(self):
        self.assertFalse(self.attempt("BV6A+B", payload={"ecg_morphology": [1.0] * 32})[0].allowed)
    def test_replay_denied(self):
        _, ch = self.attempt("BV3A")
        self.assertEqual(self.attempt("BV3A", challenge=ch)[0].reason, "replay")
    def test_binding_and_expiry_fail_closed(self):
        for mutate in ({"vault_id": "other"}, {"session_id": "other"}, {"epoch": 8}):
            ch = replace(self.v.issue(NOW), **mutate)
            self.assertEqual(self.attempt("BV8A", challenge=ch)[0].reason, "binding_mismatch")
        self.assertEqual(self.attempt("BV8A", now=NOW + 3600)[0].reason, "expired")
    def test_not_live_denied(self):
        self.assertEqual(self.attempt("BV9A", live=False)[0].reason, "not_live_bound")
    def test_no_network_imports(self):
        src = (Path(__file__).resolve().parents[1] / "tools" / "bv_biometrics.py").read_text()
        for banned in ("import requests", "import urllib", "import socket", "http.client"):
            self.assertNotIn(banned, src)
if __name__ == "__main__":
    unittest.main()
