"""BV1-BV9 original on-device biometric gates. No vendor SDK, no network,
no raw-sample retention, nothing on-chain. A biometric match is only a local
gate; it never by itself authorizes signing, spending, or vault release.
BV1B additionally requires a verified WebAuthn device assertion: the device
credential is the authenticator, not the face. See docs/BV1_BV9.md.
"""
from __future__ import annotations
import hashlib, hmac, math, secrets, statistics
from dataclasses import dataclass
SPECS = {
    "BV1B": ({"camera"}, 0.363, 64), "BV2C1": ({"camera"}, 0.92, 20),
    "BV9A": ({"camera"}, 0.92, 12), "BV3A": ({"camera", "nir_camera"}, 0.80, 128),
    "BV4B": ({"dedicated_nir"}, 0.85, 64), "BV5A": ({"camera", "wearable"}, 0.85, 6),
    "BV6A+B": ({"ecg_sensor"}, 0.85, 24), "BV7A": ({"bioimpedance_sensor"}, 0.90, 8),
    "BV8A": ({"eeg_headset"}, 0.85, 5),
}
BV1_MODEL_LICENSES = {"YuNet": "MIT", "SFace": "Apache-2.0", "OpenCV": "Apache-2.0"}
class Deny(Exception):
    pass
def _finite(xs):
    xs = [float(x) for x in xs]
    if not xs or any(not math.isfinite(x) for x in xs):
        raise Deny("non_finite")
    return xs
def _norm(xs):
    xs = _finite(xs); n = math.sqrt(sum(x * x for x in xs))
    if n == 0:
        raise Deny("zero_vector")
    return tuple(x / n for x in xs)
def _stats(xs):
    xs = _finite(xs)
    if len(xs) < 3:
        raise Deny("too_few_samples")
    return [statistics.fmean(xs), statistics.pstdev(xs), min(xs), max(xs), statistics.median(xs), xs[-1] - xs[0]]
def extract(modality, raw, payload):
    try:
        if modality not in SPECS or not isinstance(payload, dict):
            raise Deny("unknown_modality")
        if modality == "BV1B":
            m = payload.get("model_manifest") or {}
            if (m.get("detector") != "YuNet" or m.get("recognizer") != "SFace" or m.get("on_device") is not True
                    or len(str(m.get("detector_sha256", ""))) != 64 or len(str(m.get("recognizer_sha256", ""))) != 64):
                raise Deny("unpinned_or_vendor_model")
            v = _finite(payload["embedding"])
        elif modality == "BV2C1":
            pts = [tuple(map(float, p)) for p in payload["landmarks"]]
            if len(pts) != 21 or any(len(p) != 2 for p in pts) or math.dist(pts[5], pts[17]) <= 0:
                raise Deny("landmarks")
            v = [math.dist(pts[0], p) / math.dist(pts[5], pts[17]) for p in pts[1:]]
        elif modality == "BV9A":
            xs = _finite(payload["measurements"])
            if len(xs) < 12 or any(x <= 0 for x in xs):
                raise Deny("measurements")
            v = [x / statistics.fmean(xs) for x in xs]
        elif modality == "BV3A":
            bits, mask = payload["iris_code"], payload["mask"]
            if len(bits) != len(mask) or len(bits) < 128 or sum(1 for b in mask if b) < 96:
                raise Deny("iris_code")
            v = [(1.0 if b else -1.0) if m else 0.0 for b, m in zip(bits, mask)]
        elif modality == "BV4B":
            if not 760 <= float(payload.get("wavelength_nm", 0)) <= 940:
                raise Deny("not_nir")
            v = _finite(payload["vein_features"])
        elif modality == "BV5A":
            xs = _finite(payload["ppg_samples"]); rate = float(payload.get("sample_rate_hz", 0))
            if len(xs) < 100 or not 10 <= rate <= 500:
                raise Deny("ppg")
            mid = (max(xs) + min(xs)) / 2
            peaks = [i for i in range(1, len(xs) - 1) if xs[i] > mid and xs[i] >= xs[i - 1] and xs[i] > xs[i + 1]]
            gaps = [(b - a) / rate for a, b in zip(peaks, peaks[1:]) if 0.3 <= (b - a) / rate <= 2.0]
            if len(gaps) < 3:
                raise Deny("no_pulse")
            v = _stats(gaps) + [(max(xs) - min(xs)) / (abs(statistics.fmean(xs)) + 1e-9)]
        elif modality == "BV6A+B":
            morph = _finite(payload["ecg_morphology"]); rr = _finite(payload["rr_intervals_s"])
            if len(morph) < 16 or len(rr) < 8 or any(not 0.3 <= x <= 2.0 for x in rr):
                raise Deny("ecg")
            v = list(_norm(morph)) + list(_norm(_stats(rr) + _stats([1 / x for x in rr])[:4]))
        elif modality == "BV7A":
            mag, phase, freq = (_finite(payload[k]) for k in ("magnitude_ohm", "phase_deg", "frequency_hz"))
            if not (len(mag) == len(phase) == len(freq) >= 4) or any(x <= 0 for x in mag + freq) or freq != sorted(freq):
                raise Deny("bioimpedance")
            v = [math.log(x) for x in mag] + [x / 90.0 for x in phase]
        else:
            bands = _finite(payload["band_powers"])
            if len(bands) != 5 or any(x <= 0 for x in bands):
                raise Deny("eeg")
            v = [math.log(x / sum(bands)) for x in bands]
        if len(v) < SPECS[modality][2]:
            raise Deny("too_few_features")
        return _norm(v)
    except Deny:
        raise
    except Exception as exc:
        raise Deny("bad_capture") from exc
    finally:
        if isinstance(raw, (bytearray, memoryview)):
            for i in range(len(raw)):
                raw[i] = 0
@dataclass(frozen=True)
class Challenge:
    challenge_id: bytes; vault_id: str; session_id: str; epoch: int; expires_at: float; purpose: str = "bv-gate"
    @property
    def digest(self):
        h = hashlib.sha256()
        for part in (b"BV-CHALLENGE-v1", self.challenge_id, self.vault_id.encode(), self.session_id.encode(), str(self.epoch).encode(), repr(self.expires_at).encode(), self.purpose.encode()):
            h.update(len(part).to_bytes(4, "big")); h.update(part)
        return h.hexdigest()
@dataclass(frozen=True)
class CaptureMeta:
    device_class: str; captured_at: float; challenge_digest: str; live: bool; quality: float
@dataclass(frozen=True)
class WebAuthnProof:
    credential_id: str; rp_id: str; origin: str; user_verified: bool; challenge_digest: str; signature_verified: bool
@dataclass(frozen=True)
class Template:
    modality: str; vector: tuple
@dataclass(frozen=True)
class Decision:
    allowed: bool; reason: str; gate_token: str | None = None
class Verifier:
    def __init__(self, device_key, vault_id, session_id, epoch, rp_id, origin):
        if len(device_key) < 32 or not vault_id or not session_id or epoch < 0:
            raise ValueError("bad verifier binding")
        self._key, self.vault_id, self.session_id = bytes(device_key), vault_id, session_id
        self.epoch, self.rp_id, self.origin, self._used = epoch, rp_id, origin, set()
    def issue(self, now, ttl_s=60):
        if not 5 <= ttl_s <= 300:
            raise ValueError("ttl")
        return Challenge(secrets.token_bytes(32), self.vault_id, self.session_id, self.epoch, now + ttl_s)
    def _transform(self, modality, vector):
        return tuple(-x if hmac.new(self._key, f"{modality}:{i}".encode(), hashlib.sha256).digest()[0] & 1 else x for i, x in enumerate(vector))
    def enroll(self, modality, vector):
        if modality not in SPECS or len(vector) < SPECS[modality][2]:
            raise Deny("enroll")
        return Template(modality, self._transform(modality, _norm(vector)))
    def verify(self, template, modality, raw, payload, meta, challenge, now, webauthn=None):
        try:
            if challenge.challenge_id in self._used:
                return Decision(False, "replay")
            self._used.add(challenge.challenge_id)
            if challenge.vault_id != self.vault_id or challenge.session_id != self.session_id or challenge.epoch != self.epoch:
                return Decision(False, "binding_mismatch")
            if now > challenge.expires_at or meta.captured_at > challenge.expires_at:
                return Decision(False, "expired")
            if meta.captured_at < challenge.expires_at - 300 or meta.captured_at > now + 5:
                return Decision(False, "stale_capture")
            if meta.challenge_digest != challenge.digest or meta.live is not True:
                return Decision(False, "not_live_bound")
            if not 0.5 <= meta.quality <= 1.0:
                return Decision(False, "quality")
            devices, threshold, _ = SPECS[modality]
            if meta.device_class not in devices:
                return Decision(False, "wrong_device")
            if template.modality != modality:
                return Decision(False, "modality_mismatch")
            if modality == "BV1B":
                w = webauthn
                if (w is None or not w.credential_id or w.rp_id != self.rp_id or w.origin != self.origin
                        or w.user_verified is not True or w.signature_verified is not True or w.challenge_digest != challenge.digest):
                    return Decision(False, "webauthn_device_required")
            vector = self._transform(modality, extract(modality, raw, payload))
            if len(vector) != len(template.vector):
                return Decision(False, "dimension_mismatch")
            if sum(a * b for a, b in zip(vector, template.vector)) < threshold:
                return Decision(False, "no_match")
            token = hmac.new(self._key, f"{challenge.digest}:{modality}:{challenge.expires_at}".encode(), hashlib.sha256).hexdigest()
            return Decision(True, "gate_passed", token)
        except Deny as exc:
            return Decision(False, str(exc))
        except Exception:
            return Decision(False, "fail_closed")
        finally:
            if isinstance(raw, (bytearray, memoryview)):
                for i in range(len(raw)):
                    raw[i] = 0
