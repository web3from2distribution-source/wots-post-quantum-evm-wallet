"""DV1-DV8 original device verifiers. Stdlib only, off-chain, fail closed.

Partial plain: this verifies signatures/evidence presented to it. It does not
call a secure-enclave/FIDO2/NFC/UWB/HBC platform API, parse vendor attestation
formats, or prove hardware exists. A platform adapter must obtain the proof;
no vendor name, raw identifier/signal, private material, or on-chain record is
accepted here. NOT_DEPLOYED, unaudited.
"""
from __future__ import annotations
import hashlib, json, math, re
from dataclasses import dataclass, field

SLOTS = {
 "DV1": "DV1C1 secure-enclave key (replaces passkey)",
 "DV2": "DV2A+B hardware FIDO2 attestation + assertion",
 "DV3": "DV3C3 offline signer (replaces second key)",
 "DV4": "DV4A NFC cryptographic tap",
 "DV5": "DV5A+B attestation + enclave measurement",
 "DV6": "DV6A UWB secure ranging",
 "DV7": "DV7A cryptographic seal / tamper state",
 "DV8": "DV8A HBC (human-body communication) channel",
}
MAX_CHALLENGE_SECONDS = 300
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_BANNED_KEY = ("raw", "serial", "imei", "mac", "vendor", "manufacturer", "private", "seed", "template", "biometric", "onchain", "on_chain", "chain")
_BANNED_VALUE = ("apple", "google", "samsung", "yubico", "microsoft", "amazon")
_REQUIRED = {
 "DV1": {"key_origin", "non_exportable", "user_presence", "enclave_attested", "credential_type"},
 "DV2": {"aaguid_commitment", "rp_id_hash", "user_verified", "user_presence"},
 "DV3": {"key_role", "air_gapped", "transport", "payload_hash"},
 "DV4": {"nfc_nonce_hash", "tap_age_seconds", "dynamic", "tech"},
 "DV5": {"measurement_commitment", "secure_boot", "os_integrity", "enclave_attested"},
 "DV6": {"ranging_nonce_hash", "distance_m", "secure_ranging", "ranging_age_seconds"},
 "DV7": {"seal_commitment", "tamper_state", "opened"},
 "DV8": {"channel_nonce_hash", "body_coupled", "signal_quality", "contact_seconds"},
}
_COUNTER_SLOTS = {"DV2", "DV3", "DV4", "DV7"}
_ATTESTED_SLOTS = {"DV2", "DV5"}

# --- Ed25519 verification (RFC 8032 equations), original stdlib code ---
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)
def _xrecover(y):
    xx = (y*y - 1) * pow(_D*y*y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x*x - xx) % _Q: x = x * _I % _Q
    if (x*x - xx) % _Q: raise ValueError("bad point")
    return x
_BY = 4 * pow(5, _Q - 2, _Q) % _Q
_BX = _xrecover(_BY)
if _BX & 1: _BX = _Q - _BX
_BASE = (_BX, _BY)
def _add(p, q):
    x1, y1 = p; x2, y2 = q
    t = _D * x1 * x2 * y1 * y2 % _Q
    return ((x1*y2 + x2*y1) * pow(1 + t, _Q - 2, _Q) % _Q,
            (y1*y2 + x1*x2) * pow(1 - t, _Q - 2, _Q) % _Q)
def _mul(p, e):
    q = (0, 1)
    while e:
        if e & 1: q = _add(q, p)
        p = _add(p, p); e >>= 1
    return q
def _decode(data):
    if len(data) != 32: raise ValueError("bad key")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= _Q: raise ValueError("bad key")
    x = _xrecover(y)
    if (x & 1) != (data[31] >> 7): x = _Q - x
    return (x, y)
def _encode(p):
    x, y = p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")
def ed25519_verify(public_key, signature, message):
    try:
        if len(public_key) != 32 or len(signature) != 64: return False
        r_enc, s = signature[:32], int.from_bytes(signature[32:], "little")
        if s >= _L: return False
        a, r = _decode(public_key), _decode(r_enc)
        k = int.from_bytes(hashlib.sha512(r_enc + public_key + message).digest(), "little") % _L
        return _encode(_mul(_BASE, s)) == _encode(_add(r, _mul(a, k)))
    except Exception:
        return False

@dataclass(frozen=True)
class Challenge:
    vault_id: str; session_id: str; epoch: int; nonce: bytes
    issued_at: float; expires_at: float; purpose: str = "device-proof"
@dataclass(frozen=True)
class Enrollment:
    slot: str; public_key: bytes
    attestation_public_key: bytes | None = None
    commitment: str | None = None
    max_distance_m: float = 3.0; min_signal_quality: float = 0.6
    last_counter: int = 0
@dataclass(frozen=True)
class Proof:
    slot: str; vault_id: str; session_id: str; epoch: int; nonce: bytes
    expires_at: float; signature: bytes; evidence: dict
    counter: int = 0; attestation_signature: bytes | None = None
@dataclass(frozen=True)
class Result:
    ok: bool; reason: str; slot: str = ""

def _lp(v):
    b = v if isinstance(v, bytes) else str(v).encode()
    return len(b).to_bytes(4, "big") + b
def challenge_hash(c):
    return hashlib.sha256(b"DV-CHALLENGE-v1" + _lp(c.vault_id) + _lp(c.session_id) +
        _lp(c.epoch) + _lp(c.nonce) + _lp(repr(c.expires_at)) + _lp(c.purpose)).hexdigest()
def nonce_hash(c): return hashlib.sha256(c.nonce).hexdigest()
def rp_id_hash(c): return hashlib.sha256(("rp:" + c.vault_id).encode()).hexdigest()
def proof_message(slot, c, evidence, counter):
    ev = json.dumps(evidence, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return (b"DV-PROOF-v1" + _lp(slot) + _lp(c.vault_id) + _lp(c.session_id) +
            _lp(c.epoch) + _lp(c.nonce) + _lp(repr(c.issued_at)) + _lp(repr(c.expires_at)) +
            _lp(c.purpose) + _lp(counter) + _lp(ev))
def attestation_message(slot, public_key, c, commitment):
    return (b"DV-ATTEST-v1" + _lp(slot) + _lp(public_key) + _lp(c.vault_id) +
            _lp(c.session_id) + _lp(c.epoch) + _lp(c.nonce) + _lp(repr(c.expires_at)) + _lp(commitment or ""))

class _Reject(Exception): pass
def _need(cond, reason):
    if not cond: raise _Reject(reason)
def _num(v): return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)

class DeviceVerifier:
    """Stateful replay/counter guard. One instance per vault/session scope."""
    def __init__(self, enrollments):
        self.enrollments = {}
        for e in enrollments:
            if e.slot not in SLOTS or e.slot in self.enrollments: raise ValueError("bad/duplicate slot")
            if len(e.public_key) != 32: raise ValueError("bad public key")
            _decode(e.public_key)
            if e.slot in _ATTESTED_SLOTS:
                if not e.attestation_public_key or len(e.attestation_public_key) != 32: raise ValueError("attestation key required")
                _decode(e.attestation_public_key)
                if not e.commitment or not _HEX64.match(e.commitment): raise ValueError("commitment required")
            if e.slot == "DV7" and (not e.commitment or not _HEX64.match(e.commitment)): raise ValueError("seal commitment required")
            if not (0 < e.max_distance_m <= 30 and 0 <= e.min_signal_quality <= 1 and e.last_counter >= 0): raise ValueError("bad policy")
            self.enrollments[e.slot] = e
        self._seen = set()
        self._counters = {s: e.last_counter for s, e in self.enrollments.items()}

    def verify(self, proof, challenge, now):
        slot = getattr(proof, "slot", "")
        try:
            self._verify(proof, challenge, now)
            return Result(True, "ok", slot)
        except _Reject as exc:
            return Result(False, str(exc), slot if slot in SLOTS else "")
        except Exception:
            return Result(False, "invalid_proof", slot if slot in SLOTS else "")

    def _verify(self, p, c, now):
        _need(p.slot in SLOTS, "unknown_slot")
        e = self.enrollments.get(p.slot); _need(e is not None, "not_enrolled")
        _need(isinstance(c.vault_id, str) and 0 < len(c.vault_id) <= 128, "bad_vault")
        _need(isinstance(c.session_id, str) and 0 < len(c.session_id) <= 128, "bad_session")
        _need(isinstance(c.epoch, int) and not isinstance(c.epoch, bool) and c.epoch >= 1, "bad_epoch")
        _need(isinstance(c.nonce, bytes) and 16 <= len(c.nonce) <= 64, "bad_nonce")
        _need(_num(c.issued_at) and _num(c.expires_at) and _num(now), "bad_time")
        _need(0 < c.expires_at - c.issued_at <= MAX_CHALLENGE_SECONDS, "challenge_window")
        _need(c.issued_at <= now < c.expires_at, "challenge_not_live")
        _need(c.purpose == "device-proof", "bad_purpose")
        _need((p.vault_id, p.session_id, p.epoch, p.nonce, p.expires_at) ==
              (c.vault_id, c.session_id, c.epoch, c.nonce, c.expires_at), "challenge_binding")
        key = (p.slot, c.vault_id, c.session_id, c.epoch, c.nonce)
        _need(key not in self._seen, "replay")
        _need(isinstance(p.counter, int) and not isinstance(p.counter, bool) and p.counter >= 0, "bad_counter")
        if p.slot in _COUNTER_SLOTS:
            _need(p.counter > self._counters[p.slot], "counter_rollback")
        ev = p.evidence
        _need(isinstance(ev, dict) and set(ev) == _REQUIRED[p.slot], "evidence_shape")
        for k, v in ev.items():
            _need(isinstance(k, str) and not any(b in k.lower() for b in _BANNED_KEY), "raw_or_vendor_evidence")
            _need(isinstance(v, (str, bool, int, float)) and not (isinstance(v, float) and not math.isfinite(v)), "evidence_type")
            if isinstance(v, str):
                _need(len(v) <= 128 and not any(b in v.lower() for b in _BANNED_VALUE), "raw_or_vendor_evidence")
        self._evidence(p, c, e)
        if p.slot in _ATTESTED_SLOTS:
            _need(p.attestation_signature is not None and ed25519_verify(
                e.attestation_public_key, p.attestation_signature,
                attestation_message(p.slot, e.public_key, c, e.commitment)), "attestation")
        else:
            _need(p.attestation_signature is None, "unexpected_attestation")
        _need(ed25519_verify(e.public_key, p.signature, proof_message(p.slot, c, ev, p.counter)), "signature")
        self._seen.add(key)
        if p.slot in _COUNTER_SLOTS: self._counters[p.slot] = p.counter

    def _evidence(self, p, c, e):
        ev, nh = p.evidence, nonce_hash(c)
        if p.slot == "DV1":
            _need(ev["credential_type"] != "passkey", "passkey_replaced")
            _need(ev == {"key_origin": "secure_enclave", "non_exportable": True, "user_presence": True,
                         "enclave_attested": True, "credential_type": "enclave_key"}, "enclave_evidence")
        elif p.slot == "DV2":
            _need(ev["aaguid_commitment"] == e.commitment and _HEX64.match(ev["aaguid_commitment"] or ""), "aaguid_commitment")
            _need(ev["rp_id_hash"] == rp_id_hash(c), "rp_binding")
            _need(ev["user_verified"] is True and ev["user_presence"] is True, "user_verification")
        elif p.slot == "DV3":
            _need(ev["key_role"] != "second_key", "second_key_replaced")
            _need(ev["key_role"] == "offline_signer" and ev["air_gapped"] is True, "offline_evidence")
            _need(ev["transport"] in {"qr", "manual", "removable_media"}, "offline_transport")
            _need(ev["payload_hash"] == challenge_hash(c), "payload_binding")
        elif p.slot == "DV4":
            _need(ev["nfc_nonce_hash"] == nh and ev["dynamic"] is True, "nfc_freshness")
            _need(ev["tech"] in {"iso14443", "iso18092"}, "nfc_tech")
            _need(_num(ev["tap_age_seconds"]) and 0 <= ev["tap_age_seconds"] <= 30, "nfc_stale")
        elif p.slot == "DV5":
            _need(ev["measurement_commitment"] == e.commitment, "measurement_commitment")
            _need(ev["secure_boot"] is True and ev["os_integrity"] is True and ev["enclave_attested"] is True, "enclave_integrity")
        elif p.slot == "DV6":
            _need(ev["ranging_nonce_hash"] == nh and ev["secure_ranging"] is True, "ranging_freshness")
            _need(_num(ev["distance_m"]) and 0 <= ev["distance_m"] <= e.max_distance_m, "ranging_distance")
            _need(_num(ev["ranging_age_seconds"]) and 0 <= ev["ranging_age_seconds"] <= 5, "ranging_stale")
        elif p.slot == "DV7":
            _need(ev["seal_commitment"] == e.commitment, "seal_commitment")
            _need(ev["tamper_state"] == "intact" and ev["opened"] is False, "seal_tamper")
        elif p.slot == "DV8":
            _need(ev["channel_nonce_hash"] == nh and ev["body_coupled"] is True, "hbc_freshness")
            _need(_num(ev["signal_quality"]) and e.min_signal_quality <= ev["signal_quality"] <= 1, "hbc_signal")
            _need(_num(ev["contact_seconds"]) and 1 <= ev["contact_seconds"] <= 60, "hbc_contact")
