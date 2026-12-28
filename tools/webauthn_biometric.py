"""SA6B: real on-device WebAuthn/passkey biometric verifier (stdlib only).

The platform authenticator (Touch ID / Face ID / Windows Hello / Android
biometric, where available) performs user verification on-device. This module
never receives, stores, or transmits raw biometric data and uses no vendor
service: it verifies the WebAuthn assertion signature against a registered
COSE public key, checks UP+UV flags, RP ID hash, origin, and a live,
single-use challenge bound to vault/session/epoch/expiry.

Fail closed: every malformed, expired, replayed, mismatched, unsupported, or
raw/vendor-bearing input raises VerificationError. Receipts contain hashes
only, so nothing raw is retained or suitable/needed on-chain.

PARTIAL, plain: attestation formats other than "none" (packed/tpm/android-key
etc.) and COSE algorithms other than ES256 (-7) / EdDSA (-8) are unsupported
and rejected; credential storage, transport, account recovery, and a live
browser/device ceremony are the caller's deployment concerns (see the
companion webauthn_biometric.js platform client). Sign-count clone detection
is enforced when the authenticator reports a non-zero counter; synced
passkeys commonly report 0, in which case no clone signal exists.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time

DOMAIN = b"SA6B-WEBAUTHN-BIOMETRIC-v1"
RAW_KEYS = {"raw", "raw_biometric", "biometric", "biometric_data", "template",
            "fingerprint", "face", "faceprint", "voiceprint", "iris",
            "vendor", "vendor_payload", "vendor_token", "image", "sample"}


class VerificationError(ValueError):
    """Any verification failure; callers must treat it as deny."""


def _fail(msg):
    raise VerificationError(msg)


def b64url_decode(value):
    if isinstance(value, bytes):
        return value
    if not isinstance(value, str) or not value:
        _fail("expected non-empty base64url string")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception:
        _fail("invalid base64url")


def b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def reject_raw(payload, _depth=0):
    if _depth > 8:
        _fail("payload too deeply nested")
    if isinstance(payload, dict):
        for key, val in payload.items():
            if str(key).lower() in RAW_KEYS:
                _fail(f"raw/vendor biometric field rejected: {key}")
            reject_raw(val, _depth + 1)
    elif isinstance(payload, (list, tuple)):
        for val in payload:
            reject_raw(val, _depth + 1)


# --- Minimal CBOR decoder (maps/arrays/text/bytes/ints/bool/null) ----------
def _cbor(data, pos=0):
    if pos >= len(data):
        _fail("truncated CBOR")
    first, pos = data[pos], pos + 1
    major, info = first >> 5, first & 0x1F
    if info < 24:
        arg = info
    elif info == 24:
        arg, pos = data[pos], pos + 1
    elif info == 25:
        arg, pos = int.from_bytes(data[pos:pos + 2], "big"), pos + 2
    elif info == 26:
        arg, pos = int.from_bytes(data[pos:pos + 4], "big"), pos + 4
    elif info == 27:
        arg, pos = int.from_bytes(data[pos:pos + 8], "big"), pos + 8
    else:
        _fail("unsupported CBOR length encoding")
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        end = pos + arg
        if end > len(data):
            _fail("truncated CBOR string")
        raw = data[pos:end]
        return (raw if major == 2 else raw.decode("utf-8")), end
    if major == 4:
        out = []
        for _ in range(arg):
            val, pos = _cbor(data, pos)
            out.append(val)
        return out, pos
    if major == 5:
        out = {}
        for _ in range(arg):
            key, pos = _cbor(data, pos)
            val, pos = _cbor(data, pos)
            out[key] = val
        return out, pos
    if major == 7:
        if info == 20:
            return False, pos
        if info == 21:
            return True, pos
        if info == 22:
            return None, pos
    _fail("unsupported CBOR type")


def cbor_decode(data):
    val, pos = _cbor(data)
    if pos != len(data):
        _fail("trailing CBOR bytes")
    return val


# --- Signature verification: ES256 (P-256) and EdDSA (Ed25519) -------------
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
      0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _p256_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a; x2, y2 = b
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if a == b:
        slope = (3 * x1 * x1 - 3) * pow(2 * y1, -1, _P) % _P
    else:
        slope = (y2 - y1) * pow((x2 - x1) % _P, -1, _P) % _P
    x3 = (slope * slope - x1 - x2) % _P
    return x3, (slope * (x1 - x3) - y1) % _P


def _p256_mul(k, point):
    result = None
    while k:
        if k & 1:
            result = _p256_add(result, point)
        point = _p256_add(point, point)
        k >>= 1
    return result


def _der_int(data, pos):
    if pos + 2 > len(data) or data[pos] != 0x02:
        _fail("invalid ECDSA signature")
    length = data[pos + 1]
    raw = data[pos + 2:pos + 2 + length]
    if len(raw) != length or length == 0:
        _fail("invalid ECDSA signature")
    return int.from_bytes(raw, "big"), pos + 2 + length


def _verify_es256(x_bytes, y_bytes, message, signature):
    if len(x_bytes) != 32 or len(y_bytes) != 32:
        _fail("invalid P-256 public key")
    q = (int.from_bytes(x_bytes, "big"), int.from_bytes(y_bytes, "big"))
    if not (0 < q[0] < _P and 0 < q[1] < _P) or \
            (q[1] * q[1] - (q[0] ** 3 - 3 * q[0] + 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B)) % _P:
        _fail("P-256 public key not on curve")
    if len(signature) < 2 or signature[0] != 0x30 or signature[1] != len(signature) - 2:
        _fail("invalid ECDSA signature")
    r, pos = _der_int(signature, 2)
    s, pos = _der_int(signature, pos)
    if pos != len(signature) or not (0 < r < _N and 0 < s < _N):
        _fail("invalid ECDSA signature values")
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, _N)
    point = _p256_add(_p256_mul(z * w % _N, _G), _p256_mul(r * w % _N, q))
    if point is None or point[0] % _N != r:
        _fail("ES256 signature verification failed")


_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, -1, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_decode_point(raw):
    if len(raw) != 32:
        _fail("invalid Ed25519 public key")
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = raw[31] >> 7
    if y >= _ED_Q:
        _fail("invalid Ed25519 public key")
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, -1, _ED_Q) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q:
        x = x * _ED_I % _ED_Q
    if (x * x - xx) % _ED_Q or (x == 0 and sign):
        _fail("Ed25519 public key not on curve")
    if (x & 1) != sign:
        x = _ED_Q - x
    return x, y


def _ed_add(a, b):
    x1, y1 = a; x2, y2 = b
    t = _ED_D * x1 * x2 * y1 * y2 % _ED_Q
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, _ED_Q) % _ED_Q,
            (y1 * y2 + x1 * x2) * pow(1 - t, -1, _ED_Q) % _ED_Q)


def _ed_mul(k, point):
    result = (0, 1)
    while k:
        if k & 1:
            result = _ed_add(result, point)
        point = _ed_add(point, point)
        k >>= 1
    return result


def _verify_eddsa(pubkey, message, signature):
    if len(signature) != 64:
        _fail("invalid EdDSA signature")
    a_point = _ed_decode_point(pubkey)
    r_point = _ed_decode_point(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED_L:
        _fail("invalid EdDSA signature value")
    # Base point compressed form is a fixed constant.
    base = _ed_decode_point(bytes.fromhex(
        "5866666666666666666666666666666666666666666666666666666666666666"))
    k = int.from_bytes(hashlib.sha512(signature[:32] + pubkey + message).digest(),
                       "little") % _ED_L
    if _ed_mul(s, base) != _ed_add(r_point, _ed_mul(k, a_point)):
        _fail("EdDSA signature verification failed")


# --- Authenticator data / client data --------------------------------------
def _parse_auth_data(data, *, expect_attested):
    if len(data) < 37:
        _fail("authenticatorData too short")
    rp_hash, flags = data[:32], data[32]
    sign_count = int.from_bytes(data[33:37], "big")
    rest = data[37:]
    parsed = {"rp_id_hash": rp_hash, "flags": flags, "sign_count": sign_count,
              "user_present": bool(flags & 0x01), "user_verified": bool(flags & 0x04),
              "backup_eligible": bool(flags & 0x08), "backed_up": bool(flags & 0x10)}
    if flags & 0x40:  # attested credential data included
        if not expect_attested:
            _fail("attested credential data in assertion")
        if len(rest) < 18:
            _fail("truncated attested credential data")
        cred_len = int.from_bytes(rest[16:18], "big")
        cred_id = rest[18:18 + cred_len]
        if len(cred_id) != cred_len or cred_len == 0:
            _fail("truncated credential id")
        cose, pos = _cbor(rest, 18 + cred_len)
        parsed.update(credential_id=cred_id, cose_key=cose)
        rest = rest[pos:]
    elif expect_attested:
        _fail("attested credential data missing")
    if flags & 0x80:  # extension data: parse to validate, never trust it
        _ext, pos = _cbor(rest, 0)
        rest = rest[pos:]
    if rest:
        _fail("trailing authenticatorData bytes")
    return parsed


def _check_client_data(raw, *, ceremony, challenge, origins):
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        _fail("invalid clientDataJSON")
    if not isinstance(data, dict):
        _fail("invalid clientDataJSON")
    reject_raw(data)
    if data.get("type") != ceremony:
        _fail("clientData type mismatch")
    presented = b64url_decode(data.get("challenge", ""))
    if not hmac.compare_digest(presented, challenge):
        _fail("challenge mismatch")
    if data.get("origin") not in origins:
        _fail("origin not allowed")
    if data.get("crossOrigin") not in (False, None):
        _fail("cross-origin ceremony rejected")
    return data


def _validate_cose_key(cose):
    if not isinstance(cose, dict):
        _fail("invalid COSE key")
    kty, alg = cose.get(1), cose.get(3)
    if alg == -7:  # ES256, EC2 P-256
        if kty != 2 or cose.get(-1) != 1:
            _fail("ES256 key must be EC2/P-256")
        x, y = cose.get(-2), cose.get(-3)
        if not isinstance(x, bytes) or not isinstance(y, bytes):
            _fail("ES256 key missing coordinates")
        xi, yi = int.from_bytes(x, "big"), int.from_bytes(y, "big")
        if len(x) != 32 or len(y) != 32 or not (0 < xi < _P and 0 < yi < _P) or \
                (yi * yi - (xi ** 3 - 3 * xi + 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B)) % _P:
            _fail("P-256 public key not on curve")
        return {"alg": -7, "x": x, "y": y}
    if alg == -8:  # EdDSA, OKP Ed25519
        if kty != 1 or cose.get(-1) != 6:
            _fail("EdDSA key must be OKP/Ed25519")
        pub = cose.get(-2)
        if not isinstance(pub, bytes):
            _fail("EdDSA key missing public key")
        _ed_decode_point(pub)
        return {"alg": -8, "x": pub}
    _fail(f"unsupported COSE algorithm: {alg!r} (fail closed)")


def _verify_signature(key, message, signature):
    if key["alg"] == -7:
        _verify_es256(key["x"], key["y"], message, signature)
    elif key["alg"] == -8:
        _verify_eddsa(key["x"], message, signature)
    else:
        _fail("unsupported algorithm")


class WebAuthnBiometricVerifier:
    """Live-challenge WebAuthn verifier; in-memory, single-use challenges.

    rp_id: e.g. "wallet.example"; origins: exact allowed origins.
    require_user_verification is always True in effect: UV flag is mandatory
    (that is the platform-biometric/PIN gate); there is no weaker mode.
    """

    def __init__(self, rp_id, origins, *, challenge_ttl_seconds=120, clock=time.time):
        if not rp_id or not origins:
            _fail("rp_id and at least one origin are required")
        if not (10 <= challenge_ttl_seconds <= 600):
            _fail("challenge TTL must be 10..600 seconds")
        self.rp_id = rp_id
        self.origins = frozenset(origins)
        self.ttl = challenge_ttl_seconds
        self._clock = clock
        self._challenges = {}   # challenge_id -> record (hash of challenge only)
        self._credentials = {}  # sha256(credential_id) -> public key record

    # -- challenge issuance --------------------------------------------------
    def issue_challenge(self, *, vault_id, session_id, epoch, purpose="unlock"):
        for name, val in (("vault_id", vault_id), ("session_id", session_id),
                          ("purpose", purpose)):
            if not isinstance(val, str) or not val or len(val) > 256:
                _fail(f"{name} must be a non-empty string")
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
            _fail("epoch must be a non-negative integer")
        now = int(self._clock())
        expiry = now + self.ttl
        binding = {"vault_id": vault_id, "session_id": session_id,
                   "epoch": epoch, "expiry": expiry, "purpose": purpose,
                   "rp_id": self.rp_id}
        nonce = secrets.token_bytes(32)
        canonical = json.dumps(binding, sort_keys=True, separators=(",", ":")).encode()
        challenge = hashlib.sha256(DOMAIN + b"\0" + canonical + b"\0" + nonce).digest()
        challenge_id = b64url_encode(secrets.token_bytes(18))
        self._purge(now)
        self._challenges[challenge_id] = {
            "challenge_hash": hashlib.sha256(challenge).digest(),
            "challenge": challenge, "binding": binding, "issued_at": now}
        return {"challenge_id": challenge_id,
                "challenge": b64url_encode(challenge),
                "rp_id": self.rp_id, "epoch": epoch, "expiry": expiry,
                "timeout_ms": self.ttl * 1000,
                "user_verification": "required"}

    def _purge(self, now):
        for cid in [c for c, r in self._challenges.items()
                    if r["binding"]["expiry"] < now]:
            del self._challenges[cid]

    def _consume(self, challenge_id, *, vault_id, session_id, epoch, purpose):
        # Pop first: a challenge is single-use even on failure (no replay oracle).
        record = self._challenges.pop(challenge_id, None)
        if record is None:
            _fail("unknown or already-used challenge")
        binding = record["binding"]
        if int(self._clock()) > binding["expiry"]:
            _fail("challenge expired")
        if not hmac.compare_digest(str(binding["vault_id"]), str(vault_id)):
            _fail("vault binding mismatch")
        if not hmac.compare_digest(str(binding["session_id"]), str(session_id)):
            _fail("session binding mismatch")
        if binding["epoch"] != epoch:
            _fail("epoch binding mismatch")
        if binding["purpose"] != purpose:
            _fail("purpose binding mismatch")
        return record

    def _check_auth(self, auth, *, expect_attested):
        if not hmac.compare_digest(auth["rp_id_hash"],
                                   hashlib.sha256(self.rp_id.encode()).digest()):
            _fail("RP ID hash mismatch")
        if not auth["user_present"]:
            _fail("user presence flag missing")
        if not auth["user_verified"]:
            _fail("user verification (platform biometric/PIN) flag missing")

    # -- registration (attestation "none" only) ------------------------------
    def register(self, response, *, challenge_id, vault_id, session_id, epoch,
                 purpose="enroll"):
        reject_raw(response)
        record = self._consume(challenge_id, vault_id=vault_id,
                               session_id=session_id, epoch=epoch, purpose=purpose)
        try:
            att = cbor_decode(b64url_decode(response["attestationObject"]))
            client_raw = b64url_decode(response["clientDataJSON"])
        except (KeyError, TypeError):
            _fail("registration response missing fields")
        if not isinstance(att, dict) or att.get("fmt") != "none":
            _fail('only attestation format "none" is supported (fail closed)')
        if att.get("attStmt") not in ({}, None):
            _fail("unexpected attestation statement")
        auth_data = att.get("authData")
        if not isinstance(auth_data, bytes):
            _fail("missing authData")
        _check_client_data(client_raw, ceremony="webauthn.create",
                           challenge=record["challenge"], origins=self.origins)
        auth = _parse_auth_data(auth_data, expect_attested=True)
        self._check_auth(auth, expect_attested=True)
        cred_id = auth["credential_id"]
        presented = response.get("id") or response.get("rawId")
        if presented and not hmac.compare_digest(b64url_decode(presented), cred_id):
            _fail("credential id mismatch")
        key = _validate_cose_key(auth["cose_key"])
        cred_hash = hashlib.sha256(cred_id).hexdigest()
        if cred_hash in self._credentials:
            _fail("credential already registered")
        # Store only the public key + counter, keyed by credential-id hash.
        self._credentials[cred_hash] = {"key": key,
                                        "sign_count": auth["sign_count"]}
        return {"registered": True, "credential_id_hash": cred_hash,
                "alg": key["alg"], "user_verified": True,
                "backup_eligible": auth["backup_eligible"],
                "backed_up": auth["backed_up"]}

    # -- assertion -----------------------------------------------------------
    def verify_assertion(self, response, *, challenge_id, vault_id, session_id,
                         epoch, purpose="unlock"):
        reject_raw(response)
        record = self._consume(challenge_id, vault_id=vault_id,
                               session_id=session_id, epoch=epoch, purpose=purpose)
        try:
            cred_id = b64url_decode(response.get("id") or response.get("rawId") or "")
            client_raw = b64url_decode(response["clientDataJSON"])
            auth_data = b64url_decode(response["authenticatorData"])
            signature = b64url_decode(response["signature"])
        except (KeyError, TypeError):
            _fail("assertion response missing fields")
        if response.get("type") not in (None, "public-key"):
            _fail("assertion type must be public-key")
        cred_hash = hashlib.sha256(cred_id).hexdigest()
        stored = self._credentials.get(cred_hash)
        if stored is None:
            _fail("unknown credential")
        _check_client_data(client_raw, ceremony="webauthn.get",
                           challenge=record["challenge"], origins=self.origins)
        auth = _parse_auth_data(auth_data, expect_attested=False)
        self._check_auth(auth, expect_attested=False)
        _verify_signature(stored["key"],
                          auth_data + hashlib.sha256(client_raw).digest(), signature)
        if auth["sign_count"] or stored["sign_count"]:
            if auth["sign_count"] <= stored["sign_count"]:
                _fail("sign-count rollback (possible cloned authenticator)")
            stored["sign_count"] = auth["sign_count"]
        binding = record["binding"]
        receipt = {"verified": True, "method": "webauthn-platform-uv",
                   "credential_id_hash": cred_hash,
                   "challenge_hash": record["challenge_hash"].hex(),
                   "vault_id_hash": hashlib.sha256(vault_id.encode()).hexdigest(),
                   "session_id_hash": hashlib.sha256(session_id.encode()).hexdigest(),
                   "epoch": epoch, "expiry": binding["expiry"],
                   "purpose": purpose, "user_verified": True,
                   "sign_count": auth["sign_count"]}
        receipt["commitment"] = hashlib.sha256(
            DOMAIN + b"\0receipt\0" + json.dumps(
                receipt, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return receipt

    def verify(self, payload):
        """Adapter-shaped entry: True only for a fully verified assertion."""
        try:
            if not isinstance(payload, dict):
                return False
            self.verify_assertion(
                payload["response"], challenge_id=payload["challenge_id"],
                vault_id=payload["vault_id"], session_id=payload["session_id"],
                epoch=payload["epoch"], purpose=payload.get("purpose", "unlock"))
            return True
        except Exception:
            return False
