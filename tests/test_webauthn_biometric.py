"""SA6B tests: software authenticator producing real WebAuthn responses."""
import hashlib
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import webauthn_biometric as wb  # noqa: E402

RP = "wallet.example"
ORIGIN = "https://wallet.example"
CRED_ID = b"sa6b-credential-0001"
NOW = [1_800_000_000]


def cbor(value):
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        major, arg = (0, value) if value >= 0 else (1, -1 - value)
    elif isinstance(value, bytes):
        return _head(2, len(value)) + value
    elif isinstance(value, str):
        raw = value.encode()
        return _head(3, len(raw)) + raw
    elif isinstance(value, dict):
        return _head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    elif isinstance(value, list):
        return _head(4, len(value)) + b"".join(cbor(v) for v in value)
    else:
        raise TypeError(value)
    return _head(major, arg)


def _head(major, arg):
    if arg < 24:
        return bytes([(major << 5) | arg])
    if arg < 256:
        return bytes([(major << 5) | 24, arg])
    return bytes([(major << 5) | 25]) + arg.to_bytes(2, "big")


class SoftwareAuthenticator:
    """ES256 platform-authenticator stand-in; UV flag = biometric/PIN gate."""

    def __init__(self, flags=0x01 | 0x04 | 0x40, sign_count=1):
        self.d = int.from_bytes(hashlib.sha256(b"sa6b-test-key").digest(), "big") % wb._N
        self.q = wb._p256_mul(self.d, wb._G)
        self.flags, self.sign_count = flags, sign_count

    def cose_key(self):
        return {1: 2, 3: -7, -1: 1,
                -2: self.q[0].to_bytes(32, "big"),
                -3: self.q[1].to_bytes(32, "big")}

    def client_data(self, ceremony, challenge, origin=ORIGIN):
        return json.dumps({"type": ceremony, "challenge": challenge,
                           "origin": origin, "crossOrigin": False}).encode()

    def auth_data(self, flags=None, sign_count=None, attested=False, rp=RP):
        data = hashlib.sha256(rp.encode()).digest()
        data += bytes([self.flags if flags is None else flags])
        data += (self.sign_count if sign_count is None else sign_count).to_bytes(4, "big")
        if attested:
            data += bytes(16) + len(CRED_ID).to_bytes(2, "big") + CRED_ID
            data += cbor(self.cose_key())
        return data

    def register_response(self, challenge, **kw):
        att = {"fmt": kw.get("fmt", "none"), "attStmt": {},
               "authData": self.auth_data(attested=True, **{
                   k: v for k, v in kw.items() if k in ("flags", "rp")})}
        return {"id": wb.b64url_encode(CRED_ID), "type": "public-key",
                "clientDataJSON": wb.b64url_encode(
                    self.client_data("webauthn.create", challenge,
                                     kw.get("origin", ORIGIN))),
                "attestationObject": wb.b64url_encode(cbor(att))}

    def sign(self, message):
        z = int.from_bytes(hashlib.sha256(message).digest(), "big")
        k = int.from_bytes(hashlib.sha256(b"k" + self.d.to_bytes(32, "big") +
                                          message).digest(), "big") % (wb._N - 1) + 1
        r = wb._p256_mul(k, wb._G)[0] % wb._N
        s = pow(k, -1, wb._N) * (z + r * self.d) % wb._N
        enc = lambda v: b"\x02" + len(b := v.to_bytes((v.bit_length() + 8) // 8, "big")) .to_bytes(1, "big") + b
        body = enc(r) + enc(s)
        return b"\x30" + bytes([len(body)]) + body

    def assertion(self, challenge, sign_count=2, **kw):
        client = self.client_data("webauthn.get", challenge, kw.get("origin", ORIGIN))
        auth = self.auth_data(flags=kw.get("flags", 0x01 | 0x04),
                              sign_count=sign_count, rp=kw.get("rp", RP))
        sig = self.sign(auth + hashlib.sha256(client).digest())
        if kw.get("tamper"):
            sig = sig[:-1] + bytes([sig[-1] ^ 1])
        return {"id": wb.b64url_encode(CRED_ID), "type": "public-key",
                "clientDataJSON": wb.b64url_encode(client),
                "authenticatorData": wb.b64url_encode(auth),
                "signature": wb.b64url_encode(sig)}


class VerifierTest(unittest.TestCase):
    def setUp(self):
        NOW[0] = 1_800_000_000
        self.v = wb.WebAuthnBiometricVerifier(RP, [ORIGIN], clock=lambda: NOW[0])
        self.auth = SoftwareAuthenticator()
        issued = self.v.issue_challenge(vault_id="vault-1", session_id="sess-1",
                                        epoch=7, purpose="enroll")
        result = self.v.register(self.auth.register_response(issued["challenge"]),
                                 challenge_id=issued["challenge_id"],
                                 vault_id="vault-1", session_id="sess-1",
                                 epoch=7, purpose="enroll")
        self.assertTrue(result["registered"])
        self.assertNotIn(wb.b64url_encode(CRED_ID), json.dumps(result))

    def issue(self, **over):
        args = dict(vault_id="vault-1", session_id="sess-1", epoch=7)
        args.update(over)
        return self.v.issue_challenge(**args)

    def verify(self, issued, response, **over):
        args = dict(challenge_id=issued["challenge_id"], vault_id="vault-1",
                    session_id="sess-1", epoch=7)
        args.update(over)
        return self.v.verify_assertion(response, **args)

    def test_happy_path_receipt_hashes_only(self):
        issued = self.issue()
        receipt = self.verify(issued, self.auth.assertion(issued["challenge"]))
        self.assertTrue(receipt["verified"] and receipt["user_verified"])
        self.assertEqual(receipt["epoch"], 7)
        blob = json.dumps(receipt)
        for raw in ("vault-1", "sess-1", wb.b64url_encode(CRED_ID)):
            self.assertNotIn(raw, blob)
        self.assertEqual(len(receipt["commitment"]), 64)

    def test_replay_and_single_use_on_failure(self):
        issued = self.issue()
        resp = self.auth.assertion(issued["challenge"])
        self.verify(issued, resp)
        with self.assertRaises(wb.VerificationError):
            self.verify(issued, resp)
        issued2 = self.issue()
        bad = self.auth.assertion(issued2["challenge"], tamper=True)
        with self.assertRaises(wb.VerificationError):
            self.verify(issued2, bad)
        with self.assertRaises(wb.VerificationError):  # consumed despite failure
            self.verify(issued2, self.auth.assertion(issued2["challenge"]))

    def test_binding_mismatches_fail_closed(self):
        for over in ({"vault_id": "vault-2"}, {"session_id": "sess-2"},
                     {"epoch": 8}, {"purpose": "transfer"}):
            issued = self.issue()
            with self.assertRaises(wb.VerificationError, msg=str(over)):
                self.verify(issued, self.auth.assertion(issued["challenge"]), **over)

    def test_expiry(self):
        issued = self.issue()
        NOW[0] += 121
        with self.assertRaises(wb.VerificationError):
            self.verify(issued, self.auth.assertion(issued["challenge"]))

    def test_uv_origin_rp_and_signature_enforced(self):
        cases = [{"flags": 0x01},  # UP without UV: no biometric/PIN gate
                 {"flags": 0x04},  # UV without UP
                 {"origin": "https://evil.example"},
                 {"rp": "evil.example"}, {"tamper": True}]
        for kw in cases:
            issued = self.issue()
            with self.assertRaises(wb.VerificationError, msg=str(kw)):
                self.verify(issued, self.auth.assertion(issued["challenge"], **kw))

    def test_sign_count_rollback_rejected(self):
        issued = self.issue()
        self.verify(issued, self.auth.assertion(issued["challenge"], sign_count=5))
        issued2 = self.issue()
        with self.assertRaises(wb.VerificationError):
            self.verify(issued2, self.auth.assertion(issued2["challenge"], sign_count=5))

    def test_raw_and_vendor_fields_rejected(self):
        for extra in ({"raw_biometric": "x"}, {"vendor_token": "x"},
                      {"nested": {"fingerprint": "x"}}):
            issued = self.issue()
            resp = self.auth.assertion(issued["challenge"])
            resp.update(extra)
            with self.assertRaises(wb.VerificationError, msg=str(extra)):
                self.verify(issued, resp)
            # Challenge was not consumed by raw-field rejection before lookup;
            # either way a fresh challenge is required operationally.

    def test_adapter_verify_bool(self):
        issued = self.issue()
        payload = {"response": self.auth.assertion(issued["challenge"]),
                   "challenge_id": issued["challenge_id"], "vault_id": "vault-1",
                   "session_id": "sess-1", "epoch": 7}
        self.assertTrue(self.v.verify(payload))
        self.assertFalse(self.v.verify(payload))  # replay
        self.assertFalse(self.v.verify({"response": {}}))
        self.assertFalse(self.v.verify(None))

    def test_registration_fail_closed(self):
        v = wb.WebAuthnBiometricVerifier(RP, [ORIGIN], clock=lambda: NOW[0])
        for kw in ({"fmt": "packed"}, {"flags": 0x01 | 0x40},  # no UV
                   {"origin": "https://evil.example"}):
            issued = v.issue_challenge(vault_id="v", session_id="s", epoch=1,
                                       purpose="enroll")
            with self.assertRaises(wb.VerificationError, msg=str(kw)):
                v.register(self.auth.register_response(issued["challenge"], **kw),
                           challenge_id=issued["challenge_id"], vault_id="v",
                           session_id="s", epoch=1, purpose="enroll")

    def test_challenge_uniqueness_and_binding_in_hash(self):
        a, b = self.issue(), self.issue()
        self.assertNotEqual(a["challenge"], b["challenge"])
        c = self.issue(epoch=8)
        self.assertNotEqual(a["challenge"], c["challenge"])

    def test_eddsa_rfc8032_vector(self):
        pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        wb._verify_eddsa(pub, b"", sig)  # must not raise
        with self.assertRaises(wb.VerificationError):
            wb._verify_eddsa(pub, b"x", sig)

    def test_unsupported_alg_rejected(self):
        with self.assertRaises(wb.VerificationError):
            wb._validate_cose_key({1: 3, 3: -257, -1: b"n", -2: b"e"})


if __name__ == "__main__":
    unittest.main()
