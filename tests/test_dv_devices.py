import hashlib, os, sys, unittest
from dataclasses import replace
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import dv_devices as dv

def keypair(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8; a |= 1 << 254
    return a, h[32:], dv._encode(dv._mul(dv._BASE, a))
def sign(seed, msg):
    a, prefix, pub = keypair(seed)
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % dv._L
    r_enc = dv._encode(dv._mul(dv._BASE, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % dv._L
    return r_enc + ((r + k * a) % dv._L).to_bytes(32, "little")

NOW = 1_000.0
CH = dv.Challenge("vault-1", "session-1", 7, b"n" * 32, NOW, NOW + 120)
COMMIT = hashlib.sha256(b"commitment").hexdigest()
def evidence(slot, c=CH):
    nh = dv.nonce_hash(c)
    return {
     "DV1": {"key_origin": "secure_enclave", "non_exportable": True, "user_presence": True, "enclave_attested": True, "credential_type": "enclave_key"},
     "DV2": {"aaguid_commitment": COMMIT, "rp_id_hash": dv.rp_id_hash(c), "user_verified": True, "user_presence": True},
     "DV3": {"key_role": "offline_signer", "air_gapped": True, "transport": "qr", "payload_hash": dv.challenge_hash(c)},
     "DV4": {"nfc_nonce_hash": nh, "tap_age_seconds": 2, "dynamic": True, "tech": "iso14443"},
     "DV5": {"measurement_commitment": COMMIT, "secure_boot": True, "os_integrity": True, "enclave_attested": True},
     "DV6": {"ranging_nonce_hash": nh, "distance_m": 1.2, "secure_ranging": True, "ranging_age_seconds": 1},
     "DV7": {"seal_commitment": COMMIT, "tamper_state": "intact", "opened": False},
     "DV8": {"channel_nonce_hash": nh, "body_coupled": True, "signal_quality": 0.9, "contact_seconds": 3},
    }[slot]
def setup(slot):
    seed, aseed = (slot + "-device").encode().ljust(32, b"d"), (slot + "-attest").encode().ljust(32, b"a")
    pub, apub = keypair(seed)[2], keypair(aseed)[2]
    enr = dv.Enrollment(slot, pub, apub if slot in {"DV2", "DV5"} else None,
                        COMMIT if slot in {"DV2", "DV5", "DV7"} else None, last_counter=4)
    return seed, aseed, enr
def proof(slot, c=CH, ev=None, counter=5, attest=True):
    seed, aseed, enr = setup(slot); ev = evidence(slot, c) if ev is None else ev
    sig = sign(seed, dv.proof_message(slot, c, ev, counter))
    att = sign(aseed, dv.attestation_message(slot, enr.public_key, c, enr.commitment)) if attest and slot in {"DV2", "DV5"} else None
    return dv.Proof(slot, c.vault_id, c.session_id, c.epoch, c.nonce, c.expires_at, sig, ev, counter, att)
def verifier(slot): return dv.DeviceVerifier([setup(slot)[2]])

class DvTests(unittest.TestCase):
    def test_rfc8032_vector(self):
        pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(dv.ed25519_verify(pub, sig, b""))
        self.assertFalse(dv.ed25519_verify(pub, sig, b"x"))
    def test_all_eight_live_bound(self):
        for slot in dv.SLOTS:
            with self.subTest(slot=slot):
                v = verifier(slot); p = proof(slot)
                self.assertTrue(v.verify(p, CH, NOW + 1).ok)
                self.assertEqual(v.verify(p, CH, NOW + 2).reason, "replay")
    def test_binding_and_expiry_fail_closed(self):
        for c in [replace(CH, vault_id="vault-2"), replace(CH, session_id="s2"),
                  replace(CH, epoch=8), replace(CH, nonce=b"m" * 32),
                  replace(CH, expires_at=NOW + 121)]:
            self.assertFalse(verifier("DV1").verify(proof("DV1"), c, NOW + 1).ok)
        self.assertEqual(verifier("DV1").verify(proof("DV1"), CH, NOW + 120).reason, "challenge_not_live")
        long_c = replace(CH, expires_at=NOW + 301)
        self.assertEqual(verifier("DV1").verify(proof("DV1", long_c), long_c, NOW + 1).reason, "challenge_window")
    def test_replacements_and_raw_vendor_rejected(self):
        ev = evidence("DV1"); ev["credential_type"] = "passkey"
        self.assertEqual(verifier("DV1").verify(proof("DV1", ev=ev), CH, NOW + 1).reason, "passkey_replaced")
        ev = evidence("DV3"); ev["key_role"] = "second_key"
        self.assertEqual(verifier("DV3").verify(proof("DV3", ev=ev), CH, NOW + 1).reason, "second_key_replaced")
        ev = evidence("DV4"); ev["raw_serial"] = "123"
        self.assertFalse(verifier("DV4").verify(proof("DV4", ev=ev), CH, NOW + 1).ok)
        ev = evidence("DV4"); ev["tech"] = "apple"
        self.assertFalse(verifier("DV4").verify(proof("DV4", ev=ev), CH, NOW + 1).ok)
    def test_attestation_and_counter(self):
        self.assertEqual(verifier("DV2").verify(proof("DV2", attest=False), CH, NOW + 1).reason, "attestation")
        self.assertEqual(verifier("DV5").verify(proof("DV5", attest=False), CH, NOW + 1).reason, "attestation")
        self.assertEqual(verifier("DV2").verify(proof("DV2", counter=4), CH, NOW + 1).reason, "counter_rollback")
        self.assertEqual(verifier("DV7").verify(proof("DV7", counter=4), CH, NOW + 1).reason, "counter_rollback")
    def test_physical_limits(self):
        cases = [("DV4", "tap_age_seconds", 31), ("DV6", "distance_m", 3.1),
                 ("DV6", "ranging_age_seconds", 6), ("DV7", "tamper_state", "broken"),
                 ("DV7", "opened", True), ("DV8", "signal_quality", 0.5),
                 ("DV8", "body_coupled", False), ("DV5", "secure_boot", False),
                 ("DV2", "user_verified", False), ("DV3", "air_gapped", False)]
        for slot, k, val in cases:
            with self.subTest(slot=slot, key=k):
                ev = evidence(slot); ev[k] = val
                self.assertFalse(verifier(slot).verify(proof(slot, ev=ev), CH, NOW + 1).ok)
    def test_signature_covers_evidence_and_unknown(self):
        p = proof("DV6"); ev = dict(p.evidence); ev["distance_m"] = 0.1
        self.assertEqual(verifier("DV6").verify(replace(p, evidence=ev), CH, NOW + 1).reason, "signature")
        self.assertFalse(verifier("DV1").verify(replace(proof("DV1"), slot="DV9"), CH, NOW + 1).ok)
        self.assertFalse(verifier("DV1").verify(None, CH, NOW + 1).ok)
if __name__ == "__main__": unittest.main()
