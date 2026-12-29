"""CV1-CV4 Context verifiers (off-chain, fail-closed, partials plain).

CV1A gait sensor + CV1B gait camera (both required for gait credit, one
slot counted once), CV2A touch dynamics, CV3A trusted-place beacon
(cryptographic location, supporting only, never counting), CV4B State ID
plastic scan (weak Context only; override requires issuer-signed proof,
ruling 66A unchanged). Live challenge bound; no vendor, no raw
biometric/location/document data, nothing on-chain. Behavioral matching
is a local, unaudited reference model, not a proven biometric.
"""
from __future__ import annotations
import hashlib, hmac, math, time
from dataclasses import dataclass, field
try:
    from tools.dv_devices import ed25519_verify
except Exception:  # direct-module use
    from dv_devices import ed25519_verify  # type: ignore

@dataclass(frozen=True)
class Spec:
    slot: str; roster_weight: int; counting_weight: int; threshold: float
    dim: int; devices: tuple; counts: bool = True; supporting_only: bool = False
    override_grade: bool = False; grade: str = "context"

SPECS = {
 "gait_sensor": Spec("gait_motion", 8, 8, 0.82, 16, ("phone","watch","wearable")),
 "gait_camera": Spec("gait_motion", 8, 8, 0.80, 16, ("phone","camera")),
 "touch_dynamics": Spec("touch_dynamics", 8, 8, 0.80, 16, ("phone","tablet")),
 # Roster weight stays 5 (66A/roster unchanged); effective counting is 0.
 "trusted_place_beacon": Spec("location_context", 5, 0, 1.0, 0, ("beacon",), counts=False, supporting_only=True, grade="supporting_only"),
 "state_id_plastic": Spec("state_id_context", 5, 5, 0.78, 16, ("phone","camera","scanner"), grade="weak_context"),
}
VARIANTS = {"CV1A":"gait_sensor","CV1B":"gait_camera","CV2A":"touch_dynamics","CV3A":"trusted_place_beacon","CV4B":"state_id_plastic"}
_FORBIDDEN = {"vendor","raw","raw_data","video","image","photo","coordinates","latitude","longitude","gps","address","document_number","name","dob","date_of_birth","mrz","barcode_payload"}

def _h(*parts):
    x = hashlib.sha256()
    for p in parts:
        b = p if isinstance(p, bytes) else str(p).encode()
        x.update(len(b).to_bytes(4,"big")); x.update(b)
    return x.digest()

@dataclass(frozen=True)
class Challenge:
    challenge_id: str; vault: str; session: str; epoch: int; nonce: bytes; expires_at: float
    @property
    def digest(self): return _h("cv-challenge-v1", self.challenge_id, self.vault, self.session, self.epoch, self.nonce, int(self.expires_at))

@dataclass(frozen=True)
class Sample:
    kind: str; vector: tuple; quality: float; liveness: float; captured_at: float
    device_class: str; challenge_digest: bytes; commitment: bytes = b""

@dataclass(frozen=True)
class Template:
    kind: str; slot: str; vector: tuple; commitment: bytes
    roster_weight: int; counting_weight: int; counts: bool; supporting_only: bool; grade: str

@dataclass(frozen=True)
class Decision:
    ok: bool; reason: str; token: bytes = b""; slot: str = ""; weight: int = 0
    counts_toward_context: bool = False; supporting_only: bool = False
    override_grade: bool = False; grade: str = ""

def extract(kind, payload, *, captured_at, device_class, challenge):
    """Aggregate on-device features only; raw/vendor/document data rejected."""
    if kind not in SPECS or kind == "trusted_place_beacon": raise ValueError("kind")
    if not isinstance(payload, dict) or _FORBIDDEN & set(payload): raise ValueError("raw_or_vendor_data_forbidden")
    if payload.get("issuer_signed") is True: raise ValueError("issuer_signed_not_plastic_path")
    feats = payload.get("features")
    spec = SPECS[kind]
    if not isinstance(feats,(list,tuple)) or len(feats) != spec.dim: raise ValueError("features_dim")
    vals=[]
    for v in feats:
        if isinstance(v,bool) or not isinstance(v,(int,float)) or not math.isfinite(v): raise ValueError("features_value")
        vals.append(float(v))
    norm = math.sqrt(sum(v*v for v in vals))
    if norm <= 0: raise ValueError("features_zero")
    vec = tuple(v/norm for v in vals)
    q=float(payload.get("quality",0)); live=float(payload.get("liveness",0))
    commit=_h("cv-sample-v1",kind,challenge.digest,device_class,int(captured_at),",".join(f"{v:.6f}" for v in vec))
    return Sample(kind,vec,q,live,float(captured_at),device_class,challenge.digest,commit)

def beacon_message(place_commitment, beacon_id_hash, challenge, captured_at):
    return _h("cv3a-beacon-v1",place_commitment,beacon_id_hash,challenge.digest,int(captured_at))

def issuer_message(document_commitment, issuer_id_hash, challenge, expires_at):
    return _h("cv4-issuer-signed-v1",document_commitment,issuer_id_hash,challenge.digest,int(expires_at))

class ContextVerifier:
    def __init__(self, key, vault, session, epoch):
        if len(key) < 32: raise ValueError("key_too_short")
        self.key=key; self.vault=vault; self.session=session; self.epoch=epoch
        self._used=set(); self._beacons={}; self._issuers={}
    def _deny(self, reason, spec=None):
        return Decision(False, reason, slot=spec.slot if spec else "", grade=spec.grade if spec else "", supporting_only=bool(spec and spec.supporting_only))
    def _check_challenge(self, c, now):
        if c.vault != self.vault: return "vault_mismatch"
        if c.session != self.session: return "session_mismatch"
        if c.epoch != self.epoch: return "epoch_mismatch"
        if len(c.nonce) < 16: return "nonce_too_short"
        if now > c.expires_at: return "challenge_expired"
        if c.challenge_id in self._used: return "challenge_replay"
        return ""
    def _token(self, label, c, extra):
        return hmac.new(self.key,_h("cv-token-v1",label,c.digest,extra),hashlib.sha256).digest()
    def enroll(self, samples):
        if not samples: raise ValueError("no_samples")
        kind=samples[0].kind
        if kind not in SPECS or kind=="trusted_place_beacon": raise ValueError("kind")
        spec=SPECS[kind]
        for s in samples:
            if s.kind!=kind or len(s.vector)!=spec.dim or s.device_class not in spec.devices: raise ValueError("enroll_sample")
            if s.quality<0.6 or s.liveness<0.6: raise ValueError("enroll_quality")
        mean=[sum(s.vector[i] for s in samples)/len(samples) for i in range(spec.dim)]
        norm=math.sqrt(sum(v*v for v in mean))
        if norm<=0: raise ValueError("enroll_zero")
        vec=tuple(v/norm for v in mean)
        return Template(kind,spec.slot,vec,_h("cv-template-v1",kind,self.vault,",".join(f"{v:.6f}" for v in vec)),spec.roster_weight,spec.counting_weight,spec.counts,spec.supporting_only,spec.grade)
    def verify(self, template, sample, challenge, *, now=None):
        now=time.time() if now is None else now
        spec=SPECS.get(template.kind) if template else None
        if spec is None or sample is None or sample.kind!=template.kind: return self._deny("kind_mismatch",spec)
        bad=self._check_challenge(challenge,now)
        if bad: return self._deny(bad,spec)
        if sample.challenge_digest != challenge.digest: return self._deny("challenge_not_bound",spec)
        if sample.device_class not in spec.devices: return self._deny("device_class",spec)
        if abs(now-sample.captured_at)>120: return self._deny("sample_stale",spec)
        if sample.quality<0.6: return self._deny("quality",spec)
        if sample.liveness<0.6: return self._deny("liveness",spec)
        if len(sample.vector)!=spec.dim or len(template.vector)!=spec.dim: return self._deny("dim",spec)
        score=sum(a*b for a,b in zip(sample.vector,template.vector))
        if not math.isfinite(score) or score<spec.threshold: return self._deny("score_below_threshold",spec)
        self._used.add(challenge.challenge_id)
        return Decision(True,"ok",self._token(template.kind,challenge,sample.commitment),spec.slot,spec.counting_weight,spec.counts,spec.supporting_only,False,spec.grade)
    def verify_gait_pair(self, sensor_t, camera_t, sensor_s, camera_s, challenge, *, now=None):
        """CV1A+B: both modalities required; gait slot counted once (8)."""
        if not sensor_t or sensor_t.kind!="gait_sensor" or not camera_t or camera_t.kind!="gait_camera":
            return self._deny("gait_pair_kinds",SPECS["gait_sensor"])
        now=time.time() if now is None else now
        # Pre-check without consuming, then consume once via sensor path.
        bad=self._check_challenge(challenge,now)
        if bad: return self._deny(bad,SPECS["gait_sensor"])
        probe=ContextVerifier(self.key,self.vault,self.session,self.epoch)
        a=probe.verify(sensor_t,sensor_s,challenge,now=now)
        if not a.ok: return a
        probe2=ContextVerifier(self.key,self.vault,self.session,self.epoch)
        b=probe2.verify(camera_t,camera_s,challenge,now=now)
        if not b.ok: return b
        self._used.add(challenge.challenge_id)
        spec=SPECS["gait_sensor"]
        return Decision(True,"ok",self._token("gait_pair",challenge,_h(sensor_s.commitment,camera_s.commitment)),spec.slot,spec.counting_weight,True,False,False,spec.grade)
    def enroll_beacon(self, place_commitment, beacon_id_hash, public_key):
        if len(place_commitment)!=32 or len(beacon_id_hash)!=32 or len(public_key)!=32: raise ValueError("beacon_enroll")
        self._beacons[(place_commitment,beacon_id_hash)]=public_key
    def verify_beacon(self, place_commitment, beacon_id_hash, signature, challenge, *, captured_at, now=None):
        """CV3A: signed beacon proof; supporting only, weight 0, not counting."""
        spec=SPECS["trusted_place_beacon"]; now=time.time() if now is None else now
        bad=self._check_challenge(challenge,now)
        if bad: return self._deny(bad,spec)
        pub=self._beacons.get((place_commitment,beacon_id_hash))
        if pub is None: return self._deny("beacon_not_enrolled",spec)
        if abs(now-captured_at)>120: return self._deny("sample_stale",spec)
        msg=beacon_message(place_commitment,beacon_id_hash,challenge,captured_at)
        try: ok=ed25519_verify(pub,signature,msg)
        except Exception: ok=False
        if not ok: return self._deny("beacon_signature",spec)
        self._used.add(challenge.challenge_id)
        return Decision(True,"ok_supporting_only",self._token("trusted_place_beacon",challenge,place_commitment),spec.slot,0,False,True,False,spec.grade)
    def enroll_issuer(self, issuer_id_hash, public_key):
        if len(issuer_id_hash)!=32 or len(public_key)!=32: raise ValueError("issuer_enroll")
        self._issuers[issuer_id_hash]=public_key
    def verify_issuer_signed_id(self, document_commitment, issuer_id_hash, signature, challenge, *, expires_at, now=None):
        """66A override path: issuer-signed only; plastic can never reach it."""
        now=time.time() if now is None else now
        bad=self._check_challenge(challenge,now)
        if bad: return Decision(False,bad,slot="state_id_context",grade="issuer_signed")
        pub=self._issuers.get(issuer_id_hash)
        if pub is None: return Decision(False,"issuer_not_enrolled",slot="state_id_context",grade="issuer_signed")
        if len(document_commitment)!=32 or now>expires_at: return Decision(False,"document_expired_or_invalid",slot="state_id_context",grade="issuer_signed")
        msg=issuer_message(document_commitment,issuer_id_hash,challenge,expires_at)
        try: ok=ed25519_verify(pub,signature,msg)
        except Exception: ok=False
        if not ok: return Decision(False,"issuer_signature",slot="state_id_context",grade="issuer_signed")
        self._used.add(challenge.challenge_id)
        return Decision(True,"ok_issuer_signed",self._token("issuer_signed_id",challenge,document_commitment),"state_id_context",0,False,False,True,"issuer_signed")
