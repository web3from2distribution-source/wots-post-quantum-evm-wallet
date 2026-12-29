import hashlib, os, sys, unittest
from dataclasses import replace
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import cv_context as cv
import dv_devices as dv

def keypair(seed):
    h=hashlib.sha512(seed).digest(); a=int.from_bytes(h[:32],"little")
    a&= (1<<254)-8; a|=1<<254
    return a,h[32:],dv._encode(dv._mul(dv._BASE,a))
def sign(seed,msg):
    a,prefix,pub=keypair(seed)
    r=int.from_bytes(hashlib.sha512(prefix+msg).digest(),"little")%dv._L
    r_enc=dv._encode(dv._mul(dv._BASE,r))
    k=int.from_bytes(hashlib.sha512(r_enc+pub+msg).digest(),"little")%dv._L
    return r_enc+((r+k*a)%dv._L).to_bytes(32,"little")
NOW=1000.0
def ch(cid="c1",nonce=b"n"*32): return cv.Challenge(cid,"vault-1","session-1",7,nonce,NOW+120)
FEATS=[1.0]+[0.05]*15
def sample(kind,challenge,device,feats=FEATS,q=0.9,live=0.9,at=NOW):
    return cv.extract(kind,{"features":feats,"quality":q,"liveness":live},captured_at=at,device_class=device,challenge=challenge)
class CV(unittest.TestCase):
    def setUp(self): self.v=cv.ContextVerifier(b"k"*32,"vault-1","session-1",7)
    def enroll(self,kind,device):
        c=ch("enroll-"+kind); return self.v.enroll([sample(kind,c,device),sample(kind,c,device)])
    def test_specs_and_66a_unchanged(self):
        self.assertEqual(cv.VARIANTS,{"CV1A":"gait_sensor","CV1B":"gait_camera","CV2A":"touch_dynamics","CV3A":"trusted_place_beacon","CV4B":"state_id_plastic"})
        self.assertEqual((cv.SPECS["gait_sensor"].roster_weight,cv.SPECS["touch_dynamics"].roster_weight,cv.SPECS["state_id_plastic"].roster_weight,cv.SPECS["trusted_place_beacon"].roster_weight),(8,8,5,5))
        self.assertEqual(cv.SPECS["trusted_place_beacon"].counting_weight,0)
        self.assertFalse(cv.SPECS["trusted_place_beacon"].counts)
        self.assertFalse(cv.SPECS["state_id_plastic"].override_grade)
    def test_gait_pair_both_required_counts_once(self):
        st=self.enroll("gait_sensor","phone"); ct=self.enroll("gait_camera","camera"); c=ch()
        d=self.v.verify_gait_pair(st,ct,sample("gait_sensor",c,"watch"),sample("gait_camera",c,"camera"),c,now=NOW)
        self.assertTrue(d.ok,d); self.assertEqual((d.slot,d.weight,d.counts_toward_context),("gait_motion",8,True))
        self.assertEqual(self.v.verify_gait_pair(st,ct,sample("gait_sensor",c,"watch"),sample("gait_camera",c,"camera"),c,now=NOW).reason,"challenge_replay")
        c2=ch("c2",b"m"*32); bad=[0.0,1.0]+[0.0]*14
        d2=self.v.verify_gait_pair(st,ct,sample("gait_sensor",c2,"watch"),sample("gait_camera",c2,"camera",bad),c2,now=NOW)
        self.assertFalse(d2.ok); self.assertEqual(d2.weight,0)
    def test_touch_live_bound_fail_closed(self):
        t=self.enroll("touch_dynamics","phone"); c=ch()
        d=self.v.verify(t,sample("touch_dynamics",c,"tablet"),c,now=NOW)
        self.assertTrue(d.ok,d); self.assertEqual(d.weight,8)
        c2=ch("c2",b"m"*32)
        self.assertEqual(self.v.verify(t,sample("touch_dynamics",c,"phone"),c2,now=NOW).reason,"challenge_not_bound")
        self.assertEqual(self.v.verify(t,sample("touch_dynamics",c2,"phone",q=0.1),c2,now=NOW).reason,"quality")
        self.assertEqual(self.v.verify(t,sample("touch_dynamics",c2,"phone",live=0.1),c2,now=NOW).reason,"liveness")
        self.assertEqual(self.v.verify(t,sample("touch_dynamics",c2,"watch"),c2,now=NOW).reason,"device_class")
    def test_beacon_supporting_only_not_counting(self):
        place=hashlib.sha256(b"place").digest(); bid=hashlib.sha256(b"beacon").digest(); seed=b"beacon-seed".ljust(32,b"b")
        self.v.enroll_beacon(place,bid,keypair(seed)[2]); c=ch()
        sig=sign(seed,cv.beacon_message(place,bid,c,NOW))
        d=self.v.verify_beacon(place,bid,sig,c,captured_at=NOW,now=NOW)
        self.assertTrue(d.ok,d); self.assertEqual((d.weight,d.counts_toward_context,d.supporting_only,d.override_grade),(0,False,True,False))
        c2=ch("c2",b"m"*32)
        self.assertFalse(self.v.verify_beacon(place,bid,sig,c2,captured_at=NOW,now=NOW).ok)
        self.assertFalse(self.v.verify_beacon(place,hashlib.sha256(b"x").digest(),sig,c2,captured_at=NOW,now=NOW).ok)
    def test_plastic_weak_context_never_override(self):
        t=self.enroll("state_id_plastic","phone"); c=ch()
        d=self.v.verify(t,sample("state_id_plastic",c,"scanner"),c,now=NOW)
        self.assertTrue(d.ok,d); self.assertEqual((d.weight,d.grade,d.override_grade),(5,"weak_context",False))
        with self.assertRaises(ValueError):
            cv.extract("state_id_plastic",{"features":FEATS,"quality":.9,"liveness":.9,"issuer_signed":True},captured_at=NOW,device_class="phone",challenge=c)
    def test_issuer_signed_override_only(self):
        doc=hashlib.sha256(b"doc").digest(); iid=hashlib.sha256(b"issuer").digest(); seed=b"issuer-seed".ljust(32,b"i")
        c=ch(); sig=sign(seed,cv.issuer_message(doc,iid,c,NOW+3600))
        self.assertFalse(self.v.verify_issuer_signed_id(doc,iid,sig,c,expires_at=NOW+3600,now=NOW).ok)
        self.v.enroll_issuer(iid,keypair(seed)[2])
        d=self.v.verify_issuer_signed_id(doc,iid,sig,c,expires_at=NOW+3600,now=NOW)
        self.assertTrue(d.ok,d); self.assertTrue(d.override_grade); self.assertFalse(d.counts_toward_context)
        c2=ch("c2",b"m"*32)
        self.assertFalse(self.v.verify_issuer_signed_id(doc,iid,sig,c2,expires_at=NOW+3600,now=NOW).ok)
    def test_no_raw_vendor_location_document(self):
        c=ch()
        for bad in ({"vendor":"x"},{"raw":[1]},{"latitude":1},{"document_number":"x"},{"video":"x"}):
            p={"features":FEATS,"quality":.9,"liveness":.9}; p.update(bad)
            with self.assertRaises(ValueError): cv.extract("touch_dynamics",p,captured_at=NOW,device_class="phone",challenge=c)
    def test_expired_and_wrong_vault(self):
        t=self.enroll("touch_dynamics","phone"); c=ch()
        self.assertEqual(self.v.verify(t,sample("touch_dynamics",c,"phone"),c,now=NOW+121).reason,"challenge_expired")
        c2=replace(ch("c2",b"m"*32),vault="other")
        self.assertEqual(self.v.verify(t,sample("touch_dynamics",c2,"phone"),c2,now=NOW).reason,"vault_mismatch")
if __name__=="__main__": unittest.main()
