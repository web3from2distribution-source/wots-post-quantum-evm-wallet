import importlib.util, json, tempfile, unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location("sa",Path(__file__).resolve().parents[1]/"tools/sa_checks.py")
sa=importlib.util.module_from_spec(spec); spec.loader.exec_module(sa)
class T(unittest.TestCase):
 def test_zero_invariant_fails(self):
  with self.assertRaises(ValueError): sa.require_nonzero(0,"invariant")
 def test_blocked_stale_missing_pack_fail(self):
  for data in [{"status":"BLOCKED"},{"status":"READY","sourceRevision":"0"*40},{"status":"STALE"}]:
   with tempfile.TemporaryDirectory() as d:
    Path(d,"PACK_MANIFEST.json").write_text(json.dumps(data)); self.assertFalse(sa.pack_readiness(Path(d))[0])
  with tempfile.TemporaryDirectory() as d: self.assertFalse(sa.pack_readiness(Path(d))[0])
 def test_fuzz_mutation(self):
  self.assertEqual(sa.run_fuzz()[1],0); k,n=sa.run_mutation(); self.assertEqual(k,n); self.assertGreater(n,0)
 def test_adapters_no_raw_biometric(self):
  a=sa.OpaqueBiometricAdapter()
  with self.assertRaises(ValueError): a.enroll({"fingerprint":"x","credential_id":"c","assertion_hash":"0"*64})
  with self.assertRaises(sa.PartialAdapterError): a.verify({"credential_id":"c","assertion_hash":"0"*64})
  self.assertEqual(a.status,"PARTIAL")
 def test_claims_pins(self): self.assertEqual(sa.check_claims(),[]); self.assertEqual(sa.check_pins(),[])
if __name__=="__main__": unittest.main()
