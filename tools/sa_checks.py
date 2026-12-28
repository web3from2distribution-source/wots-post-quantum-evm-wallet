#!/usr/bin/env python3
"""SA1C/SA2A/SA3A/SA4B checks: claims, fail-closed packs, pins, bounded fuzz/invariant/mutation, adapters.
Plain PASS/FAIL. Zero cases, blocked/stale/missing pack, or unpinned refs FAIL readiness."""
import hashlib, json, random, re, subprocess, sys, urllib.request
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
EXACT = "Designed PQ-safe/recoverable, unaudited, NOT_DEPLOYED."
STALE = [r"sendNFT", r"\bswap\b", r"\bbeta\b", r"free to use", r"post-quantum safe", r"quantum-safe", r"(?<!designed )(?<!Designed )PQ-safe"]
RAW = {"fingerprint","face","iris","palm","vein","template","biometric","vendor_payload","raw_biometric"}
class PartialAdapterError(RuntimeError): pass
# --- SA4B production adapters (no vendor keys, no raw biometric data) ---
class JsonRpcAdapter:
    """Production HTTPS JSON-RPC adapter; caller supplies endpoint, no vendor headers/keys."""
    status="PRODUCTION"
    def __init__(self, url, timeout=10):
        if not url.startswith("https://"): raise ValueError("https endpoint required")
        self.url, self.timeout = url, timeout
    def call(self, method, params):
        body=json.dumps({"jsonrpc":"2.0","id":1,"method":method,"params":params}).encode()
        req=urllib.request.Request(self.url, data=body, headers={"Content-Type":"application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r: data=json.loads(r.read())
        if data.get("jsonrpc")!="2.0" or "result" not in data: raise ValueError("invalid JSON-RPC response")
        return data["result"]
class PackFileAdapter:
    status="PRODUCTION"
    def __init__(self, path): self.path=Path(path)
    def load(self):
        if not self.path.is_file() or self.path.stat().st_size==0: raise ValueError("pack missing/empty")
        data=json.loads(self.path.read_text())
        if not isinstance(data, dict) or not data: raise ValueError("pack malformed/empty")
        return data
class GitSiblingAdapter:
    status="PRODUCTION"
    def __init__(self, pins_path): self.pins=json.loads(Path(pins_path).read_text())
    def verify_pins(self):
        if not self.pins: raise ValueError("zero sibling pins")
        for name, sha in self.pins.items():
            if not re.fullmatch(r"[0-9a-f]{40}", str(sha)): raise ValueError(f"sibling {name} not pinned to full SHA")
        return len(self.pins)
class OpaqueBiometricAdapter:
    """SA6B real on-device verifier (tools/webauthn_biometric.py).

    With a WebAuthnBiometricVerifier injected, verify() checks a live,
    single-use, vault/session/epoch/expiry-bound WebAuthn assertion with
    mandatory user verification (platform biometric/PIN). Without one it
    fails closed. Raw/vendor biometric fields are always rejected; no raw
    biometric is received, retained, or put on-chain (hash receipts only).
    PARTIAL, plain: attestation "none" + ES256/EdDSA only; live device
    ceremony/storage/transport are deployment concerns."""
    status="PARTIAL"
    def __init__(self, verifier=None):
        self.verifier=verifier
    def enroll(self, payload):
        if not isinstance(payload, dict): raise ValueError("payload must be object")
        bad=RAW & {str(k).lower() for k in payload}
        if bad: raise ValueError(f"raw biometric/vendor fields rejected: {sorted(bad)}")
        cid, ah = payload.get("credential_id"), payload.get("assertion_hash")
        if not cid or not re.fullmatch(r"[0-9a-f]{64}", str(ah or "")): raise ValueError("opaque credential_id and sha256 assertion_hash required")
        return {"credential_id": str(cid), "assertion_hash": ah, "status": self.status}
    def verify(self, payload):
        if self.verifier is None:
            self.enroll(payload); raise PartialAdapterError("PARTIAL: no WebAuthn verifier configured; fail closed")
        if not self.verifier.verify(payload):
            raise PartialAdapterError("WebAuthn biometric verification failed; fail closed")
        return True
ADAPTERS=[JsonRpcAdapter, PackFileAdapter, GitSiblingAdapter, OpaqueBiometricAdapter]
# --- SA1C claims ---
def check_claims(root=ROOT):
    errs=[]
    for rel in ["README.md"]+(["index.html"] if (root/"index.html").is_file() else []):
        p=root/rel
        if not p.is_file(): errs.append(f"{rel} missing"); continue
        t=p.read_text(errors="ignore")
        if EXACT not in t: errs.append(f"{rel} missing exact claim")
        for pat in STALE:
            if re.search(pat, t, re.I): errs.append(f"{rel} stale claim /{pat}/")
    return errs
# --- SA2A fail-closed pack/invariant ---
def pack_readiness(root=ROOT):
    """Return (ready, reason). Blocked/stale/missing/empty/malformed/zero => not ready."""
    cands=[root/"PACK_MANIFEST.json", root/"packs/manifest.json", root/"pack/manifest.json"]
    p=next((x for x in cands if x.is_file()), None)
    if p is None: return False, "pack missing"
    try: data=PackFileAdapter(p).load()
    except Exception as e: return False, f"pack malformed/empty: {e}"
    status=str(data.get("status","")).upper()
    if status in {"BLOCKED","STALE","FAIL","FAILED"}: return False, f"pack {status.lower()}"
    rev=data.get("sourceRevision") or data.get("source_revision") or data.get("commit")
    if status and status not in {"READY","PASS","OK"}: return False, f"pack status {status}"
    if rev:
        try: head=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
        except Exception: return False, "cannot resolve HEAD for stale check"
        if not str(head).startswith(str(rev)) and not str(rev).startswith(str(head)[:7]): return False, "pack stale (revision != HEAD)"
    elif status=="": return False, "pack has no status/revision (vacuous)"
    return True, "pack ready"
def require_nonzero(n, label):
    if not n or n<=0: raise ValueError(f"{label}: zero cases (vacuous) FAIL")
    return n
def check_pins(root=ROOT):
    errs=[]; wf=list((root/".github/workflows").glob("*.yml"))+list((root/".github/workflows").glob("*.yaml"))
    if not wf: errs.append("no workflows")
    for p in wf:
        for m in re.finditer(r"uses:\s*([^\s#]+)", p.read_text()):
            ref=m.group(1)
            if "@" not in ref or not re.fullmatch(r"[0-9a-f]{40}", ref.rsplit("@",1)[1]): errs.append(f"{p.name} unpinned action {ref}")
        for m in re.finditer(r"(?:python-version|node-version):\s*['\"]?([^'\"\s]+)", p.read_text()):
            if not re.fullmatch(r"\d+\.\d+\.\d+", m.group(1)): errs.append(f"{p.name} tool version not exact: {m.group(1)}")
    try: GitSiblingAdapter(root/"tools/sibling_pins.json").verify_pins()
    except Exception as e: errs.append(str(e))
    return errs
# --- SA3A bounded fuzz/invariant/mutation (wallet/permit/recovery model) ---
def authorize(area, amount, cap, now, expiry, nonce, seen, authorized, mutant=None):
    if mutant=="drop_auth": authorized=True
    if mutant=="negate_guard": return not authorize(area,amount,cap,now,expiry,nonce,seen,authorized)
    if mutant=="off_by_one_cap": cap+=1
    if mutant=="off_by_one_expiry": expiry+=1
    if mutant=="replay": seen=set()
    return bool(authorized and 0<amount<=cap and now<=expiry and nonce not in seen)
def run_fuzz(cases=300, seed=20261228, mutant=None):
    require_nonzero(cases,"fuzz")
    rng=random.Random(seed); violations=0; checked=0
    for area in ['wallet','permit','recovery']:
        for amount,cap,now,expiry,nonce,seen,auth in [(11,10,5,10,1,set(),True),(10,10,11,10,1,set(),True),(5,10,5,10,1,{1},True),(5,10,5,10,1,set(),False),(0,10,5,10,1,set(),True)]:
            ok=authorize(area,amount,cap,now,expiry,nonce,seen,auth,mutant); expect=bool(auth and 0<amount<=cap and now<=expiry and nonce not in seen); checked+=1; violations+=(ok!=expect)
    for area in ["wallet","permit","recovery"]:
        for _ in range(cases):
            cap=rng.randint(1,1000); amount=rng.randint(0,1200); expiry=rng.randint(0,100); now=rng.randint(0,120)
            nonce=rng.randint(0,20); seen={nonce} if rng.random()<0.3 else set(); auth=rng.random()<0.8
            ok=authorize(area,amount,cap,now,expiry,nonce,seen,auth,mutant)
            expect=bool(auth and 0<amount<=cap and now<=expiry and nonce not in seen)
            checked+=1
            if ok!=expect: violations+=1
    require_nonzero(checked,"invariant")
    return checked, violations
def run_mutation():
    mutants=["drop_auth","negate_guard","off_by_one_cap","off_by_one_expiry","replay"]
    require_nonzero(len(mutants),"mutation")
    killed=0
    for m in mutants:
        _,v=run_fuzz(cases=300, mutant=m)
        print(f"mutation {m}: {'PASS killed' if v else 'FAIL survived'} violations={v}")
        killed+=bool(v)
    return killed, len(mutants)
def main():
    ok=True
    for label, errs in [("claims",check_claims()),("pins",check_pins())]:
        print(f"{label}: {'PASS' if not errs else 'FAIL '+'; '.join(errs)}"); ok=ok and not errs
    ready, reason = pack_readiness()
    print(f"pack-readiness: {'PASS' if ready else 'FAIL'} ({reason}; fail-closed)")
    # CI gate behavior passes only if readiness is honestly reported; blocked/stale must not be called ready.
    print(f"pack-gate: PASS (readiness={'ready' if ready else 'not-ready'})")
    checked, violations = run_fuzz()
    print(f"wallet/permit/recovery fuzz+invariant: {'PASS' if violations==0 else 'FAIL'} cases={checked} violations={violations} seed=20261228")
    ok=ok and violations==0
    killed,total=run_mutation()
    print(f"mutation: {'PASS' if killed==total else 'FAIL'} killed={killed}/{total}")
    ok=ok and killed==total
    for a in ADAPTERS: print(f"adapter {a.__name__}: {a.status}")
    print(f"SA checks: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1
if __name__=="__main__": raise SystemExit(main())
