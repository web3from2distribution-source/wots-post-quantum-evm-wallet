#!/usr/bin/env python3
"""R1A EIP-170 size gate. Includes WalletDeployer, RegistryDeployer,
StorkWalletFactory and every other deploy artifact: all src/ contracts
(deployable, <=24576 runtime bytes) plus script/Deploy.s.sol runner
(required, exact size recorded; forge script not deployed on-chain, so
EIP-170 N/A). Fails if required artifact missing/duplicated/oversize or
published exact sizes stale. Regenerate: python3 scripts/check_sizes.py --write
"""
import glob,json,shutil,subprocess,sys
from pathlib import Path
LIMIT=24576
DOC=Path("docs/CONTRACT-RUNTIME-SIZES.md")
REQUIRED={("src/DBPreceptPQWallet.sol","DBPreceptPQWallet"),("src/DBPreceptPermitRegistry.sol","DBPreceptPermitRegistry"),("src/StorkWalletFactory.sol","StorkWalletFactory"),("src/WOTSVerifier.sol","WOTSVerifier"),("src/deployers/Deployers.sol","WalletDeployer"),("src/deployers/Deployers.sol","RegistryDeployer"),("src/modules/RulingsModules.sol","BavContentVault"),("src/modules/RulingsModules.sol","EnrollmentGate61"),("src/modules/RulingsModules.sol","IdentityRecoveryEpoch"),("src/modules/RulingsModules.sol","ReplacementDelay62"),("src/modules/RulingsModules.sol","SessionPermitDigest"),("src/modules/RulingsModules.sol","SigningQueue"),("src/modules/RulingsModules.sol","StorageGrace63"),("src/modules/RulingsModules.sol","StorageMandateLedger"),("script/Deploy.s.sol","Deploy")}
def collect():
 sizes={}
 for path in glob.glob("out/**/*.json",recursive=True):
  try: art=json.load(open(path))
  except Exception: continue
  meta=art.get("metadata") or {}
  if isinstance(meta,str):
   try: meta=json.loads(meta)
   except Exception: continue
  target=(meta.get("settings") or {}).get("compilationTarget") or {}
  for source,contract in target.items():
   if not source.startswith(("src/","script/")): continue
   obj=(art.get("deployedBytecode") or {}).get("object") or ""
   size=(len(obj)-2)//2 if obj.startswith("0x") else len(obj)//2
   key=(source,contract)
   if key in sizes and sizes[key]!=size: raise SystemExit(f"FAIL duplicate artifact {key}: {sizes[key]} vs {size}")
   sizes[key]=size
 return sizes
def render(sizes):
 lines=["# Contract runtime sizes (R1A)","","Current deployment truth: `NOT_DEPLOYED` (see `DEPLOYED_TRUTH.json`).","","Exact deployed-bytecode (runtime) sizes from `forge build --sizes --skip test`,","gated by `scripts/check_sizes.py` in CI (proof-gates). Every deploy artifact is","included: `WalletDeployer`, `RegistryDeployer`, `StorkWalletFactory`, all other","`src/` contracts, and the `script/Deploy.s.sol` runner. Deployable `src/`","contracts must be at most 24,576 bytes (EIP-170). The forge script runner is","not deployed on-chain, so EIP-170 does not apply to it; it is required to be","present and is recorded here at its exact size so no deploy artifact is","silently excluded. Regenerate with `python3 scripts/check_sizes.py --write`.","","| Source | Contract | Runtime bytes | EIP-170 margin | Gate |","| --- | --- | ---: | ---: | --- |"]
 for (source,contract),size in sorted(sizes.items()):
  if source.startswith("script/"): lines.append(f"| `{source}` | {contract} | {size:,} | n/a | script runner, not deployed on-chain; exact size recorded |")
  else: lines.append(f"| `{source}` | {contract} | {size:,} | {LIMIT-size:,} | deployable, <= 24,576 |")
 return chr(10).join(lines)+chr(10)
def main():
 sizes=collect()
 missing=sorted(REQUIRED-set(sizes))
 if missing and shutil.which('forge'):
  subprocess.run(['forge','build','--sizes','--skip','test'],check=False,capture_output=True); sizes=collect(); missing=sorted(REQUIRED-set(sizes))
 if missing: raise SystemExit("FAIL missing required deploy artifacts: "+", ".join(f"{s}:{c}" for s,c in missing))
 oversize=[(k,v) for k,v in sizes.items() if k[0].startswith("src/") and v>LIMIT]
 for (source,contract),size in sorted(sizes.items()): print(f"{size:6d}  {source}:{contract}")
 if oversize: raise SystemExit("FAIL EIP-170 oversize: "+str(oversize))
 rendered=render(sizes)
 if "--write" in sys.argv:
  DOC.write_text(rendered); print(f"wrote {DOC}")
 else:
  if not DOC.exists() or DOC.read_text()!=rendered: raise SystemExit("FAIL published sizes stale: run python3 scripts/check_sizes.py --write")
  readme=Path("README.md").read_text()
  for name in ("WalletDeployer","RegistryDeployer","StorkWalletFactory"):
   size=[v for (s,c),v in sizes.items() if c==name][0]
   if f"| {name} | {size:,} |" not in readme: raise SystemExit(f"FAIL README exact size row missing/stale for {name}: {size:,}")
 print(f"OK {len(sizes)} deploy artifacts; all deployable src/ contracts <= {LIMIT} runtime bytes")
if __name__=="__main__": main()
