from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def text(p): return (ROOT/p).read_text()
def test_r4_california_governing_law():
 for p in ("docs/LEGAL-TERMS-PRIVACY.md","docs/AUDIT-LEGAL-PREP.md"):
  s=text(p)
  assert "California is the governing-law state" in s,p
  assert "Counsel will set venue and arbitration later" in s,p
  assert "venue and arbitration are not chosen yet" in s,p
  for bad in ("governing law and venue are intentionally not chosen","governing law is not chosen","governing law not chosen"):
   assert bad not in s.lower(),(p,bad)
def test_r2a_historical_factory_flow_archived():
 readme=text("README.md"); deploy=text("DEPLOY.md")
 assert readme.index("NOT_DEPLOYED") < readme.index("Appendix A")
 assert "old generation, archived R2A" in readme
 assert deploy.index("Current flow") < deploy.index("Appendix")
 assert deploy.index("NOT_DEPLOYED") < deploy.index("Historical factory flow")
 main=deploy.split("## Appendix")[0]
 assert "createWalletPair" not in main and "Live deployment" not in main
def test_r1a_published_exact_sizes():
 doc=text("docs/CONTRACT-RUNTIME-SIZES.md")
 for name in ("WalletDeployer","RegistryDeployer","StorkWalletFactory","Deploy"): assert name in doc
 assert "24,576" in doc
 checker=text("scripts/check_sizes.py")
 assert "WalletDeployer" in checker and "RegistryDeployer" in checker and "script/" in checker
if __name__=="__main__":
 test_r4_california_governing_law(); test_r2a_historical_factory_flow_archived(); test_r1a_published_exact_sizes(); print("R1A/R2A/R4 gates ok")
