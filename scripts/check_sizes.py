import json,glob,sys,hashlib,subprocess
bad=[];truth={}
for f in sorted(glob.glob("out/*/*.json")):
 d=json.load(open(f));o=d.get("deployedBytecode",{}).get("object","")
 n=max(0,(len(o)-2)//2);truth[f]={"bytes":n,"sha256":hashlib.sha256(o.encode()).hexdigest()}
 bad.append(f) if n>24576 and "Test" not in f and ".t.sol" not in f and "Mock" not in f and "Deploy" not in f else None
print(truth);sys.exit(1 if bad else 0)
