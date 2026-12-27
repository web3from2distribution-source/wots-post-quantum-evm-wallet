# 57A prep only; submit only after Mr Redd deploy. NOT_DEPLOYED.
import json,os,subprocess,glob,hashlib
os.makedirs("verification",exist_ok=True)
srcs={p:{"content":open(p).read()} for p in sorted(glob.glob("src/**/*.sol",recursive=True))}
settings={"optimizer":{"enabled":False,"runs":200},"evmVersion":"cancun","metadata":{"bytecodeHash":"ipfs","appendCBOR":True},"outputSelection":{"*":{"*":["abi","evm.bytecode","evm.deployedBytecode","metadata"]}}}
pack={"language":"Solidity","sources":srcs,"settings":settings}
head=subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()
json.dump(pack,open("verification/standard-json-input.json","w"),indent=1)
args={"StorkWalletFactory":"entryPoint,verifier,walletDeployer,registryDeployer,identity,queue,storage (addresses, fill after deploy)","DBPreceptPQWallet":"entryPoint,verifier,registry,pk,succ,identity,queue,storage,owner","DBPreceptPermitRegistry":"verifier,wallet,pk,succ","WOTSVerifier":"none","WalletDeployer":"none","RegistryDeployer":"none","IdentityRecoveryEpoch":"see constructor","SigningQueue":"see constructor","StorageMandateLedger":"see constructor","BavContentVault":"see constructor"}
man={"status":"NOT_DEPLOYED","submit":"only after Mr Redd deploy","head":head,"solc":"0.8.24","settings":settings,"constructor_args_template":args,"standard_json":"standard-json-input.json","sha256":hashlib.sha256(open("verification/standard-json-input.json","rb").read()).hexdigest()}
json.dump(man,open("verification/MANIFEST.json","w"),indent=1); print(man)
