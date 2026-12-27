#!/usr/bin/env python3
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACK_PATH = ROOT / "verification/standard-json-input.json"
MANIFEST_PATH = ROOT / "verification/MANIFEST.json"
SOLC_VERSION = "0.8.24"
SETTINGS = {
    "optimizer": {"enabled": False, "runs": 200},
    "evmVersion": "cancun",
    "remappings": [
        "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/",
    ],
    "metadata": {"bytecodeHash": "ipfs", "appendCBOR": True},
    "outputSelection": {
        "*": {"*": ["abi", "evm.bytecode", "evm.deployedBytecode", "metadata"]}
    },
}
CONSTRUCTOR_ARGS = {
    "StorkWalletFactory": (
        "entryPoint,verifier,walletDeployer,registryDeployer,identity,queue,storage"
    ),
    "DBPreceptPQWallet": (
        "entryPoint,verifier,registry,pk,successorCommitment,identity,queue,storage,owner"
    ),
    "DBPreceptPermitRegistry": "verifier,wallet,issuerPkHash,issuerSuccessorCommitment",
    "WOTSVerifier": "none",
    "WalletDeployer": "none",
    "RegistryDeployer": "none",
    "IdentityRecoveryEpoch": "none (fixed 72-hour replacement delay)",
    "SigningQueue": "none",
    "StorageMandateLedger": "none",
    "BavContentVault": "none",
}


def sources():
    source_files = (
        list((ROOT / "src").rglob("*.sol"))
        + list((ROOT / "lib/openzeppelin-contracts/contracts").rglob("*.sol"))
    )
    return {
        source.relative_to(ROOT).as_posix(): {
            "content": source.read_bytes().decode("utf-8")
        }
        for source in sorted(source_files)
    }


def source_digest(source_map):
    digest = hashlib.sha256()
    for path, source in source_map.items():
        digest.update(path.encode())
        digest.update(b"\0")
        digest.update(source["content"].encode())
    return digest.hexdigest()


def json_bytes(value):
    return (json.dumps(value, indent=1) + "\n").encode()


def expected_pack(source_map):
    return {
        "language": "Solidity",
        "sources": source_map,
        "settings": SETTINGS,
    }


def expected_manifest(pack_bytes, digest):
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        commit = "unknown"
    return {
        "status": "NOT_DEPLOYED",
        "source_commit": commit,
        "source_sha256": digest,
        "solc": SOLC_VERSION,
        "settings": SETTINGS,
        "constructor_args_template": CONSTRUCTOR_ARGS,
        "standard_json": PACK_PATH.name,
        "sha256": hashlib.sha256(pack_bytes).hexdigest(),
    }


def check(source_map):
    try:
        pack_bytes = PACK_PATH.read_bytes()
        pack = json.loads(pack_bytes)
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        sys.exit(f"Exact-match pack missing or invalid: {error}")

    expected = expected_pack(source_map)
    digest = source_digest(source_map)
    if pack != expected:
        sys.exit("Exact-match pack sources/settings differ from current source tree.")
    if manifest.get("status") != "NOT_DEPLOYED":
        sys.exit("Manifest status must remain NOT_DEPLOYED.")
    if manifest.get("standard_json") != PACK_PATH.name:
        sys.exit("Manifest standard_json path is stale.")
    if manifest.get("source_sha256") != digest:
        sys.exit("Manifest source_sha256 does not match current Solidity sources.")
    if manifest.get("sha256") != hashlib.sha256(pack_bytes).hexdigest():
        sys.exit("Manifest sha256 does not match the exact standard JSON pack.")
    if manifest.get("solc") != SOLC_VERSION or manifest.get("settings") != SETTINGS:
        sys.exit("Manifest compiler version/settings are stale.")
    if manifest.get("constructor_args_template") != CONSTRUCTOR_ARGS:
        sys.exit("Manifest constructor argument template is stale.")
    print(f"Exact-match pack verified: {len(source_map)} Solidity sources, sha256 {manifest['sha256']}.")


def write(source_map):
    pack_bytes = json_bytes(expected_pack(source_map))
    manifest = expected_manifest(pack_bytes, source_digest(source_map))
    PACK_PATH.write_bytes(pack_bytes)
    MANIFEST_PATH.write_bytes(json_bytes(manifest))
    print(f"Wrote exact-match pack for {len(source_map)} Solidity sources.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify pack source bytes and manifest without changing files",
    )
    arguments = parser.parse_args()
    source_map = sources()
    if arguments.check:
        check(source_map)
    else:
        write(source_map)
