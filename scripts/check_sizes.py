import glob
import json
import pathlib
import sys
from pathlib import Path

LIMIT = 24_576
ROOT = Path(__file__).resolve().parent.parent
# Only src/ contracts are production deployment targets. Test and script
# artifacts are excluded by source path because they are never deployed;
# deployer contract names receive no special exemption.
SOURCE_PATHS = {
    path.relative_to(ROOT).as_posix() for path in (ROOT / "src").rglob("*.sol")
}


def source_path(artifact, artifact_path=None):
    path = artifact.get("ast", {}).get("absolutePath", "")
    path = path.replace("\\", "/")
    root = ROOT.as_posix() + "/"
    if path.startswith(root):
        path = path[len(root) :]
    if path in SOURCE_PATHS:
        return path
    if artifact_path:
        sol = pathlib.Path(artifact_path).parent.name
        matches = [x for x in SOURCE_PATHS if pathlib.Path(x).name == sol]
        if len(matches) == 1:
            return matches[0]
    return None


sizes = {}
for path in sorted(glob.glob("out/**/*.json", recursive=True)):
    with open(path, encoding="utf-8") as artifact_file:
        artifact = json.load(artifact_file)
    source = source_path(artifact, path)
    if source is None:
        continue

    deployed = artifact.get("deployedBytecode", {}).get("object", "")
    runtime = deployed.removeprefix("0x")
    if not runtime:
        continue
    size = len(runtime) // 2
    sizes[f'{source}:{artifact.get("contractName", path)}'] = size

if not sizes:
    sys.exit("No deployable src artifacts found under out/. Run forge build first.")

for name, size in sorted(sizes.items()):
    print(f"{size:5} bytes  {name}")

oversized = {name: size for name, size in sizes.items() if size > LIMIT}
if oversized:
    for name, size in sorted(oversized.items()):
        print(f"ERROR: {name} is {size} bytes, exceeding EIP-170 by {size - LIMIT}.", file=sys.stderr)
    sys.exit(1)

print(f"All {len(sizes)} deployable src artifacts fit EIP-170 ({LIMIT} bytes).")
