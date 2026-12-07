"""Package only build/test sources; never include deployment data or credentials."""
import hashlib
import json
import pathlib
import subprocess
import sys
import tarfile

root = pathlib.Path(__file__).resolve().parents[2]
output = pathlib.Path(sys.argv[1]).resolve()
output.mkdir(parents=True, exist_ok=True)
files = [root / name for name in ("Cargo.toml", "build.rs")]
if (root / "Cargo.lock").is_file():
    files.append(root / "Cargo.lock")
for folder in ("src", "tests", "scripts", "libs/hbb_common/src", "libs/hbb_common/protos", "libs/hbb_common/examples"):
    files.extend(path for path in (root / folder).rglob("*") if path.is_file() and path.suffix in (".rs", ".proto", ".py", ".sh", ".ps1"))
files.extend(root / "libs/hbb_common" / name for name in ("Cargo.toml", "build.rs"))
manifest = {}
with tarfile.open(output / "source.tar", "w") as archive:
    for path in sorted(set(files)):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise RuntimeError(f"Source snapshot refuses symlinks: {relative}")
        archive.add(path, arcname=relative, recursive=False)
        manifest[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
(output / "inputs.json").write_text(json.dumps({"commit": commit, "sha256": manifest}, indent=2))
print(f"Packaged {len(manifest)} source files; runtime databases, .env, keys and .git excluded.")
