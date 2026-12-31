"""Package only closed, local preflight executables. Never installs services."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat

HERE = Path(__file__).resolve().parent
SHADOW = HERE.parent/"geo-shadow"
BINS = {"ledger": "geo_readonly", "gateway": "geo_gateway_probe"}
# Certificate leaves are public. No station receives another station's private key.
MATERIAL = {
    "ledger": ("ledger.key", "ledger.crt", "ingest.token", "viewer.token", "account.token"),
    "gateway": ("gateway.key", "ledger.crt", "ingest.token"),
    "collector": ("collector.key", "collector.crt", "cp-client.crt", "www-client.crt"),
    "SG-O": ("cp.key", "cp.crt", "cp-client.key", "cp-client.crt", "collector.crt"),
    "JP-O": ("www.key", "www.crt", "www-client.key", "www-client.crt", "collector.crt"),
}


def isolated_env(env):
    if any(k.upper().startswith("MEOW_") for k in env):
        raise ValueError("unset service environment before rehearsal")
    return {"PATH": env.get("PATH", os.defpath), "LC_ALL": "C"}


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024*1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def entries(root):
    if not stat.S_ISDIR(root.lstat().st_mode) or root.stat().st_mode & 0o077:
        raise ValueError("private kit directory required")
    tree = {}
    for path in sorted(root.rglob("*")):
        mode = path.lstat().st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)) or mode & 0o077:
            raise ValueError("unexpected link, special file or permission")
        if path == root/"manifest.json":
            continue
        tree[path.relative_to(root).as_posix()] = [stat.S_IMODE(mode), sha(path) if stat.S_ISREG(mode) else None]
    return tree


def observer_library():
    """Package the tested monitor methods, never the live daemon, CLI or path exporter."""
    parts = ["import hashlib, ipaddress, json, os, secrets, tempfile, time",
             "from pathlib import Path", "from shadow import Directory, Shadow, Reason"]
    for filename, names in (("baseline.py", ("atomic", "sha")), ("service.py", ("load", "Monitor"))):
        tree = ast.parse((SHADOW/filename).read_text())
        for name in names:
            node, = [n for n in tree.body if isinstance(n, (ast.ClassDef, ast.FunctionDef))
                     and n.name == name]
            if name == "Monitor":
                keep = {"__init__", "sync", "call", "tick"}
                node.body = [m for m in node.body if isinstance(m, ast.FunctionDef) and m.name in keep]
                if len(node.body) != len(keep):
                    raise ValueError("unexpected Monitor API")
            parts.append(ast.unparse(node))
    return "\n\n".join(parts)+"\n"


def pack(root, binaries):
    root.mkdir(mode=0o700)
    runner = root/"runner"
    runner.mkdir(mode=0o700)
    for src in (HERE/"drill.py", HERE/"standby.py", HERE/"lab.py", SHADOW/"shadow.py", SHADOW/"countries.txt"):
        out = runner/src.name
        shutil.copyfile(src, out)
        out.chmod(0o400)
    for role, names in MATERIAL.items():
        folder = root/role
        folder.mkdir(mode=0o700)
        spec = dict(role=role, bind="127.0.0.1", dispatch=False, credit=False, export=False,
                    material=names, executable=BINS.get(role, "station_node.py"))
        sources = []
        if role in BINS:
            sources.append(binaries/BINS[role])
        else:
            sources.extend([HERE/"station_node.py", HERE/"lab.py", SHADOW/"shadow.py", SHADOW/"countries.txt"])
            if role == "collector":
                library = folder/"observer.py"
                library.write_text(observer_library())
                library.chmod(0o400)
        for src in sources:
            if not stat.S_ISREG(src.lstat().st_mode):
                raise ValueError("expected regular artifact")
            out = folder/src.name
            shutil.copyfile(src, out)
            out.chmod(0o500 if role in BINS else 0o400)
        path = folder/"role.json"
        path.write_text(json.dumps(spec, sort_keys=True, indent=2))
        path.chmod(0o400)
    manifest = root/"manifest.json"
    manifest.write_text(json.dumps(entries(root), sort_keys=True, indent=2))
    manifest.chmod(0o400)
    return sha(manifest)


def verify(root, expected):
    manifest = root/"manifest.json"
    actual = entries(root)
    if (not stat.S_ISREG(manifest.lstat().st_mode) or sha(manifest) != expected
            or actual != json.loads(manifest.read_text())):
        raise ValueError("kit integrity check failed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--pack", type=Path, metavar="EXAMPLE_BIN_DIR")
    mode.add_argument("--verify", metavar="TRUSTED_SHA256")
    args = parser.parse_args()
    os.umask(0o077)
    digest = pack(args.directory, args.pack) if args.pack else args.verify
    verify(args.directory, digest)
    print(json.dumps(dict(kit_sha256=digest, dispatch=False, credit=False, installed=False)))
