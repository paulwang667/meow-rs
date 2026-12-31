"""Offline Apple Silicon rehearsal. Never contact a registry or provision a remote host."""
import argparse
import gzip
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import uuid
import zlib

SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(SOURCE.parent))
import standby

ARCHIVE = "82ec4a078787b89011ed4244c3ad22abae0ecaf8e6659b592c621d04128e57c9"
MANIFEST = "81a3a1b4e11cc50b773b8a8c10bccfab3220529753f1852a3abf4b43b3301096"


def checked_copy(src, dest, digest):
    shutil.copyfile(src, dest)
    if standby.sha(dest) != digest:
        raise ValueError(f"SHA-256 mismatch for {dest.name}")


def stage(work, args):
    # Copy only allowlisted inputs, never the cache tree or a live service directory.
    context = work / "context"
    (context / "pkgs").mkdir(parents=True)
    checked_copy(args.kit, context / "linux-x86_64.tar.gz", ARCHIVE)
    for line in (SOURCE / "alpine.sha256").read_text().splitlines():
        digest, path = line.split()
        if path.startswith("pkgs/linux-virt-"):
            if args.mode == "vm":
                checked_copy(args.cache / path, work / "kernel.apk", digest)
        else:
            dest = "alpine.tar.gz" if path == "root.tgz" else path
            checked_copy(args.cache / path, context / dest, digest)
    return context


def docker(context):
    engine = ["docker", "--context", "desktop-linux"]
    endpoint = subprocess.check_output(
        engine + ["context", "inspect", "desktop-linux", "--format", "{{.Endpoints.docker.Host}}"],
        text=True).strip()
    if not endpoint.startswith("unix://"):
        raise ValueError("local Docker Desktop socket required")
    image = "meow-geo-standby:temp-" + uuid.uuid4().hex
    shutil.copyfile(SOURCE / "Dockerfile", context / "Dockerfile")
    subprocess.run(engine + ["build", "--network", "none", "--pull=false", "-t", image, context], check=True)
    try:
        subprocess.run(engine + [
            "run", "--rm", "--pull", "never", "--network", "none", "--cap-drop", "ALL",
            "--security-opt=no-new-privileges", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,mode=1777,size=64m",
            "--memory", "384m", "--cpus", "1", "--pids-limit", "120", image, MANIFEST,
        ], check=True, timeout=120)
    finally:
        subprocess.run(engine + ["image", "rm", image], check=True)


def vm(work, context):
    fs = work / "fs"
    fs.mkdir()
    subprocess.run(["tar", "-xzpf", context / "alpine.tar.gz", "-C", fs], check=True)
    subprocess.run(["tar", "-xzpf", work / "kernel.apk", "-C", fs, "boot", "lib/modules"], check=True)
    kernel = (fs / "boot/vmlinuz-virt").read_bytes()
    offset = int.from_bytes(kernel[8:12], "little")
    image = zlib.decompress(kernel[offset:], 31)
    if image[56:60] != b"ARM\x64":
        raise ValueError("expected arm64 Image")
    (work / "Image").write_bytes(image)
    (fs / "kit").mkdir(mode=0o700)
    subprocess.run(["tar", "-xzpf", context / "linux-x86_64.tar.gz", "-C", fs / "kit",
                    "--strip-components", "1"], check=True)
    standby.verify(fs / "kit", MANIFEST)
    (fs / "rosetta").mkdir()
    shutil.copytree(context / "pkgs", fs / "pkgs")
    shutil.copyfile(SOURCE / "init", fs / "init")
    (fs / "init").chmod(0o755)
    entries = subprocess.check_output(["find", ".", "-name", "boot", "-prune", "-o", "-print"], cwd=fs)
    archive = subprocess.check_output(["/usr/bin/cpio", "-o", "-H", "newc", "-R", "0:0"],
                                      cwd=fs, input=entries)
    with gzip.open(work / "base.cpio.gz", "wb", compresslevel=1) as out:
        out.write(archive)
    subprocess.run(["swiftc", "-module-cache-path", work / "swift-cache", SOURCE / "Lab.swift",
                    "-o", work / "labvm"], check=True)
    subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements", SOURCE / "vz.entitlements",
                    work / "labvm"], check=True)
    subprocess.run([sys.executable, "-EsB", SOURCE / "guests.py", work, MANIFEST], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("docker", "vm"))
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--kit", type=Path, required=True)
    args = parser.parse_args()
    if (platform.system(), platform.machine()) != ("Darwin", "arm64"):
        parser.error("this harness targets Apple Silicon")
    with tempfile.TemporaryDirectory(prefix="geo-offline-") as folder:
        work = Path(folder).resolve()
        context = stage(work, args)
        if args.mode == "docker":
            docker(context)
        else:
            vm(work, context)
