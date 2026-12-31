"""Offline upgrade preflight for the two M5 test flavors. No device access."""

import argparse
import os
import re
import subprocess
from pathlib import Path
from zipfile import ZipFile


def inspect(apk):
    tools = Path(os.environ["ANDROID_HOME"]) / "build-tools/36.0.0"
    result = subprocess.check_output([tools / "apksigner", "verify", "--print-certs", apk], text=True)
    signers = re.findall(
        r"^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})$", result, re.MULTILINE
    )
    if len(signers) != 1:
        raise ValueError("single test signer required")
    badging = subprocess.check_output([tools / "aapt2", "dump", "badging", apk], text=True)
    package = re.match(
        r"package: name='(org\.mewedge\.standby\.(?:lab|binding))' versionCode='(\d+)'", badging
    )
    if not package:
        raise ValueError("unexpected package")
    with ZipFile(apk) as z:
        settings = tuple(z.read(name) for name in ("assets/origin", "assets/controller.pem"))
    return package[1], int(package[2]), signers[0], settings


def verify(previous, candidate):
    package, version, signer, settings = inspect(previous)
    new_package, new_version, new_signer, new_settings = inspect(candidate)
    if package != new_package:
        raise ValueError("package changed")
    if signer != new_signer:
        raise ValueError("signer changed")
    if new_version <= version:
        raise ValueError("version must increase")
    if settings != new_settings:
        raise ValueError("controller or pinned certificate changed")
    print(f"PASS {package} {version} -> {new_version}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    try:
        verify(args.previous, args.candidate)
    except (ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
