"""Offline upgrade preflight for the two M5 test flavors. No device access."""

import argparse
import os
import re
import ssl
import subprocess
from pathlib import Path
from zipfile import ZipFile


def certificates(pem):
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.DOTALL)
    if len(blocks) not in (1, 2) or b"\n".join(blocks) != pem.strip():
        raise ValueError("invalid certificate bundle")
    roots = tuple(ssl.PEM_cert_to_DER_cert(b.decode("ascii")) for b in blocks)
    if len(set(roots)) != len(roots):
        raise ValueError("duplicate certificate")
    return roots


def verify_trust(old, new, step):
    if step == "stage":
        ok = len(old) == 1 and len(new) == 2 and old == new[:1]
    elif step == "retire":
        ok = len(old) == 2 and old[1:] == new
    else:
        ok = step == "keep" and old == new
    if not ok:
        raise ValueError("unapproved TLS transition")


def verify_lineage(apk, old, new):
    # Read the verified candidate itself, never an accompanying text file.
    tool = Path(os.environ["ANDROID_HOME"]) / "build-tools/36.0.0/apksigner"
    info = subprocess.check_output([tool, "lineage", "--in", apk, "--print-certs"], text=True)
    chain = re.findall(
        r"^Signer #\d+ in lineage certificate SHA-256 digest: ([0-9a-fA-F]{64})$", info, re.MULTILINE
    )
    if chain != [old, new] or new == old:
        raise ValueError("expected one authorized signing key change")
    first = info.partition("Signer #2 in lineage")[0]
    flags = dict(re.findall(r"^Has (.+?) capability\s*: (true|false)$", first, re.MULTILINE))
    if flags != {
        "installed data": "true",
        "shared UID": "false",
        "permission": "false",
        "rollback": "false",
        "auth": "false",
    }:
        raise ValueError("unsafe signing capabilities")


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
        settings = z.read("assets/origin"), certificates(z.read("assets/controller.pem"))
    return package[1], int(package[2]), signers[0], settings


def verify(previous, candidate, step="keep", rotate=False):
    package, version, signer, settings = inspect(previous)
    new_package, new_version, new_signer, new_settings = inspect(candidate)
    if package != new_package:
        raise ValueError("package changed")
    if rotate:
        if step != "keep":
            raise ValueError("rotate TLS and package signing separately")
        verify_lineage(candidate, signer, new_signer)
    elif signer != new_signer:
        raise ValueError("signer changed")
    if new_version <= version:
        raise ValueError("version must increase")
    if settings[0] != new_settings[0]:
        raise ValueError("controller changed")
    verify_trust(settings[1], new_settings[1], step)
    print(f"PASS {package} {version} -> {new_version}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--tls", choices=("keep", "stage", "retire"), default="keep")
    parser.add_argument("--rotate-signer", action="store_true")
    args = parser.parse_args()
    try:
        verify(args.previous, args.candidate, args.tls, args.rotate_signer)
    except (ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
