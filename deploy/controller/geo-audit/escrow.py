"""Offline two-custodian CMS envelopes. No network, plaintext exports to stdout or overwrite."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check_file(path, private=True):
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or not 0 < meta.st_size <= 65536:
        raise ValueError
    if private and (meta.st_uid != os.geteuid() or meta.st_mode & 0o077):
        raise ValueError


def read(path, private=True):
    check_file(path, private)
    return path.read_bytes()


def openssl(data, *args):
    result = subprocess.run(["openssl", *args], input=data, timeout=20, capture_output=True)
    if result.returncode or not result.stdout:
        raise ValueError
    return result.stdout


def recipient(path, pin, directory):
    cert = read(path, private=False)
    if sha(cert) != pin or cert.count(b"-----BEGIN ") != 1:
        raise ValueError
    # Only the pinned public certificate is staged, never the secret or a private key.
    copy = directory/pin
    copy.write_bytes(cert)
    public = openssl(b"", "x509", "-in", copy, "-pubkey", "-noout", "-checkend", "0")
    return copy, sha(openssl(public, "pkey", "-pubin", "-outform", "DER"))


def encrypt(cert, meta, data):
    payload = json.dumps(meta, sort_keys=True).encode()+b"\n"+data
    return openssl(payload, "cms", "-encrypt", "-binary", "-outform", "DER",
                   "-aes-256-gcm", "-recip", cert, "-keyopt", "rsa_padding_mode:oaep",
                   "-keyopt", "rsa_oaep_md:sha256")


def decrypt(args, expected):
    data = read(args.source)
    if sha(data) != args.digest:
        raise ValueError
    check_file(args.private)
    clear = openssl(data, "cms", "-decrypt", "-binary", "-inform", "DER",
                    "-inkey", args.private, "-passin", "pass:")
    header, sep, payload = clear.partition(b"\n")
    meta = json.loads(header)
    if not sep or not payload or not isinstance(meta, dict) or meta.get("scope") != args.scope:
        raise ValueError
    if meta.get("stage") != expected or meta.get("version") != 1:
        raise ValueError
    return meta, payload


def validate(scope, key):
    if scope.split("/")[1] == "controller":
        if not key.decode().rstrip("\r\n") or len(key) > 4096:
            raise ValueError
    elif len(key) != 32:
        raise ValueError
    return key


def process(args, directory):
    if not re.fullmatch(r"[a-z0-9-]{1,48}/(controller|primary|offsite)/v[1-9][0-9]{0,8}", args.scope):
        raise ValueError
    if hasattr(args, "checkpoint") and not re.fullmatch(r"(0|[1-9][0-9]*):[a-f0-9]{64}", args.checkpoint):
        raise ValueError
    base = dict(version=1, scope=args.scope)
    if args.action == "seal":
        first, a = recipient(args.first, args.first_pin, directory)
        second, b = recipient(args.second, args.second_pin, directory)
        if a == b:
            raise ValueError
        inner = encrypt(second, dict(base, stage="second", custodians=[a, b]),
                        validate(args.scope, read(args.source)))
        return encrypt(first, dict(base, stage="first"), inner)
    if args.action == "authorize":
        return decrypt(args, "first")[1]
    if args.action == "release":
        meta, secret = decrypt(args, "second")
        target, fingerprint = recipient(args.target, args.target_pin, directory)
        if fingerprint in meta["custodians"]:
            raise ValueError
        return encrypt(target, dict(base, stage="restore", checkpoint=args.checkpoint),
                       validate(args.scope, secret))
    meta, secret = decrypt(args, "restore")
    if meta.get("checkpoint") != args.checkpoint:
        raise ValueError
    return validate(args.scope, secret)


def main():
    parser = argparse.ArgumentParser()
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("seal", "authorize", "release", "recover"):
        p = actions.add_parser(name)
        p.add_argument("scope")
        p.add_argument("source", type=Path)
        p.add_argument("output", type=Path)
        if name == "seal":
            for cert in ("first", "second"):
                p.add_argument(cert, type=Path)
                p.add_argument(cert+"_pin")
        else:
            p.add_argument("digest")
            p.add_argument("private", type=Path)
        if name == "release":
            p.add_argument("target", type=Path)
            p.add_argument("target_pin")
        if name in ("release", "recover"):
            p.add_argument("checkpoint")
    args = parser.parse_args()
    os.umask(0o077)
    parent = args.output.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise ValueError
    with tempfile.TemporaryDirectory() as tmp:
        result = process(args, Path(tmp))
    # Publish a complete file once. Cleanup is limited to this process's staging file.
    with tempfile.NamedTemporaryFile(dir=args.output.parent) as staged:
        staged.write(result)
        staged.flush()
        os.fsync(staged.fileno())
        os.link(staged.name, args.output)
    fd = os.open(args.output.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    if args.action != "recover":
        print(sha(result))


if __name__ == "__main__":
    try:
        main()
    except (KeyError, TypeError, OSError, ValueError, subprocess.SubprocessError):
        sys.exit("custody operation refused")
