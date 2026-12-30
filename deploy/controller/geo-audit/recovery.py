"""Offline role-local snapshot and restore. Never overwrite a live directory."""
import argparse
import fcntl
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess


def regular(path):
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
        raise ValueError("expected private regular file")


def copy_verified(action, role, source, dest, key, pin, binaries):
    if action not in ("backup", "restore") or role not in ("review", "witness"):
        raise ValueError("invalid role or action")
    if not re.fullmatch(r"(0|[1-9][0-9]*):[a-f0-9]{64}", pin):
        raise ValueError("require independently recorded seq:head")
    meta = source.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_mode & 0o077 or meta.st_uid != os.geteuid():
        raise ValueError("source must be role-private")
    if not dest.is_absolute() or dest.resolve().is_relative_to(source.resolve()):
        raise ValueError("use separate absolute destination")
    regular(key)
    review = role == "review"
    lock = source / ("review.lock" if review else "receipts")
    if not stat.S_ISREG(lock.lstat().st_mode):
        raise ValueError("unsafe lock")
    with lock.open("rb") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if review and os.fstat(guard.fileno()).st_size != 0:
            raise ValueError("unexpected review lock contents")
        files = {f.name for f in source.iterdir()}
        if review:
            required = {"review.json", "review.lock"}
            if not required <= files or any(not re.fullmatch(r"archive-[0-9]{20}\.json", n)
                                           for n in files-required):
                raise ValueError("unexpected review file")
        elif files != ({"receipts", "head", "key"} if action == "backup" else {"receipts", "head"}):
            raise ValueError("unexpected witness file")
        dest.mkdir(mode=0o700)
        try:
            for name in files-{"key"}:
                src = source/name
                if not stat.S_ISREG(src.lstat().st_mode):
                    raise ValueError("nonregular source")
                if name == "review.lock":
                    (dest/name).touch(mode=0o600, exist_ok=False)
                    continue
                shutil.copyfile(src, dest/name)
                (dest/name).chmod(0o600)
            if review:
                command = [binaries/"geo_review", "checkpoint", dest, key]
            else:
                command = [binaries/"geo_witness", "verify-backup", dest, key]
            result = subprocess.run(command, capture_output=True, timeout=120, check=False)
            seq, head = pin.split(":")
            if result.returncode or result.stdout.strip() != f"seq={seq} head={head}".encode():
                raise ValueError("invalid backup or checkpoint mismatch")
            if not review and action == "restore":
                shutil.copyfile(key, dest/"key")
                (dest/"key").chmod(0o600)
            for item in [*dest.iterdir(), dest, dest.parent]:
                fd = os.open(item, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        except BaseException:
            shutil.rmtree(dest)
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["backup","restore"])
    parser.add_argument("role", choices=["review","witness"])
    for name in ["source", "dest", "key", "binaries"]:
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--pin", required=True)
    copy_verified(**vars(parser.parse_args()))
