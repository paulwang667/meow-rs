"""Read-only preflight under each service's effective UID. Never switches users."""
import json
import os
from pathlib import Path
import pwd
import stat
import sys
import time


def private_directory(path, uid):
    meta = path.lstat()
    if (not stat.S_ISDIR(meta.st_mode) or stat.S_IMODE(meta.st_mode) != 0o700
            or meta.st_uid != uid or not os.access(path, os.R_OK | os.X_OK)):
        raise ValueError("wrong owner or mode on private service directory")


def inaccessible(path):
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise ValueError("private directory is missing or a symlink")
    if any(os.access(path, mode) for mode in (os.R_OK, os.W_OK, os.X_OK)):
        raise ValueError("access to another service's private directory")


def check(role, users, directories):
    ids = {name: pwd.getpwnam(user).pw_uid for name, user in users.items()}
    if (len(set(ids.values())) != len(ids) or min(ids.values()) <= 0 or
            os.geteuid() != ids[role] or os.getuid() != os.geteuid()):
        raise ValueError("distinct unprivileged runtime users required")
    if set(users) != set(directories):
        raise ValueError("missing role directory")
    for other, path in directories.items():
        if role == other:
            private_directory(Path(path), ids[role])
        else:
            inaccessible(Path(path))
    if role == "controller":
        groups = set(os.getgroups()) | {os.getegid()}
        if pwd.getpwnam(users["witness"]).pw_gid in groups:
            raise ValueError("controller must not access the writer socket")


def ready(path):
    for _ in range(100):
        try:
            meta = path.lstat()
            if stat.S_ISSOCK(meta.st_mode) and meta.st_uid == os.geteuid() and stat.S_IMODE(meta.st_mode)==0o660:
                return
        except FileNotFoundError:
            pass
        time.sleep(0.1)
    raise RuntimeError("socket not ready")


if __name__ == "__main__":
    if sys.argv[1] == "ready":
        ready(Path(sys.argv[2]))
    else:
        policy = json.loads(Path(sys.argv[2]).read_text())
        check(sys.argv[1], policy["users"], policy["directories"])
