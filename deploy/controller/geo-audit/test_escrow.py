"""Use independent ephemeral RSA recipients and isolated CLI invocations."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import recovery
from test_mirror import BIN, KEY, journal, record


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class CustodyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        for name in ("first", "second", "target"):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-days", "1", "-subj", "/CN="+name, "-out", name+".crt",
                            "-keyout", name+".key"], cwd=cls.root, check=True, capture_output=True)
            (cls.root/(name+".key")).chmod(0o600)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def invoke(self, action, scope, src, out, *args, ok=True):
        result = subprocess.run([sys.executable, "-I", "-B", Path(__file__).with_name("escrow.py"),
                                 action, scope, src, out, *args], capture_output=True, timeout=20)
        self.assertNotIn(KEY, result.stdout+result.stderr)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        if ok:
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)
            if action != "recover":
                self.assertEqual(result.stdout.strip(), digest(out).encode())
                self.assertNotIn(src.read_bytes(), out.read_bytes())
            else:
                self.assertEqual(result.stdout, b"")
        return out

    def cert(self, role):
        path = self.root/(role+".crt")
        return [path, digest(path)]

    def test_both_roles_require_separate_custodians_and_restore_at_pinned_head(self):
        for role, site in [("review", "controller"), ("witness", "offsite")]:
            with self.subTest(role=role):
                folder = self.work/site
                folder.mkdir(mode=0o700)
                src = folder/"original"
                src.mkdir(mode=0o700)
                if role == "witness":
                    journal(folder, [record(i) for i in range(1, 258)])
                    legacy = folder/"review.json"
                    subprocess.run([BIN/"geo_witness", "init-from", src, legacy, digest(legacy)],
                                   check=True)
                    self.assertEqual((src/"receipts").stat().st_size, 257*104)
                    key = src/"key"
                else:
                    key = folder/"account.key"
                    key.write_bytes(KEY+b"\n")
                    key.chmod(0o600)
                    journal(src, [record(i) for i in range(1, 257)])
                    (src/"review.json").rename(src/"archive-00000000000000000256.json")
                    journal(src, [record(257)])
                cmd = [BIN/"geo_review", "checkpoint", src, key] if role == "review" else [
                    BIN/"geo_witness", "verify", src]
                pin = subprocess.check_output(cmd).decode().strip().replace("seq=", "").replace(" head=", ":")
                self.assertTrue(pin.startswith("257:"))
                snap = folder/"snapshot"
                recovery.copy_verified("backup", role, src, snap, key, pin, BIN)
                scope = "tenant1/"+site+"/v2"
                sealed = self.invoke("seal", scope, key, folder/"sealed", *self.cert("first"), *self.cert("second"))
                original = digest(key)
                # Only this synthetic fixture's original secret is discarded.
                key.unlink()
                part = self.invoke("authorize", scope, sealed, folder/"part", digest(sealed), self.root/"first.key")
                self.invoke("release", scope, part, folder/"bad-recipient", digest(part),
                            self.root/"second.key", *self.cert("first"), pin, ok=False)
                self.invoke("release", scope, part, folder/"bad-custodian", digest(part),
                            self.root/"first.key", *self.cert("target"), pin, ok=False)
                grant = self.invoke("release", scope, part, folder/"grant", digest(part), self.root/"second.key",
                                    *self.cert("target"), pin)
                self.invoke("recover", scope, grant, folder/"bad", digest(grant), self.root/"target.key",
                            "999:"+"f"*64, ok=False)
                recovered = self.invoke("recover", scope, grant, folder/"recovered", digest(grant),
                                        self.root/"target.key", pin)
                self.assertEqual(original, digest(recovered))
                recovery.copy_verified("restore", role, snap, folder/"restored", recovered, pin, BIN)
                self.assertFalse((snap/"key").exists())

    def test_wrong_certificate_scope_key_integrity_and_overwrite(self):
        scope = "tenant2/primary/v1"
        key = self.work/"key"
        key.write_bytes(os.urandom(32))
        key.chmod(0o600)
        out = self.work/"sealed"
        a, b = self.cert("first"), self.cert("second")
        self.invoke("seal", scope, key, out, *a, *a, ok=False)
        self.invoke("seal", scope, key, out, b[0], a[1], *a, ok=False)
        self.invoke("seal", scope, key, out, *a, *b)
        original = digest(out)
        self.invoke("seal", scope, key, out, *a, *b, ok=False)
        self.assertEqual(digest(out), original)
        stage = self.work/"stage"
        first = self.root/"first.key"
        self.invoke("authorize", scope, out, stage, original, self.root/"second.key", ok=False)
        self.invoke("authorize", "tenant2/offsite/v1", out, stage, original, first, ok=False)
        self.invoke("authorize", "tenant2/primary/v2", out, stage, original, first, ok=False)
        out.write_bytes(out.read_bytes()[:-1])
        for checksum in (original, digest(out)):
            self.invoke("authorize", scope, out, stage, checksum, first, ok=False)
        self.assertFalse(stage.exists())
