"""Offline checks for the cold deployment kit. No real keys or role assignments."""
import json
from pathlib import Path
import tempfile
import unittest

import standby


class Kit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.bin = self.base/"examples"
        self.bin.mkdir()
        for name in ("geo_readonly", "geo_gateway_probe"):
            (self.bin/name).write_text("test executable")
        self.root = self.base/"kit"
        self.digest = standby.pack(self.root, self.bin)

    def test_cold_reproducible_kit_never_overwrites(self):
        self.assertEqual(self.digest, standby.pack(self.base/"other", self.bin))
        with self.assertRaises(FileExistsError):
            standby.pack(self.root, self.bin)
        standby.verify(self.root, self.digest)
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        for role in ("SG-O", "JP-O", "collector", "ledger", "gateway"):
            spec = json.loads((self.root/role/"role.json").read_text())
            self.assertEqual(spec["role"], role)
            self.assertFalse(spec["dispatch"] or spec["credit"] or spec["export"])
            self.assertEqual(spec["bind"], "127.0.0.1")
        for file in ("drill.py", "standby.py", "lab.py", "shadow.py", "countries.txt"):
            self.assertTrue((self.root/"runner"/file).is_file())
        self.assertFalse(list(self.root.rglob("*.key")))
        self.assertFalse(list(self.root.rglob("*.wal")))

    def test_no_canary_services_or_export_paths_packaged(self):
        for path in self.root.rglob("*.py"):
            for forbidden in ("/run/meow-", "/etc/meow-", "/var/lib/meow-", "def collect(",
                              "def export_paths(", "SOCKET.unlink("):
                self.assertNotIn(forbidden, path.read_text(), path.name)

    def test_unexpected_files_changes_and_wrong_anchor_rejected(self):
        for path in ("gateway/ingest.token", "collector/paths.json", "ledger/approval.json",
                     "SG-O/www-client.key", "JP-O/ledger.wal"):
            p = self.root/path
            p.write_text("not-a-secret")
            with self.assertRaises(ValueError):
                standby.verify(self.root, self.digest)
            p.unlink()
        with self.assertRaises(ValueError):
            standby.verify(self.root, "a"*64)
        role = self.root/"gateway/role.json"
        role.chmod(0o600)
        role.write_text(role.read_text().replace("false", "true"))
        with self.assertRaises(ValueError):
            standby.verify(self.root, self.digest)

    def test_symlink_substitution_even_with_matching_bytes_rejected(self):
        p = self.root/"ledger/geo_readonly"
        p.unlink()
        p.symlink_to(self.bin/"geo_readonly")
        with self.assertRaises(ValueError):
            standby.verify(self.root, self.digest)

    def test_inherited_runtime_rejected(self):
        for name in ("MEOW_GEO_PILOT_DIR", "MEOW_GEO_CHECK", "MEOW_BILLING_TOKEN",
                     "MEOW_EDGE_GEO_PILOT", "MEOW_IROH_GATEWAY_KEY"):
            with self.assertRaises(ValueError):
                standby.isolated_env({name: "any"})
        self.assertNotIn("HTTPS_PROXY", standby.isolated_env({"HTTPS_PROXY": "invalid"}))
