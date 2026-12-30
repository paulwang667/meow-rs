"""Validate actual UID and access checks without privileged account changes."""
import configparser
import json
import os
from pathlib import Path
import pwd
import tempfile
import unittest

import identity


class IdentityTests(unittest.TestCase):
    def test_unexpected_identity_and_excess_permissions(self):
        owner = pwd.getpwuid(os.geteuid()).pw_name
        with tempfile.TemporaryDirectory() as tmp:
            private = Path(tmp)
            identity.private_directory(private, os.geteuid())
            with self.assertRaises(ValueError):
                identity.private_directory(private, os.geteuid()+1)
            with self.assertRaises(ValueError):
                identity.inaccessible(private)
            private.chmod(0o750)
            with self.assertRaises(ValueError):
                identity.private_directory(private, os.geteuid())
            with self.assertRaises(ValueError):
                identity.check("controller", {"controller":owner, "relay":owner,"witness":owner}, {})

    def test_units_have_private_writers_and_separate_transport(self):
        base = Path(__file__).parent / "systemd"
        for role in ("relay", "receiver", "witness"):
            cfg = configparser.ConfigParser(interpolation=None)
            cfg.read(base / f"geo-{role}.service")
            service = cfg["Service"]
            self.assertEqual(service["User"], "geo-"+role)
            self.assertEqual(service["NoNewPrivileges"], "yes")
            self.assertEqual(service["ProtectSystem"], "strict")
            self.assertIn("identity.py",service["ExecStartPre"])
            self.assertEqual(service["CapabilityBoundingSet"], "")
            if role=="witness":
                self.assertEqual(service["RestrictAddressFamilies"],"AF_UNIX")
            else:
                config=json.loads((base/(role+".json")).read_text())
                self.assertEqual(config["role"],role)
                self.assertEqual(config["witness_user"],"geo-witness")
                self.assertIn("geo-witness",service["SupplementaryGroups"])
        self.assertNotIn("geo-witness",(base/"controller.conf").read_text().split("SupplementaryGroups=")[1].splitlines()[0])
