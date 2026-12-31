"""Run from the repository root with python3 -m unittest android.standby.tests.test_upgrade."""

import unittest
from unittest.mock import patch

from android.standby.verify_upgrade import (
    certificates,
    verify,
    verify_lineage,
    verify_trust,
)


class UpgradeTest(unittest.TestCase):
    def test_two_releases_required(self):
        old, overlap, new = (b"A",), (b"A", b"B"), (b"B",)
        verify_trust(old, old, "keep")
        verify_trust(old, overlap, "stage")
        verify_trust(overlap, new, "retire")
        for before, after, step in [
            (old, new, "keep"),
            (old, new, "stage"),
            (old, new, "retire"),
            (old, overlap[::-1], "stage"),
            (overlap, old, "retire"),
            (overlap, new, "keep"),
            (overlap, (*overlap, b"C"), "stage"),
        ]:
            with self.subTest(step=step), self.assertRaises(ValueError):
                verify_trust(before, after, step)

    def test_duplicate_or_unexpected_pem_rejected(self):
        block = b"-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----"
        for value in [b"", block + b"\n" + block, b"extra" + block, block + b"extra"]:
            with self.assertRaises(ValueError):
                certificates(value)

    @patch("android.standby.verify_upgrade.subprocess.check_output")
    @patch.dict("os.environ", {"ANDROID_HOME": "/unused"})
    def test_signer_chain_and_capabilities(self, command):
        old, new = "a" * 64, "b" * 64
        proof = f"""Signer #1 in lineage certificate SHA-256 digest: {old}
Has installed data capability: true
Has shared UID capability    : false
Has permission capability    : false
Has rollback capability      : false
Has auth capability          : false
Signer #2 in lineage certificate SHA-256 digest: {new}
"""
        command.return_value = proof
        verify_lineage("candidate", old, new)
        for invalid in [
            proof.replace("true", "false"),
            proof.replace("rollback capability      : false", "rollback capability      : true"),
            proof.replace(old, new),
            proof.replace("shared UID", "unknown"),
        ]:
            command.return_value = invalid
            with self.assertRaises(ValueError):
                verify_lineage("candidate", old, new)

    def test_changes_require_independent_approval(self):
        base = ("lab", 4, "first", ("server", (b"A",)))
        for candidate, step, rotate in [
            (("lab", 5, "second", base[3]), "keep", False),
            (("lab", 5, "second", ("server", (b"A", b"B"))), "stage", True),
            (("lab", 5, "first", ("other", (b"A",))), "keep", False),
            (("binding", 5, "first", base[3]), "keep", False),
            (base, "keep", False),
        ]:
            with (
                patch("android.standby.verify_upgrade.inspect", side_effect=[base, candidate]),
                self.assertRaises(ValueError),
            ):
                verify("old", "new", step, rotate)
