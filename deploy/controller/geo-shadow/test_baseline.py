import json
import struct
import unittest
import zlib

from baseline import captures, inventory


class BaselineTests(unittest.TestCase):
    def test_read_only_wal(self):
        body = json.dumps([dict(kind="capture", edge_id="a", billable_bytes=31),
                           dict(kind="reserve", edge_id="a")]).encode()
        raw = struct.pack(">II", len(body), zlib.crc32(body)) + body
        self.assertEqual(captures(raw)["a"], [1, 31])
        for data in (raw[:-1], raw[:-1] + b"!", raw + b"x"):
            with self.assertRaises(ValueError):
                captures(data)

    def test_remote_hold_unclassified_duplicate_and_unknown(self):
        auth = dict(policy=dict(terms_version="v1"), terms={},
                    records=[dict(edge_id=i, egress_ip="192.0.2.1", network_kind="unknown",
                                  status="ineligible", reasons=["duplicate_egress"]) for i in "ab"])
        owners = [dict(edge_id=i, owner_id="x", accepted_ts_ms=1) for i in "abc"]
        rows = inventory(owners, dict(devices=[], edge_holds=[owners[0]]), auth, [], [], {})
        self.assertTrue(rows["a"]["remote_pause"])
        self.assertTrue(rows["b"]["duplicate"])
        self.assertFalse(rows["b"]["remote_pause"])
        self.assertFalse(rows["c"]["online"])
        self.assertIsNone(rows["c"]["ip"])
        self.assertFalse(rows["c"]["terms_ok"])

    def test_atomic_reader_group_does_not_affect_other_state(self):
        import os
        import tempfile
        from pathlib import Path
        from baseline import atomic

        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"paths.json"
            atomic(path, {}, 0o640, group=os.getgid())
            self.assertEqual(path.stat().st_gid, os.getgid())
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            atomic(path, {})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
