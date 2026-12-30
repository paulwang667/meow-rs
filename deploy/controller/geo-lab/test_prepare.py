import csv
import stat
import tempfile
import unittest
from pathlib import Path

import prepare


class Preparation(unittest.TestCase):
    def test_fresh_private_workspace_no_live_results(self):
        with tempfile.TemporaryDirectory() as temp:
            root = prepare.create(temp)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            self.assertNotEqual(root, prepare.create(temp))
            for filename, n in (("paths.csv", 12), ("matrix.csv", 1000)):
                with (root/filename).open() as f:
                    rows = list(csv.DictReader(f))
                self.assertEqual(len(rows), n)
                self.assertEqual(len({r["sequence"] for r in rows}), n)
                self.assertEqual([r["group"] for r in rows], list("ABCD")*(n//4))
                self.assertTrue(all(not r["result"] and not r["actual_alias"] for r in rows))
                self.assertEqual({(r["expected_alias"], r["site"]) for r in rows},
                                 {(a, s) for a in ("SG-A", "JP-B") for s in ("SG-O", "JP-O")})
                if n == 12:
                    self.assertEqual([r["offset_min"] for r in rows], ["0"]*4+["6"]*4+["12"]*4)
                else:
                    self.assertTrue(all(not r["gateway_trace"] and not r["station_event"] for r in rows))
            self.assertTrue((root/"checklist.csv").is_file())
            self.assertFalse(list(root.glob("*.json")))
