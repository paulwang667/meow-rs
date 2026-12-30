import json
import tempfile
import unittest
from pathlib import Path

from baseline import atomic, sha
from shadow import Reason
from service import Monitor
from test_shadow import NOW, SG, dataset, context


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.ctx = context()
        self.ctx.update(v1_hash="v1", wal_hash="wal")
        self.ctx["rows"]["a"]["captures"] = [0, 0]
        settings = dict(geo_shadow=True, start=NOW, end=NOW+604800, gateway="g",
                        pilots={"a": dict(binding="one", identity="device", token_hash=sha(b"secret"))})
        atomic(self.root/"config.json", settings)
        atomic(self.root/"directory.json", dataset())
        atomic(self.root/"context.json", self.ctx)
        self.m = Monitor(self.root, self.root, self.root/"context.json")
        self.body = dict(version=1, family=4, gateway="g", identity="device", paused=False)

    def issue(self):
        return self.m.call("cp", "challenge", "Bearer secret", self.body, SG, NOW)

    def test_credential_scope_version_binding_and_payload(self):
        for bad in (dict(version=2), dict(identity="other"), dict(country="SG"), dict(gateway="x")):
            with self.assertRaises(Reason):
                self.m.call("cp", "challenge", "Bearer secret", dict(self.body, **bad), SG, NOW)
        for host, cred in (("www","Bearer secret"), ("cp","Bearer fake")):
            with self.assertRaises(Reason):
                self.m.call(host, "challenge", cred, self.body, SG, NOW)
        self.ctx["rows"]["a"]["binding"] = "new"
        atomic(self.root/"context.json",self.ctx)
        with self.assertRaises(Reason):
            self.issue()

    def test_private_event_history_and_no_credit(self):
        t = self.issue()
        for site in ("cp", "www"):
            self.m.call(site,"observe","", {"ticket":t[site]},SG,NOW)
        self.m.tick(NOW+1)
        report = (self.root/"latest.json").read_text()
        self.assertTrue(json.loads(report)["rows"]["a"]["candidate"])
        for path in (self.root/"latest.json", self.root/"events.jsonl"):
            text = path.read_text()
            for private in (SG, "secret", t["cp"], t["www"]):
                self.assertNotIn(private, text)
        with self.assertRaises(Reason):
            self.m.call("cp","observe","", {"ticket":t["cp"]}, SG, NOW+2)
        self.ctx["at"] = NOW+95
        atomic(self.root/"context.json", self.ctx)
        self.m.tick(NOW+95)
        self.assertFalse(json.loads((self.root/"latest.json").read_text())["rows"]["a"]["candidate"])

    def test_directory_reject_partial_and_recompute(self):
        t = self.issue()
        for site in ("cp", "www"):
            self.m.call(site,"observe","", {"ticket":t[site]},SG,NOW)
        self.m.tick(NOW+1)
        data = dataset()
        data["dataset_version"] += 1
        data["entries"][0]["country"] = "ZZ"
        atomic(self.root/"directory.json",data)
        self.m.tick(NOW+2)
        self.assertEqual(self.m.engine.directory.version, 10)
        data["entries"][0]["country"] = "JP"
        atomic(self.root/"directory.json",data)
        self.m.tick(NOW+3)
        view = json.loads((self.root/"latest.json").read_text())["rows"]["a"]
        self.assertIn("directory_changed", view["reasons"])
        self.assertFalse(view["candidate"])
        self.assertEqual(view["dataset_version"], 11)

    def test_close_freezes_events_clears_raw_state_and_denies_challenges(self):
        tickets = self.issue()
        self.m.tick(NOW)
        end = NOW + 604800
        self.m.tick(end)
        events = (self.root/"events.jsonl").read_bytes()
        self.m.tick(end+60)
        self.assertEqual(events, (self.root/"events.jsonl").read_bytes())
        self.assertFalse(self.m.engine.ctx["rows"])
        self.assertFalse(self.m.engine.pending)
        self.assertFalse(self.m.engine.paths)
        with self.assertRaisesRegex(Reason, "outside_window"):
            self.m.call("cp", "observe", "", {"ticket": tickets["cp"]}, SG, end)

    def test_authenticated_source_drift_during_cooldown_invalidates_proof(self):
        t = self.issue()
        for site in ("cp", "www"):
            self.m.call(site, "observe", "", {"ticket": t[site]}, SG, NOW)
        with self.assertRaisesRegex(Reason, "source_conflict"):
            self.m.call("cp", "challenge", "Bearer secret", self.body, "198.51.100.7", NOW+5)
        self.m.tick(NOW+6)
        self.assertFalse(self.m.engine.views(NOW+6)["a"]["candidate"])
        self.assertNotIn("a", self.m.engine.verified)
