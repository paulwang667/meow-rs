"""Run entirely on loopback with disposable identities, fixtures and state."""
import json
import secrets
import socket
import ssl
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path

import lab
from baseline import atomic, sha
from service import Monitor
from test_shadow import NOW, context, dataset


class Rehearsal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.keys = lab.certificates(Path(tmp.name))

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        ctx = context()
        ctx["rows"]["a"].update(ip="127.0.0.1", captures=[0, 0])
        data = dataset()
        data["entries"][0]["prefix"] = "127.0.0.1/32"
        self.auth = secrets.token_hex(16)
        pilot = dict(binding="one", identity="device", token_hash=sha(self.auth.encode()))
        atomic(root/"config.json", dict(start=NOW, end=NOW+604800, geo_shadow=True,
                                        gateway="g", pilots={"a": pilot}))
        atomic(root/"directory.json", data)
        atomic(root/"context.json", ctx)
        self.monitor = Monitor(root, root, root/"context.json")
        self.now = NOW
        self.central = stack.enter_context(lab.collector(self.keys, self.monitor, lambda: self.now))
        self.sites = {s: stack.enter_context(lab.station(self.keys, s, self.central))
                      for s in ("cp", "www")}
        self.body = dict(version=1, family=4, identity="device", gateway="g", paused=False)

    def issue(self):
        status, tickets = lab.post(self.sites["cp"], "challenge", self.body, self.auth)
        self.assertEqual(status, 200)
        return tickets

    def test_two_sites_required_and_replay_rejected(self):
        tickets = self.issue()
        for i, site in enumerate(("cp", "www")):
            body = {"ticket": tickets[site]}
            self.assertEqual(lab.post(self.sites[site], "observe", body)[0], 200)
            self.assertEqual(lab.post(self.sites[site], "observe", body)[0], 403)
            self.monitor.tick(NOW)
            view = json.loads((self.monitor.store/"latest.json").read_text())["rows"]["a"]
            self.assertEqual(view["candidate"], bool(i))
            self.assertFalse(view["credit"] or view["dispatch"])
        self.assertEqual(self.monitor.counts["completed"], 1)
        events = (self.monitor.store/"events.jsonl").read_text()
        for value in ("127.0.0.1", self.auth, *tickets.values()):
            self.assertNotIn(value, events)

    def test_client_cannot_choose_site_source_or_country(self):
        forged = {"X-Mew-Source": "198.51.100.7", "X-Mew-Site": "cp",
                  "X-Forwarded-For": "198.51.100.7"}
        self.assertEqual(lab.post(self.sites["www"], "challenge", self.body, self.auth, forged)[0], 403)
        self.assertEqual(lab.post(self.sites["cp"], "challenge", dict(self.body, country="JP"), self.auth)[0], 403)
        status, tickets = lab.post(self.sites["cp"], "challenge", self.body, self.auth, forged)
        self.assertEqual(status, 200)
        body = {"ticket": tickets["cp"]}
        self.assertEqual(lab.post(self.sites["www"], "observe", body, headers=forged)[0], 403)
        self.assertEqual(lab.post(self.sites["cp"], "observe", body, headers=forged)[0], 200)
        self.assertEqual(self.monitor.counts["completed"], 0)

    def test_mtls_required_on_collector(self):
        with self.assertRaises((ssl.SSLError, ConnectionError)):
            lab.post(self.central, "challenge", self.body, self.auth)
        self.assertEqual(self.monitor.counts["challenges"], 0)

    def test_private_ingress_detects_drift(self):
        t = self.issue()
        conn = lab.client(self.keys, "cp")
        code, payload = lab.post(self.central, "observe", {"ticket": t["cp"]},
                                 headers={"X-Mew-Source": "198.51.100.7"}, tls=conn)
        self.assertEqual((code, payload["reason"]), (403, "source_conflict"))
        self.assertFalse(self.monitor.engine.pending)

    def test_echo_only_returns_exact_frame_and_redacts(self):
        for site in ("SG-O", "JP-O"):
            events = []
            with lab.echo(site, {"127.0.0.1": "SG-A"}, events.append) as address:
                for n in (31, 33, 32):
                    with socket.create_connection(address, timeout=3) as sock:
                        sock.sendall(b"x"*n)
                        sock.shutdown(socket.SHUT_WR)
                        with sock.makefile("rb") as stream:
                            self.assertEqual(stream.read(), b"x"*32 if n == 32 else b"")
            self.assertEqual([e["bytes"] for e in events], [0, 0, 32])
            self.assertEqual(len({e["event"] for e in events}), 3)
            self.assertEqual((events[-1]["site"], events[-1]["source"]), (site, "SG-A"))
            self.assertNotIn("127.0.0.1", json.dumps(events))
            self.assertNotIn("x"*8, json.dumps(events))

    def test_unknown_source_denied(self):
        events = []
        with lab.echo("SG-O", {"127.0.0.2": "JP-B"}, events.append) as address:
            with socket.create_connection(address, timeout=3) as sock:
                self.assertEqual(sock.recv(1), b"")
        self.assertEqual(events[0]["source"], "denied")
        self.assertEqual(events[0]["bytes"], 0)

    def test_three_rounds_in_virtual_time(self):
        ids = set()
        root = self.monitor.store
        ctx = json.loads((root/"context.json").read_text())
        for offset in (0, 360, 720):
            self.now = NOW + offset
            ctx["at"] = self.now
            atomic(root/"context.json", ctx)
            tickets = self.issue()
            for site in ("cp", "www"):
                status, _ = lab.post(self.sites[site], "observe", {"ticket": tickets[site]})
                self.assertEqual(status, 200)
            self.monitor.tick(self.now)
            view = json.loads((root/"latest.json").read_text())["rows"]["a"]
            self.assertEqual(view["verified_at"], self.now)
            self.assertFalse(view["dispatch"] or view["credit"])
            ids.add(view["evidence"])
            status, _ = lab.post(self.sites["cp"], "challenge", self.body, self.auth)
            self.assertEqual(status, 429)
        self.assertEqual(len(ids), 3)

    def test_cannot_reuse_station_credentials_or_export_paths(self):
        self.monitor.cfg["p2_export"] = {"gateway_id": "forbidden"}
        with self.assertRaises(ValueError):
            lab.collector(self.keys, self.monitor, lambda: NOW)
        with tempfile.TemporaryDirectory() as temp:
            keys = Path(temp)
            for site in ("cp", "www"):
                (keys/(site+"-client.crt")).write_bytes((self.keys/"cp-client.crt").read_bytes())
            del self.monitor.cfg["p2_export"]
            with self.assertRaises(ValueError):
                lab.collector(keys, self.monitor, lambda: NOW)

    def test_certificate_identity_beats_site_header(self):
        t = self.issue()
        code, _ = lab.post(self.central, "observe", {"ticket": t["cp"]},
                           headers={"X-Mew-Site": "cp", "X-Mew-Source": "127.0.0.1"},
                           tls=lab.client(self.keys, "www"))
        self.assertEqual(code, 403)
        self.assertEqual(self.monitor.counts["observations"], 0)
