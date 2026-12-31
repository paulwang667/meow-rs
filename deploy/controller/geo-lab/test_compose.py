"""Local-only checks for the five-service rehearsal. No engine required."""
from pathlib import Path
import tempfile
import unittest

from linux import topology as lab


class ComposeIsolation(unittest.TestCase):
    def test_private_bridges_and_no_host_access(self):
        model = lab.project("test:offline")
        self.assertEqual(set(model["services"]), {"gateway", "ledger", "cp", "www", "collector"})
        self.assertEqual(len(model["networks"]), 3)
        for net in model["networks"].values():
            self.assertTrue(net["internal"])
        for role, service in model["services"].items():
            self.assertTrue(service["read_only"])
            self.assertEqual(service["user"], "65532:65532")
            self.assertEqual(service["cap_drop"], ["ALL"])
            self.assertEqual(service["pull_policy"], "never")
            self.assertFalse(set(service) & {"ports", "volumes", "privileged", "network_mode", "environment"})
            self.assertNotIn("default", service["networks"])
            if role in ("cp", "www", "collector"):
                self.assertTrue(service["networks"].keys().isdisjoint(model["services"]["ledger"]["networks"]))
        self.assertTrue(model["services"]["gateway"]["networks"].keys().isdisjoint(
            model["services"]["collector"]["networks"]))

    def test_only_role_material_is_delivered(self):
        with tempfile.TemporaryDirectory() as root:
            keys = Path(root)
            for files in lab.FILES.values():
                for name in files:
                    (keys/name).write_text("fixture")
            (keys/"forbidden").write_text("never")
            for role in lab.FILES:
                data = lab.payload(keys, role)
                self.assertNotIn("forbidden", data)
                self.assertEqual({n for n in data if n.endswith(".key")}, {
                    "gateway": {"gateway.key"}, "ledger": {"ledger.key"},
                    "cp": {"cp.key","cp-client.key"}, "www": {"www.key","www-client.key"},
                    "collector": {"collector.key"}}[role])
                self.assertEqual("pilot.token" in data, role == "gateway")
                self.assertEqual("ingest.token" in data, role in {"ledger","gateway"})

    def test_reject_false_positive_and_incomplete_evidence(self):
        partial = dict(paired=0, observations=1, country=None, candidate=False,
                       dispatch=False, credit=False, export=False)
        lab.check(partial, "single")
        for field, value in (("candidate",True), ("country","SG"), ("paired",1),
                             ("credit",True), ("dispatch",True), ("export",True)):
            with self.assertRaises(ValueError):
                lab.check(dict(partial, **{field:value}), "single")
        with self.assertRaises(ValueError):
            lab.check(partial, "dual")
        with self.assertRaises(ValueError):
            lab.check({}, "single")
        lab.check(dict(partial, paired=1, observations=2, country="SG", candidate=True), "dual")
        lab.check(dict(partial, paired=1, observations=2), "paused")

    def test_live_inspection_rejects_extra_network_and_host_port(self):
        network = {"p_ledger": {"IPAddress": lab.ADDR["ledger"]["ledger"]}}
        cfg = dict(NetworkSettings={"Networks":network}, HostConfig=dict(ReadonlyRootfs=True,
                   CapDrop=["ALL"], PortBindings={}, Privileged=False, Binds=None,
                   SecurityOpt=["no-new-privileges:true"]), Config={"User":"65532:65532"})
        lab.inspect_service("p","ledger",cfg)
        network["default"] = {"IPAddress":"10.0.0.7"}
        with self.assertRaises(ValueError):
            lab.inspect_service("p","ledger",cfg)
        del network["default"]
        cfg["HostConfig"]["PortBindings"] = {"9445/tcp":[{"HostPort":"9445"}]}
        with self.assertRaises(ValueError):
            lab.inspect_service("p","ledger",cfg)

    def test_reject_unexpected_mounts_or_extra_capabilities(self):
        cfg = dict(NetworkSettings={"Networks":{"p_ledger":{"IPAddress":lab.ADDR["ledger"]["ledger"]}}},
                   HostConfig=dict(ReadonlyRootfs=True, CapDrop=["ALL"], PortBindings={}, Privileged=False,
                                   Binds=None, SecurityOpt=["no-new-privileges:true"]),
                   Config={"User":"65532:65532"})
        cfg["Mounts"] = [{"Type":"volume", "Destination":"/tmp"}]
        with self.assertRaises(ValueError):
            lab.inspect_service("p","ledger",cfg)
        cfg["Mounts"] = []
        cfg["HostConfig"]["CapAdd"] = ["NET_ADMIN"]
        with self.assertRaises(ValueError):
            lab.inspect_service("p","ledger",cfg)

    def test_reject_unexpected_decision_types(self):
        with self.assertRaises(ValueError):
            lab.check(dict(paired=0, observations=1, country=None, candidate=False,
                           dispatch=0, credit=False, export=False), "single")
