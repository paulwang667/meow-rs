import copy
import unittest

from shadow import Directory, Shadow, Reason

NOW = 1800000000
SG = '192.0.2.5'
JP = '198.51.100.7'


def entry(prefix, country="SG", kind="datacenter"):
    return dict(prefix=prefix, country=country, kind=kind, source="fixture", asn=64500,
                observed_at=NOW-10, valid_until=NOW+10000)


def dataset():
    return dict(version=1, dataset_version=10, entries=[
        entry("192.0.2.0/24"), entry("198.51.100.0/24", "JP", "residential"),
        entry("2001:db8::/32", "JP", "unknown")])


def context():
    return dict(at=NOW, gateway="g", v1_unchanged=True, wal_unchanged=True, rows={
        "a": dict(binding="one", identity="device", bound=True, online=True, device_active=True,
                  gateway_agrees=True, ip=SG, terms_ok=True, manual=None, remote_pause=False,
                  duplicate=False, legacy_status="ineligible", v1=False, network_kind="datacenter", asn=64500)})


class Tests(unittest.TestCase):
    def setUp(self):
        self.c = context()
        self.row = self.c["rows"]["a"]
        self.s = Shadow(Directory(dataset()), NOW+20000)
        self.tick()

    def tick(self, seconds=0):
        self.c["at"] = NOW+seconds
        self.s.refresh(self.c, NOW+seconds)
        return self.s.views(NOW+seconds)["a"]

    def challenge(self, offset=0, family=4):
        return self.s.issue("a", family, False, NOW+offset)

    def prove(self, ip=SG, offset=0):
        req = self.challenge(offset, 6 if ':' in ip else 4)
        for site in ("cp", "www"):
            self.s.observe(site, req[site], ip, NOW+offset)
        return self.tick(offset)

    def test_shadow_only_and_geo(self):
        view = self.prove()
        self.assertEqual(view["country"], "SG")
        self.assertTrue(view["candidate"])
        self.assertFalse(view["residential"])
        self.assertFalse(view["v1"])
        self.assertFalse(view["credit"])
        self.assertFalse(view["dispatch"])
        self.assertNotIn(SG, str(view))
        self.assertNotIn("device", view.values())

    def test_japan_home_and_ipv6_unknown_type(self):
        self.row.update(ip=JP, network_kind="residential")
        self.tick()
        self.assertTrue(self.prove(JP)["residential"])
        self.row.update(ip="2001:db8::5", network_kind="unknown")
        self.assertFalse(self.tick()["candidate"])
        view = self.prove("2001:db8::5", 301)
        self.assertEqual((view["country"], view["family"], view["candidate"], view["residential"]),
                         ("JP", 6, True, False))

    def test_duplicate_pause_and_manual_override_never_bypass(self):
        self.prove()
        for key, value in (("duplicate", True), ("remote_pause", True), ("terms_ok", False),
                           ("manual", "ineligible"), ("device_active", False), ("bound", False)):
            with self.subTest(key=key):
                r = copy.deepcopy(self.row)
                self.row.update(manual="eligible", v1=True)
                self.row[key] = value
                view = self.tick()
                self.assertFalse(view["candidate"])
                self.assertTrue(view["v1"])
                self.row.update(r)

    def test_single_use_and_mismatched_witnesses(self):
        token = self.challenge()
        self.s.observe("cp", token["cp"], SG, NOW)
        self.assertFalse(self.tick()["candidate"])
        with self.assertRaises(Reason):
            self.s.observe("cp", token["cp"], SG, NOW)
        with self.assertRaises(Reason):
            self.s.observe("www", token["www"], JP, NOW)
        self.assertFalse(self.tick()["candidate"])

    def test_single_use_site_binding_expiry_and_cooldown(self):
        token = self.challenge()
        with self.assertRaises(Reason):
            self.challenge(1)
        with self.assertRaises(Reason):
            self.s.observe("www", token["cp"], SG, NOW+2)
        with self.assertRaises(Reason):
            self.s.observe("www", token["www"], SG, NOW+60)
        self.assertFalse(self.tick(61)["candidate"])

    def test_path_changes_invalidate_pending_and_completed(self):
        for key, value in (("binding", "new"), ("ip", JP), ("online", False),
                           ("gateway_agrees", False), ("bound", False)):
            with self.subTest(key=key):
                self.setUp()
                self.prove()
                req = self.challenge(300)
                self.row[key] = value
                self.assertFalse(self.tick(301)["candidate"])
                with self.assertRaises(Reason):
                    self.s.observe("cp", req["cp"], SG, NOW+302)
        self.setUp()
        self.prove()
        self.c["gateway"] = "different"
        self.assertFalse(self.tick()["candidate"])

    def test_conflict_erases_previous_proof(self):
        self.prove()
        token = self.challenge(300)
        with self.assertRaises(Reason):
            self.s.observe("cp", token["cp"], JP, NOW+300)
        self.assertFalse(self.tick(301)["candidate"])

    def test_lease_and_stale_input(self):
        self.prove()
        self.assertFalse(self.tick(900)["candidate"])
        self.setUp()
        self.prove()
        self.s.refresh(self.c, NOW+50)
        self.assertFalse(self.s.views(NOW+50)["a"]["candidate"])

    def test_directory_validation_expiry_longest_prefix_and_recompute(self):
        data = dataset()
        data["entries"].append(entry("192.0.2.0/28", "JP"))
        d = Directory(data)
        self.assertEqual(d.lookup(SG, NOW)["country"], "JP")
        self.assertIsNone(d.lookup(SG, NOW+10000))
        self.assertIsNone(d.lookup("203.0.113.1", NOW))
        data["entries"].append(data["entries"][0])
        with self.assertRaises(ValueError):
            Directory(data)
        self.prove()
        revised = dataset()
        revised["dataset_version"] += 1
        revised["entries"][0]["asn"] += 1
        self.s.replace(Directory(revised))
        self.assertFalse(self.tick()["candidate"])
        with self.assertRaises(ValueError):
            self.s.replace(Directory(dataset()))

    def test_disappearing_binding_clears_old_proof(self):
        self.prove()
        self.row["bound"] = False
        self.tick(1)
        self.row["bound"] = True
        self.assertFalse(self.tick(2)["candidate"])

    def test_location_change_needs_new_witnesses(self):
        self.prove()
        data = dataset()
        data["dataset_version"] += 1
        data["entries"][0]["country"] = "JP"
        self.s.replace(Directory(data))
        v = self.tick(1)
        self.assertFalse(v["candidate"])
        self.assertIsNone(v["country"])
        self.assertEqual(self.prove(offset=301)["country"], "JP")

    def test_network_type_conflict_cannot_claim_residential(self):
        self.row.update(network_kind="residential")
        v = self.prove()
        self.assertFalse(v["candidate"])
        self.assertFalse(v["residential"])

    def test_partial_observation_cannot_revalidate_changed_ip(self):
        t = self.challenge()
        self.s.observe("cp", t["cp"], SG, NOW)
        self.row.update(ip=JP)
        self.tick(1)
        with self.assertRaises(Reason):
            self.s.observe("www", t["www"], JP, NOW+2)
        self.assertFalse(self.tick(2)["candidate"])

    def test_renewal_does_not_erase_valid_evidence_on_timeout(self):
        self.prove()
        self.challenge(300)
        self.assertTrue(self.tick(365)["candidate"])
        self.assertFalse(self.tick(901)["candidate"])

    def test_pause_or_withdrawal_invalidates_old_proof_before_next_checkin(self):
        for field, blocked in (("remote_pause", True), ("device_active", False), ("terms_ok", False)):
            with self.subTest(field=field):
                self.setUp()
                self.prove()
                old = self.row[field]
                self.row[field] = blocked
                self.tick(1)
                self.row[field] = old
                self.assertFalse(self.tick(2)["candidate"])
                self.assertTrue(self.prove(offset=3)["candidate"])
