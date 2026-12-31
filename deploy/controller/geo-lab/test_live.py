import unittest
from linux import live_model as live


class LiveChecks(unittest.TestCase):
    def test_only_edge_reaches_origin_and_stations(self):
        model = live.project("offline")
        services = model["services"]
        self.assertEqual(len(services), 7)
        self.assertTrue(all(n["internal"] for n in model["networks"].values()))
        self.assertEqual([s for s in services if "origin" in services[s]["networks"]], ["edge","origin"])
        self.assertEqual(set(services["gateway"]["networks"]), {"ledger","tunnel"})
        self.assertEqual(set(services["edge"]["networks"]), {"front","tunnel","origin"})
        self.assertFalse(any(set(s) & {"ports","volumes","environment"} for s in services.values()))

    def test_pause_needs_live_connection_zero_streams_and_fresh_flat_counter(self):
        point = dict(connected=True, running=True, paused=True, remote_paused=True,
                     bytes_relayed=200000, active_streams=0, updated_ts_ms=1000)
        live.flat(point, dict(point, updated_ts_ms=11001))
        for change in (dict(connected=False),dict(active_streams=1),dict(bytes_relayed=200001),
                       dict(remote_paused=False),dict(paused=False),dict(updated_ts_ms=1000)):
            with self.assertRaises(ValueError):
                live.flat(point, dict(dict(point,updated_ts_ms=11001), **change))

    def test_reproof_requires_a_later_time_and_new_epoch(self):
        prior = dict(verified_at=100, epoch="old", evidence="first")
        current = dict(verified_at=121, epoch="new", evidence="second")
        self.assertTrue(live.renewed(prior, current))
        for field in prior:
            self.assertFalse(live.renewed(prior, dict(current, **{field:prior[field]})))

    def test_pre_transfer_snapshot_cannot_confirm_fast_range(self):
        before = dict(updated_ts_ms=100, bytes_relayed=50)
        self.assertFalse(live.progressed(before,before))
        self.assertFalse(live.progressed(before,dict(before,updated_ts_ms=200)))
        self.assertTrue(live.progressed(before, dict(updated_ts_ms=200,bytes_relayed=200)))
