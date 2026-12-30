import unittest

from replay import compare
from shadow import Directory, Shadow
from test_shadow import dataset, context, NOW, SG, JP


class ReplayTests(unittest.TestCase):
    def test_matching_matrix_and_no_fallback(self):
        engine = Shadow(Directory(dataset()), NOW + 600)
        ctx = context()
        ctx["rows"]["b"] = dict(ctx["rows"]["a"], ip=JP, network_kind="residential", v1=True)
        ctx["rows"]["c"] = dict(ctx["rows"]["a"], ip="2001:db8::5", network_kind="unknown")
        engine.refresh(ctx, NOW)
        for alias, row in ctx["rows"].items():
            req = engine.issue(alias, 6 if alias == "c" else 4, False, NOW)
            for site in ("cp", "www"):
                engine.observe(site, req[site], row["ip"], NOW)
        event = dict(at=NOW, input_fresh=True, directory_error=False,
                     rows=engine.views(NOW), start=NOW, end=NOW+600)
        result = compare(event, NOW)
        self.assertEqual((result["added"], result["removed"]), (2, 0))
        self.assertEqual(result["matrix"], {
            "SG/4": 1, "SG/4/home": 0, "SG/6": 0, "SG/6/home": 0,
            "JP/4": 1, "JP/4/home": 1, "JP/6": 1, "JP/6/home": 0})
        for bad in (dict(directory_error=True), dict(at=NOW-46), dict(input_fresh=False)):
            with self.assertRaises(ValueError):
                compare(dict(event, **bad), NOW)
