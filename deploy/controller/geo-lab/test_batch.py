"""Synthetic evidence never leaves a private temporary batch."""
import csv
import datetime as dt
import tempfile
import unittest
from pathlib import Path

import prepare
import check_batch


def rows(root, name):
    with (root/name).open() as f:
        return list(csv.DictReader(f))


def save(root, name, data):
    with (root/name).open("w") as f:
        writer = csv.DictWriter(f, fieldnames=data[0].keys())
        writer.writeheader()
        writer.writerows(data)


def instant(t):
    return (dt.datetime(2026, 1, 1) + dt.timedelta(seconds=t)).isoformat()+"Z"


class BatchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = prepare.create(tmp.name)

    def fill(self):
        for name in ("roles.csv", "paths.csv", "matrix.csv", "checklist.csv"):
            data = rows(self.root, name)
            for i, r in enumerate(data):
                if name == "roles.csv":
                    r.update(host_ref=f"host-{i}", network_ref=f"net-{i}",
                             observed_country=r["country"], clock_offset_ms="8", review_ref="lab")
                elif name == "checklist.csv":
                    if not r["编号"].startswith("X"):
                        r.update(当前状态="PASS", 证据索引="lab", 复核人="test", 复核时间UTC=instant(3000))
                else:
                    initial = name == "paths.csv"
                    t = int(r["offset_min"])*60 if initial else 1000+i
                    r.update(actual_alias=r["expected_alias"], actual_country=r["country"],
                             start_utc=instant(t), end_utc=instant(t+1), dataset_version="test1",
                             epoch=r["expected_alias"]+"-1", evidence_id=r["country"]+("" if initial else "M")+str(t//360),
                             result="PASS", review_ref="test")
                    if initial:
                        r.update(direct_matches_gateway="true", forwarded_matches_direct="true",
                                 clock_offset_ms="-9")
                    else:
                        r.update(gateway_trace=f"{i+1:032x}", station_event=f"event-{i}",
                                 echo_bytes="32", duration_ms="1000", response="200", charged="false")
            save(self.root, name, data)

    def test_empty_batch_is_not_a_success(self):
        r = check_batch.review(self.root)
        self.assertEqual(r["state"], "HOLD")
        self.assertFalse(r["dispatch"] or r["credit"])
        self.assertEqual(r["complete"], 0)

    def test_preflight_and_matrix_are_separate(self):
        self.fill()
        (self.root/"matrix.csv").rename(self.root/"later")
        r = check_batch.review(self.root)
        self.assertEqual((r["state"], r["complete"]), ("REVIEW", 12))
        self.assertEqual(check_batch.review(self.root, True)["state"], "HOLD")
        (self.root/"later").rename(self.root/"matrix.csv")
        r = check_batch.review(self.root, True)
        self.assertEqual((r["state"], r["complete"]), ("REVIEW", 1000))
        self.assertFalse(r["dispatch"] or r["credit"])

    def test_replaying_first_round_or_overlapping_sites_is_rejected(self):
        self.fill()
        for i,j,field in [(0,8,"evidence_id"),(0,1,"start_utc")]:
            name="paths.csv" if j==8 else "matrix.csv"
            data=rows(self.root,name)
            for k in ([j,j+2] if j==8 else [j]):
                data[k][field]=data[i][field]
            save(self.root,name,data)
            self.assertEqual(check_batch.review(self.root,True)["state"],"HOLD")
            self.fill()

    def test_bad_roles_paths_gates_and_delivery_block(self):
        self.fill()
        for name, index, key, value in [
                ("roles", 1, "host_ref", "host-0"), ("roles", 3, "network_ref", "net-2"),
                ("roles", 1, "observed_country", "SG"), ("roles", 0, "clock_offset_ms", "1001"),
                ("paths", 2, "epoch", "different"), ("paths", 4, "evidence_id", "SG0"),
                ("paths", 0, "forwarded_matches_direct", "false"), ("paths", 0, "family", "6"),
                ("paths", 4, "start_utc", instant(10)), ("paths", 0, "batch", "other"),
                ("checklist", 10, "当前状态", "等待P1"), ("matrix", 2, "charged", "true"),
                ("matrix", 1, "actual_country", "SG"), ("matrix", 7, "response", "401"),
                ("matrix", 1, "gateway_trace", f"{1:032x}"), ("matrix", 8, "station_event", "event-0"),
                ("matrix", 0, "evidence_id", "SG0"), ("matrix", 0, "echo_bytes", "33"), ("matrix", 3, "actual_alias", "SG-A")]:
            with self.subTest(name=name, key=key):
                path = name+".csv"
                data = rows(self.root, path)
                old, data[index][key] = data[index][key], value
                save(self.root, path, data)
                self.assertEqual(check_batch.review(self.root, True)["state"], "HOLD")
                data[index][key] = old
                save(self.root, path, data)

    def test_roles_can_be_reviewed_before_any_samples(self):
        self.fill()
        for name in ("paths.csv", "matrix.csv", "checklist.csv"):
            (self.root/name).unlink()
        result = check_batch.review(self.root, roles_only=True)
        self.assertEqual((result["state"], result["complete"]), ("REVIEW", 4))
        self.assertFalse(result["dispatch"] or result["credit"])
        data = rows(self.root, "roles.csv")
        data[1].update(network_ref="NET-0", observed_country="SG")
        data[2].update(clock_offset_ms="NaN")
        save(self.root, "roles.csv", data)
        result = check_batch.review(self.root, roles_only=True)
        self.assertEqual((result["state"], result["complete"]), ("HOLD", 1))
        self.assertEqual(result["roles"]["SG-A"], ["shared_network_ref"])
        self.assertIn("observed_country", result["roles"]["JP-B"])
        self.assertEqual(result["roles"]["SG-O"], ["clock_offset_ms"])
        self.assertNotIn("NET-0", str(result))

    def test_summary_keeps_missing_and_wrong_region_out_of_latency(self):
        result = check_batch.review(self.root, True)
        self.assertIsNone(result["groups"]["A"]["p95_ms"])
        self.fill()
        data = rows(self.root, "matrix.csv")
        for i, r in enumerate(data[::4]):
            r["duration_ms"] = str(i+1)
        data[1]["actual_country"] = "SG"
        save(self.root, "matrix.csv", data)
        result = check_batch.review(self.root, True)
        self.assertEqual((result["state"], result["complete"]), ("HOLD", 999))
        self.assertEqual(result["groups"]["A"], dict(verified=250, expected=250,
                         verified_pct=100, median_ms=125.5, p95_ms=238))
        self.assertEqual(result["groups"]["B"]["verified_pct"], 99.6)
        self.assertEqual(result["groups"]["C"]["verified"], 250)
