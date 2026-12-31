import tempfile
from pathlib import Path
import unittest

import check_batch
import prepare
from test_batch import rows, save


class Infrastructure(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.batch = prepare.create(tmp.name)

    def test_unreviewed_batch_is_incomplete_and_template_exclusive(self):
        self.assertEqual(check_batch.infrastructure(self.batch)["state"], "HOLD")
        with self.assertRaises(FileExistsError):
            prepare.add_infrastructure(self.batch)

    def test_isolation_and_bindings(self):
        roles = rows(self.batch, "roles.csv")
        for n, role in enumerate(roles):
            role.update(observed_country=role["country"], host_ref=f"h{n}", network_ref=f"net{n}",
                        clock_offset_ms="3", review_ref="seen")
        save(self.batch, "roles.csv", roles)
        data = rows(self.batch, "infrastructure.csv")
        for i, row in enumerate(data):
            row.update(value=f"asset{i}", review_ref="checked")
            if row["kind"] == "sha256":
                row["value"] = f"{i+1:064x}"
            elif row["kind"] in ("true", "false", "zero"):
                row["value"] = "0" if row["kind"] == "zero" else row["kind"]
        by_key = {r["item"]: r for r in data}
        for a, b in prepare.MATCHES:
            by_key[b]["value"] = by_key[a]["value"]
        save(self.batch, "infrastructure.csv", data)
        result = check_batch.infrastructure(self.batch)
        self.assertEqual(result["state"], "REVIEW", result)
        self.assertFalse(result["dispatch"] or result["credit"])
        for key, value in [
                ("gateway_host", "H0"), ("controller_host", "h3"),
                ("JP-O_domain", by_key["SG-O_domain"]["value"]),
                ("JP-O_tls", by_key["SG-O_tls"]["value"]),
                ("JP-O_client", by_key["SG-O_client"]["value"]),
                ("controller_ingest", "0"*64), ("wal_after", "a"*64),
                ("v1_after", "b"*64), ("new_reservations", "1"),
                ("geo_dispatch", "true"), ("geo_credit", "true"), ("path_export", "true"),
                ("gateway_ingest", "raw-secret.invalid"), ("allowlist", "")]:
            with self.subTest(key=key):
                item = by_key[key]
                old, item["value"] = item["value"], value
                save(self.batch, "infrastructure.csv", data)
                result = check_batch.infrastructure(self.batch)
                self.assertEqual(result["state"], "HOLD")
                self.assertNotIn("raw-secret", str(result))
                item["value"] = old

    def test_old_batch_and_forged_template(self):
        data = rows(self.batch, "infrastructure.csv")
        data[0]["batch"] = "other"
        data[1]["kind"] = "skip"
        save(self.batch, "infrastructure.csv", data)
        self.assertIn("template", check_batch.infrastructure(self.batch)["issues"])
