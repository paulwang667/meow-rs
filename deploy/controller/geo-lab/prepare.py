"""Create a new private, blank evidence batch. No network or service configuration."""
import csv
import os
import stat
import shutil
import tempfile
from pathlib import Path

CHECKLIST = Path(__file__).resolve().parents[3]/"docs/runbooks/geo-cross-region-checklist.csv"
GROUPS = (("A", "SG", "SG-A", "SG-O"), ("B", "JP", "JP-B", "SG-O"),
          ("C", "SG", "SG-A", "JP-O"), ("D", "JP", "JP-B", "JP-O"))
ROLES = (("SG-A", "SG"), ("JP-B", "JP"), ("SG-O", "SG"), ("JP-O", "JP"))
ASSETS = "batch role country observed_country host_ref network_ref clock_offset_ms review_ref"
COMMON = "batch sequence round group country expected_alias site family"
OBSERVED = "start_utc end_utc actual_alias actual_country dataset_version epoch evidence_id"
PATH = "offset_min direct_matches_gateway forwarded_matches_direct clock_offset_ms"
MATRIX = "gateway_trace station_event echo_bytes duration_ms response charged"


# Anonymous references only. No endpoint addresses, role secrets, or live policy.
INFRASTRUCTURE = {
    "ref": ("gateway_host", "controller_host", "gateway_identity", "collector_host",
            "SG-O_domain", "JP-O_domain", "SG-O_target", "JP-O_target",
            "allowlist", "management_acl", "private_return", "dedicated_wal", "stop_plan"),
    "sha256": ("kit", "gateway_ingest", "controller_ingest", "controller_tls",
               "SG-O_tls", "JP-O_tls", "SG-O_client", "JP-O_client", "collector_tls",
               "wal_before", "wal_after", "v1_before", "v1_after"),
    "true": ("exclusive_ingest", "independent_stations", "no_live_mounts"),
    "false": ("geo_dispatch", "geo_credit", "geo_check", "path_export"),
    "zero": ("new_entries", "new_reservations", "new_settlements"),
}
MATCHES = (("gateway_ingest", "controller_ingest"), ("wal_before", "wal_after"),
           ("v1_before", "v1_after"))


def add_infrastructure(root):
    meta = root.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
        raise ValueError("private batch required")
    with (root/"infrastructure.csv").open("x", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(("batch", "item", "kind", "value", "review_ref"))
        for kind, items in INFRASTRUCTURE.items():
            for item in items:
                writer.writerow((root.name, item, kind, "", ""))


def create(parent=None):
    root = Path(tempfile.mkdtemp(prefix="meow-geo-batch-", dir=parent))
    add_infrastructure(root)
    shutil.copyfile(CHECKLIST, root/"checklist.csv")
    with (root/"roles.csv").open("x", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=ASSETS.split())
        writer.writeheader()
        for role, country in ROLES:
            writer.writerow(dict(batch=root.name, role=role, country=country))
    for name, rounds, extra in (("paths", 3, PATH), ("matrix", 250, MATRIX)):
        fields = (COMMON, OBSERVED, extra, "result review_ref")
        with (root/(name+".csv")).open("x", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=" ".join(fields).split())
            writer.writeheader()
            for i in range(rounds):
                for j, (group, country, alias, site) in enumerate(GROUPS, start=1):
                    row = {"batch": root.name, "sequence": i*4+j, "round": i+1,
                           "group": group, "country": country, "expected_alias": alias,
                           "site": site, "family": 4}
                    if name == "paths":
                        row["offset_min"] = i*6
                    writer.writerow(row)
    return root


if __name__ == "__main__":
    local = Path(__file__).resolve().parents[1]/"local"
    local.mkdir(mode=0o700, exist_ok=True)
    if local.is_symlink() or local.stat().st_mode & 0o077:
        raise SystemExit("private local directory required")
    print(create(local))
