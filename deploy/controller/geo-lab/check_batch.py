"""Offline evidence consistency checks only. Never creates an approval or a lease."""
import argparse
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat

import prepare


def read(path):
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_size > 4*1024*1024:
        raise ValueError
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        fields = reader.fieldnames
        if not fields or len(set(fields)) != len(fields):
            raise ValueError
        data = list(reader)
        if any(None in r or None in r.values() for r in data):
            raise ValueError
        return data


def utc(value):
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z", value):
        raise ValueError
    t = datetime.fromisoformat(value[:-1]+"+00:00")
    if t > datetime.now(timezone.utc):
        raise ValueError
    return t.timestamp()


def reference(value):
    return bool(re.fullmatch(r"[a-zA-Z0-9_-]{1,96}", value))


def review(root, matrix=False):
    errors = set()
    complete = 0
    section = "directory"
    try:
        meta = root.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_mode & 0o077 or meta.st_uid != os.geteuid():
            raise ValueError
        section = "roles"
        hosts, networks = set(), set()
        roles = read(root/"roles.csv")
        for r, (role, cc) in zip(roles, prepare.ROLES, strict=True):
            host, network = r["host_ref"].lower(), r["network_ref"].lower()
            if not (r["batch"] == root.name and role == r["role"] and cc == r["country"]
                    and cc == r["observed_country"] and reference(host) and reference(network)
                    and host not in hosts and network not in networks and reference(r["review_ref"])
                    and r["clock_offset_ms"] and abs(int(r["clock_offset_ms"])) <= 1000):
                errors.add("role_"+role)
            hosts.add(host)
            networks.add(network)

        section = "checklist"
        for r, expected in zip(read(root/"checklist.csv"), read(prepare.CHECKLIST), strict=True):
            code = expected["编号"]
            if any(r[key] != expected[key] for key in list(expected)[:5]):
                errors.add("checklist_template")
            if code.startswith("X") or (not matrix and not code.startswith(("P0", "E"))):
                continue
            if not matrix and code == "P01":
                continue  # the separate preflight can be performed during observation
            if not (r["当前状态"] == "PASS" and r["证据索引"].strip() and r["复核人"].strip()
                    and utc(r["复核时间UTC"])):
                errors.add("check_"+code)

        traces, events, evidence = set(), set(), {}
        previous_end = None
        previous_start = None
        proofs = set()
        for section in (["paths", "matrix"] if matrix else ["paths"]):
            pre = section == "paths"
            target = 12 if pre else 1000
            complete = 0
            records = read(root/(section+".csv"))
            if len(records) != target:
                raise ValueError
            first, latest = {}, {}
            for i, r in enumerate(records):
                group, country, alias, site = prepare.GROUPS[i % 4]
                round_id = i//4+1
                expected = [root.name, str(i+1), str(round_id), group, country, alias, site, "4"]
                if ([r[k] for k in prepare.COMMON.split()] != expected
                        or r["actual_alias"] != alias or r["actual_country"] != country
                        or r["result"] != "PASS" or not all(reference(r[k]) for k in
                            ("review_ref", "epoch", "evidence_id", "dataset_version"))):
                    errors.add(section+"_identity")
                    continue
                start, end = utc(r["start_utc"]), utc(r["end_utc"])
                valid = start <= end
                proof = r["evidence_id"]
                basis = (alias, r["epoch"], r["dataset_version"])
                valid &= evidence.setdefault(proof, basis) == basis
                if pre:
                    delta = start - first.setdefault(alias, start)
                    valid &= (r["offset_min"] == str((round_id-1)*6)
                              and abs(delta - (round_id-1)*360) < 60
                              and r["direct_matches_gateway"] == r["forwarded_matches_direct"] == "true"
                              and abs(int(r["clock_offset_ms"])) <= 1000 and end-start <= 60)
                    previous_end = max(previous_end or end, end)
                    if i % 4 < 2:
                        if alias in latest:
                            t, old, prior = latest[alias]
                            valid &= start-t >= 300 and proof != old and basis == prior
                        valid &= proof not in proofs
                        proofs.add(proof)
                        latest[alias] = start, proof, basis
                    else:
                        t, old, prior = latest[alias]
                        valid &= old == proof and prior == basis and 0 <= end-t <= 60
                else:
                    trace, event = r["gateway_trace"], r["station_event"]
                    valid &= (bool(re.fullmatch("[0-9a-f]{32}", trace)) and trace not in traces
                              and reference(event) and event not in events and r["echo_bytes"] == "32"
                              and r["response"] == "200" and r["charged"] == "false"
                              and 0 <= int(r["duration_ms"]) <= 30000 and end-start <= 30
                              and proof not in proofs
                              and (previous_end is None or start >= previous_end)
                              and (previous_start is None or start-previous_start >= 1))
                    previous_end, previous_start = end, start
                    traces.add(trace)
                    events.add(event)
                if valid:
                    complete += 1
                else:
                    errors.add(section+"_evidence")
    except (OSError, KeyError, ValueError, csv.Error):
        errors.add(section+"_invalid")
    return dict(state="HOLD" if errors else "REVIEW", stage="matrix" if matrix else "paths",
                complete=complete, issues=sorted(errors), dispatch=False, credit=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("batch", type=Path)
    parser.add_argument("--matrix", action="store_true")
    args = parser.parse_args()
    result = review(args.batch, args.matrix)
    print(json.dumps(result))
    raise SystemExit(0 if result["state"] == "REVIEW" else 2)
