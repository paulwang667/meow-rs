"""Offline evidence consistency checks only. Never creates an approval or a lease."""
import argparse
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
from statistics import median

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


def inspect_roles(rows):
    # Only expose fixed role names and problems. Host and network references
    # must stay inside the private batch, including on malformed input.
    issues = {role: [] for role, _ in prepare.ROLES}
    for field in ("host_ref", "network_ref"):
        seen = {}
        for r, (role, _) in zip(rows, prepare.ROLES, strict=True):
            value = r[field].lower()
            if not reference(value):
                issues[role].append(field)
            elif value in seen:
                reason = "shared_"+field
                issues[role].append(reason)
                if reason not in issues[seen[value]]:
                    issues[seen[value]].append(reason)
            else:
                seen[value] = role
    for r, (role, cc) in zip(rows, prepare.ROLES, strict=True):
        if r["role"] != role or r["country"] != cc:
            issues[role].append("identity")
        if r["observed_country"] != cc:
            issues[role].append("observed_country")
        if not reference(r["review_ref"]):
            issues[role].append("review_ref")
        if not re.fullmatch(r"[+-]?[0-9]{1,4}", r["clock_offset_ms"]) or abs(int(r["clock_offset_ms"])) > 1000:
            issues[role].append("clock_offset_ms")
    return issues


def review(root, matrix=False, *, roles_only=False):
    if roles_only and matrix:
        raise ValueError("choose one stage")
    errors = set()
    durations = {group: [] for group, *_ in prepare.GROUPS}
    complete = 0
    section = "directory"
    try:
        meta = root.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_mode & 0o077 or meta.st_uid != os.geteuid():
            raise ValueError
        section = "roles"
        roles = read(root/"roles.csv")
        role_issues = inspect_roles(roles)
        for r, (role, _) in zip(roles, prepare.ROLES, strict=True):
            if r["batch"] != root.name:
                role_issues[role].append("batch")
            if role_issues[role]:
                errors.add("role_"+role)
        if roles_only:
            return dict(state="HOLD" if errors else "REVIEW", stage="roles",
                        complete=len(roles)-len(errors), roles=role_issues,
                        issues=sorted(errors), dispatch=False, credit=False)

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
                    if not pre:
                        durations[group].append(int(r["duration_ms"]))
                else:
                    errors.add(section+"_evidence")
    except (OSError, KeyError, ValueError, csv.Error):
        errors.add(section+"_invalid")
    stage = "roles" if roles_only else "matrix" if matrix else "paths"
    result = dict(state="HOLD" if errors else "REVIEW", stage=stage,
                  complete=complete, issues=sorted(errors), dispatch=False, credit=False)
    if matrix:
        if section != "matrix":
            result["complete"] = 0
        result["groups"] = {}
        for group, values in durations.items():
            values.sort()
            n = len(values)
            result["groups"][group] = dict(
                verified=n, expected=250, verified_pct=n*100/250,
                median_ms=median(values) if n else None,
                p95_ms=values[(95*n+99)//100-1] if n else None)
    return result


def infrastructure(root):
    """Separate offline P05/P06 preflight. Never infer a live switch from a local run."""
    result = review(root, roles_only=True)
    issues = set(result["issues"])
    verified = 0
    values = {}
    expected = [(item, kind) for kind, items in prepare.INFRASTRUCTURE.items() for item in items]
    try:
        if "directory_invalid" in issues:
            raise ValueError
        rows = read(root/"infrastructure.csv")
        for row, (item, kind) in zip(rows, expected, strict=True):
            if (set(row) != {"batch", "item", "kind", "value", "review_ref"} or
                    (row["batch"], row["item"], row["kind"]) != (root.name, item, kind)):
                issues.add("template")
                continue
            value = row["value"]
            valid = (reference(value) if kind == "ref" else
                     bool(re.fullmatch("[a-f0-9]{64}", value)) if kind == "sha256" else
                     value == ("0" if kind == "zero" else kind))
            if not valid or not reference(row["review_ref"]):
                issues.add(item)
                continue
            values[item] = value.lower()
            verified += 1
        for left, right in prepare.MATCHES:
            if values.get(left) != values.get(right):
                issues.add(left+"_mismatch")
        hosts = {r["host_ref"].lower() for r in read(root/"roles.csv")}
        for key in ("controller_host", "gateway_host", "collector_host"):
            if values.get(key) in hosts:
                issues.add(key+"_reuses_device_or_station")
        for group in (("SG-O_domain", "JP-O_domain"), ("SG-O_target", "JP-O_target"),
                      ("controller_tls", "collector_tls", "SG-O_tls", "JP-O_tls",
                       "SG-O_client", "JP-O_client")):
            ids = [values[key] for key in group if key in values]
            if len(set(ids)) != len(ids):
                issues.add(group[0]+"_shared")
    except (OSError, KeyError, ValueError, csv.Error):
        issues.add("infrastructure_invalid")
    return dict(state="HOLD" if issues else "REVIEW", stage="infrastructure",
                roles=result["complete"], filled=verified, total=len(expected),
                issues=sorted(issues), dispatch=False, credit=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("batch", type=Path)
    stage = parser.add_mutually_exclusive_group()
    stage.add_argument("--matrix", action="store_true")
    stage.add_argument("--roles", action="store_true")
    stage.add_argument("--infra", action="store_true")
    stage.add_argument("--init-infra", action="store_true",
                       help="add a blank infrastructure.csv to an existing private batch once")
    args = parser.parse_args()
    if args.init_infra:
        prepare.add_infrastructure(args.batch)
        raise SystemExit(0)
    result = infrastructure(args.batch) if args.infra else review(args.batch, args.matrix, roles_only=args.roles)
    print(json.dumps(result))
    raise SystemExit(0 if result["state"] == "REVIEW" else 2)
