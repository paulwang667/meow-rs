"""Summarize sampled invariants. REVIEW is a manual gate, never a rollout action."""
import json
import sys
import time
from itertools import chain
from pathlib import Path

WEEK = 7 * 86400
ROOT = Path("/var/lib/meow-geo")


def summarize(events, now):
    events = iter(events)
    first = next(events, None)
    if first is None:
        return dict(state="HOLD", samples=0, checks_to_review=["no_samples"])
    start = first["start"]
    samples = 0
    end = start + WEEK
    last = start
    missing = 0
    problems = set()
    rows = {}
    for e in chain((first,), events):
        if e["at"] > end:
            break
        samples += 1
        if e["at"] < last or e["start"] != start or e["end"] != end:
            problems.add("timeline")
        missing = max(missing, e["at"]-last)
        last = e["at"]
        for k in ("input_fresh", "wal_unchanged", "v1_unchanged"):
            if not e[k]:
                problems.add(k)
        if e["directory_error"]:
            problems.add("directory")
        for alias, v in e["rows"].items():
            stats = rows.setdefault(alias, dict(proofs=0, last_proof=None, latest=None))
            if v["evidence"] and v["evidence"] != stats["last_proof"]:
                stats["proofs"] += 1
                stats["last_proof"] = v["evidence"]
            stats["latest"] = {k:v[k] for k in ("v1","candidate","country","reasons")}
            if v["dispatch"] or v["credit"] or (v["candidate"] and (v["reasons"] or not v["country"])):
                problems.add("unsafe_decision")
    missing = max(missing, min(now, end)-last)
    if missing > 45:
        problems.add("sample_gap")
    if now >= end and sum(x["proofs"] >= 2 for x in rows.values()) < 2:
        problems.add("too_few_observations")
    return dict(start=start, end=end, last=last, samples=samples, max_gap_s=missing,
                state="HOLD" if problems else ("REVIEW" if now >= end else "OBSERVING"),
                checks_to_review=sorted(problems), pilots=rows)


if __name__ == "__main__":
    from baseline import atomic

    with (ROOT/"events.jsonl").open() as f:
        series = (json.loads(line) for line in f if line.endswith("\n"))
        result = summarize(series, int(time.time()))
    if "--final" in sys.argv:
        atomic(ROOT/"final.json", result)
    else:
        print(json.dumps(result, sort_keys=True))
