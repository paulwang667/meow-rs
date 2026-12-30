"""Offline SG/JP request matrix. Never contact a gateway or open a data stream."""
import json
import time
from pathlib import Path


def compare(event, now):
    if (event.get("mode") == "closed" or not event["start"] <= now < event["end"]
            or not 0 <= now-event["at"] <= 45 or not event["input_fresh"] or event["directory_error"]):
        raise ValueError("snapshot unavailable")
    rows = list(event["rows"].values())
    candidates = [v for v in rows if v["candidate"]]
    if any(v["reasons"] or not v["location_ok"] or not v["evidence"]
           or not 0 <= now-v["verified_at"] < 900 for v in candidates):
        raise ValueError("stale or invalid candidate")
    matrix = {}
    for cc in ("SG", "JP"):
        for family in (4, 6):
            key = f"{cc}/{family}"
            matches = [v for v in candidates if v["country"] == cc and v["family"] == family]
            matrix[key] = len(matches)
            matrix[key+"/home"] = sum(v["residential"] for v in matches)
    return dict(at=event["at"], added=sum(not v["v1"] for v in candidates),
                removed=sum(v["v1"] and not v["candidate"] for v in rows), matrix=matrix)


if __name__ == "__main__":
    data = json.loads(Path("/var/lib/meow-geo/latest.json").read_text())
    print(json.dumps(compare(data, int(time.time())), sort_keys=True))
