"""Read-only canary collector. Only the root job opens billing state and API credentials."""
import hashlib
import ipaddress
import json
import os
import secrets
import ssl
import struct
import tempfile
import time
import urllib.request as http
import zlib
from collections import Counter, defaultdict
from pathlib import Path

BILLING = Path("/var/lib/meow-controller/billing")
STORE = Path("/var/lib/meow-geo-baseline")
INPUT = Path("/run/meow-geo-input/context.json")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def atomic(path, obj, mode=0o600, *, group=None):
    file = tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False)
    try:
        with file as f:
            json.dump(obj, f, sort_keys=True)
            f.flush()
            if group is not None:
                os.fchown(f.fileno(), -1, group)
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(file.name, path)
    finally:
        Path(file.name).unlink(missing_ok=True)


def captures(raw):
    # meow-billing/src/wal.rs. Never repair a live WAL; retry on the next sample.
    counts = defaultdict(lambda: [0, 0])
    pos = 0
    while pos < len(raw):
        if pos + 8 > len(raw):
            raise ValueError("partial header")
        size, crc = struct.unpack_from(">II", raw, pos)
        pos += 8
        data = raw[pos:pos + size]
        if not 0 < size <= 1048576 or len(data) != size or zlib.crc32(data) != crc:
            raise ValueError("invalid or partial frame")
        for entry in json.loads(data):
            if entry["kind"] == "capture":
                value = counts[entry.get("edge_id")]
                value[0] += 1
                value[1] += entry["billable_bytes"]
        pos += size
    return counts


def inventory(owners, accounts, auth, online, allowed, ledger):
    by_edge = {r["edge_id"]: r for r in auth["records"]}
    bindings = {r["edge_id"]: r for r in owners}
    live = {r["endpoint_id"]: r for r in online}
    v1 = {r["edge_id"] for r in allowed}
    ips = Counter(r["egress_ip"] for r in by_edge.values())
    devices = {d.get("edge_id"): d for d in accounts["devices"] if not d.get("revoked_ts_ms")}
    rows = {}
    for edge in sorted(set(bindings) | set(by_edge) | set(live) | v1 | (set(ledger) - {None})):
        b, r = bindings.get(edge, {}), by_edge.get(edge, {})
        ip = r.get("egress_ip")
        seen = live.get(edge, {}).get("egress_ip")
        current = (edge, b.get("owner_id"), b.get("accepted_ts_ms"))
        hold = any((x["edge_id"], x["owner_id"], x["accepted_ts_ms"]) == current
                   for x in accounts.get("edge_holds", []))
        override = r.get("manual_override") or {}
        terms = auth["terms"].get(edge, {})
        rows[edge] = dict(
            binding=sha(json.dumps(current).encode()), ip=ip,
            bound=bool(b) and not b.get("revoked_ts_ms"), online=edge in live,
            device_active=edge in devices and devices[edge]["owner_id"] == b.get("owner_id"),
            gateway_agrees=bool(ip and seen and ipaddress.ip_address(ip) == ipaddress.ip_address(seen)),
            streams=live.get(edge, {}).get("active_streams"), duplicate=bool(ip and ips[ip] > 1),
            terms_ok=terms.get("version") == auth["policy"]["terms_version"],
            network_kind=r.get("network_kind", "unknown"), asn=r.get("asn"),
            manual=override.get("status"), remote_pause=hold,
            legacy_status=r.get("status", "unknown"), reasons=r.get("reasons", []),
            v1=edge in v1, captures=ledger.get(edge, [0, 0]))
    return rows


def read_api():
    lines = Path("/etc/meow-canary/config.yaml").read_text().splitlines()
    token = next(x.split(":", 1)[1].strip().strip("'\"") for x in lines if x.startswith("secret:"))
    ingest = Path("/etc/meow-controller/secrets/ingest.token").read_text().strip()
    tls = ssl.create_default_context(cafile="/etc/nginx/meow-controller-ca.pem")

    class NoRedirect(http.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None

    client = http.build_opener(http.ProxyHandler({}), NoRedirect, http.HTTPSHandler(context=tls))

    def get(url, key):
        with client.open(http.Request(url, headers={"Authorization": "Bearer " + key}), timeout=3) as r:
            return json.load(r)

    gw = "http://127.0.0.1:19090/api/iroh/"
    return (get(gw + "edges", token), get(gw + "audit", token)["events"],
            get("https://127.0.0.1:9091/api/v1/billing/ingest/edges/authorized", ingest))


def collect():
    os.umask(0o077)
    now = int(time.time())
    paths = [BILLING / name for name in ("ownership.json", "accounts.json", "authenticity.json", "ledger.wal")]
    state = [p.read_bytes() for p in paths]
    gw, audit, v1 = read_api()
    if not gw["enabled"] or any(p.read_bytes() != blob for p, blob in zip(paths, state)):
        raise ValueError("unstable baseline; retry")
    owners, accounts, auth = map(json.loads, state[:3])
    rows = inventory(owners["edges"], accounts, auth, gw["edges"], v1["edges"], captures(state[3]))
    aliases_file = STORE / "aliases.json"
    aliases = json.loads(aliases_file.read_text()) if aliases_file.exists() else {}
    for edge in rows:
        aliases.setdefault(edge, secrets.token_hex(8))
    atomic(aliases_file, aliases)
    # Keep all trace identifiers and socket addresses out of the archive.
    day = time.strftime("%Y%m%d", time.gmtime(now))
    archive = STORE / ("audit-" + day + ".json")
    events = json.loads(archive.read_text()) if archive.exists() else {}
    for x in audit:
        identifier = sha(str(x["trace_id"]).encode())
        events[identifier] = {k: x.get(k) for k in ("ts_ms", "bytes_in", "bytes_out", "outcome")}
    atomic(archive, events)
    auth_ids = sorted((x["edge_id"], x["owner_id"], x["accepted_ts_ms"]) for x in v1["edges"])
    data = dict(at=now, gateway=sha(gw["gateway_id"].encode()), wal_hash=sha(state[3]),
                v1_hash=sha(json.dumps(auth_ids).encode()), audit_count=len(events),
                rows={aliases[k]: dict(r, identity=sha(k.encode())) for k, r in rows.items()})
    redacted = dict(data, rows={alias: {k: v for k, v in row.items() if k not in ("ip", "identity", "binding")}
                                for alias, row in data["rows"].items()})
    original = STORE / "p0.json"
    if not original.exists():
        atomic(original, redacted)
    base = json.loads(original.read_text())
    data["v1_unchanged"] = base["v1_hash"] == data["v1_hash"]
    data["wal_unchanged"] = base["wal_hash"] == data["wal_hash"]
    atomic(STORE / "latest.json", redacted)
    atomic(INPUT, data, 0o640)


if __name__ == "__main__":
    collect()
