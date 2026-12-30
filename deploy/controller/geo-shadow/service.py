"""Private Unix socket behind the two explicitly configured TLS virtual hosts."""
import http.server
import ipaddress
import json
import os
import secrets
import socketserver
import time
from pathlib import Path

from baseline import atomic, sha, INPUT
from shadow import Directory, Shadow, Reason

ETC = Path("/etc/meow-geo")
STORE = Path("/var/lib/meow-geo")
SOCKET = Path("/run/meow-geo/observer.sock")


def load(path):
    return json.loads(path.read_text())


class Monitor:
    def __init__(self, etc, store, source):
        self.cfg = load(etc/"config.json")
        if self.cfg["geo_shadow"] is not True or self.cfg["end"] - self.cfg["start"] != 7*86400:
            raise ValueError("expected a seven-day shadow window")
        self.store, self.source = store, source
        self.directory = etc/"directory.json"
        self.engine = Shadow(Directory(load(self.directory)), self.cfg["end"])
        self.signature = self.directory.stat().st_mtime_ns
        self.last_contact = {}
        self.prev = None
        self.previous_at = 0
        self.dataset_error = False
        self.closed = False
        self.counts = dict(challenges=0, observations=0, completed=0, rejected=0)

    def sync(self, now):
        try:
            ctx = load(self.source)
        except (OSError, ValueError):
            ctx = dict(at=0, rows={}, gateway=None, v1_unchanged=False, wal_unchanged=False)
        self.engine.refresh(ctx, now)
        for alias, contact in self.last_contact.items():
            if not 0 <= now - contact <= 90:
                self.engine.local[alias] = None
        return ctx

    def call(self, host, action, authorization, body, ip, now):
        if self.closed or not self.cfg["start"] <= now < self.cfg["end"]:
            raise Reason("outside_window")
        ctx = self.sync(now)
        if ctx["gateway"] != self.cfg["gateway"] or not 0 <= now-ctx["at"] <= 45:
            raise Reason("stale_input")
        if action == "observe" and host in ("cp", "www"):
            if set(body) != {"ticket"} or not isinstance(body["ticket"], str) or not body["ticket"].isascii():
                raise Reason("bad_probe")
            before = len(self.engine.pending)
            self.engine.observe(host, body["ticket"], ip, now)
            self.counts["observations"] += 1
            self.counts["completed"] += int(len(self.engine.pending) < before)
            return {"accepted": True}
        if (host != "cp" or action != "challenge" or not authorization.startswith("Bearer ")
                or set(body) != {"version", "family", "identity", "gateway", "paused"}
                or type(body["version"]) is not int or body["version"] != 1
                or type(body["family"]) is not int or body["family"] not in (4, 6)
                or type(body["paused"]) is not bool or body["gateway"] != ctx["gateway"]):
            raise Reason("bad_request")
        digest = sha(authorization[7:].encode())
        for alias, pilot in self.cfg["pilots"].items():
            row = ctx["rows"].get(alias)
            if not secrets.compare_digest(digest, pilot["token_hash"]):
                continue
            if (not row or row["identity"] != pilot["identity"] or row["binding"] != pilot["binding"]
                    or body["identity"] != pilot["identity"]):
                raise Reason("binding_changed")
            # Even a check-in during cooldown is an authenticated path observation.
            # Reject drift before refreshing the last-contact timestamp.
            if (row["ip"] and ipaddress.ip_address(ip) != ipaddress.ip_address(row["ip"])):
                self.engine.clear(alias, "source_conflict")
                raise Reason("source_conflict")
            self.last_contact[alias] = now
            tickets = self.engine.issue(alias, body["family"], body["paused"], now)
            self.counts["challenges"] += 1
            return tickets
        raise Reason("unauthorized")

    def export_paths(self, now, ctx, views):
        # An opt-in, private handoff for a NEW measurement window. Never infer
        # a binding by joining events.jsonl with a newer address observation.
        cfg = self.cfg["p2_export"]
        gateway = cfg["gateway_id"]
        paths = []
        if not self.dataset_error and ctx["gateway"] == sha(gateway.encode()):
            for alias, binding in cfg["devices"].items():
                view = views.get(alias)
                if not view or not view["candidate"] or not view["location_ok"] or view["reasons"]:
                    continue
                row = ctx["rows"][alias]
                key = (binding["edge_id"], binding["owner_id"], binding["accepted_ts_ms"])
                if (sha(key[0].encode()) != row["identity"]
                        or sha(json.dumps(key).encode()) != row["binding"]):
                    continue
                data = self.engine.directory.lookup(row["ip"], now)
                if not data or view["kind"] == "proxy_vpn":
                    continue
                if view["kind"] == "residential" and not view["residential"]:
                    continue
                paths.append(dict(edge_id=key[0], owner_id=key[1], accepted_ts_ms=key[2],
                                  egress_ip=row["ip"], country=view["country"], kind=view["kind"],
                                  epoch=view["epoch"], evidence_id=view["evidence"],
                                  verified_at=view["verified_at"],
                                  valid_until=min(data["valid_until"], self.cfg["end"],
                                                  self.last_contact[alias]+90, view["verified_at"]+900)))
        output = dict(gateway_id=gateway, at=ctx["at"], paths=paths)
        if output != getattr(self, "last_export", None):
            group = None
            if cfg.get("reader_group"):
                import grp
                group = grp.getgrnam(cfg["reader_group"]).gr_gid
            atomic(SOCKET.parent/"paths.json", output, 0o640 if group is not None else 0o600, group=group)
            self.last_export = output

    def tick(self, now):
        if self.closed or now < self.cfg["start"]:
            return
        if now >= self.cfg["end"]:
            self.engine = Shadow(self.engine.directory, self.cfg["end"])
            if self.cfg.get("p2_export"):
                (SOCKET.parent/"paths.json").unlink(missing_ok=True)
            self.closed = True
            atomic(self.store/"latest.json", dict(at=now, mode="closed", rows={}))
            return
        try:
            signature = self.directory.stat().st_mtime_ns
            if signature != self.signature:
                self.engine.replace(Directory(load(self.directory)))
                self.signature = signature
                self.dataset_error = False
        except (ValueError, TypeError, OSError, KeyError):
            self.dataset_error = True
        ctx = self.sync(now)
        rows = self.engine.views(now)
        healthy = (0 <= now-ctx["at"] <= 45 and ctx["gateway"] == self.cfg["gateway"])
        for alias, view in rows.items():
            row = ctx["rows"][alias]
            pilot = self.cfg["pilots"].get(alias)
            if not healthy or not pilot or pilot["binding"] != row["binding"] or pilot["identity"] != row["identity"]:
                view["candidate"] = view["residential"] = view["location_ok"] = False
                view["country"] = None
                view["reasons"].append("not_current_pilot")
            if pilot and pilot.get("witness_only"):
                view["candidate"] = view["residential"] = False
                view["reasons"].append("witness_only")
            view["captures"] = row["captures"]
        if self.cfg.get("p2_export"):
            self.export_paths(now, ctx, rows)
        comparable = dict(rows=rows, input_fresh=healthy, directory_error=self.dataset_error,
                          v1_unchanged=ctx["v1_unchanged"], wal_unchanged=ctx["wal_unchanged"],
                          v1_hash=ctx.get("v1_hash"), wal_hash=ctx.get("wal_hash"))
        changed = self.prev != comparable
        if changed or now-self.previous_at >= 30:
            record = dict(comparable, at=now, changed=changed, counts=self.counts,
                          mode="geo_shadow", start=self.cfg["start"], end=self.cfg["end"])
            atomic(self.store/"latest.json", record)
            with (self.store/"events.jsonl").open("a") as f:
                f.write(json.dumps(record, sort_keys=True)+"\n")
            self.prev, self.previous_at = comparable, now


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        now = int(time.time())
        monitor = self.server.monitor
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if not 1 <= n <= 1024:
                raise Reason("bad_size")
            body = json.loads(self.rfile.read(n))
            if not isinstance(body, dict):
                raise Reason("bad_json")
            site = self.headers["X-Mew-Site"]
            action = self.path.split("/")[-1]
            payload = monitor.call(site, action, self.headers.get("Authorization", ""),
                                   body, self.headers["X-Mew-Source"], now)
            status = 200
        except Reason as exc:
            code = str(exc)
            status = 429 if code == "cooldown" else 403
            payload = {"reason": code}
            if code not in ("cooldown", "paused"):
                monitor.counts["rejected"] += 1
        except (TypeError, ValueError, KeyError):
            status, payload = 400, {"reason": "bad_request"}
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Server(socketserver.UnixStreamServer):
    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(2)
        return sock, ("localhost", 0)

    def service_actions(self):
        now = int(time.time())
        if getattr(self, "last_tick", None) != now:
            self.monitor.tick(now)
            self.last_tick = now


if __name__ == "__main__":
    import grp
    os.umask(0o077)
    monitor = Monitor(ETC, STORE, INPUT)
    SOCKET.unlink(missing_ok=True)
    with Server(str(SOCKET), Handler) as server:
        os.chown(SOCKET, -1, grp.getgrnam("www-data").gr_gid)
        SOCKET.chmod(0o660)
        server.monitor = monitor
        server.serve_forever(0.5)
