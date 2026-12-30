"""Canary geography decisions with no changes to v1 authorization or accounting."""
import ipaddress
import secrets
from collections import Counter
from pathlib import Path

KINDS = {"residential", "business", "datacenter", "proxy_vpn", "unknown"}
COUNTRIES = frozenset(Path(__file__).with_name("countries.txt").read_text().split())


class Reason(ValueError):
    """Safe error code for a rejected probe."""


class Directory:
    def __init__(self, data):
        if set(data) != {"version", "dataset_version", "entries"} or data["version"] != 1:
            raise ValueError("schema")
        self.version = data["dataset_version"]
        if type(self.version) is not int or self.version < 1:
            raise ValueError("invalid dataset version")
        items = {}
        required = {"country", "prefix", "asn", "kind", "source", "observed_at", "valid_until"}
        for item in data["entries"]:
            if not required <= set(item) or set(item) - required - {"subdivision", "city"}:
                raise ValueError("fields")
            network = ipaddress.ip_network(item["prefix"], strict=True)
            if network in items or network.prefixlen == 0:
                raise ValueError("duplicate or default prefix")
            if item["country"] not in COUNTRIES or item["kind"] not in KINDS:
                raise ValueError("unknown country or kind")
            if not isinstance(item["source"], str) or not item["source"].strip():
                raise ValueError("missing source")
            if item["asn"] is not None and not (type(item["asn"]) is int and 0 < item["asn"] < 2**32):
                raise ValueError("invalid ASN")
            a, b = item["observed_at"], item["valid_until"]
            if type(a) is not int or type(b) is not int or not 0 < a < b:
                raise ValueError("bad interval")
            items[network] = item
        if not items:
            raise ValueError("empty dataset")
        self.entries = sorted(items.items(), key=lambda p: -p[0].prefixlen)

    def facts(self, ip):
        addr = ipaddress.ip_address(ip)
        for network, row in self.entries:
            if addr in network:
                return (network, row["country"], row["asn"], row["kind"])
        return None

    def lookup(self, ip, now):
        addr = ipaddress.ip_address(ip)
        for network, row in self.entries:
            if addr in network:
                # An expired specific prefix cannot fall through to a broader one.
                return row if row["observed_at"] <= now < row["valid_until"] else None
        return None


class Shadow:
    def __init__(self, directory, end):
        self.directory = directory
        self.end = end
        self.ctx = {"rows": {}}
        self.paths = {}
        self.pending = {}
        self.verified = {}
        self.faults = {}
        self.local = {}
        self.last_issue = {}
        self.epochs = {}

    def replace(self, directory):
        if directory.version <= self.directory.version:
            raise ValueError("non-increasing directory version")
        for alias, path in self.paths.items():
            if self.directory.facts(path[2]) != directory.facts(path[2]):
                self.clear(alias, "directory_changed")
                self.last_issue.pop(alias, None)
        self.directory = directory

    def clear(self, alias, cause):
        self.pending.pop(alias, None)
        self.verified.pop(alias, None)
        self.faults[alias] = cause
        self.epochs[alias] = secrets.token_hex(8)

    def refresh(self, ctx, now):
        self.ctx = ctx
        current = {}
        for alias, row in ctx["rows"].items():
            if row["bound"] and row["online"] and row["gateway_agrees"] and row["ip"]:
                # Invalidate tickets on either transition, including a quick pause/resume
                # between two check-ins. A witness can still prove its location.
                current[alias] = (
                    row["binding"], ctx["gateway"], row["ip"], row["remote_pause"],
                    row["device_active"], row["terms_ok"], row["manual"], row["duplicate"],
                    row["network_kind"], row["asn"],
                )
        if not 0 <= now - ctx["at"] <= 45 or now >= self.end:
            current.clear()
        for alias in self.paths.keys() | current.keys():
            if self.paths.get(alias) != current.get(alias):
                self.clear(alias, "path_changed" if alias in self.paths else "awaiting_probe")
                self.last_issue.pop(alias, None)
                self.local.pop(alias, None)
        self.paths = current
        for alias, p in list(self.pending.items()):
            if now >= p["expires"]:
                del self.pending[alias]
        for alias, proof in list(self.verified.items()):
            if now >= proof["at"] + 900:
                self.clear(alias, "expired")

    def issue(self, alias, family, paused, now):
        if alias not in self.paths or now >= self.end:
            raise Reason("path_unavailable")
        if family != ipaddress.ip_address(self.paths[alias][2]).version:
            raise Reason("family_mismatch")
        self.local[alias] = paused
        if paused is not False or self.ctx["rows"][alias]["remote_pause"]:
            self.clear(alias, "paused")
            self.last_issue.pop(alias, None)
            raise Reason("paused")
        if now < self.last_issue.get(alias, -300) + 300:
            raise Reason("cooldown")
        self.last_issue[alias] = now
        tickets = {site: secrets.token_urlsafe(32) for site in ("cp", "www")}
        self.pending[alias] = dict(tickets=tickets.copy(), expires=now+60,
                                   path=self.paths[alias], family=family)
        return tickets

    def observe(self, site, ticket, remote, now):
        for alias, p in self.pending.items():
            expected = p["tickets"].get(site)
            if not expected or not secrets.compare_digest(expected, ticket):
                continue
            del p["tickets"][site]
            if now >= min(p["expires"], self.end) or p["path"] != self.paths.get(alias):
                self.clear(alias, "expired_ticket")
                raise Reason("expired_ticket")
            addr = ipaddress.ip_address(remote)
            if addr.version != p["family"] or str(addr) != p["path"][2]:
                self.clear(alias, "source_conflict")
                raise Reason("source_conflict")
            if not p["tickets"]:
                self.verified[alias] = dict(at=now, family=p["family"], evidence=secrets.token_hex(12))
                del self.pending[alias]
                self.faults.pop(alias, None)
            return
        raise Reason("invalid_ticket")

    def views(self, now):
        result = {}
        counts = Counter(p[2] for p in self.paths.values())
        for alias, row in self.ctx["rows"].items():
            proof = self.verified.get(alias)
            geo = self.directory.lookup(row["ip"], now) if row["ip"] else None
            reasons = []
            if alias not in self.paths:
                reasons.append("no_current_path")
            if not proof or not 0 <= now - proof["at"] < 900:
                reasons.append(self.faults.get(alias, "unverified"))
            if not geo:
                reasons.append("no_current_prefix")
            elif row["asn"] and geo["asn"] and row["asn"] != geo["asn"]:
                reasons.append("asn_conflict")
            if (geo and "unknown" not in (row["network_kind"], geo["kind"])
                    and row["network_kind"] != geo["kind"]):
                reasons.append("kind_conflict")
            location_ok = not reasons
            for deny, reason in (
                (not row["bound"], "unbound"), (not row["online"], "offline"),
                (not row["device_active"], "no_active_device"),
                (not row["terms_ok"], "terms_missing"),
                (row["manual"] == "ineligible", "manual_hold"),
                (row["duplicate"] or counts[row["ip"]] > 1, "duplicate"),
                (row["remote_pause"], "remote_pause"),
                (self.local.get(alias) is not False, "local_paused_or_unknown"),
                (now >= self.end, "window_closed"),
            ):
                if deny:
                    reasons.append(reason)
            kind = geo["kind"] if geo else row["network_kind"]
            result[alias] = dict(
                v1=row["v1"], legacy_status=row["legacy_status"], manual=row["manual"],
                candidate=not reasons, reasons=reasons, location_ok=location_ok,
                country=geo["country"] if location_ok else None, kind=kind,
                residential=not reasons and kind == row["network_kind"] == "residential",
                epoch=self.epochs.get(alias), dataset_version=self.directory.version,
                family=proof["family"] if proof else None, verified_at=proof["at"] if proof else None,
                evidence=proof["evidence"] if proof else None, dispatch=False, credit=False)
        return result
