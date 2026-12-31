"""Exercise a verified cold kit, with no inherited runtime or live addresses."""
import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

import lab
import standby

INGEST = "/api/v1/billing/ingest/"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


@contextmanager
def worker(argv, work, env):
    with subprocess.Popen(argv, cwd=work, env=env, stdout=subprocess.DEVNULL) as p:
        try:
            ready = work/"ready.json"
            deadline = time.monotonic()+12
            while not ready.exists():
                require(p.poll() is None and time.monotonic() < deadline, "worker did not start: "+work.name)
                time.sleep(0.05)
            yield json.loads(ready.read_text())
        finally:
            (work/"stop").touch()
            try:
                code = p.wait(timeout=7)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
                raise
            require(code == 0, "worker failed: "+work.name)


def provision(root):
    keys = root/"issuer"
    keys.mkdir(mode=0o700)
    lab.certificates(keys, ledger=True)
    for name in ("ingest.token", "viewer.token", "account.token", "gateway.key"):
        (keys/name).write_text(secrets.token_hex(32))
    for role, files in standby.MATERIAL.items():
        work = root/role
        work.mkdir(mode=0o700)
        for name in files:
            shutil.copyfile(keys/name, work/name)
    shutil.rmtree(keys)
    return root/"ledger", root/"gateway"


def verify_ingest(ledger, port):
    tls = lab.client(ledger, server="ledger")
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    auth = (ledger/"ingest.token").read_text()

    def call(method, endpoint, token):
        conn = http.client.HTTPSConnection(lab.LOCAL, port, context=tls, timeout=4)
        try:
            conn.request(method, INGEST+endpoint, b"{}", {"Authorization":"Bearer "+token})
            return conn.getresponse().status
        finally:
            conn.close()

    for credential in (secrets.token_hex(32), (ledger/"viewer.token").read_text()):
        require(call("GET", "edges/authorized", credential) == 401, "ingest credential isolation failed")
    for path in ("reserve", "finalize", "release"):
        require(call("POST", path, auth) == 403, "write route exposed: "+path)


def verify_stations(kit, root, env, gateway, *, single=False):
    central = root/"collector"
    auth = secrets.token_hex(32)
    now = int(time.time())
    row = dict(binding="one", identity="device", bound=True, online=True, device_active=True,
               gateway_agrees=True, ip=lab.LOCAL, terms_ok=True, manual=None, remote_pause=False,
               duplicate=False, legacy_status="ineligible", v1=False, network_kind="datacenter",
               asn=64500, captures=[0, 0])
    ctx = dict(at=now, gateway=gateway, v1_unchanged=True, wal_unchanged=True, rows={"a":row})
    prefix = dict(prefix=lab.LOCAL+"/32", country="SG", kind="datacenter", asn=64500,
                  source="fixture", observed_at=now-1, valid_until=now+3600)
    directory = dict(version=1, dataset_version=1, entries=[prefix])
    pilot = dict(binding="one", identity="device", token_hash=sha(auth.encode()))
    config = dict(start=now, end=now+604800, geo_shadow=True, gateway=gateway, pilots={"a":pilot})
    for name, data in (("config", config), ("directory", directory), ("context", ctx)):
        (central/(name+".json")).write_text(json.dumps(data))

    def node(role, *args):
        return worker([sys.executable, "-EsB", kit/role/"station_node.py", role, *args], root/role, env)

    with node("collector") as hub, ExitStack() as stack:
        sites = {}
        pairs = [("SG-O", "cp")] if single else [("SG-O", "cp"), ("JP-O", "www")]
        for role, site in pairs:
            ready = stack.enter_context(node(role, str(hub["port"])))
            sites[site] = ready["port"], lab.client(root/role, server=site)
            with socket.create_connection((lab.LOCAL, ready["echo"]), timeout=3) as sock:
                data = secrets.token_bytes(32)
                sock.sendall(data)
                sock.shutdown(socket.SHUT_WR)
                with sock.makefile("rb") as stream:
                    require(stream.read(33) == data, "bad echo or missing EOF")
        try:
            lab.post((hub["port"], lab.client(central)), "observe", {"ticket":"invalid"})
        except (ssl.SSLError, ConnectionError):
            pass
        else:
            raise RuntimeError("collector accepted unauthenticated station")
        body = dict(version=1, family=4, identity="device", gateway=gateway, paused=False)
        status, tickets = lab.post(sites["cp"], "challenge", body, auth)
        require(status == 200, "challenge failed")
        for site in sites:
            if site == "cp" and not single:
                require(lab.post(sites["www"], "observe", {"ticket":tickets[site]})[0] == 403,
                        "station identity confusion")
            observe = {"ticket":tickets[site]}
            require(lab.post(sites[site], "observe", observe)[0] == 200, "observation failed")
            require(lab.post(sites[site], "observe", observe)[0] == 403, "replay accepted")
    event = json.loads((central/"latest.json").read_text())
    row = event["rows"]["a"]
    require(not row["dispatch"] and not row["credit"] and not list(root.rglob("paths.json")),
            "unexpected dispatch, credit or path export")
    if single:
        require(event["counts"]["completed"] == 0 and not row["candidate"] and row["country"] is None,
                "one station must never establish a region")
        return
    require(event["counts"]["completed"] == 1 and row["country"] == "SG" and row["candidate"],
            "shadow check failed")
    events = set()
    for role in ("SG-O", "JP-O"):
        log = json.loads((root/role/"echo.jsonl").read_text())
        require(log["site"] == role and log["bytes"] == 32 and log["source"] == "SG-A",
                "bad station event")
        events.add(log["event"])
    require(len(events) == 2, "duplicate echo")
    for path in root.rglob("*.jsonl"):
        require(all(secret not in path.read_text() for secret in
                    (lab.LOCAL, auth, *tickets.values(), (root/"gateway/ingest.token").read_text())),
                "sensitive event data")


def rehearse(kit, digest, root):
    env = standby.isolated_env(os.environ)
    kit = kit.absolute()
    standby.verify(kit, digest)
    ledger, gateway = provision(root)
    controller = [kit/"ledger/geo_readonly"]
    with worker(controller, ledger, env) as service:
        wal = ledger/"wal/ledger.wal"
        before = standby.sha(wal)
        verify_ingest(ledger, service["port"])
        probe = [kit/"gateway/geo_gateway_probe", str(service["port"])]
        results = [json.loads(subprocess.check_output(probe, cwd=gateway, env=env, timeout=12))
                   for _ in range(2)]
        require(results[0] == results[1] and results[0]["v2"] == "geo_disabled", "unstable gateway")
        identity = sha(results[0]["gateway_id"].encode())
        # A fresh fixture must not inherit the first run's observations.
        with tempfile.TemporaryDirectory(dir=root) as partial:
            provision(Path(partial))
            verify_stations(kit, Path(partial), env, identity, single=True)
        verify_stations(kit, root, env, identity)
        after = json.loads(subprocess.check_output(probe, cwd=gateway, env=env, timeout=12))
        require(after == results[0], "gateway authorization changed during rehearsal")
        # An unrelated station certificate must not authenticate the ledger.
        shutil.copyfile(root/"SG-O/cp.crt", gateway/"ledger.crt")
        denied = subprocess.run(probe, cwd=gateway, env=env, capture_output=True, timeout=12)
        require(denied.returncode != 0 and b"certificate" in denied.stderr.lower(),
                "wrong ledger certificate did not fail at TLS")
    reused = subprocess.run(controller, cwd=ledger, env=env, capture_output=True, timeout=5)
    require(reused.returncode != 0 and b"fresh private" in reused.stderr, "existing WAL accepted")
    require(before == standby.sha(wal), "WAL drift")
    standby.verify(kit, digest)
    return dict(scope="loopback", real_paths=0, gateway_restarts=2, v1=0, v2="geo_disabled",
                writes_denied=3, wal_unchanged=True, station_processes=2, echoes=2,
                paired_observations=1, single_site_blocked=True, wrong_ca_blocked=True, dispatch=False, credit=False, export=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("digest")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="geo-drill-") as temp:
        kit = Path(__file__).resolve().parents[1]
        print(json.dumps(rehearse(kit, args.digest, Path(temp)), sort_keys=True))
