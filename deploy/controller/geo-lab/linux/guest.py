"""Cross-kernel tests for the four disconnected Apple VZ guests only."""
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time

KIT = Path("/kit")
sys.path.insert(0, str(KIT/"runner"))
import drill
import lab
import standby
from drill import require

HUB = "192.0.2.13"
STATIONS = {"cp":"192.0.2.2", "www":"192.0.2.6"}
LEDGER = "192.0.2.9"
GATEWAY = "192.0.2.10"
KEYS = Path("/material")
LO = "127.0.0.1"


def retry(operation):
    deadline = time.monotonic()+30
    while True:
        try:
            return operation()
        except ConnectionRefusedError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)


def request(host, port, action, body, tls, headers=None):
    conn = http.client.HTTPSConnection(host, port, context=tls, timeout=5)
    try:
        conn.request("POST", lab.PREFIX+action, json.dumps(body), headers or {})
        response = conn.getresponse()
        return response.status, json.loads(response.read(1025))
    finally:
        conn.close()


@contextmanager
def https(name, handle, *, keys=KEYS, address=None):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(keys/(name+".crt"), keys/(name+".key"))
    if name == "collector":
        tls.verify_mode = ssl.CERT_REQUIRED
        for site in STATIONS:
            tls.load_verify_locations(keys/(site+"-client.crt"))
    server = lab.HTTPS((address or STATIONS.get(name, HUB), 9443), lab.Request)
    server.tls, server.handle_post = tls, handle
    with lab.running(server):
        yield


def station(site):
    done = threading.Event()
    tls = lab.client(KEYS, site)

    def observe(req, action, auth, body):
        peer = req.client_address[0]
        if peer != HUB or (site != "cp" and action == "challenge"):
            raise lab.Reason("unexpected_peer")
        # Ignore caller-supplied source and station labels.
        headers = {"X-Mew-Source":peer}
        if auth:
            headers["Authorization"] = auth
        result = request(HUB, 9443, action, body, tls, headers)
        if action == "observe" and result[0] == 200:
            done.set()
        return result

    with socket.socket() as echo, https(site, observe):
        echo.settimeout(35)
        echo.bind((STATIONS[site], 9444))
        echo.listen(1)
        require(done.wait(50), "station timeout")
        conn, peer = echo.accept()
        with conn:
            conn.settimeout(3)
            require(peer[0] == HUB, "unexpected source")
            with conn.makefile("rb") as stream:
                data = stream.read(33)
            require(len(data) == 32, "unexpected size")
            conn.sendall(data)
    print(site, "peer matched, mTLS observed, echo=32")


def fixture(gateway, source, token_hash, identity="device"):
    sys.path.insert(0, str(KIT/"collector"))
    from observer import Monitor
    now = int(time.time())
    row = dict(identity=identity, binding="one", bound=True, online=True, device_active=True,
               gateway_agrees=True, ip=source, terms_ok=True, manual=None, remote_pause=False,
               duplicate=False, legacy_status="ineligible", v1=False, network_kind="datacenter",
               asn=64500, captures=[0,0])
    ctx = dict(at=now, gateway=gateway, v1_unchanged=True, wal_unchanged=True, rows={"a":row})
    prefix = dict(prefix=source+"/32", country="SG", kind="datacenter", asn=64500,
                  source="fixture", observed_at=now-1, valid_until=now+3600)
    directory = dict(version=1, dataset_version=1, entries=[prefix])
    pilot = dict(binding="one", identity=identity, token_hash=token_hash)
    config = dict(start=now, end=now+604800, geo_shadow=True, gateway=gateway, pilots={"a":pilot})
    work = Path.cwd()
    for name, data in (("config", config), ("directory", directory), ("context", ctx)):
        (work/(name+".json")).write_text(json.dumps(data))
    return Monitor(work, work, work/"context.json")


def verify_sites(gateway, outage):
    auth = secrets.token_hex(32)
    work = Path.cwd()
    monitor = fixture(gateway, HUB, drill.sha(auth.encode()))
    pins = {ssl.PEM_cert_to_DER_cert((KEYS/(s+"-client.crt")).read_text()):s for s in STATIONS}
    require(len(pins) == 2, "shared station certificate")

    def receive(req, action, header, body):
        site = pins[req.connection.getpeercert(binary_form=True)]
        require(req.client_address[0] == STATIONS[site], "station mismatch")
        source, = req.headers.get_all("X-Mew-Source", [])
        return 200, monitor.call(site, action, header, body, source, int(time.time()))

    def post(site, action, data, headers=None):
        return request(STATIONS[site], 9443, action, data, lab.client(KEYS, server=site), headers)

    with https("collector", receive):
        body = dict(version=1, family=4, identity="device", gateway=gateway, paused=False)
        status, tickets = retry(lambda: post("cp","challenge",body,{"Authorization":"Bearer "+auth}))
        require(status == 200, "challenge refused")
        if not outage:
            require(retry(lambda: post("www","observe",{"ticket":tickets["cp"]}))[0] == 403,
                    "cross-site ticket accepted")
        sites = ["cp"] if outage else list(STATIONS)
        for i, site in enumerate(sites):
            ticket = {"ticket":tickets[site]}
            require(post(site, "observe", ticket, {"X-Mew-Source":"198.51.100.42"})[0] == 200, "observe")
            require(post(site, "observe", ticket)[0] == 403, "replay accepted")
            monitor.tick(int(time.time()))
            data = json.loads((work/"latest.json").read_text())
            state = data["rows"]["a"]
            require(state["candidate"] == bool(i) and state["country"] == ("SG" if i else None)
                    and not state["dispatch"] and not state["credit"],
                    "incorrect shadow decision")
        if outage:
            # Establish that the guest is alive before checking its absent HTTPS service.
            with retry(lambda: socket.create_connection((STATIONS["www"],9447),timeout=5)) as peer:
                try:
                    post("www","observe",{"ticket":tickets["www"]})
                except ConnectionRefusedError:
                    peer.sendall(b"hold")
                else:
                    raise RuntimeError("second station unexpectedly available")
            monitor.tick(int(time.time()))
            state = json.loads((work/"latest.json").read_text())["rows"]["a"]
            require(not state["candidate"] and state["country"] is None and not state["dispatch"]
                    and not state["credit"] and monitor.counts["completed"] == 0, "failed open")
            print("second station unavailable, paired=0, no country, HOLD")
        else:
            require(monitor.counts["completed"] == 1, "wrong completion count")
            print("single proof withheld, paired=1, wrong site and replay denied, forged header ignored")
        require(not (work/"paths.json").exists(), "unexpected export")
        for site in sites:
            with socket.create_connection((STATIONS[site],9444), timeout=4) as conn:
                challenge = secrets.token_bytes(32)
                conn.sendall(challenge)
                conn.shutdown(socket.SHUT_WR)
                with conn.makefile("rb") as stream:
                    require(stream.read(33) == challenge, "echo failed")
    return dict(observation_sites=len(sites), paired=monitor.counts["completed"],
                country=state["country"], candidate=state["candidate"],
                dispatch=state["dispatch"], credit=state["credit"],
                export=(work/"paths.json").exists())


@contextmanager
def ledger_link(port=None, *, gateway=GATEWAY, ledger=LEDGER):
    """A fixed two-ended virtual wire. Both unmodified binaries still speak pinned TLS."""
    source = gateway if port else LO
    local = (ledger, 9445) if port else (LO, 0)
    other = (LO, port) if port else (ledger, 9445)

    class Wire(socketserver.BaseRequestHandler):
        def handle(self):
            import select
            if self.client_address[0] != source:
                return
            with socket.create_connection(other, timeout=4) as remote:
                self.request.settimeout(4)
                peers = {remote:self.request, self.request:remote}
                remaining = 65536
                while remaining > 0:
                    active = select.select(list(peers), [], [], 4)[0]
                    if not active:
                        return
                    for s in active:
                        chunk = s.recv(min(remaining,8192))
                        if not chunk:
                            return
                        peers[s].sendall(chunk)
                        remaining -= len(chunk)

    with lab.running(socketserver.ThreadingTCPServer(local, Wire)) as address:
        yield address[1]


def run_gateway(env):
    # Only the one adjacent guest can signal readiness on this virtual link.
    with retry(lambda: socket.create_connection((LEDGER,9446),timeout=4)) as signal:
        signal.settimeout(20)
        with ledger_link() as port:
            tls = lab.client(KEYS, server="ledger")
            for method, suffix, token, status in [
                    ("GET", "edges/authorized", secrets.token_hex(32), 401),
                    *(("POST", action, (KEYS/"ingest.token").read_text(), 403)
                      for action in ("reserve","finalize","release"))]:
                conn = http.client.HTTPSConnection(LO, port, context=tls, timeout=4)
                try:
                    conn.request(method, drill.INGEST+suffix, b"{}", {"Authorization":"Bearer "+token})
                    require(conn.getresponse().status == status, "remote isolation failed")
                finally:
                    conn.close()
            print("cross-host: invalid credential=401, reserve/finalize/release=403")
            probe = [KIT/"gateway/geo_gateway_probe",str(port)]
            result = [json.loads(subprocess.check_output(probe, env=env, cwd=KEYS, timeout=9))
                      for _ in range(2)]
            require(result[0] == result[1] and result[0]["v2"] == "geo_disabled", "probe drift")
            signal.sendall(hashlib.sha256(result[0]["gateway_id"].encode()).hexdigest().encode())
            signal.shutdown(socket.SHUT_WR)
            require(signal.recv(2) == b"ok", "ledger did not confirm")
    print("stable gateway, v1=0 v2=geo_disabled, edges=0")


def run_hub(env, outage):
    ledger = KEYS/"ledger"
    with drill.worker([KIT/"ledger/geo_readonly"],ledger,env) as info:
        before = standby.sha(ledger/"wal/ledger.wal")
        drill.verify_ingest(ledger,info["port"])
        with ledger_link(info["port"]), socket.socket() as signal:
            signal.bind((LEDGER,9446))
            signal.listen(1)
            signal.settimeout(45)
            conn, peer = signal.accept()
            with conn:
                require(peer[0] == GATEWAY, "wrong gateway peer")
                conn.settimeout(25)
                with conn.makefile("rb") as stream:
                    identity = stream.read(65).decode()
                require(len(bytes.fromhex(identity)) == 32, "missing identity")
                conn.sendall(b"ok")
        result = verify_sites(identity, outage)
    result["ledger_unchanged"] = standby.sha(ledger/"wal/ledger.wal") == before
    require(result["ledger_unchanged"], "WAL drift")
    print("RESULT " + json.dumps(result))
    print("WAL unchanged, writes denied=3, zero reservations and settlements")


if __name__ == "__main__":
    os.setgroups([])
    os.setgid(65532)
    os.setuid(65532)
    require(os.geteuid() == 65532, "unexpected identity")
    role = sys.argv[1]
    outage = Path("/outage").exists()
    require(Path("/role").read_text().strip() == role, "role mismatch")
    require(not any(line.split()[1] == "00000000" for line in
                    Path("/proc/net/route").read_text().splitlines()[1:]), "default route")
    expected = {"hub":3, "gateway":1, "cp":1, "www":1}[role]
    require(len(list(Path("/sys/class/net").iterdir())) == expected+1, "network count")
    env = standby.isolated_env(dict())
    if role == "gateway":
        run_gateway(env)
    elif role == "hub":
        run_hub(env, outage)
    elif role == "www" and outage:
        with socket.socket() as ready:
            ready.settimeout(45)
            ready.bind((STATIONS[role],9447))
            ready.listen(1)
            peer, address = ready.accept()
            with peer:
                peer.settimeout(8)
                require(address[0] == HUB and peer.recv(4,socket.MSG_WAITALL) == b"hold","wrong signal")
            print("guest online with observation service stopped")
    else:
        station(role)
