"""One finite test session per container. Private control via docker exec stdin only."""
import errno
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
import time

import guest
from guest import KIT, drill, lab, require, standby
import topology as top

KEYS = Path("/tmp/keys")
LINK = dict(ledger=top.ADDR["ledger"]["ledger"], gateway=top.ADDR["gateway"]["ledger"])
ENV = standby.isolated_env({})


def respond(**data):
    print(json.dumps(data), flush=True)


def command():
    line = sys.stdin.readline()
    require(line, "control stream ended")
    return line.strip()


def ledger():
    with drill.worker([KIT/"ledger/geo_readonly"], KEYS, ENV) as info:
        wal = KEYS/"wal/ledger.wal"
        before = standby.sha(wal)
        drill.verify_ingest(KEYS, info["port"])
        with guest.ledger_link(info["port"], **LINK):
            respond(ready=True)
            require(command() == "finish", "expected ledger stop")
    require(before == standby.sha(wal), "WAL changed")
    respond(wal_unchanged=True, counters_unchanged=True)


def collector(identity, edge="device"):
    require(len(bytes.fromhex(identity)) == 32, "missing probe identity")
    monitor = guest.fixture(identity, top.SOURCE, (KEYS/"pilot.sha256").read_text(), edge)
    pins = {ssl.PEM_cert_to_DER_cert((KEYS/(s+"-client.crt")).read_text()):s for s in top.STATIONS}
    require(len(pins) == 2, "duplicate station identity")

    def receive(req, action, header, body):
        site = pins[req.connection.getpeercert(binary_form=True)]
        if req.client_address[0] != top.ADDR[site]["return"]:
            raise lab.Reason("wrong_station")
        source, = req.headers.get_all("X-Mew-Source", [])
        return 200, monitor.call(site, action, header, body, source, int(time.time()))

    previous = None
    with guest.https("collector", receive, keys=KEYS, address=top.CENTRAL):
        respond(ready=True)
        while (phase := command()) != "finish":
            monitor.tick(int(time.time()))
            row = json.loads(Path("latest.json").read_text())["rows"]["a"]
            report = dict(paired=monitor.counts["completed"], observations=monitor.counts["observations"],
                          export=Path("paths.json").exists(),
                          **{k:row[k] for k in ("candidate", "country", "credit", "dispatch")})
            top.check(report, phase)
            if phase in ("dual", "resumed"):
                require(row["evidence"] and row["evidence"] != previous, "old proof reused")
                previous = row["evidence"]
            else:
                require(row["evidence"] is None, "retained proof")
            if edge != "device":
                report["proof"] = {k: row[k] for k in ("verified_at","epoch","evidence","kind","country")}
            respond(**report)
    respond(closed=True)


def station(site):
    addr = top.STATIONS[site]
    tls = lab.client(KEYS, site)
    count = {"echoes": 0, "observed": 0}
    # Ensure failure is at TLS, not a missing route or an HTTP error.
    try:
        guest.request(top.CENTRAL, 9443, "observe", {}, lab.client(KEYS))
    except ssl.SSLError as exc:
        require("CERTIFICATE_REQUIRED" in str(exc), "unexpected TLS failure")
    else:
        raise RuntimeError("missing client certificate accepted")

    def observe(req, action, auth, body):
        peer = req.client_address[0]
        if peer != top.SOURCE or (action == "challenge" and site != "cp"):
            raise lab.Reason("wrong_peer")
        headers = {"X-Mew-Source":peer}
        if auth:
            headers["Authorization"] = auth
        result = guest.request(top.CENTRAL, 9443, action, body, tls, headers)
        if action == "observe" and result[0] == 200:
            count["observed"] += 1
        return result

    class Echo(socketserver.StreamRequestHandler):
        timeout = 3

        def handle(self):
            if self.client_address[0] != top.SOURCE:
                return
            packet = self.rfile.read(33)
            if len(packet) == 32:
                self.wfile.write(packet)
                count["echoes"] += 1

    with guest.https(site, observe, keys=KEYS, address=addr), lab.running(socketserver.TCPServer((addr,9444),Echo)):
        respond(ready=True, anonymous_tls_denied=True)
        require(command() == "finish", "expected station stop")
    respond(**count)


def probe(port):
    tls = lab.client(KEYS, server="ledger")
    status = {}
    for route in ("edges/authorized", "reserve", "finalize", "release"):
        read = route == "edges/authorized"
        token = secrets.token_hex(32) if read else (KEYS/"ingest.token").read_text()
        conn = http.client.HTTPSConnection(guest.LO, port, context=tls, timeout=4)
        try:
            conn.request("GET" if read else "POST", drill.INGEST+route, b"{}", {"Authorization":"Bearer "+token})
            status[route] = conn.getresponse().status
            require(status[route] == (401 if read else 403), "ingest isolation failed")
        finally:
            conn.close()
    data = json.loads(subprocess.check_output([KIT/"gateway/geo_gateway_probe",str(port)],
                                               cwd=KEYS, env=ENV, timeout=10))
    identity = drill.sha(data.pop("gateway_id").encode())
    require(data == dict(v1=0, v2="geo_disabled", edges=0), "unsafe gateway")
    return dict(identity=identity, denied=status, **data)


def post(site, action, body, auth=False):
    headers = {"X-Mew-Source":"198.51.100.42", "X-Mew-Station":"bogus"}
    if auth:
        headers["Authorization"] = "Bearer "+(KEYS/"pilot.token").read_text()
    return guest.request(top.STATIONS[site], 9443, action, body, lab.client(KEYS, server=site), headers)


def observe(site, tickets):
    payload = {"ticket":tickets[site]}
    require(post(site,"observe",payload)[0] == 200, "observation failed")
    require(post(site,"observe",payload)[0] == 403, "replay accepted")
    with socket.create_connection((top.STATIONS[site],9444),timeout=4) as conn:
        challenge = secrets.token_bytes(32)
        conn.sendall(challenge)
        conn.shutdown(socket.SHUT_WR)
        with conn.makefile("rb") as stream:
            require(stream.read(33) == challenge, "invalid echo")


def gateway():
    with guest.ledger_link(**LINK) as port:
        first = probe(port)
        respond(**first)
        body = dict(version=1, family=4, identity="device", gateway=first["identity"], paused=False)
        for phase in ("single", "dual", "paused", "resumed"):
            require(command() == phase, "out of order")
            if phase in ("single", "resumed"):
                status, tickets = post("cp","challenge",body,True)
                require(status == 200, "challenge refused")
                observe("cp", tickets)
            if phase == "single":
                try:
                    post("www","observe",{"ticket":tickets["www"]})
                except (ConnectionRefusedError, TimeoutError, ConnectionResetError) as exc:
                    failure = type(exc).__name__
                except OSError as exc:
                    require(exc.errno == errno.EHOSTUNREACH, "unrelated network failure")
                    failure = "unreachable"
                else:
                    raise RuntimeError("stopped station reachable")
                respond(unavailable=failure)
            elif phase == "paused":
                code, reply = post("cp","challenge",dict(body, paused=True),True)
                require(code == 403 and reply["reason"] == "paused", "pause failed")
                respond(paused=True)
            else:
                require(post("cp","observe",{"ticket":tickets["www"]})[0] == 403, "wrong site accepted")
                observe("www", tickets)
                respond(confirmed=True)
        require(command() == "finish", "expected final probe")
        require(probe(port) == first, "probe drift")
    respond(stable=True)


def isolation(role):
    # Only known test endpoints. A refused port or timeout is not evidence of route isolation.
    blocked = {
        "gateway": [(top.CENTRAL, 9443)],
        "collector": [(LINK["ledger"], 9445)],
        "cp": [(LINK["ledger"], 9445)],
        "www": [(LINK["ledger"], 9445)],
        "ledger": [(top.CENTRAL, 9443)],
    }
    for address in blocked[role]:
        with socket.socket() as sock:
            sock.settimeout(2)
            require(sock.connect_ex(address) == errno.ENETUNREACH, "unexpected cross-network route")


if __name__ == "__main__":
    os.umask(0o077)
    role = sys.argv[1]
    require(os.geteuid() == 65532 and Path.cwd() == Path("/tmp"), "unsafe context")
    require(not any(line.split()[1] == "00000000" for line in
                    Path("/proc/net/route").read_text().splitlines()[1:]), "default route")
    standby.verify(KIT, sys.argv[2])
    if sys.argv[3:] == ["isolation"]:
        isolation(role)
        raise SystemExit(0)
    material = json.loads(sys.stdin.readline())
    require(set(material) == set(top.FILES[role]), "wrong role material")
    KEYS.mkdir(mode=0o700)
    for name, value in material.items():
        (KEYS/name).write_text(value)
    if role in top.STATIONS:
        station(role)
    elif role == "collector":
        collector(*sys.argv[3:])
    elif role == "gateway":
        gateway()
    else:
        ledger()
