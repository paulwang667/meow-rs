"""Test-only finite workers for the edge, gateway and private origin."""
import errno
import http.server
import socket
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import role
import download
from guest import KIT, lab, require, standby
from role import command, respond
import topology as top

ROOT = Path("/tmp/live")


def wait_for(name):
    for _ in range(160):
        if Path(name).exists():
            return Path(name).read_text()
        time.sleep(0.05)
    raise RuntimeError("missing "+name)


def heartbeat():
    # No published service or route to the host. Relay one fixed API via docker exec pipes.
    class Beat(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            size = int(self.headers["Content-Length"])
            require(self.path == "/api/v1/account/edge-heartbeat" and 0 < size < 4096, "invalid heartbeat")
            respond(auth=self.headers["Authorization"], contribution=self.headers["x-meow-contribution"],
                    body=self.rfile.read(size).decode())
            line = json.loads(command())
            data = line["body"].encode()
            self.send_response(line["status"])
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with http.server.HTTPServer(("127.0.0.1",18888), Beat) as server:
        respond(ready=True)
        server.serve_forever()


def edge(peer):
    cfg = json.loads(command())
    require(cfg["gateway_id"] == peer and cfg["edge_id"] == wait_for("id"), "identity mismatch")
    Path("device.json").write_text(json.dumps(cfg))
    Path("peer").write_text(peer)
    respond(ready=True)
    while (action := command()) != "finish":
        state = json.loads(wait_for("edge-status.json"))
        if action in ("pressure","clear"):
            at=int(time.time()*1000)
            if action=="pressure":
                Path("pressure").touch()
            else:
                Path("pressure").unlink()
            respond(at=at)
            continue
        if action == "closing":
            Path("closing").touch()
            respond(closing=True)
            continue
        if action == "status":
            respond(**{k:state[k] for k in ("connected","running","remote_paused","paused",
                                            "active_streams","bytes_relayed","updated_ts_ms")})
            continue
        require(action == "observe" and state["connected"], "unexpected state")
        body = dict(version=1, family=4, identity=cfg["edge_id"], gateway=cfg["gateway_id"], paused=state["paused"])
        code, tickets = role.post("cp","challenge",body,True)
        if state["paused"]:
            require(state["paused"] and code == 403 and tickets["reason"] == "paused", "pause evidence failed")
        else:
            require(code == 200, "challenge failed")
            for site in top.STATIONS:
                role.observe(site,tickets)
        respond(paused=state["paused"])


def gateway(peer):
    Path("peer").write_text(peer)
    wait_for("listening")
    with socket.socket() as sock:
        sock.settimeout(2)
        require(sock.connect_ex((download.HOST,8443)) == errno.ENETUNREACH, "gateway direct route to origin")
    traffic = download.Traffic()
    with role.guest.ledger_link(**role.LINK) as port:
        first = role.probe(port)
        respond(probe=first)
        for action in ("start","paused","resume"):
            require(command() == action, "unexpected traffic phase")
            respond(**getattr(traffic, action)())
        require(command() == "finish", "unexpected end")
        require(role.probe(port) == first, "ledger authorization changed")


def main():
    role_name = sys.argv[1]
    require(os.geteuid() == 65532 and Path.cwd()==Path("/tmp"), "unsafe test user")
    require(not any(line.split()[1] == "00000000" for line in
                    Path("/proc/net/route").read_text().splitlines()[1:]), "default route")
    standby.verify(KIT, sys.argv[2])
    if role_name == "heartbeat":
        return heartbeat()
    keys = json.loads(command())
    expected = {"origin":{"origin.key","origin.crt"},
                "edge":{"key","admission","cp.crt","www.crt","pilot.token"},
                "gateway":{"key","admission","origin.crt","ledger.crt","ingest.token"}}
    require(set(keys) == expected[role_name], "unexpected credentials")
    ROOT.mkdir(mode=0o700)
    os.chdir(ROOT)
    role.KEYS.mkdir(mode=0o700)
    for name, value in keys.items():
        (role.KEYS/name if name in ("cp.crt","www.crt","pilot.token","ledger.crt","ingest.token")
         else Path(name)).write_text(value)
    if role_name == "origin":
        return download.serve()
    if role_name == "gateway":
        (role.KEYS/"gateway.key").write_text(keys["key"])
    Path("role").write_text(role_name)
    with subprocess.Popen(["/app/transport","--ignored","--exact","edge::compose_live::transport","--nocapture"],
                          stdin=subprocess.DEVNULL, stdout=sys.stderr) as proc:
        try:
            respond(identity=wait_for("id"))
            peer = command()
            (gateway if role_name == "gateway" else edge)(peer)
            Path("done").touch()
            require(proc.wait(timeout=6) == 0, "transport failed")
        finally:
            if proc.poll() is None:
                proc.kill()
    respond(closed=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
