"""Opt-in canary companion. No proxy, arbitrary destination, redirects or billing credentials."""
import hashlib
import http.client
import json
import socket
import ssl
import sys
import time
from pathlib import Path

HOSTS = {"cp": "cp.ai4opc.com.cn", "www": "www.ai4opc.com.cn"}


def post(site, action, family, body, key=None):
    if (site, action) not in {("cp", "challenge"), ("cp", "observe"), ("www", "observe")}:
        raise ValueError("invalid destination")
    if key and (site, action) != ("cp", "challenge"):
        raise ValueError("invalid credential scope")
    host = HOSTS[site]
    af = {4: socket.AF_INET, 6: socket.AF_INET6}[family]
    addr = socket.getaddrinfo(host, 443, af, socket.SOCK_STREAM)[0][4]
    request = json.dumps(body).encode()
    if len(request) > 1024:
        raise ValueError("oversize")
    headers = {"Content-Type": "application/json", "Connection": "close"}
    if key:
        headers["Authorization"] = "Bearer " + key
    with socket.socket(af, socket.SOCK_STREAM) as tcp:
        tcp.settimeout(5)
        tcp.connect(addr)
        with ssl.create_default_context().wrap_socket(tcp, server_hostname=host) as tls:
            conn = http.client.HTTPSConnection(host, timeout=5)
            conn.sock = tls
            conn.request("POST", "/_mew/geo/v1/" + action, request, headers)
            response = conn.getresponse()
            if response.status not in (200, 403, 429):
                raise ValueError("unexpected status %d" % response.status)
            data = response.read(1025)
            if len(data) > 1024:
                raise ValueError("oversize response")
            return json.loads(data)


def run(cfg, paused):
    body = dict(version=1, family=cfg["family"], identity=cfg["identity"],
                gateway=cfg["gateway"], paused=paused)
    challenge = post("cp", "challenge", cfg["family"], body, cfg["token"])
    if "reason" in challenge:
        return challenge["reason"]
    for site in ("cp", "www"):
        result = post(site, "observe", cfg["family"], {"ticket": challenge[site]})
        if result.get("accepted") is not True:
            return result.get("reason", "failed")
    return "completed"


def local_pause(cfg):
    if cfg.get("witness_only"):
        return False  # operator probe only; the server excludes this role from all candidates
    root = Path.home()/".meow"
    status = json.loads((root/"edge-status.json").read_text())
    edge = json.loads((root/"edge.json").read_text())
    def fingerprint(text):
        return hashlib.sha256(text.encode()).hexdigest()
    if (fingerprint(status["edge_id"]) != cfg["identity"] or status["edge_id"] != edge["edge_id"]
            or fingerprint(edge["gateway_id"]) != cfg["gateway"] or not status["running"]
            or not status["connected"] or not 0 <= time.time()-status["updated_ts_ms"]/1000 < 10):
        return True
    return bool(status["paused"] or status.get("remote_paused", False))


if __name__ == "__main__":
    p = Path(sys.argv[1])
    if p.stat().st_mode & 0o077:
        raise SystemExit("expected private file")
    config = json.loads(p.read_text())
    watch = "--watch" in sys.argv[2:]
    while time.time() < config["end"]:
        try:
            print(run(config, local_pause(config)), flush=True)
        except (OSError, ValueError, KeyError, http.client.HTTPException) as exc:
            if not watch:
                raise SystemExit(type(exc).__name__) from None
            print(type(exc).__name__, flush=True)
        if not watch:
            break
        time.sleep(30)
