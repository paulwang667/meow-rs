"""Temporary, fixed-destination traffic for Linux and Android tests only."""

import http.server
import json
import socket
import ssl
import threading
import time
from pathlib import Path

IP = "192.31.196.242"
BLOCK = bytes(range(256)) * 256


def serve(address, handler):
    server = http.server.ThreadingHTTPServer(address, handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("cert.pem", "key.pem")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path not in ("/small", "/stream"):
            return self.send_error(404)
        self.send_response(200)
        count = 1 if self.path == "/small" else 2048
        self.send_header("Content-Length", str(count * len(BLOCK)))
        self.end_headers()
        try:
            for _ in range(count):
                self.wfile.write(BLOCK)
                if count > 1:
                    time.sleep(0.05)
        except OSError:
            pass


def download(host, stream=False, *, trace=None, deadline=None):
    def stage(name):
        if trace is not None:
            trace.append(name)
        if deadline is None:
            return 6
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError(name)
        return min(6, left)

    ctx = ssl.create_default_context(cafile="cert.pem")
    with socket.create_connection(("127.0.0.1", 18080), timeout=stage("tcp")) as sock:
        sock.settimeout(stage("gateway"))
        reply = sock.recv(3, socket.MSG_WAITALL)
        if reply != b"OK\n":
            if trace is not None:
                trace.append({b"OFF": "no-session", b"ERR": "open-failed"}.get(reply, "closed"))
            raise ConnectionRefusedError("not admitted")
        sock.settimeout(stage("tls"))
        client = ctx.wrap_socket(sock, server_hostname=host)
    try:
        client.settimeout(stage("http"))
        client.sendall(
            b"GET /" + (b"stream" if stream else b"small") + b" HTTP/1.0\r\nHost: lab\r\n\r\n"
        )
        response = http.client.HTTPResponse(client)
        response.begin()
        client.settimeout(stage("payload"))
        assert response.status == 200 and response.read(len(BLOCK)) == BLOCK
        if stream:
            return client, response
        assert response.read() == b""
    except BaseException:
        client.close()
        raise
    client.close()


def wait(probe, seconds=25):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            result = probe()
            if result:
                return result
        except (TimeoutError, FileNotFoundError, ConnectionError):
            pass
        time.sleep(0.25)
    raise TimeoutError("fixture condition failed")


def closed(client, response):
    start = time.monotonic()
    try:
        while time.monotonic() - start < 10:
            if not response.read(len(BLOCK)):
                return
    except (ConnectionResetError, http.client.IncompleteRead, ssl.SSLEOFError):
        return
    finally:
        response.close()
        client.close()
    raise RuntimeError("stream still open")


# Linux fixture receives only health reports and heartbeats. No wallet or scheduling endpoints.
class Control(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        if self.headers.get("Authorization") != "Bearer " + Path("token").read_text():
            return self.send_error(401)
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        result = {"edge_id": Path("peer").read_text(), "dispatch": False, "credit": False}
        if self.path == "/api/v1/account/edge-heartbeat":
            result["paused"] = Path("hold").exists()
            if not Path("incomplete").exists():
                result["limits"] = {
                    "daily_mib": 4096,
                    "monthly_mib": 32768,
                    "upload_kib": 0,
                    "download_kib": 0,
                    "start_minute": 0,
                    "end_minute": 0,
                }
            data["usage"] = json.loads(self.headers["x-meow-contribution"])
            data["received"] = time.time()
            Path("next").write_text(json.dumps(data))
            Path("next").replace("beat")
        elif self.path == "/api/v1/account/resident-heartbeat":
            Path("health").write_text(data["health"])
        else:
            return self.send_error(404)
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    assert not any(
        line.split()[1] == "00000000" for line in Path("/proc/net/route").read_text().splitlines()[1:]
    )
    serve((IP, 8443), Origin)
    serve((IP, 18445), Control)
    print("ready", flush=True)
    for action in iter(input, "done"):
        if action == "start":
            client, response = wait(lambda: download(IP, True))
        elif action == "lost":
            response.close()
            client.close()
        elif action == "deny":
            try:
                download(IP)
            except ConnectionRefusedError:
                pass
            else:
                raise RuntimeError("unexpected transfer while held")
        elif action == "closed":
            closed(client, response)
            try:
                download(IP)
            except ConnectionRefusedError:
                pass
            else:
                raise RuntimeError("new stream was accepted")
        elif action == "resume":
            download(IP)
        elif action == "health":
            wait(lambda: Path("health").exists() and Path("beat").exists())
        else:
            raise RuntimeError("unexpected action")
        print(action, flush=True)
