"""Fixed-origin HTTP/1.1 download over the authenticated QUIC edge, without retries."""
import http.client
import http.server
import socket
import ssl
import threading
import time

import role
from guest import lab, require

HOST = "192.0.2.67"
# 8 MiB ASCII CSV report. Reproducible bytes so a truncated or duplicated range fails.
REPORT = b"".join(f"{i:08d},2026-12-31,{i:011d}\n".encode() for i in range(262144))
META = b'{"report":"export.csv"}'


def serve():
    events = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.client_address[0] != "192.0.2.66" or self.path not in ("/meta", "/export.csv"):
                return self.send_error(403)
            offset = 0
            data = REPORT if self.path == "/export.csv" else META
            if header := self.headers.get("Range"):
                offset = int(header.removeprefix("bytes=").removesuffix("-"))
                require(0 < offset < len(data), "invalid range")
            events.append([self.path, offset])
            self.send_response(206 if offset else 200)
            if offset:
                self.send_header("Content-Range", f"bytes {offset}-{len(data)-1}/{len(data)}")
            self.send_header("Content-Length", str(len(data)-offset))
            self.send_header("Content-Type", "text/csv" if data is REPORT else "application/json")
            self.end_headers()
            try:
                for i in range(offset, len(data), 16384):
                    self.wfile.write(data[i:i+16384])
                    if not offset and data is REPORT:
                        time.sleep(0.055)
            except (ConnectionError, ssl.SSLError):
                self.close_connection = True

    server = http.server.ThreadingHTTPServer((HOST,8443), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain("origin.crt","origin.key")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    with lab.running(server):
        role.respond(ready=True)
        while role.command() == "check":
            role.respond(events=events)
    role.respond(events=events)


def dial(expected=b"OK\n"):
    sock = socket.create_connection(("127.0.0.1",18080), timeout=6)
    with sock.makefile("rb", buffering=0) as stream:
        reply = stream.readline(16)
    if reply != expected or expected != b"OK\n":
        sock.close()
        require(reply == expected, f"unexpected gateway result {reply!r}")
        return
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations("origin.crt")
    return tls.wrap_socket(sock, server_hostname=HOST)


def get(sock, path, offset=0):
    header = f"Range: bytes={offset}-\r\n" if offset else ""
    sock.sendall(f"GET /{path} HTTP/1.1\r\nHost: {HOST}\r\n{header}\r\n".encode())
    res = http.client.HTTPResponse(sock)
    res.begin()
    require(res.status == (206 if offset else 200), "download failed")
    return res


class Traffic:
    def start(self):
        self.idle = dial()
        for _ in range(2):
            require(get(self.idle,"meta").read() == META, "keep-alive failed")
        self.sock = dial()
        res = get(self.sock,"export.csv")
        require(res.length == len(REPORT), "bad length")
        self.data = bytearray()
        self.ended = False

        def download():
            try:
                while chunk := res.read1(32768):
                    self.data.extend(chunk)
            except (ConnectionResetError, ssl.SSLEOFError):
                pass
            self.ended = True

        self.thread = threading.Thread(target=download, daemon=True)
        self.thread.start()
        for _ in range(60):
            if len(self.data) >= 131072:
                return dict(started=len(self.data), tls=self.idle.version())
            time.sleep(0.05)
        raise RuntimeError("no download progress")

    def paused(self):
        self.thread.join(timeout=4)
        n = len(self.data)
        require(self.ended and 0 < n < len(REPORT) and self.data == REPORT[:n], "wrong partial download")
        self.idle.settimeout(3)
        try:
            require(self.idle.recv(1) == b"", "keep-alive still receiving")
        except (ConnectionResetError, ssl.SSLEOFError):
            pass
        dial(b"PAUSED\n")
        return dict(received=n, incomplete=True, idle_closed=True, refused=True)

    def resume(self):
        try:
            get(self.idle,"meta")
        except (ConnectionError, ssl.SSLEOFError, http.client.RemoteDisconnected):
            pass
        else:
            raise RuntimeError("old connection recovered")
        self.idle.close()
        self.sock.close()
        n = len(self.data)
        with dial() as sock:
            res = get(sock,"export.csv",n)
            require(res.getheader("Content-Range") == f"bytes {n}-{len(REPORT)-1}/{len(REPORT)}", "bad range")
            require(self.data + res.read() == REPORT, "resumed bytes differ")
        return dict(resumed_at=n, verified=len(REPORT), status=206)
