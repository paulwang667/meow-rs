"""Disposable loopback lab. No public binds, real credentials or gateway clients."""
import hashlib
import http.client
import http.server
import ipaddress
import json
import secrets
import socketserver
import ssl
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

if not Path(__file__).with_name("shadow.py").is_file():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "geo-shadow"))
from shadow import Reason

LOCAL = "127.0.0.1"
PREFIX = "/_mew/geo/v1/"
SITES = ("cp", "www")


def certificates(root, *, ledger=False):
    """Ephemeral, individually trusted leaves. No system trust-store changes."""
    if root.stat().st_mode & 0o077:
        raise ValueError("private temporary directory required")
    names = ("collector", "cp", "www", "cp-client", "www-client")
    for name in names + (("ledger",) if ledger else ()):
        usage = "clientAuth" if name.endswith("-client") else "serverAuth"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1", "-subj", "/CN=" + name,
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "extendedKeyUsage=" + usage, "-addext", "subjectAltName=IP:" + LOCAL,
            "-out", name + ".crt", "-keyout", name + ".key",
        ], cwd=root, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    return root


def client(keys, site=None, server="collector"):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations(keys/(server+".crt"))
    if site:
        tls.load_cert_chain(keys/(site+"-client.crt"), keys/(site+"-client.key"))
    return tls


def post(endpoint, action, body, token=None, headers=None, tls=None):
    port, trust = endpoint
    conn = http.client.HTTPSConnection(LOCAL, port, context=tls or trust, timeout=4)
    fields = dict(headers or {})
    if token:
        fields["Authorization"] = "Bearer " + token
    try:
        conn.request("POST", PREFIX + action, json.dumps(body), fields)
        response = conn.getresponse()
        return response.status, json.loads(response.read(1025))
    finally:
        conn.close()


@contextmanager
def running(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()


class HTTPS(http.server.HTTPServer):
    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(3)
        return self.tls.wrap_socket(sock, server_side=True), address


class Request(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        try:
            if self.path not in (PREFIX+"challenge", PREFIX+"observe"):
                raise Reason("bad_path")
            action = self.path[len(PREFIX):]
            n = int(self.headers.get("Content-Length", "0"))
            if not 0 < n <= 1024 or "Transfer-Encoding" in self.headers:
                raise Reason("bad_size")
            body = json.loads(self.rfile.read(n))
            if not isinstance(body, dict):
                raise Reason("bad_json")
            auth = self.headers.get("Authorization", "")
            if auth and (action != "challenge" or not auth.startswith("Bearer ")):
                raise Reason("credential_scope")
            status, payload = self.server.handle_post(self, action, auth, body)
        except Reason as error:
            status = 429 if str(error) == "cooldown" else 403
            payload = {"reason": str(error)}
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
            status, payload = 400, {"reason": "invalid_request"}
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@contextmanager
def endpoint(keys, name, handle, peers=()):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(keys/(name+".crt"), keys/(name+".key"))
    if peers:
        tls.verify_mode = ssl.CERT_REQUIRED
        for peer in peers:
            tls.load_verify_locations(peer)
    trust = client(keys, server=name)
    server = HTTPS((LOCAL, 0), Request)
    server.tls = tls
    server.handle_post = handle
    with running(server) as address:
        yield address[1], trust


def collector(keys, monitor, clock):
    if monitor.cfg.get("p2_export"):
        raise ValueError("lab forbids path export")
    peers = {keys/(site+"-client.crt"): site for site in SITES}
    pins = {hashlib.sha256(ssl.PEM_cert_to_DER_cert(p.read_text())).digest(): site
            for p, site in peers.items()}
    if len(pins) != 2:
        raise ValueError("distinct station identities required")

    def receive(request, action, auth, body):
        cert = request.connection.getpeercert(binary_form=True)
        site = pins[hashlib.sha256(cert).digest()]
        source, = request.headers.get_all("X-Mew-Source", [])
        ip = str(ipaddress.ip_address(source))
        return 200, monitor.call(site, action, auth, body, ip, clock())

    return endpoint(keys, "collector", receive, peers)


def station(keys, site, central):
    if site not in SITES:
        raise ValueError("unknown station")
    tls = client(keys, site)

    def forward(request, action, auth, body):
        if action == "challenge" and site != "cp":
            raise Reason("wrong_site")
        # Never pass any client-supplied routing or forwarding header through.
        source = request.client_address[0]
        return post(central, action, body, auth[7:], {"X-Mew-Source": source}, tls)

    return endpoint(keys, site, forward)


def echo(site, allowed, record):
    if site not in ("SG-O", "JP-O") or not allowed or any(
        not ipaddress.ip_address(ip).is_loopback or alias not in ("SG-A", "JP-B")
        for ip, alias in allowed.items()
    ):
        raise ValueError("expected exact lab peers")

    class Echo(socketserver.StreamRequestHandler):
        timeout = 2

        def handle(self):
            source = allowed.get(self.client_address[0], "denied")
            event = dict(event=secrets.token_hex(12), site=site, source=source, family=4,
                         started_ns=time.time_ns(), bytes=0)
            try:
                if source != "denied":
                    data = self.rfile.read(33)
                    if len(data) == 32:
                        self.wfile.write(data)
                        event["bytes"] = 32
            except OSError:
                pass
            finally:
                record(dict(event, ended_ns=time.time_ns()))

    return running(socketserver.TCPServer((LOCAL, 0), Echo))
