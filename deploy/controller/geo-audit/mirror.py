"""Synchronous two-site witness bridge. No account key, decision content or ledger."""
import argparse
import ctypes
import hashlib
import ipaddress
import json
import os
import pwd
import socket
import socketserver
import ssl
import stat
import struct
from pathlib import Path

TIMEOUT = 1.3
ZERO = bytes(32)


def roles(ids):
    if min(ids) <= 0 or len(set(ids)) != len(ids):
        raise ValueError("service identities must be distinct and non-root")


def peer_uid(peer):
    if hasattr(socket, "SO_PEERCRED"):
        return struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
    # macOS/BSD do not expose getpeereid in all CPython versions.
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    if ctypes.CDLL(None).getpeereid(peer.fileno(), ctypes.byref(uid), ctypes.byref(gid)):
        raise OSError("peer identity unavailable")
    return uid.value


def receive(peer, size):
    result = bytearray()
    while len(result) < size:
        data = peer.recv(size - len(result))
        if not data:
            raise ConnectionError("incomplete witness reply")
        result.extend(data)
    return bytes(result)


def expected(packet):
    if len(packet) != 73 or packet[0] not in (0, 1):
        raise OSError("invalid operation")
    if packet[0]:
        return hashlib.sha256(b"geo-review-chain-v1"+packet[9:]).digest()
    if packet[41:] != ZERO:
        raise OSError("noncanonical checkpoint")
    return packet[9:41]


def request(peer, packet):
    head = expected(packet)
    peer.sendall(packet)
    if head != receive(peer, 32):
        raise OSError("witness mismatch")
    return head


def unix(path, uid, packet):
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(TIMEOUT)
        peer.connect(str(path))
        if peer_uid(peer) != uid:
            raise OSError("unexpected witness identity")
        return request(peer, packet)


def tls(cert, key, trust, server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(cafile=trust)
    # Trust one explicit peer leaf, not every certificate issued by a shared CA.
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.pinned_peer = ssl.PEM_cert_to_DER_cert(Path(trust).read_text())
    return ctx


def verify(peer, ctx):
    if peer.getpeercert(binary_form=True) != ctx.pinned_peer:
        raise OSError("unexpected certificate")


class Remote:
    def __init__(self, address, ctx):
        self.address, self.ctx = address, ctx

    def __call__(self, packet):
        with socket.create_connection(self.address, timeout=TIMEOUT) as raw:
            with self.ctx.wrap_socket(raw, server_hostname=self.address[0]) as peer:
                verify(peer, self.ctx)
                return request(peer, packet)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        try:
            self.server.exchange(self.request)
        except OSError:
            # Never return partial success, request bytes or internal diagnostics.
            return


class Receiver(socketserver.TCPServer):
    def __init__(self, address, local, writer, ctx):
        self.local, self.writer, self.ctx = local, writer, ctx
        super().__init__(address, Handler)

    def exchange(self, raw):
        with self.ctx.wrap_socket(raw, server_side=True) as peer:
            verify(peer, self.ctx)
            peer.sendall(unix(self.local, self.writer, receive(peer, 73)))


class Relay(socketserver.UnixStreamServer):
    # Keep bounded admission for concurrent dashboard readers. Serialize
    # compare-and-append across both witnesses inside the single handler.
    request_queue_size = 64
    def __init__(self, path, caller, local, writer, remote):
        self.caller, self.local, self.writer, self.remote = caller, local, writer, remote
        parent = path.parent.lstat()
        if not path.is_absolute() or not stat.S_ISDIR(parent.st_mode) or parent.st_mode & 0o022:
            raise ValueError("unsafe socket parent")
        super().__init__(str(path), Handler)
        path.chmod(0o660)

    def exchange(self, peer):
        if peer_uid(peer) != self.caller:
            raise OSError("unexpected caller")
        packet = receive(peer, 73)
        expected(packet)
        # A single writer serializes checks and appends. Compare the local
        # prefix before advancing the remote. Never allow local-only success.
        unix(self.local, self.writer, b"\0"+packet[1:41]+ZERO)
        result = self.remote(packet)
        if packet[0] and unix(self.local, self.writer, packet) != result:
            raise OSError("split checkpoint")
        peer.sendall(result)


def finish(local, writer, remote, seq, previous, target, digest):
    """One offline forward step only. Require the remote to already be there."""
    if not 1 <= seq < 2**64 or any(len(v) != 32 for v in [previous, target, digest]):
        raise ValueError("invalid checkpoint")
    packet = b"\1" + (seq-1).to_bytes(8, "big") + previous + digest
    if expected(packet) != target:
        raise ValueError("unapproved transition")
    remote(b"\0" + seq.to_bytes(8, "big") + target + ZERO)
    unix(local, writer, packet)


def configured(config, repair=None):
    server = config["role"] == "receiver"
    if not server and config["role"] != "relay":
        raise ValueError("unknown role")
    writer = pwd.getpwnam(config["witness_user"]).pw_uid
    ids = [os.geteuid(), writer]
    if not server:
        caller = pwd.getpwnam(config["controller_user"]).pw_uid
        ids.append(caller)
    roles(ids)
    address = (str(ipaddress.IPv4Address(config["ip"])), config["port"])
    key = Path(config["key"])
    meta = key.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid != ids[0] or meta.st_mode & 0o077:
        raise ValueError("unsafe TLS key")
    context = tls(config["cert"], key, config["peer_cert"], server)
    local = Path(config["witness_socket"])
    if not local.is_absolute():
        raise ValueError("absolute socket required")
    if repair:
        if server:
            raise ValueError("repair is relay-only")
        seq, prior, head, digest = repair
        finish(local, writer, Remote(address, context), int(seq),
               bytes.fromhex(prior), bytes.fromhex(head), bytes.fromhex(digest))
        return None
    if server:
        return Receiver(address, local, writer, context)
    return Relay(Path(config["socket"]), caller, local, writer, Remote(address, context))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("config", type=Path)
    parser.add_argument("--finish", nargs=4, metavar=("SEQ","PREVIOUS","HEAD","DIGEST"))
    args = parser.parse_args()
    service = configured(json.loads(args.config.read_text()), args.finish)
    if service is not None:
        with service:
            service.serve_forever()
