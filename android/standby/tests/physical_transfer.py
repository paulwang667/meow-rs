"""Fixed-destination trial. All non-QUIC listeners remain on host loopback."""

import argparse
import http.client
import ipaddress
import os
import select
import socket
import sys
import threading
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from physical_binding import session

# isort: split
# physical_binding locates the shared resident fixture relative to the worktree.
from fixture import BLOCK, Origin, download, serve, wait


class CountedOrigin(Origin):
    def do_GET(self):
        self.server.requests.append(self.path)
        try:
            super().do_GET()
        finally:
            if self.path == "/stream":
                self.server.closed.set()


def private(address):
    ip = ipaddress.IPv4Address(address)
    if not any(
        ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise ValueError("private IPv4 only")
    return str(ip)


@contextmanager
def wifi_link(host, phone):
    # Only the named phone may reach the disposable QUIC listener. The gateway
    # separately authenticates its endpoint ID and one-run admission secret.
    host, phone = private(host), private(phone)
    if host == phone:
        raise ValueError("distinct phone and gateway required")
    stop = threading.Event()
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as lan,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as local,
    ):
        lan.bind((host, 18443))
        local.connect(("127.0.0.1", 18443))

        def pump():
            remote = None
            while not stop.is_set():
                for src in select.select([lan, local], [], [], 0.1)[0]:
                    packet, addr = src.recvfrom(65535)
                    if src is lan and addr[0] == phone:
                        remote = addr
                        local.send(packet)
                    elif src is local and remote:
                        lan.sendto(packet, remote)

        worker = threading.Thread(target=pump, daemon=True)
        worker.start()
        try:
            yield
        finally:
            stop.set()
            worker.join(timeout=2)


@contextmanager
def trial(controller, tls, peer, gateway, host, phone):
    with (
        session(controller, tls, peer, trial_gateway=gateway) as (bridge, code),
        ExitStack() as stack,
    ):
        origin = serve(("127.0.0.1", 0), CountedOrigin)
        stack.callback(origin.server_close)
        stack.callback(origin.shutdown)
        origin.requests = []
        origin.closed = threading.Event()
        stack.enter_context(wifi_link(host, phone))
        yield bridge, origin, code


def beat(bridge, start, paused, active):
    def check():
        for i in range(start, len(bridge.beats)):
            b = bridge.beats[i]
            if (
                b["connected"]
                and not b["local_paused"]
                and b["remote_paused"] is paused
                and b["active_streams"] == active
            ):
                return i + 1, b["bytes_relayed"]
        return None

    return wait(check, 25)


def mark(name):
    Path(name).touch()
    wait(lambda: Path(name + ".accepted").exists(), 12)
    return Path(name + ".tap").stat().st_mtime


def exercise(bridge, origin):
    wait(lambda: Path("paired").exists(), 60)
    beat(bridge, 0, False, 0)
    start = len(bridge.beats)
    client, response = download("127.0.0.1", True)
    received = [len(BLOCK)]
    closed = []

    def drain():
        try:
            while True:
                data = response.read(len(BLOCK))
                if not data:
                    break
                if data != BLOCK[: len(data)]:
                    return
                received[0] += len(data)
        except (ConnectionResetError, http.client.IncompleteRead):
            pass
        closed.append(time.monotonic())

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        beat(bridge, start, False, 1)
        assert not closed and received[0] > len(BLOCK)
        start = len(bridge.beats)
        tap = mark("pause")
        reader.join(timeout=16)
        assert closed and response.length and origin.closed.wait(4), "no verified early EOF"
        wall_offset = time.time() - time.monotonic()
        elapsed = closed[0] + wall_offset - tap
        assert 0 <= elapsed <= 15
        print(
            "Old stream closed", round(elapsed, 3), "s", received[0], "verified bytes", flush=True
        )
    finally:
        client.close()
        response.close()
    index, total = beat(bridge, start, True, 0)
    assert total > 0
    for _ in range(3):
        trace = []
        try:
            download("127.0.0.1", trace=trace)
        except ConnectionRefusedError:
            assert trace[-1] == "open-failed", trace
        else:
            raise AssertionError("new connection succeeded while held")
    end, later = beat(bridge, index, True, 0)
    assert origin.requests == ["/stream"] and total == later
    assert all(
        b["remote_paused"] and b["active_streams"] == 0 and b["bytes_relayed"] == total
        for b in bridge.beats[index - 1 : end]
    )
    wait(lambda: Path("pause.confirmed").exists(), 25)
    print(
        "Held, three rejected opens, no new origin request, unchanged count",
        total,
        "for",
        round(bridge.beat_times[end - 1] - bridge.beat_times[index - 1], 2),
        "s",
        flush=True,
    )
    start = len(bridge.beats)
    tap2 = mark("resume")

    # Wait for a successful body, not just the portal's accepted intent.
    def fresh():
        try:
            download("127.0.0.1")
            return True
        except ConnectionRefusedError:
            return False

    wait(fresh, 20)
    print("Fresh TLS body", len(BLOCK), "bytes in", round(time.time() - tap2, 3), "s", flush=True)
    assert origin.requests == ["/stream", "/small"]
    wait(lambda: Path("resume.confirmed").exists(), 35)
    wait(
        lambda: any(
            b["connected"]
            and not b["remote_paused"]
            and not b["local_paused"]
            and b["active_streams"] == 0
            and b["bytes_relayed"] > total
            for b in bridge.beats[start:]
        ),
        25,
    )
    for action in ("pause", "resume"):

        def stamp(suffix, key=action):
            return Path(key + "." + suffix).stat().st_mtime

        print(
            action,
            "tap to accepted/portal confirmation (s)",
            round(stamp("accepted") - stamp("tap"), 3),
            round(stamp("confirmed") - stamp("tap"), 3),
        )
    print("PASS stop and recovery. Stop the trial and unregister.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("controller", "gateway", "tls"):
        parser.add_argument("--" + key, type=Path, required=True)
    for key in ("host", "phone"):
        parser.add_argument("--" + key, type=private, required=True)
    args = parser.parse_args()
    if not sys.stdout.isatty():
        raise SystemExit("interactive terminal required")
    os.umask(0o077)
    with trial(
        args.controller,
        args.tls,
        input("Android public endpoint ID: ").strip(),
        args.gateway,
        args.host,
        args.phone,
    ) as (bridge, origin, _):
        print(
            "Map phone TCP 19467 and 19466 to loopback ports",
            bridge.server_port,
            origin.server_port,
        )
        print("Private invite file (do not log):", Path("invite").resolve())
        wait(lambda: Path("paired").exists(), 60)
        print(
            "Portal paired. Allow notifications, then confirm Wi-Fi and start the foreground trial."
        )
        wait(lambda: bridge.beats, 90)
        exercise(bridge, origin)
        wait(lambda: "unregister" in bridge.actions, 90)
