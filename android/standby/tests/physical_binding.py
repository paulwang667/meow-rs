"""Host side of an isolated Android binding or fixed-destination trial."""

import argparse
import http.client
import json
import os
import re
import secrets
import shutil
import subprocess as sp
import sys
import tempfile
from contextlib import ExitStack, chdir, contextmanager
from pathlib import Path

from binding_bridge import Bridge

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "deploy/resident"))
from fixture import serve, wait


@contextmanager
def session(controller, tls, peer, *, trial_gateway=None):
    """By default, no gateway. Only an explicit trial enables test heartbeats."""
    if not __debug__ or not re.fullmatch("[0-9a-f]{64}", peer):
        raise ValueError("expected assertions enabled and a public Android endpoint ID")
    controller, tls = controller.resolve(strict=True), tls.resolve(strict=True)
    if trial_gateway is not None:
        trial_gateway = trial_gateway.resolve(strict=True)
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.lower().startswith("meow_") and not k.lower().endswith("proxy")
    }
    with ExitStack() as stack:
        root = os.path.abspath(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(chdir(root))
        env.update(
            TMPDIR=root,
            MEOW_TEST_CLIENTS=root,
            MEOW_GEO_PILOT_DIR=root,
            MEOW_GEO_PATHS_FILE=os.path.abspath("display.json"),
        )
        for name in ("cert.pem", "key.pem"):
            shutil.copyfile(tls / name, name)
        Path("peer").write_text(peer)
        Path("product-test").touch()

        def run(*cmd):
            proc = sp.Popen(cmd, env=env)

            def stop():
                Path("done").touch()
                try:
                    assert proc.wait(timeout=10) == 0
                except sp.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except sp.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
                    raise

            stack.callback(stop)
            return proc

        if trial_gateway is None:
            # Binding only needs a public placeholder. No private gateway key.
            gateway = "58" + "66" * 31
            Path("gateway").write_text(gateway)
        else:
            Path("physical").touch()
            Path("admission").write_text(secrets.token_hex(32))
            run(trial_gateway, "--ignored", "--exact", "standby_gateway")
            gateway = wait(lambda: Path("gateway").read_text())
        Path("identities.json").write_text(json.dumps(["ab" * 32, gateway]))
        run(controller, "--ignored", "--exact", "regional_clients_controller")
        addr = json.loads(wait(lambda: Path("fixture.json").read_text()))["addr"]
        assert re.fullmatch(r"127\.0\.0\.1:\d+", addr)
        policy = json.loads(Path("policy.json").read_text())
        assert policy["geo_dispatch"] is False and policy["geo_credit"] is False
        bridge = serve(("127.0.0.1", 0), Bridge)
        stack.callback(bridge.server_close)
        stack.callback(bridge.shutdown)
        bridge.addr, bridge.binding_only = addr, trial_gateway is None
        bridge.beats, bridge.beat_times = [], []
        bridge.stalls, bridge.unavailable = 0, False
        bridge.drop = bridge.reject_once = False
        bridge.token, bridge.actions = "", []
        portal = run("node", HERE / "invite.cjs")
        code = wait(lambda: Path("invite").read_text())
        assert re.fullmatch("inv-[0-9a-fA-F]{36}", code)
        yield bridge, code
        assert portal.wait(timeout=10) == 0 and Path("paired").exists()
        assert bridge.actions == ["bind", "unregister"]
        conn = http.client.HTTPConnection(addr, timeout=5)
        try:
            beat = {
                "connected": False,
                "local_paused": True,
                "remote_paused": True,
                "uptime_secs": 0,
                "bytes_relayed": 0,
                "active_streams": 0,
            }
            conn.request(
                "POST",
                "/api/v1/account/edge-heartbeat",
                json.dumps(beat),
                {"Content-Type": "application/json", "Authorization": "Bearer " + bridge.token},
            )
            assert conn.getresponse().status == 401
        finally:
            conn.close()
    print("PASS portal, bind, unregister, revoked credential 401, unchanged ledger")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("controller", type=Path)
    parser.add_argument("tls", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if not sys.stdout.isatty():
        raise SystemExit("interactive terminal required")
    with session(args.controller, args.tls, input("Android public endpoint ID: ").strip()) as (
        server,
        _,
    ):
        print("Host loopback port:", server.server_port)
        print("Use the private invite file (do not log):", Path("invite").resolve())
        wait(lambda: Path("paired").exists(), 60)
        print("Portal confirmed. Unregister the device now.")
        wait(lambda: "unregister" in server.actions, 120)
