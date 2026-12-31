"""Android 15 AVD, paired local controller, loopback gateway and private HTTPS origin."""

import argparse
import http.client
import http.server
import json
import os
import re
import secrets
import shutil
import subprocess as sp
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from contextlib import ExitStack
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "deploy/resident"))
from fixture import Origin, download, serve, wait

APP = "org.mewedge.standby.lab"
ADDR = "10.0.2.2"
serial = os.environ["ANDROID_SERIAL"]
assert re.fullmatch(r"emulator-\d+", serial)
adb = [os.environ["ADB"], "-P", os.environ["ANDROID_ADB_SERVER_PORT"], "-s", serial]


def shell(*args):
    return sp.check_output([*adb, "shell", *args], text=True, timeout=15).strip()


def screen():
    shell("uiautomator", "dump", "/data/local/tmp/mewedge16.xml")
    xml = ET.fromstring(shell("cat", "/data/local/tmp/mewedge16.xml"))
    return [node for node in xml.iter("node") if node.get("package") == APP]


def find(text):
    return wait(lambda: next((n.attrib for n in screen() if text in n.get("text", "")), None), 14)


def tap(text):
    n = find(text)
    assert n["enabled"] == "true", text
    a, b, c, d = map(int, re.findall(r"\d+", n["bounds"]))
    shell("input", "tap", str((a + c) // 2), str((b + d) // 2))


def launch():
    shell("am", "start", "-W", "-n", APP + "/org.mewedge.standby.LabActivity")


class Bridge(http.server.BaseHTTPRequestHandler):
    # The emulator sees only device join and heartbeat. No portal credentials.
    def log_message(self, *_):
        pass

    def do_POST(self):
        size = int(self.headers["Content-Length"])
        if not 0 < size < 4096:
            return self.send_error(400)
        data = self.rfile.read(size)
        headers = {"Content-Type": "application/json"}
        join = self.path == "/api/v1/billing/join"
        if join:
            if json.loads(data)["endpoint_id"] != Path("peer").read_text():
                return self.send_error(403)
        elif (
            self.path == "/api/v1/account/edge-heartbeat"
            and self.headers.get("Authorization") == "Bearer " + self.server.token
        ):
            headers.update(Authorization=self.headers["Authorization"])
            headers["x-meow-contribution"] = self.headers["x-meow-contribution"]
        else:
            return self.send_error(403)
        conn = http.client.HTTPConnection(self.server.addr, timeout=5)
        try:
            conn.request("POST", self.path, data, headers)
            res = conn.getresponse()
            body = res.read()
        finally:
            conn.close()
        if res.status == 200:
            r = json.loads(body)
            assert r["edge_id"] == Path("peer").read_text()
            if join:
                assert r["bootstrap"]["gateway_id"] == Path("gateway").read_text()
                self.server.token = r["device_token"]
                # Forward no account, wallet or reporting secrets to the app.
                safe = {
                    k: r[k]
                    for k in (
                        "edge_id",
                        "device_token",
                        "owner_id",
                        "subject_id",
                        "terms_version",
                        "agreement_version",
                    )
                }
                safe.update(
                    gateway_id=r["bootstrap"]["gateway_id"],
                    admission=Path("admission").read_text(),
                    dispatch=False,
                    credit=False,
                )
                body = json.dumps(safe).encode()
                Path("joined").touch()
            else:
                self.server.beats.append(json.loads(data))
        else:
            print("controller", res.status, self.path, flush=True)
        self.send_response(res.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def uid_stats():
    uid = re.search(r"uid:(\d+)", shell("cmd", "package", "list", "packages", "-U", APP)).group(1)
    assert "Forced poll" in shell("dumpsys", "netstats", "--poll")
    totals = [0, 0]
    transport = None
    for line in shell("dumpsys", "netstats", "detail").splitlines():
        if "ident=" in line:
            transport = None
            match = re.search(r"type=([01]),", line)
            if match and (" uid=" + uid + " ") in line and "tag=0x0" in line:
                transport = int(match.group(1))
        elif transport is not None and "st=" in line:
            totals[transport] += sum(map(int, re.findall(r"[rt]b=(\d+)", line)))
    return totals


def mobile_default():
    data = shell("dumpsys", "connectivity")
    active = re.search(r"Active default network: (\d+)", data)
    return active and re.search(r"network\{" + active.group(1) + r"\} .*ni\{MOBILE.* CONNECTED", data)


def verify_disconnect(client, response, at):
    # Network loss can discard QUIC CONNECTION_CLOSE. Drain any in-flight
    # prefix, reject later payload and require actual EOF/reset, not a timeout.
    client.settimeout(16)
    try:
        while response.read(16384):
            assert time.monotonic() - at < 5, "payload after Wi-Fi loss"
    except (ConnectionResetError, http.client.IncompleteRead):
        pass
    finally:
        response.close()
        client.close()
    assert time.monotonic() - at < 16, "stale gateway stream"
    print("Gateway observed EOF/reset after %.2fs" % (time.monotonic() - at), flush=True)


def exercise(stack, config):
    launch()
    key = next(n.get("text") for n in screen() if re.fullmatch("[a-f0-9]{64}", n.get("text", "")))
    Path("peer").write_text(key)
    Path("admission").write_text(secrets.token_hex(32))
    Path("emulator").touch()
    Path("product-test").touch()
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.lower().startswith("meow_") and not k.lower().endswith("proxy")
    }
    env.update(
        TMPDIR=os.getcwd(),
        MEOW_TEST_CLIENTS=os.getcwd(),
        MEOW_GEO_PILOT_DIR=os.getcwd(),
        MEOW_GEO_PATHS_FILE=os.path.abspath("display.json"),
    )

    def run(*cmd):
        proc = sp.Popen(cmd, env=env)

        def close():
            Path("done").touch()
            try:
                assert proc.wait(timeout=8) == 0
            except sp.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=5)
                raise

        stack.callback(close)
        return proc

    run(config.gateway, "--ignored", "--exact", "standby_gateway")
    gw = wait(lambda: Path("gateway").read_text())
    Path("identities.json").write_text(json.dumps(["ab" * 32, gw]))
    run(config.controller, "--ignored", "--exact", "regional_clients_controller")
    info = json.loads(wait(lambda: Path("fixture.json").read_text()))
    assert info["addr"].startswith("127.0.0.1:")
    for port, handler in [(18444, Origin), (18445, Bridge)]:
        server = serve(("127.0.0.1", port), handler)
        stack.callback(server.server_close)
        stack.callback(server.shutdown)
    server.addr = info["addr"]
    server.token = ""
    server.beats = []
    portal = run("node", HERE / "invite.cjs")
    code = wait(lambda: Path("invite").read_text())
    assert re.fullmatch("inv-[0-9a-fA-F]{36}", code)
    tap("本机专属邀请码")
    sp.run([*adb, "shell"], input="input text " + code + "\n", text=True, check=True, timeout=10)
    shell("input", "keyevent", "KEYCODE_BACK")
    tap("我拥有")
    tap("绑定测试设备")
    find("设备已绑定")
    wait(lambda: Path("paired").exists())
    assert portal.wait(timeout=6) == 0
    print("PASS portal-issued binding", flush=True)
    shell("am", "force-stop", APP)
    launch()
    find("设备已绑定")
    tap("我拥有")
    tap("开始隔离转发")
    find("转发服务运行中")
    shell("input", "keyevent", "KEYCODE_HOME")

    def active():
        return "isForeground=true" in shell("dumpsys", "activity", "services", APP)

    assert active()
    client, response = wait(lambda: download(ADDR, True))
    assert server.beats
    print("PASS persisted binding, foreground service, TLS over QUIC", flush=True)
    baseline = uid_stats()
    at = time.monotonic()
    shell("svc", "wifi", "disable")
    wait(lambda: not active(), 5)
    print("Service stopped after %.2fs" % (time.monotonic() - at), flush=True)
    verify_disconnect(client, response, at)
    wait(mobile_default, 10)
    assert "disabled" in shell("cmd", "wifi", "status").splitlines()[0].lower()
    time.sleep(3)
    now = uid_stats()
    assert now[1] > 0 and now[0] == baseline[0], (baseline, now)
    print("PASS mobile default, app UID mobile rx+tx delta", now[0] - baseline[0], flush=True)
    shell("svc", "wifi", "enable")
    launch()
    find("Wi-Fi 已验证")
    assert find("开始隔离转发")["enabled"] == "false"
    assert not active()
    try:
        download(ADDR)
    except ConnectionError:
        pass
    else:
        raise AssertionError("unexpected restart")
    print("PASS existing stream closed on Wi-Fi loss, explicit restart required", flush=True)
    tap("我拥有")
    tap("开始隔离转发")
    wait(lambda: download(ADDR) is None)
    client, response = wait(lambda: download(ADDR, True))
    tap("立即停止")
    at = time.monotonic()
    wait(lambda: not active(), 5)
    verify_disconnect(client, response, at)
    print("PASS manual restart, verified file and stop. dispatch=false credit=false")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for option in ("gateway", "controller", "certdir"):
        parser.add_argument("--" + option, type=lambda p: Path(p).resolve(), required=True)
    cfg = parser.parse_args()
    assert (
        shell("getprop", "ro.kernel.qemu") == "1"
        and shell("getprop", "ro.boot.qemu.avd_name") == "MewEdgeLab16"
    )
    assert "enabled" in shell("cmd", "wifi", "status").splitlines()[0].lower()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        stack.callback(os.chdir, os.getcwd())
        os.chdir(temp)
        for file in ["cert.pem", "key.pem"]:
            shutil.copyfile(cfg.certdir / file, file)
        shell("pm", "clear", APP)
        shell("pm", "grant", APP, "android.permission.POST_NOTIFICATIONS")
        try:
            exercise(stack, cfg)
        finally:
            shell("am", "force-stop", APP)
            shell("svc", "wifi", "enable")
