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
    assert "dumped to" in shell("uiautomator", "dump", "/data/local/tmp/mewedge16.xml")
    xml = ET.fromstring(shell("cat", "/data/local/tmp/mewedge16.xml"))
    return [node for node in xml.iter("node") if node.get("package") == APP]


def find(text):
    return wait(lambda: next((n.attrib for n in screen() if text in n.get("text", "")), None), 14)


def tap(text):
    n = find(text)
    assert n["enabled"] == "true", text
    a, b, c, d = map(int, re.findall(r"\d+", n["bounds"]))
    at = time.monotonic()
    shell("input", "tap", str((a + c) // 2), str((b + d) // 2))
    return at


def launch():
    shell("am", "start", "-W", "-n", APP + "/org.mewedge.standby.LabActivity")


class Bridge(http.server.BaseHTTPRequestHandler):
    # No portal credentials. Optional fault injection drops committed replies.
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path != "/api/v1/billing/join/terms":
            return self.send_error(403)
        conn = http.client.HTTPConnection(self.server.addr, timeout=5)
        try:
            conn.request("GET", self.path)
            res = conn.getresponse()
            body = res.read()
        finally:
            conn.close()
        self.send_response(res.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        size = int(self.headers["Content-Length"])
        if not 0 < size < 4096:
            return self.send_error(400)
        data = self.rfile.read(size)
        headers = {"Content-Type": "application/json"}
        join = self.path == "/api/v1/account/android-bind"
        manage = self.path == "/api/v1/account/android-device"
        action = json.loads(data).get("action") if manage else None
        if manage:
            assert action in ("recover", "unregister")
            assert self.server.token and self.headers["Authorization"] == "Bearer " + self.server.token
            if action == "recover" and self.server.reject_once:
                self.server.reject_once = False
                return self.send_error(401)
            headers["Authorization"] = self.headers["Authorization"]
        elif join:
            if json.loads(data)["endpoint_id"] != Path("peer").read_text():
                return self.send_error(403)
        elif (
            self.path == "/api/v1/account/edge-heartbeat"
            and self.headers.get("Authorization") == "Bearer " + self.server.token
        ):
            if self.server.stalls:
                self.server.stalls -= 1
                print("Inject heartbeat timeout", 2 - self.server.stalls)
                time.sleep(6)
                self.close_connection = True
                return
            if self.server.unavailable:
                self.server.denied += 1
                return self.send_error(503)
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
                assert r["gateway_id"] == Path("gateway").read_text()
                assert not {
                    "account_id",
                    "wallet_token",
                    "report_token",
                    "admission",
                    "bootstrap",
                }.intersection(r)
                assert r["dispatch"] is False and r["credit"] is False
                assert r["device_token"].startswith("and-")
                self.server.token = r["device_token"]
                assert self.server.token == json.loads(data)["credential"]
                self.server.actions.append("bind")
                Path("joined").touch()
            elif manage:
                self.server.actions.append(action)
                assert "device_token" not in r
                assert r["dispatch"] is False and r["credit"] is False
                if action == "unregister":
                    assert r["unregistered"] is True
                else:
                    assert r["gateway_id"] == Path("gateway").read_text()
            else:
                self.server.beat_times.append(time.monotonic())
                self.server.beats.append(json.loads(data))
        else:
            print("controller", res.status, self.path, flush=True)
        self.send_response(res.status)
        if (
            res.status == 200
            and self.server.drop
            and (join or (action == "unregister" and self.server.actions.count(action) == 1))
        ):
            self.close_connection = True
            return
        if (join or action == "recover") and res.status == 200 and not self.server.binding_only:
            self.send_header("X-Meow-Lab-Admission", Path("admission").read_text())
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


def upgrade(config, *, retire=False):
    def version():
        return int(re.search(r"versionCode=(\d+)", shell("dumpsys", "package", APP)).group(1))

    previous = version()
    expected = previous + 1
    for apk in (
        (config.retire_to,)
        if retire
        else (config.reject_update, config.upgrade_to, config.reject_old_signer)
    ):
        if not apk:
            continue
        info = sp.check_output(["aapt2", "dump", "badging", apk], text=True)
        target = expected + int(apk == config.reject_old_signer)
        assert info.startswith(f"package: name='{APP}' versionCode='{target}'")
        result = sp.run(
            [*adb, "install", "--no-incremental", "-r", apk],
            check=False,
            timeout=30,
            text=True,
            capture_output=True,
        )
        if apk in (config.reject_update, config.reject_old_signer):
            assert (
                result.returncode
                and "INSTALL_FAILED_UPDATE_INCOMPATIBLE" in result.stdout + result.stderr
            )
            assert version() == (expected if apk == config.reject_old_signer else previous)
            print(
                "PASS refused old signer after rotation"
                if apk == config.reject_old_signer
                else "PASS refused unlinked signer"
            )
        else:
            result.check_returncode()
            assert version() == expected
            print("PASS in-place package update", previous, "->", expected)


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
    server.binding_only = config.binding_only
    server.actions = []
    server.drop = config.drop_replies
    server.reject_once = config.reject_recovery_once
    server.stalls = server.denied = 0
    server.unavailable = False
    server.token = ""
    server.beats = []
    server.beat_times = []
    portal = run("node", HERE / "invite.cjs")
    code = wait(lambda: Path("invite").read_text())
    assert re.fullmatch("inv-[0-9a-fA-F]{36}", code)
    tap("读取绑定协议版本")
    find("· 服务条款")
    tap("本机专属邀请码")
    sp.run([*adb, "shell"], input="input text " + code + "\n", text=True, check=True, timeout=10)
    shell("input", "keyevent", "KEYCODE_BACK")
    tap("我拥有")
    tap("确认绑定本机")
    if config.drop_replies:
        find("绑定待确认")
        if config.upgrade_to and config.binding_only:
            upgrade(config)
        else:
            shell("am", "force-stop", APP)
        launch()
        find("绑定待确认")
        tap("恢复绑定")
        if config.reject_recovery_once:
            find("恢复未获授权")
            assert not server.reject_once and server.actions == ["bind"]
            shell("am", "force-stop", APP)
            launch()
            find("绑定待确认")
            tap("恢复绑定")
            print("PASS transient recovery denial retained the pending identity")
        find("设备已绑定")
        assert server.actions == ["bind", "recover"]
        print("PASS lost binding reply, restart, same device recovered with no second invite redemption")
    find("设备已绑定")
    wait(lambda: Path("paired").exists())
    assert portal.wait(timeout=35) == 0
    print("PASS portal-issued binding", flush=True)
    shell("am", "force-stop", APP)
    launch()
    find("设备已绑定")

    def change_tls(directory):
        server.socket.context.load_cert_chain(directory / "cert.pem", directory / "key.pem")

    if config.cached_kill:
        pid = shell("pidof", APP)
        shell("input", "keyevent", "KEYCODE_HOME")

        def reclaimed():
            shell("am", "kill", APP)
            return pid not in shell("ps", "-A", "-o", "PID").split()

        wait(reclaimed, 18)
        launch()
        find("设备已绑定")
        assert pid and pid != shell("pidof", APP)
        assert any(n.get("text") == key for n in screen())
        assert "isForeground=true" not in shell("dumpsys", "activity", "services", APP)
        assert find("开始隔离转发")["enabled"] == "false"
        print("PASS cached process killed, fresh PID with same identity and no transfer")

    def unregister():
        if config.retire_to:
            change_tls(config.certdir)
            tap("注销本机")
            tap("确认注销")
            find("注销待确认")
            assert "unregister" not in server.actions
            change_tls(config.next_certdir)
            tap("重试注销")
            print("PASS retired TLS certificate refused on device API")
        elif config.system_stop:
            shell("svc", "wifi", "disable")
            wait(mobile_default, 10)
            tap("注销本机")
            tap("确认注销")
            find("注销待确认")
            assert "unregister" not in server.actions
            shell("am", "force-stop", APP)
            shell("svc", "wifi", "enable")
            launch()
            find("Wi-Fi 已验证")
            assert not any(n.get("text") == "开始隔离转发" for n in screen())
            print("PASS opt-out offline, held across process restart")
            tap("重试注销")
        else:
            tap("注销本机")
        tap("确认注销")
        if config.drop_replies:
            find("注销待确认")
            shell("am", "force-stop", APP)
            launch()
            find("注销待确认")
            assert not any(n.get("text") == "开始隔离转发" for n in screen())
            tap("重试注销")
            tap("确认注销")
        find("本机已注销")
        assert server.actions.count("unregister") == 1 + int(config.drop_replies)
        shell("am", "force-stop", APP)
        launch()
        find("等待绑定设备")
        assert (
            next(n.get("text") for n in screen() if re.fullmatch("[a-f0-9]{64}", n.get("text", "")))
            != key
        )
        conn = http.client.HTTPConnection(server.addr, timeout=5)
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
                {"Content-Type": "application/json", "Authorization": "Bearer " + server.token},
            )
            assert conn.getresponse().status == 401
        finally:
            conn.close()
        print("PASS withdrawal, old credential rejected, fresh local identity")

    if config.binding_only:
        assert not any("隔离转发" in n.get("text", "") for n in screen())
        assert "TransferService" not in shell("dumpsys", "package", APP)
        assert not server.beats
        print("PASS signed device binding persisted, no service or test admission")
        unregister()
        return
    tap("我拥有")
    tap("开始隔离转发")
    find("转发服务运行中")
    shell("input", "keyevent", "KEYCODE_HOME")

    def active():
        return "isForeground=true" in shell("dumpsys", "activity", "services", APP)

    def fresh_stream(cause, *, stalls=0, watch_only=False):
        tap("我拥有")
        before = len(server.beats)
        server.stalls = stalls
        start = tap("开始隔离转发")
        end = start + 25
        failures = {}
        while time.monotonic() < end:
            trace = []
            try:
                pair = download(ADDR, True, trace=trace, deadline=end)
            except (ConnectionError, TimeoutError) as exc:
                reason = trace[-1] + "/" + type(exc).__name__
                failures[reason] = failures.get(reason, 0) + 1
                time.sleep(min(0.25, max(0, end - time.monotonic())))
                continue
            elapsed = time.monotonic() - start
            assert not watch_only, "data during control outage"
            assert not server.stalls and len(server.beats) > before
            assert elapsed <= 25
            print(
                "PASS tap to verified TLS block",
                cause,
                round(elapsed, 3),
                "s",
                "first beat",
                round(server.beat_times[before] - start, 3),
                failures,
            )
            return pair
        beats = [(b["connected"], b["remote_paused"]) for b in server.beats[before:]]
        print("25s deadline", cause, failures, "foreground", active(), "connected/hold", beats)
        if watch_only:
            assert (
                not server.stalls
                and not beats
                and failures.get("open-failed/ConnectionRefusedError", 0) > 0
            )
            return start
        raise TimeoutError("no verified TLS block within 25s of tap")

    def meter_and_restore(client, response):
        policy = ("cmd", "netpolicy")

        def set_metered(value):
            # Android 15 netpolicy can exit -1 even on a successful update.
            # Require an exact read-back on the dedicated emulator for both transitions.
            proc = sp.run(
                [*adb, "shell", *policy, "set", "metered-network", "AndroidWifi", value],
                check=False,
                timeout=10,
            )
            if proc.returncode not in (0, 255):
                proc.check_returncode()
            expected = "none" if value == "undefined" else value
            wait(
                lambda: (
                    set(shell(*policy, "list", "wifi-networks").splitlines())
                    == {"AndroidWifi;" + expected}
                ),
                5,
            )

        initial = shell(*policy, "list", "wifi-networks").splitlines()
        assert initial and set(initial) == {"AndroidWifi;none"}
        try:
            at = time.monotonic()
            set_metered("true")
            wait(lambda: not active(), 5)
            verify_disconnect(client, response, at)
            find("请检查电源")
            assert "enabled" in shell("cmd", "wifi", "status").splitlines()[0].lower()
        finally:
            set_metered("undefined")
        find("Wi-Fi 已验证")
        assert not active() and find("开始隔离转发")["enabled"] == "false"
        print("PASS Wi-Fi metered transition closes active stream, no automatic restart")

    assert active()
    if config.upgrade_to:
        client, response = wait(lambda: download(ADDR, True))
        if config.startup_faults:
            launch()
            meter_and_restore(client, response)
            started = fresh_stream("old release", stalls=2, watch_only=True)
            client, response = wait(lambda: download(ADDR, True), 12)
            assert not server.stalls
            print("PASS baseline missed 25s, recovered after", round(time.monotonic() - started, 2))
        at = time.monotonic()
        upgrade(config)
        verify_disconnect(client, response, at)
        assert not active()
        launch()
        find("设备已绑定")
        assert any(n.get("text") == key for n in screen())
        assert find("开始隔离转发")["enabled"] == "false" and not active()
        assert server.actions == ["bind"]
        print("PASS active upgrade stopped stream, kept binding and cleared consent")
        tap("我拥有")
        tap("开始隔离转发")
        find("转发服务运行中")
        shell("input", "keyevent", "KEYCODE_HOME")
        assert active()
    if config.retire_to:
        client, response = wait(lambda: download(ADDR, True))
        launch()
        at = tap("立即停止")
        wait(lambda: not active(), 5)
        verify_disconnect(client, response, at)
        print("PASS overlap release accepted previous controller certificate")
        change_tls(config.next_certdir)
        client, response = fresh_stream("overlap release with new controller")
        at = time.monotonic()
        upgrade(config, retire=True)
        verify_disconnect(client, response, at)
        launch()
        find("上次转发中断")
        assert any(n.get("text") == key for n in screen())
        assert not active() and find("开始隔离转发")["enabled"] == "false"
        change_tls(config.certdir)
        fresh_stream("retired controller certificate", watch_only=True)
        wait(lambda: not active(), 4)
        find("授权等待超时")
        change_tls(config.next_certdir)
        client, response = fresh_stream("new certificate only")
        at = tap("立即停止")
        wait(lambda: not active(), 5)
        verify_disconnect(client, response, at)
        assert server.actions == ["bind"]
        unregister()
        return
    if config.background_seconds:
        start = time.monotonic()
        prior_beats = len(server.beats)
        count = 0
        shell("input", "keyevent", "KEYCODE_SLEEP")
        try:
            wait(lambda: "mWakefulness=Asleep" in shell("dumpsys", "power"), 8)
            while time.monotonic() - start < config.background_seconds:
                assert active()
                if count:
                    download(ADDR)
                else:
                    wait(lambda: download(ADDR) is None, 10)
                count += 1
                time.sleep(5)
            assert "mWakefulness=Asleep" in shell("dumpsys", "power")
            assert len(server.beats) - prior_beats >= 2
            print(
                f"PASS HOME and sleep {time.monotonic() - start:.1f}s, {count} verified downloads, {len(server.beats) - prior_beats} beats"
            )
        finally:
            shell("input", "keyevent", "KEYCODE_WAKEUP")
            shell("wm", "dismiss-keyguard")
    client, response = wait(lambda: download(ADDR, True))
    assert server.beats
    print("PASS persisted binding, foreground service, TLS over QUIC", flush=True)
    if config.lifecycle:
        for mode in ("light", "deep"):
            assert shell("cmd", "battery", "get", "ac") == "true"
            enabled = shell("cmd", "deviceidle", "enabled", mode)
            assert enabled in ("0", "1")
            try:
                if enabled == "0":
                    shell("cmd", "deviceidle", "enable", mode)
                at = time.monotonic()
                shell("cmd", "deviceidle", "force-idle", mode)
                wait(lambda mode=mode: shell("cmd", "deviceidle", "get", mode) == "IDLE", 5)
                wait(lambda: not active(), 5)
                print("PASS", mode, "Doze stopped foreground in", round(time.monotonic() - at, 2))
                verify_disconnect(client, response, at)
                assert shell("cmd", "battery", "get", "ac") == "true"
                assert shell("cmd", "deviceidle", "get", mode) == "IDLE"
            finally:
                shell("cmd", "deviceidle", "unforce")
                if enabled == "0":
                    shell("cmd", "deviceidle", "disable", mode)
                assert shell("cmd", "deviceidle", "enabled", mode) == enabled
                shell("input", "keyevent", "KEYCODE_WAKEUP")
                shell("wm", "dismiss-keyguard")
            launch()
            find("Wi-Fi 已验证")
            assert not active() and find("开始隔离转发")["enabled"] == "false"
            client, response = fresh_stream("manual after " + mode)
            shell("input", "keyevent", "KEYCODE_HOME")
        pid = shell("pidof", APP)
        at = time.monotonic()
        shell("am", "force-stop", APP)
        verify_disconnect(client, response, at)
        assert not active()
        launch()
        find("上次转发中断")
        assert pid and pid != shell("pidof", APP)
        assert any(n.get("text") == key for n in screen())
        assert not active() and find("开始隔离转发")["enabled"] == "false"
        print("PASS abrupt process loss, identity retained, no implicit consent")
        client, response = fresh_stream("manual after process loss")
        # The foreground service keeps the process foreground even under HOME.
        # BACKGROUND is not a valid trim injection for this process class.
        at = time.monotonic()
        shell("am", "send-trim-memory", APP, "RUNNING_CRITICAL")
        wait(lambda: not active(), 5)
        verify_disconnect(client, response, at)
        launch()
        find("系统内存紧张")
        assert not active() and find("开始隔离转发")["enabled"] == "false"
        print("PASS injected RUNNING_CRITICAL memory trim, session released")
        client, response = fresh_stream("manual after memory trim")
        at = tap("立即停止")
        wait(lambda: not active(), 5)
        verify_disconnect(client, response, at)
        unregister()
        return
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
    if config.metered:
        for cycle in range(config.metered_rounds):
            meter_and_restore(*fresh_stream("metered-" + str(cycle)))
        if config.startup_faults:
            client, response = fresh_stream("post-metered recovery", stalls=2)
            at = tap("立即停止")
            wait(lambda: not active(), 5)
            verify_disconnect(client, response, at)
            server.unavailable = True
            try:
                fresh_stream("no authorization", watch_only=True)
                wait(lambda: not active(), 4)
                find("授权等待超时")
                assert server.denied > 0
            finally:
                server.unavailable = False
            assert find("开始隔离转发")["enabled"] == "false" and not active()
            print("PASS startup timeout closed without forwarding or automatic restart")
    if config.system_stop:
        for cause in ("unplug", "notifications", "stop-app"):
            client, response = fresh_stream(cause)
            shell("input", "keyevent", "KEYCODE_HOME")
            assert active()
            at = time.monotonic()
            try:
                if cause == "unplug":
                    shell("cmd", "battery", "unplug", "-f")
                elif cause == "notifications":
                    shell("pm", "revoke", APP, "android.permission.POST_NOTIFICATIONS")
                else:
                    shell("am", "stop-app", APP)
                wait(lambda: not active(), 5)
                verify_disconnect(client, response, at)
            finally:
                if cause == "unplug":
                    shell("cmd", "battery", "reset", "-f")
                elif cause == "notifications":
                    shell("pm", "grant", APP, "android.permission.POST_NOTIFICATIONS")
            launch()
            find("Wi-Fi 已验证")
            assert find("开始隔离转发")["enabled"] == "false" and not active()
            print("PASS inactive after", cause, "and activity relaunch")
    unregister()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for option in ("gateway", "controller", "certdir"):
        parser.add_argument("--" + option, type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument("--upgrade-to", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--next-certdir", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--retire-to", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--reject-old-signer", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--reject-update", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--startup-faults", action="store_true")
    parser.add_argument("--cached-kill", action="store_true")
    parser.add_argument("--lifecycle", action="store_true")
    parser.add_argument("--system-stop", action="store_true")
    parser.add_argument("--reject-recovery-once", action="store_true")
    parser.add_argument("--drop-replies", action="store_true")
    parser.add_argument("--metered-rounds", type=int, choices=range(1, 7), default=1)
    parser.add_argument("--metered", action="store_true")
    parser.add_argument("--binding-only", action="store_true")
    parser.add_argument("--background-seconds", type=int, default=0)
    cfg = parser.parse_args()
    assert cfg.background_seconds == 0 or 20 <= cfg.background_seconds <= 240
    assert bool(cfg.retire_to) == bool(cfg.next_certdir)
    if cfg.retire_to:
        assert cfg.upgrade_to and not (
            cfg.binding_only or cfg.lifecycle or cfg.metered or cfg.system_stop or cfg.background_seconds
        )
    assert not (cfg.cached_kill and cfg.binding_only)
    assert not cfg.lifecycle or not (cfg.binding_only or cfg.system_stop or cfg.metered)
    assert not cfg.startup_faults or (cfg.metered and not cfg.binding_only)
    assert not cfg.reject_update or cfg.upgrade_to
    assert not cfg.reject_old_signer or (cfg.binding_only and cfg.upgrade_to)
    if cfg.upgrade_to:
        assert cfg.binding_only == cfg.drop_replies
    assert not cfg.reject_recovery_once or cfg.drop_replies
    if cfg.binding_only:
        APP = "org.mewedge.standby.binding"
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
        if not cfg.binding_only:
            shell("pm", "grant", APP, "android.permission.POST_NOTIFICATIONS")
        try:
            exercise(stack, cfg)
        finally:
            shell("am", "force-stop", APP)
            shell("svc", "wifi", "enable")
