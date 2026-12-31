"""HTTPS adapter shared by isolated Android binding checks."""

import http.client
import http.server
import json
import time
from pathlib import Path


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
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self.send_error(400)
        if not 0 < size < 4096:
            return self.send_error(400)
        data = self.rfile.read(size)
        headers = {"Content-Type": "application/json"}
        join = self.path == "/api/v1/account/android-bind"
        manage = self.path == "/api/v1/account/android-device"
        try:
            payload = json.loads(data)
        except ValueError:
            return self.send_error(400)
        if not isinstance(payload, dict):
            return self.send_error(400)
        action = payload.get("action") if manage else None
        if manage:
            if (
                action not in ("recover", "unregister")
                or not self.server.token
                or self.headers.get("Authorization") != "Bearer " + self.server.token
            ):
                return self.send_error(403)
            if action == "recover" and self.server.reject_once:
                self.server.reject_once = False
                return self.send_error(401)
            headers["Authorization"] = self.headers["Authorization"]
        elif join:
            if payload.get("endpoint_id") != Path("peer").read_text():
                return self.send_error(403)
        elif (
            not self.server.binding_only
            and self.path == "/api/v1/account/edge-heartbeat"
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
                assert self.server.token == payload["credential"]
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
                self.server.beats.append(payload)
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
