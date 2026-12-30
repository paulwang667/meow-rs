"""Run a local, short-lived account workflow against three fresh server processes."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request


@contextmanager
def serve(binary, directory):
    with subprocess.Popen([binary, "serve", directory], stdout=subprocess.PIPE, text=True) as p:
        try:
            url = p.stdout.readline().strip()
            assert url.startswith("http://127.0.0.1:")
            keys = json.loads((directory / "access.json").read_text())

            def call(role, body=None, status=200, path="/api/accounts/sg-01"):
                request = urllib.request.Request(
                    url + path, None if body is None else json.dumps(body).encode(),
                    headers={"Authorization": "Bearer " + keys[role], "Content-Type": "application/json"},
                )
                try:
                    response = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=5)
                except urllib.error.HTTPError as error:
                    response = error
                with response:
                    result = json.load(response)
                    if status:
                        assert response.status == status, (response.status, status)
                    return result

            yield call
        finally:
            p.terminate()
            p.wait(timeout=5)


def main(binary):
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        owner = "sg-01"
        with serve(binary, directory) as call:
            terms = call(owner, path="/api/terms")
            consent = {"op": "consent", "digest": terms["sha256"]}
            call("viewer", consent, 403)
            receipt = call(owner, consent)
            result = call("approver", {"op": "approve", "consent": receipt["consent"]})
            hold = {"op": "reserve", "approval": result["approval"], "points": 600}
            with ThreadPoolExecutor(2) as pool:
                results = list(pool.map(lambda t: call("gateway", dict(hold, trace=t), None), ["one", "two"]))
            assert sum(r.get("error") == "insufficient_balance" for r in results) == 1
            assert call(owner)["available"] == 400
        with serve(binary, directory) as call:
            assert call(owner)["hold"] == 600
            frozen = call("risk", {"op": "freeze", "case_id": "incident-1"})
            assert (frozen["available"], frozen["balance"], frozen["hold"]) == (0, 1000, 0)
        with serve(binary, directory) as call:
            assert call(owner)["frozen"] == "incident-1"
            call("gateway", dict(hold, trace="three"), 409)
            thawed = call("risk", {"op": "thaw", "case_id": "incident-1"})
            assert thawed["available"] == 1000 and thawed["approval"] is None
            call("gateway", dict(hold, trace="four"), 409)
            report = call("viewer", path="/api/overview")
            assert len(report["holds"]) == 1 and report["holds"][0]["status"] == "frozen"
            assert report["credit_enabled"] is False and report["dispatch_enabled"] is False
    print("PASS: concurrency, two restarts, freeze, thaw, stale approval, no credit or dispatch")


if __name__ == "__main__":
    main(sys.argv[1])
