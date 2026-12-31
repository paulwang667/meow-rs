"""Run a real, direct iroh data path and a mobile portal on an isolated account."""
import argparse
from contextlib import ExitStack
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import compose
from compose import ENGINE, Session, cli
import live_model as model
from live_model import project
import run
import topology as top

SRC = run.SOURCE


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def build(package, target, flags):
    env = os.environ.copy()
    env.update(CC_x86_64_unknown_linux_musl="x86_64-linux-musl-gcc",
               CXX_x86_64_unknown_linux_musl="x86_64-linux-musl-g++",
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="x86_64-linux-musl-gcc")
    data = subprocess.check_output(["cargo","test","--locked","--offline","--no-run",
        "--message-format=json-render-diagnostics","-p",package,*flags], cwd=SRC, env=env)
    binary, = [Path(item["executable"]).resolve() for item in map(json.loads,data.splitlines())
               if item.get("executable") and item["target"]["name"] == target and item["profile"]["test"]]
    return binary


def prepare(context, keys, args):
    shutil.copyfile(args.transport, context/"transport")
    for name in ("download.py","live_role.py"):
        shutil.copyfile(SRC/name, context/name)
    with (context/"Dockerfile").open("a") as out:
        out.write("COPY --chown=65532:65532 --chmod=0500 transport /app/transport\n"
                  "COPY --chown=65532:65532 --chmod=0400 live_role.py download.py /app/\n")
    subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256",
        "-nodes","-days","1","-subj","/CN=offline-origin","-addext","subjectAltName=IP:192.0.2.67",
        "-addext","extendedKeyUsage=serverAuth","-out","origin.crt","-keyout","origin.key"],
        cwd=keys, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)


class Browser(Session):
    def __init__(self, stack, root, env):
        self.role = "mobile"
        self.process = subprocess.Popen(["node",SRC/"portal.cjs"], env=env, cwd=root,
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        stack.callback(self.close)
        import select
        require(select.select([self.process.stdout],[],[],32)[0] and
                json.loads(self.process.stdout.readline()) == {"paired":True}, "mobile pairing failed")


    def finish(self, **expected):
        # Close the control pipe before waiting for Node's readline iterator and Chromium.
        output, _ = self.process.communicate(input="finish\n", timeout=25)
        require(self.process.returncode == 0 and json.loads(output) == expected, "browser teardown failed")


class Bridge:
    """Pass only real, authenticated device heartbeat messages to the local test router."""
    def __init__(self, stack, container, fixture):
        self.p = subprocess.Popen([*ENGINE,"exec","-i",container,"python3","-EsBu","/app/live_role.py",
                                   "heartbeat",run.MANIFEST],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        stack.callback(self.close)
        self.acks = []
        self.usage = []
        require(json.loads(self.p.stdout.readline()) == {"ready":True}, "heartbeat not ready")
        self.thread = threading.Thread(target=self.pump,args=(fixture,),daemon=True)
        self.thread.start()

    def pump(self, fixture):
        for line in self.p.stdout:
            beat = json.loads(line)
            require(beat["auth"] == "Bearer "+fixture["device_token"], "wrong test device")
            conn = http.client.HTTPConnection(fixture["addr"], timeout=3)
            try:
                conn.request("POST","/api/v1/account/edge-heartbeat",beat["body"],
                             {"Authorization":beat["auth"],"Content-Type":"application/json",
                              "x-meow-contribution":beat["contribution"]})
                response = conn.getresponse()
                data = response.read().decode()
                print(json.dumps(dict(status=response.status,body=data)),file=self.p.stdin,flush=True)
                if response.status == 200:
                    self.usage.append(json.loads(beat["contribution"]))
                    self.acks.append((json.loads(beat["body"]),json.loads(data)["paused"]))
            finally:
                conn.close()

    def close(self):
        self.p.terminate()
        self.p.wait(timeout=4)


def controller(stack, root, binary, edge, gateway):
    (root/"identities.json").write_text(json.dumps([edge,gateway]))
    env = {k:v for k,v in os.environ.items() if not k.upper().startswith("MEOW_") and not k.upper().endswith("PROXY")}
    env.update(MEOW_TEST_CLIENTS=str(root), MEOW_GEO_PILOT_DIR=str(root),
               MEOW_GEO_PATHS_FILE=str(root/"display.json"), TMPDIR=str(root), NO_PROXY="*")
    proc = subprocess.Popen([binary, "--ignored","--exact","regional_clients_controller"],
                            cwd=root,env=env,stdout=sys.stderr)
    def close():
        (root/"done").touch()
        try:
            require(proc.wait(timeout=6)==0,"account ledger or controller failed")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    stack.callback(close)
    for _ in range(100):
        if (root/"fixture.json").exists():
            break
        time.sleep(.05)
    fixture = json.loads((root/"fixture.json").read_text())
    require(fixture["addr"].split(":")[0] == "127.0.0.1", "unexpected listener")
    return fixture, env


def display(root, proof):
    policy = json.loads((root/"policy.json").read_text())
    require(policy["geo_dispatch"] is False and policy["geo_credit"] is False, "pilot open")
    paths = []
    if proof["evidence"]:
        paths.append(dict(policy["devices"][0], evidence_id=proof["evidence"], epoch=proof["epoch"],
            verified_at=proof["verified_at"], valid_until=proof["verified_at"]+300, country=proof["country"],
            kind=proof["kind"],egress_ip=top.SOURCE))
    data = dict(gateway_id=policy["gateway_id"],at=int(time.time()),paths=paths)
    (root/"writing").write_text(json.dumps(data))
    (root/"writing").rename(root/"display.json")


def wait_edge(edge, bridge, paused, streams, progress_since=None, resource=False):
    remote = paused and not resource
    for _ in range(155):
        state = edge.call("status")
        if (state["connected"] and state["running"] and state["remote_paused"] == remote and state["paused"] == paused
                and state["active_streams"] == streams and bridge.acks
                and (progress_since is None or model.progressed(progress_since,state))
                and bridge.acks[-1][1] == remote and bridge.acks[-1][0]["remote_paused"] == remote
                and bridge.acks[-1][0]["local_paused"] == (paused and resource)):
            return state
        time.sleep(.1)
    raise RuntimeError("no acknowledged heartbeat "+str((paused,streams,state,len(bridge.acks))))


def drill(name, compose_cmd, keys, args):
    ids = {role:cli(*compose_cmd,"ps","-q",role) for role in model.ADDR}
    compose.inspect(name,ids,model.ADDR,model.NETS)
    root = keys.parent/"account"
    root.mkdir(mode=0o700)
    with ExitStack() as stack:
        def start(role, *extra, files=None, **secret):
            params = {}
            if files is not None:
                params = dict(worker="live_role.py", material=dict(secret, **{f:(keys/f).read_text() for f in files}))
            return Session(stack,ids[role],role,keys,*extra,**params)

        ledger = start("ledger")
        origin = start("origin",files=["origin.crt","origin.key"])
        admission = secrets.token_hex(32)
        gw = start("gateway",files=["origin.crt","ledger.crt","ingest.token"],
                   key=(keys/"gateway.key").read_text(),admission=admission)
        edge = start("edge",files=["cp.crt","www.crt","pilot.token"],key=secrets.token_hex(32),admission=admission)
        eid, gid = edge.first["identity"], gw.first["identity"]
        if args.household:
            (root/"product-test").touch()
        fixture, env = controller(stack,root,args.controller,eid,gid)
        bridge = Bridge(stack,ids["edge"],fixture)
        probe = gw.call(eid)["probe"]
        require(probe.pop("identity") == hashlib.sha256(gid.encode()).hexdigest(), "gateway identity drift")
        cfg = dict(version=1, gateway_id=gid, key_path="key", relay_urls=[], controller_url="http://127.0.0.1:18888",
                   edge_id=eid,report_token="",device_token=fixture["device_token"],owner_id="owner-e2e",
                   subject_id="subj-e2e",agreement_version="test",terms_version="test")
        edge.call(gid+"\n"+json.dumps(cfg))
        wait_edge(edge,bridge,False,0)
        if args.resource:
            (root/"resource-test").touch()
        browser = Browser(stack,root,env)
        applied = bridge.usage[-1]["applied"]
        require(applied["daily_mib"] == 12 and applied["download_kib"] == 2048, "limits not applied")
        collector = start("collector",gid,eid)
        stations = [start(site) for site in top.STATIONS]
        def observe(phase):
            edge.call("observe")
            result = collector.call(phase)
            proof = result.pop("proof")
            top.check(result,phase)
            display(root,proof)
            browser.call("held" if phase=="paused" else "verified")
            print(phase, result, flush=True)
            return proof

        first = observe("dual")
        opened = gw.call("start")
        before = wait_edge(edge,bridge,False,2)
        print("HTTPS active",opened,before,flush=True)
        click = edge.call("pressure") if args.resource else browser.call("pause")
        held = wait_edge(edge,bridge,True,0,resource=args.resource)
        stopped = gw.call("paused")
        require(held["bytes_relayed"] > before["bytes_relayed"], "no active transfer while waiting")
        print("acknowledged",stopped,held,flush=True)
        events = [["/meta",0],["/meta",0],["/export.csv",0]]
        require(origin.call("check")["events"] == events, "unexpected origin access")
        require(observe("paused")["evidence"] is None,"proof survived pause")
        deadline = time.monotonic()+16
        while True:
            require(time.monotonic() < deadline, "stale edge status")
            last = edge.call("status")
            if last["updated_ts_ms"]-held["updated_ts_ms"] >= 10000:
                break
            require(last["paused"] and last["bytes_relayed"] == held["bytes_relayed"], "pause drift")
            time.sleep(.25)
        model.flat(held,last,remote=not args.resource)
        require(origin.call("check")["events"] == events, "origin reached during pause")
        resume = edge.call("clear") if args.resource else browser.call("resume")
        ready = wait_edge(edge,bridge,False,0)
        second = observe("resumed")
        require(model.renewed(first,second), "missing fresh evidence")
        complete = gw.call("resume")
        require(complete["resumed_at"] == stopped["received"], "range offset drift")
        final = wait_edge(edge,bridge,False,0,progress_since=ready)
        require(final["bytes_relayed"] > held["bytes_relayed"],"no resumed traffic")
        charged = bridge.usage[-1]["daily_bytes"]
        require(0 < charged <= (12 << 20), "missing or excessive contribution usage")
        events.append(["/export.csv",stopped["received"]])
        origin.finish(events=events)
        for site in stations:
            site.finish(echoes=2,observed=2)
        collector.finish(closed=True)
        edge.call("closing")
        gw.finish(closed=True)
        edge.finish(closed=True)
        ledger.finish(counters_unchanged=True,wal_unchanged=True)
        browser.finish(closed=True)
        return dict(applied=applied,charged=charged,start=opened,stop=stopped,resume=complete,probe=probe,acks=len(bridge.acks),fresh_proof=True,
                    verified_at=[first["verified_at"],second["verified_at"]],origin_requests=len(events),
                    origin_reachable_from_gateway=False,wal_unchanged=True,
                    pause_ms=held["updated_ts_ms"]-click["at"], resume_ms=ready["updated_ts_ms"]-resume["at"],
                    flat_ms=last["updated_ts_ms"]-held["updated_ts_ms"],bytes=[s["bytes_relayed"] for s in
                    [before,held,last,final]],active=[before["active_streams"],held["active_streams"]],
                    dispatch=False,credit=False,real_regions=0,household=args.household,resource=args.resource)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cache",required=True,type=Path)
    p.add_argument("--kit",required=True,type=Path)
    p.add_argument("--household",action="store_true",help="use household pause with a synthetic standby")
    p.add_argument("--resource",action="store_true",help="inject appliance resource hold instead of portal pause")
    args = p.parse_args()
    require(not (args.household and args.resource),"select one pause source")
    args.mode = "docker"
    args.controller = build("meow-controller","e2e_accounts",["--test","e2e_accounts"])
    args.transport = build("meow-iroh","meow_iroh",["--release","--target","x86_64-unknown-linux-musl","--lib"])
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="geo-live-") as folder:
        report = compose.rehearse(Path(folder).resolve(),args,sys.modules[__name__])
    print(json.dumps(report))
