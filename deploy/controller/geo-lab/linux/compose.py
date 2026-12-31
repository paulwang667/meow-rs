"""Run the isolated five-container rehearsal, returning only sanitized evidence."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import subprocess
import tempfile
import uuid

import run
import guests
import topology as top

ENGINE = ["docker", "--context", "desktop-linux"]


def cli(*args, timeout=40):
    return subprocess.check_output(args, timeout=timeout, text=True).strip()


class Session:
    """Keep credentials and tickets out of command lines, environment, images and mounts."""
    def __init__(self, stack, container, role, keys, *args, worker="role.py", material=None):
        self.role = role
        self.process = subprocess.Popen(
            [*ENGINE, "exec", "-i", container, "python3", "-EsBu", "/app/"+worker, role, run.MANIFEST, *args],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        stack.callback(self.close)
        self.first = self.call(json.dumps(top.payload(keys, role) if material is None else material))

    def call(self, command):
        print(command, file=self.process.stdin, flush=True)
        if not select.select([self.process.stdout], [], [], 22)[0]:
            raise TimeoutError(self.role)
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError(self.role+" failed before reporting")
        return json.loads(line)

    def finish(self, **expected):
        actual = self.call("finish")
        if self.process.wait(timeout=6) or actual != expected:
            raise RuntimeError(self.role+" failed final checks")
        return actual

    def close(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdout.close()


def inspect(name, ids, addresses=top.ADDR, subnets=top.SUBNETS):
    nets = json.loads(cli(*ENGINE, "network", "inspect", *(name+"_"+n for n in subnets)))
    if len(nets) != len(subnets) or not all(n["Internal"] and n["Driver"] == "bridge" for n in nets):
        raise ValueError("unexpected network driver or external route")
    info = json.loads(cli(*ENGINE, "inspect", *ids.values()))
    if len(info) != len(addresses) or len({item["Id"] for item in info}) != len(addresses):
        raise ValueError("expected distinct containers")
    for role, item in zip(ids, info):
        if not item["State"]["Running"]:
            raise ValueError("stopped service")
        top.inspect_service(name, role, item, addresses)


def drill(name, compose, keys):
    ids = {role:cli(*compose, "ps", "-q", role) for role in top.FILES}
    inspect(name, ids)
    with ExitStack() as stack:
        def start(role, *args):
            session = Session(stack, ids[role], role, keys, *args)
            if role != "gateway" and session.first.get("ready") is not True:
                raise RuntimeError(role+" not ready")
            return session

        ledger = start("ledger")
        gateway = start("gateway")
        identity = gateway.first.pop("identity")
        collector = start("collector", identity)
        for role in ids:
            cli(*ENGINE, "exec", ids[role], "python3", "-EsBu", "/app/role.py", role, run.MANIFEST,
                "isolation")
        cp = start("cp")
        www = start("www")
        www.finish(echoes=0, observed=0)
        cli(*compose, "stop", "-t", "1", "www")
        if cli(*ENGINE, "inspect", "--format", "{{.State.Running}}", ids["www"]) != "false":
            raise RuntimeError("www still running")
        results = {}
        for phase in ("single", "dual", "paused", "resumed"):
            if phase == "dual":
                cli(*compose, "start", "www")
                inspect(name, ids)
                www = start("www")
            gateway_step = gateway.call(phase)
            state = collector.call(phase)
            top.check(state, phase)
            results[phase] = dict(state, **gateway_step)
            print(phase, json.dumps(results[phase]), flush=True)
        gateway.finish(stable=True)
        stations = {}
        for session in (cp, www):
            counts = session.finish(echoes=2, observed=2)
            stations[session.role] = dict(counts, anonymous_tls_denied=session.first["anonymous_tls_denied"])
        collector.finish(closed=True)
        billing = ledger.finish(wal_unchanged=True, counters_unchanged=True)
        return dict(phases=results, stations=stations, ledger=billing, probe=gateway.first,
                    isolated_roles=len(ids), real_paths=0)


def rehearse(work, args, live=None):
    endpoint = cli(*ENGINE, "context", "inspect", "desktop-linux", "--format", "{{.Endpoints.docker.Host}}")
    if not endpoint.startswith("unix://"):
        raise ValueError("local Docker Desktop socket required")
    context = run.stage(work, args)
    for file in ("guest.py", "role.py", "topology.py"):
        shutil.copyfile(run.SOURCE/file, context/file)
    shutil.copyfile(run.SOURCE/"Dockerfile.compose", context/"Dockerfile")
    keys = work/"keys"
    keys.mkdir(mode=0o700)
    guests.issue(keys, dict(top.STATIONS, collector=top.CENTRAL))
    (keys/"pilot.token").write_text(secrets.token_hex(32))
    (keys/"pilot.sha256").write_text(run.standby.sha(keys/"pilot.token"))
    if live:
        live.prepare(context, keys, args)
    name = "meow-geo-"+uuid.uuid4().hex[:16]
    image = name+":offline"
    spec = work/"compose.yaml"
    spec.write_text(json.dumps((live or top).project(image), indent=2))
    compose = [*ENGINE, "compose", "--project-name", name, "--file", spec, "--env-file", "/dev/null"]
    cli(*compose, "config", "--quiet")
    print("isolated project", name, flush=True)
    cli(*ENGINE, "build", "--network", "none", "--pull=false", "-q", "-t", image, context, timeout=120)
    try:
        try:
            cli(*compose, "up", "-d", "--no-build", "--pull", "never")
            report = live.drill(name, compose, keys, args) if live else drill(name, compose, keys)
        finally:
            cli(*compose, "down", "--timeout", "2")
    finally:
        cli(*ENGINE, "image", "rm", image)
    for command in (["ps", "-aq"], ["network", "ls", "-q"]):
        if cli(*ENGINE, *command, "--filter", "label=com.docker.compose.project="+name):
            raise RuntimeError("temporary resources remain")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--render", action="store_true", help="print the credential-free Compose model and exit")
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--kit", type=Path)
    args = parser.parse_args()
    if args.render:
        print(json.dumps(top.project("meow-geo-preview:offline"), indent=2))
        raise SystemExit(0)
    if not args.cache or not args.kit:
        parser.error("--cache and --kit are required for the local rehearsal")
    args.mode = "docker"
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="geo-compose-") as folder:
        result = rehearse(Path(folder).resolve(), args)
    print(json.dumps(result, sort_keys=True))
