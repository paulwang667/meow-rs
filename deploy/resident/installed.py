"""Run the shipped arm64 binary on an internal-only Docker Desktop bridge."""

import argparse
import hashlib
import json
import secrets
import shutil
import subprocess as sp
import tempfile
import time
from pathlib import Path

from fixture import IP, wait

docker = ["docker", "--context", "desktop-linux"]
here = Path(__file__).resolve().parent


def engine(*args, **kw):
    return sp.check_output([*docker, *args], timeout=90, **kw).decode().strip()


assert engine(
    "context", "inspect", "desktop-linux", "--format", "{{.Endpoints.docker.Host}}"
).startswith("unix://")
parser = argparse.ArgumentParser()
for key in ["cache", "package", "gateway"]:
    parser.add_argument("--" + key, type=Path, required=True)
parser.add_argument("--recovery", action="store_true")
parser.add_argument("--soak-seconds", type=int, default=0)
args = parser.parse_args()
if not 0 <= args.soak_seconds <= 604800:
    parser.error("duration must be 0..604800 seconds")
duration = str(args.soak_seconds + 540)
name = "resident-" + secrets.token_hex(6)
image = name + ":local"


def stage(root):
    (root / "pkgs").mkdir()
    for manifest, source in [
        (here.parent / "controller/geo-lab/linux/alpine.sha256", args.cache),
        (args.package / "SHA256SUMS", args.package),
    ]:
        for line in manifest.read_text().splitlines():
            digest, file = line.split()
            if file.startswith(("pkgs/linux-", "pkgs/APKINDEX", "meow-resident-x86")):
                continue
            assert not Path(file).is_absolute() and ".." not in Path(file).parts
            shutil.copyfile(source / file, root / file)
            assert hashlib.sha256((root / file).read_bytes()).hexdigest() == digest
    assert (root / "install.sh").read_bytes() == (here / "install.sh").read_bytes()
    shutil.copyfile(args.gateway, root / "gw")
    shutil.copyfile(here / "fixture.py", root / "fixture.py")
    (root / "Dockerfile").write_text("""FROM scratch
ADD root.tgz /
COPY pkgs /offline
RUN apk --no-network --repositories-file /dev/null --no-progress --force-non-repository add /offline/*.apk
COPY --chmod=0555 gw fixture.py install.sh meow-resident-aarch64.tar.gz /lab/
RUN mkdir -p /var/lib/meow-resident && chown 65532:65532 /var/lib/meow-resident
USER 65532:65532
WORKDIR /tmp
CMD ["sleep","360"]
""")
    return hashlib.sha256((root / "meow-resident-aarch64.tar.gz").read_bytes()).hexdigest()


def test(compose, digest):
    gw, edge = [engine(*compose, "ps", "-q", r) for r in ["gateway", "edge"]]
    for cid in [gw, edge]:
        assert cid and "00000000" not in [
            line.split()[1] for line in engine("exec", cid, "cat", "/proc/net/route").splitlines()[1:]
        ]
        assert engine("exec", cid, "id", "-u") == "65532"

    def put(cid, path, data):
        if isinstance(data, str):
            data = data.encode()
        engine("exec", "-i", cid, "sh", "-c", 'umask 077; cat > "$1"', "sh", path, input=data)

    def read(cid, path):
        return engine("exec", cid, "sh", "-c", 'if test -s "$1"; then cat "$1"; fi', "sh", path)

    secret = sp.check_output(["openssl", "genpkey", "-algorithm", "ED25519", "-outform", "DER"])
    peer = sp.check_output(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], input=secret
    )[-32:].hex()
    admission = secrets.token_hex(32)
    token = "dev-" + secrets.token_hex(16)
    for file, data in [("peer", peer), ("admission", admission), ("token", token)]:
        put(gw, file, data)
    engine(
        "exec",
        gw,
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-days",
        "9",
        "-subj",
        "/CN=lab",
        "-addext",
        "subjectAltName=IP:" + IP,
        "-addext",
        "basicConstraints=critical,CA:FALSE",
        "-addext",
        "extendedKeyUsage=serverAuth",
        "-out",
        "cert.pem",
        "-keyout",
        "key.pem",
    )
    engine(
        "exec",
        "-d",
        "-e",
        "STANDBY_LAB_SECONDS=" + duration,
        gw,
        "sh",
        "-c",
        "/lab/gw --ignored --exact standby_gateway >gw.log 2>&1",
    )
    gid = wait(lambda: read(gw, "gateway"))
    cfg = {
        "version": 1,
        "device_token": token,
        "controller_url": "https://" + IP + ":18445",
        "owner_id": "lab",
        "subject_id": "test",
        "terms_version": "1",
        "agreement_version": "1",
        "edge_id": peer,
        "gateway_id": gid,
        "key_path": "/tmp/edge.key",
        "relay_urls": [],
        "report_token": "",
        "ca_cert_pem": read(gw, "cert.pem") + "\n",
    }
    grant = {
        "edge_id": peer,
        "gateway_id": gid,
        "admission": admission,
        "owner_approved": True,
        "gateway": IP + ":18443",
        "target": IP + ":8443",
    }
    for file, data in [
        ("edge.json", json.dumps(cfg)),
        ("forward.json", json.dumps(grant)),
        ("edge.key", secret[-32:]),
        ("enabled", ""),
        ("forward.enabled", ""),
    ]:
        put(edge, file, data)
    program = "/tmp/root/usr/bin/meow-resident"
    engine(
        "exec",
        edge,
        "sh",
        "/lab/install.sh",
        "install",
        "systemd",
        "/tmp/root",
        "/lab/meow-resident-aarch64.tar.gz",
        digest,
    )
    print(engine("exec", edge, program, "check-forward", "/tmp/edge.json"), flush=True)
    with sp.Popen(
        [*docker, "exec", "-i", gw, "python3", "-Bu", "/lab/fixture.py"],
        stdin=sp.PIPE,
        stdout=sp.PIPE,
        text=True,
    ) as api:

        def call(action):
            print(action, file=api.stdin, flush=True)
            assert api.stdout.readline().strip() == action

        assert api.stdout.readline().strip() == "ready"

        def boot():
            engine(
                "exec",
                "-d",
                edge,
                "sh",
                "-c",
                "echo $$ >pid; exec " + program + " run /tmp/edge.json >edge.log 2>&1",
            )

        boot()

        def status():
            msg = read(edge, "edge.log")
            if msg:
                raise RuntimeError(msg)
            return json.loads(read(edge, "/run/meow-resident/edge-status.json") or "{}")

        def ready():
            s = status()
            return s.get("connected") and not s["paused"] and s["max_streams"] == 8

        try:
            wait(ready, 14)
        except TimeoutError:
            print(status(), read(gw, "health"), read(gw, "beat"), read(gw, "gw.log"))
            raise
        call("health")
        print("Installed, both HTTPS heartbeats received", flush=True)
        for host, marker in [(edge, "/run/meow-resident/network-unsafe"), (gw, "hold")]:
            call("start")
            wait(lambda: status()["active_streams"] == 1)
            put(host, marker, "1")
            wait(lambda: status()["paused"])
            call("closed")
            held = status()
            assert (
                held["connected"]
                and held["remote_paused"] == (host == gw)
                and held["active_streams"] == 0
            )
            time.sleep(2)
            assert status()["bytes_relayed"] == held["bytes_relayed"] > 0
            engine("exec", host, "unlink", marker)
            wait(ready)
            call("resume")
            print("PASS", marker, "paused at", held["bytes_relayed"], "and resumed HTTPS", flush=True)
        if args.recovery:
            # Kill only the newly created test container. The tmpfs control
            # tree disappears while the appliance identity and quota survive.
            usage = "/var/lib/meow-resident/usage-" + hashlib.sha256(peer.encode()).hexdigest()

            def restart():
                assert (
                    engine(
                        "inspect", "-f", '{{index .Config.Labels "com.docker.compose.project"}}', edge
                    )
                    == name
                )
                engine("kill", "--signal", "KILL", edge)
                assert engine("inspect", "-f", "{{.State.ExitCode}}", edge) == "137"
                engine("start", edge)
                assert not read(edge, "/run/meow-resident/edge-status.json")
                assert read(edge, "edge.json") == json.dumps(cfg)
                boot()
                wait(lambda: status().get("connected"))
                assert status()["edge_id"] == peer

            call("start")
            wait(lambda: status()["active_streams"] == 1)
            before = status()["bytes_relayed"]
            put(gw, "incomplete", "1")
            restart()
            call("lost")
            checkpoint = json.loads(read(edge, usage + ".json"))
            assert checkpoint["daily"] >= before > 0
            wait(lambda: status()["remote_paused"] and status()["paused"])
            call("deny")
            put(gw, "hold", "1")
            engine("exec", gw, "unlink", "incomplete")

            def recovered():
                ack = json.loads(read(gw, "beat") or "{}")
                return (
                    ack.get("remote_paused")
                    and ack["usage"]["daily_bytes"] == checkpoint["daily"]
                    and ack["usage"]["monthly_bytes"] == checkpoint["monthly"]
                )

            wait(recovered)
            call("deny")
            engine("exec", gw, "unlink", "hold")
            wait(ready)
            call("resume")
            print(
                "PASS SIGKILL during download, fresh authorization required, recovered quota",
                checkpoint["daily"],
                flush=True,
            )

            def command(nonce, cmd):
                put(
                    edge,
                    "/run/meow-resident/edge-command.json",
                    json.dumps({"nonce": nonce, "command": cmd}),
                )

            command(1, "pause")
            wait(lambda: status()["paused"] and read(edge, usage + ".hold") == "pause")
            restart()
            wait(lambda: status()["paused"] and not status()["remote_paused"])
            call("deny")
            command(2, "resume")
            wait(ready)
            call("resume")
            print("PASS local pause persisted across second SIGKILL; explicit resume", flush=True)
        if args.soak_seconds:
            start = time.monotonic()
            stamp = 0
            count = 0
            max_gap = 0
            rss = []
            fds = []
            last_bytes = status()["bytes_relayed"]
            while time.monotonic() - start < args.soak_seconds:
                call("resume")
                current = wait(
                    lambda previous=last_bytes: (
                        s
                        if (s := status())["bytes_relayed"] > previous and s["active_streams"] == 0
                        else None
                    ),
                    8,
                )
                assert current["edge_id"] == peer and current["connected"] and not current["paused"]
                last_bytes = current["bytes_relayed"]
                beat = json.loads(read(gw, "beat"))
                age = time.time() - beat["received"]
                assert -2 < age < 26 and beat["connected"] and not beat["remote_paused"]
                reading = engine(
                    "exec",
                    edge,
                    "sh",
                    "-c",
                    "pid=$(cat pid); awk '/VmRSS/ {print $2}' /proc/$pid/status; ls /proc/$pid/fd | wc -l",
                )
                m, f = map(int, reading.split())
                rss.append(m)
                fds.append(f)
                assert f < 64 and m < 128 * 1024
                now = time.monotonic()
                if stamp:
                    max_gap = max(max_gap, now - stamp)
                    assert max_gap < 35
                stamp = now
                count += 1
                print(
                    json.dumps(
                        {
                            "elapsed_s": round(now - start, 2),
                            "verified": count,
                            "bytes": last_bytes,
                            "rss_kib": [min(rss), max(rss)],
                            "fds": [min(fds), max(fds)],
                            "max_gap_s": round(max_gap, 2),
                        }
                    ),
                    flush=True,
                )
                time.sleep(min(max(0, args.soak_seconds - (now - start)), 8))
            print("PASS soak", args.soak_seconds, "seconds", count, "verified HTTPS files", flush=True)
        engine("exec", edge, "unlink", "forward.enabled")
        wait(lambda: not status()["running"])
        print("done", file=api.stdin, flush=True)
        assert api.wait(timeout=5) == 0
    put(gw, "done", "1")
    wait(lambda: "1 passed" in read(gw, "gw.log"))
    print("PASS local opt-out, no dispatch or credit APIs")


with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    digest = stage(root)
    engine(
        "build", "--network", "none", "--platform", "linux/arm64", "-t", image, str(root), stderr=sp.PIPE
    )
    compose = [
        "compose",
        "--project-name",
        name,
        "--file",
        str(root / "compose.json"),
        "--env-file",
        "/dev/null",
    ]
    try:
        services = {}
        for role, ip in [("gateway", IP), ("edge", "192.31.196.243")]:
            services[role] = {
                "image": image,
                "command": ["sleep", duration],
                "networks": {"lab": {"ipv4_address": ip}},
                "read_only": True,
                "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"],
                "mem_limit": "128m",
                "tmpfs": [
                    d + ":rw,exec,uid=65532,gid=65532,mode=0700,size=32m"
                    for d in ["/tmp", "/run/meow-resident", "/var/lib/meow-resident"]
                ],
            }
        volumes = {}
        if args.recovery:
            services["edge"]["tmpfs"] = ["/run/meow-resident:rw,uid=65532,gid=65532,mode=0700,size=1m"]
            services["edge"]["volumes"] = ["device:/tmp", "quota:/var/lib/meow-resident"]
            volumes = {"device": {}, "quota": {}}
        spec = {
            "volumes": volumes,
            "services": services,
            "networks": {
                "lab": {"internal": True, "ipam": {"config": [{"subnet": "192.31.196.240/29"}]}}
            },
        }
        (root / "compose.json").write_text(json.dumps(spec))
        engine(*compose, "up", "-d", "--pull", "never")
        test(compose, digest)
    finally:
        engine(*compose, "down", "--volumes", "-t", "1")
        engine("image", "rm", image)
