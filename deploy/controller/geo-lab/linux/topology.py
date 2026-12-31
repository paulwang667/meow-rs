"""Private v4 networks and allowed evidence for the local Compose rehearsal."""
import standby

SUBNETS = {"front": "192.0.2.0/28", "return": "192.0.2.16/28", "ledger": "192.0.2.32/28"}
ADDR = {
    "gateway": {"front": "192.0.2.2", "ledger": "192.0.2.35"},
    "cp": {"front": "192.0.2.3", "return": "192.0.2.19"},
    "www": {"front": "192.0.2.4", "return": "192.0.2.20"},
    "collector": {"return": "192.0.2.18"},
    "ledger": {"ledger": "192.0.2.34"},
}
STATIONS = {name: ADDR[name]["front"] for name in ("cp", "www")}
SOURCE = ADDR["gateway"]["front"]
CENTRAL = ADDR["collector"]["return"]
FILES = {
    "gateway": standby.MATERIAL["gateway"] + ("cp.crt", "www.crt", "pilot.token"),
    "collector": standby.MATERIAL["collector"] + ("pilot.sha256",),
    "cp": standby.MATERIAL["SG-O"],
    "www": standby.MATERIAL["JP-O"],
    "ledger": standby.MATERIAL["ledger"],
}


def project(image, addresses=ADDR, subnets=SUBNETS):
    # JSON is a YAML subset. Render this model once into the private Compose project.
    services = {}
    for role, networks in addresses.items():
        services[role] = dict(
            image=image, pull_policy="never", user="65532:65532", read_only=True,
            init=True, entrypoint=["/bin/sleep", "180"], restart="no",
            cap_drop=["ALL"], security_opt=["no-new-privileges:true"],
            tmpfs=["/tmp:rw,noexec,nosuid,nodev,mode=1777,size=32m"],
            mem_limit="256m", cpus=0.75, pids_limit=96,
            networks={net: dict(ipv4_address=ip) for net, ip in networks.items()},
        )
    return dict(services=services, networks={
        name: dict(internal=True, driver="bridge", ipam=dict(config=[dict(subnet=cidr)]))
        for name, cidr in subnets.items()
    })


def payload(keys, role):
    return {name: (keys/name).read_text() for name in FILES[role]}


def inspect_service(name, role, item, addresses=ADDR):
    host = item["HostConfig"]
    observed = {n: info["IPAddress"] for n, info in item["NetworkSettings"]["Networks"].items()}
    expected = {name+"_"+net: addr for net, addr in addresses[role].items()}
    if (observed != expected or host.get("CapAdd")
            or any(m["Type"] != "tmpfs" or m["Destination"] != "/tmp" for m in item.get("Mounts", []))
            or host["PortBindings"] or host["Binds"] or host["Privileged"]
            or not host["ReadonlyRootfs"] or host["CapDrop"] != ["ALL"]
            or "no-new-privileges:true" not in host["SecurityOpt"]
            or item["Config"]["User"] != "65532:65532"):
        raise ValueError("unexpected runtime isolation: "+role)


def check(report, phase):
    paired, observed = {"single": (0,1), "dual": (1,2), "paused": (1,2), "resumed": (2,4)}[phase]
    candidate = phase in ("dual", "resumed")
    expected = dict(paired=paired, observations=observed, candidate=candidate,
                    country="SG" if candidate else None, dispatch=False, credit=False, export=False)
    if report != expected or any(type(report[k]) is not type(v) for k, v in expected.items()):
        raise ValueError("unexpected shadow decision at "+phase)
