"""Offline-only extension of the gateway and station topology."""
if __package__:
    from . import topology as top
else:
    import topology as top

NETS = dict(top.SUBNETS, tunnel="192.0.2.48/28", origin="192.0.2.64/28")
ADDR = dict(top.ADDR, gateway={"tunnel":"192.0.2.50","ledger":"192.0.2.35"},
            edge={"front":top.SOURCE,"tunnel":"192.0.2.51","origin":"192.0.2.66"},
            origin={"origin":"192.0.2.67"})


def project(image):
    return top.project(image, ADDR, NETS)


def flat(first, last, *, remote=True):
    for s in (first, last):
        if (not all(s.get(k) is True for k in ("connected","running","paused")) or s.get("remote_paused") is not remote
                or s.get("active_streams") != 0 or not s.get("bytes_relayed")):
            raise ValueError("edge did not acknowledge pause")
    if last["updated_ts_ms"] - first["updated_ts_ms"] < 10000 or first["bytes_relayed"] != last["bytes_relayed"]:
        raise ValueError("stale or changing edge counter")


def renewed(prior, current):
    return (all(prior[k] and current[k] and prior[k] != current[k] for k in ("evidence", "epoch"))
            and current["verified_at"] > prior["verified_at"])


def progressed(before, after):
    return (after["updated_ts_ms"] > before["updated_ts_ms"]
            and after["bytes_relayed"] > before["bytes_relayed"])
