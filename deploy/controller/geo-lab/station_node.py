"""Role-local fixture worker. Only accepts loopback traffic for a bounded time."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sys
import time

import lab


def run(role, work):
    if any(k.startswith("MEOW_") for k in os.environ) or work.stat().st_mode & 0o077:
        raise ValueError("private rehearsal context required")
    if role != json.loads(Path(__file__).with_name("role.json").read_text())["role"]:
        raise ValueError("wrong role")
    with ExitStack() as stack:
        if role == "collector":
            from observer import Monitor
            monitor = Monitor(work, work, work/"context.json")
            port, _ = stack.enter_context(lab.collector(work, monitor, lambda: int(time.time())))
            info = dict(port=port)
        else:
            site = {"SG-O": "cp", "JP-O": "www"}[role]
            port, _ = stack.enter_context(lab.station(work, site, (int(sys.argv[2]), None)))

            def record(event):
                with (work/"echo.jsonl").open("a") as log:
                    print(json.dumps(event), file=log)

            _, echo = stack.enter_context(lab.echo(role, {lab.LOCAL: "SG-A"}, record))
            info = dict(port=port, echo=echo)
        (work/"starting").write_text(json.dumps(info))
        (work/"starting").replace(work/"ready.json")
        end = time.monotonic()+90
        while not (work/"stop").exists():
            if time.monotonic() > end:
                raise TimeoutError("rehearsal expired")
            time.sleep(0.05)
    if role == "collector":
        monitor.tick(int(time.time()))


if __name__ == "__main__":
    os.umask(0o077)
    run(sys.argv[1], Path.cwd())
