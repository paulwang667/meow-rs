"""Opt-in parallel tenant rehearsal. Each child owns its own pair of witnesses."""
import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def tenant(binary, barrier, index, seconds, count):
    from test_mirror import BIN, MirrorTests

    case = MirrorTests("test_paired_commits_and_stale_write")
    try:
        case.setUp()
        env = dict(os.environ, MEOW_TEST_REVIEW_CHILD="1", MEOW_TEST_AUDIT_MIRROR="1",
                   MEOW_GEO_WITNESS_SOCKET=str(case.client), MEOW_TEST_SOAK=str(barrier),
                   MEOW_TEST_TENANT=str(index), MEOW_TEST_SECONDS=str(seconds))
        for name in ("MEOW_GEO_PILOT_DIR", "MEOW_GEO_REVIEW_DIR", "MEOW_GEO_CHECK"):
            env.pop(name, None)
        with subprocess.Popen([binary, "--exact", "review_multi_subject_capacity", "--nocapture"],
                              env=env) as child:
            try:
                deadline = time.monotonic() + 180
                while len(list(barrier.glob("ready-*"))) < count:
                    if child.poll() is not None or time.monotonic() >= deadline or (barrier/"failed").exists():
                        raise RuntimeError("tenant failed before start barrier")
                    time.sleep(0.05)
                (barrier/"go").touch()
                deadline = time.monotonic() + seconds + 90
                while child.poll() is None:
                    if time.monotonic() >= deadline or (barrier/"failed").exists():
                        raise RuntimeError("exercise cancelled or timed out")
                    time.sleep(0.25)
                if child.returncode:
                    raise RuntimeError("load failed")
            except BaseException:
                (barrier/"failed").touch()
                child.kill()
                raise
        result = json.loads((barrier/f"result-{index}").read_text())
        case.local_proc.close()
        case.remote_proc.close()
        for site in ("local", "remote"):
            actual = subprocess.check_output([BIN/"geo_witness", "verify", case.root/site], timeout=30)
            if actual.strip() != f"seq={result['seq']} head={result['head']}".encode():
                raise RuntimeError("audit mismatch")
        if (result["elapsed_ms"] < seconds*1000 or result["writes"] < 1 or result["pages"] < 8
                or result["tenant"] != index or result["subjects"] != 64 or result["readers"] != 8
                or result["seq"] != 193 + result["writes"]):
            raise RuntimeError("incomplete exercise")
        print(json.dumps({k:v for k,v in result.items() if k != "head"}), flush=True)
        return result
    except BaseException:
        (barrier/"failed").touch()
        raise
    finally:
        case.doCleanups()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--tenants", type=int, default=4)
    p.add_argument("--seconds", type=int, default=300)
    args = p.parse_args()
    if not 2 <= args.tenants <= 8 or not 5 <= args.seconds <= 86400:
        p.error("require 2..8 tenants and 5..86400 seconds")
    repo = Path(__file__).resolve().parents[3]

    def build(command, target):
        run = subprocess.run(["cargo", *command, "--locked", "--offline", "-p", "meow-billing",
                              "--message-format=json"], cwd=repo, stdout=subprocess.PIPE,
                             check=True, text=True)
        artifacts = [json.loads(line) for line in run.stdout.splitlines()]
        binary, = [a["executable"] for a in artifacts if a.get("executable")
                   and a["target"]["name"] == target]
        return Path(binary)

    witness = build(["build", "--example", "geo_witness"], "geo_witness")
    os.environ["GEO_TEST_BIN"] = str(witness.parent)
    binary = build(["test", "--test", "account_api", "--no-run"], "account_api")
    with tempfile.TemporaryDirectory() as tmp, concurrent.futures.ThreadPoolExecutor(args.tenants) as pool:
        jobs = [pool.submit(tenant, binary, Path(tmp), i, args.seconds, args.tenants)
                for i in range(1, args.tenants+1)]
        try:
            rows = [j.result() for j in concurrent.futures.as_completed(jobs)]
        except BaseException:
            (Path(tmp)/"failed").touch()
            raise
        if len({r["head"] for r in rows}) != args.tenants:
            raise RuntimeError("shared history")
        print("PASS tenants", args.tenants, "seconds", args.seconds,
              "pages", sum(r["pages"] for r in rows), "writes", sum(r["writes"] for r in rows))


if __name__ == "__main__":
    main()
