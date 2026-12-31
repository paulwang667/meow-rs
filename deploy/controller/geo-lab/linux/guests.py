"""Build private, disposable per-guest initramfs overlays and run the four-VM drill."""
import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid

SOURCE = Path(__file__).resolve().parent
ROLES = ("hub", "cp", "www", "gateway")
IPS = {"cp":"192.0.2.2", "www":"192.0.2.6", "collector":"192.0.2.13"}


def issue(folder, ips=IPS):
    for name in ("cp", "www", "cp-client", "www-client", "ledger", "collector"):
        usage = "clientAuth" if name.endswith("-client") else "serverAuth"
        subprocess.run([
            "openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256",
            "-nodes","-days","1","-subj","/CN="+name,"-addext","basicConstraints=critical,CA:FALSE",
            "-addext","extendedKeyUsage="+usage,"-addext","subjectAltName=IP:"+ips.get(name,"127.0.0.1"),
            "-out", name+".crt", "-keyout",name+".key"],
            cwd=folder, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for name in ("viewer.token","ingest.token","account.token","gateway.key"):
        (folder/name).write_text(os.urandom(32).hex())


def deploy(work, kit, digest, outage):
    import standby
    standby.verify(kit, digest)
    with tempfile.TemporaryDirectory(dir=work) as name:
        tmp = Path(name)
        issue(tmp)
        for role in ROLES:
            root = tmp/role
            root.mkdir()
            if outage:
                (root/"outage").touch()
            keys = root/"material"
            keys.mkdir()
            (root/"role").write_text(role)
            shutil.copyfile(SOURCE/"guest.sh",root/"runlab")
            shutil.copyfile(SOURCE/"guest.py",root/"guest.py")
            components = {"hub":["collector","ledger"],"cp":["SG-O"],"www":["JP-O"],
                          "gateway":["gateway"]}[role]
            for part in components:
                target = keys if part != "ledger" else keys/"ledger"
                target.mkdir(exist_ok=True)
                for f in standby.MATERIAL[part]:
                    shutil.copyfile(tmp/f,target/f)
            if role == "hub":
                for f in ("cp.crt","www.crt"):
                    shutil.copyfile(tmp/f,keys/f)
            archive = subprocess.check_output(["/usr/bin/cpio","-o","-H","newc","-R","0:0"],
                input=("\n".join(str(p.relative_to(root)) for p in root.rglob("*"))+"\n").encode(),
                cwd=root, stderr=subprocess.PIPE)
            with (tmp/(role+".cpio.gz")).open("xb") as out, (work/"base.cpio.gz").open("rb") as base:
                shutil.copyfileobj(base,out)
                out.write(gzip.compress(archive))
        os.symlink(work/"Image", tmp/"Image")
        try:
            subprocess.run([work/"labvm", *ROLES], cwd=tmp,check=True,timeout=195)
        finally:
            for role in ROLES:
                log = tmp/(role+".log")
                if log.exists():
                    shutil.copyfile(log,work/(("outage-" if outage else "dual-")+log.name))
        reports = [(tmp/(role+".log")).read_text() for role in ROLES]
        for role, log in zip(ROLES, reports):
            print(role, log.splitlines()[-1])
            if "TEST_PASS" not in log.splitlines() or "TEST_FAIL" in log:
                raise RuntimeError(role+" failed")
        ids = {uuid.UUID(log.split("GUEST_START\n")[1].splitlines()[1]) for log in reports}
        if len(ids) != len(ROLES):
            raise RuntimeError("guest identity reused")
        report, = (json.loads(line[7:]) for line in reports[0].splitlines() if line.startswith("RESULT "))
        if (report["observation_sites"] != (1 if outage else 2) or report["paired"] != int(not outage)
                or report["export"] or report["credit"] or report["dispatch"] or not report["ledger_unchanged"]):
            raise RuntimeError("unexpected isolation result")
        print(json.dumps(dict(report, kernels=len(ids), real_regions=0)))


if __name__ == "__main__":
    os.umask(0o077)
    sys.path.insert(0,str(SOURCE.parent))
    base = Path(sys.argv[1]).resolve()
    for outage in (True, False):
        deploy(base,base/"fs/kit",sys.argv[2],outage)
