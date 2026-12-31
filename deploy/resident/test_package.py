"""Offline, unprivileged startup tests from the staged release archives."""
import io
import json
import subprocess
import sys
import tarfile
import time
from pathlib import Path

engine = ['docker', '--context', 'desktop-linux']
root = Path(sys.argv[1])
forward = '--forward' in sys.argv[2:]


def identity():
    der = subprocess.check_output(['openssl', 'genpkey', '-algorithm', 'ED25519', '-outform', 'DER'])
    public = subprocess.check_output(['openssl', 'pkey', '-inform', 'DER', '-pubout', '-outform', 'DER'], input=der)
    assert len(der) == 48 and len(public) == 44
    return der[-32:], public[-32:].hex()


def appliance(cfg):
    # Disposable test-only identities. All containers have --network none.
    secret, edge = identity()
    _, gateway = identity()
    ca = subprocess.check_output(['openssl', 'req', '-new', '-x509', '-newkey', 'ed25519',
                                  '-nodes', '-keyout', '/dev/null', '-subj', '/CN=lab', '-days', '1'],
                                 text=True, stderr=subprocess.DEVNULL)
    config = dict(json.loads(cfg), ca_cert_pem=ca, edge_id=edge, gateway_id=gateway, key_path='/lab/edge.key',
                  owner_id='test', subject_id='lab', relay_urls=[], report_token='')
    approval = dict(gateway='1.1.1.1:443', target='1.0.0.1:443', owner_approved=True,
                    admission='synthetic', edge_id=edge, gateway_id=gateway)
    return [('lab/'+name, 0o600, data) for name, data in [
        ('edge.key', secret), ('edge.json', json.dumps(config).encode()),
        ('forward.json', json.dumps(approval).encode()), ('enabled', b''), ('forward.enabled', b'')]]


def offline_start(run, ident):
    cmd = [*run, '-d', '--memory', '128m']
    # Docker cp cannot observe the process's private tmpfs mount.
    cmd.extend(['--volume', '/run/meow-resident',
                '--tmpfs', '/var/lib/meow-resident:rw,uid=65532,gid=65532,mode=0700,size=1m'])
    cid = subprocess.check_output([*cmd, ident, '/monitor', 'run', '/lab/edge.json'], text=True).strip()
    try:
        for _ in range(12):
            time.sleep(.4)
            snap = subprocess.run([*engine, 'cp', cid+':/run/meow-resident/edge-status.json', '-'],
                                  capture_output=True, timeout=10)
            if snap.returncode:
                continue
            with tarfile.open(fileobj=io.BytesIO(snap.stdout)) as tar:
                status = json.load(tar.extractfile(tar.next()))
            if status['remote_paused'] and status['max_streams'] == 8:
                assert status['running'] and status['paused'] and not status['connected']
                assert status['active_streams'] == status['bytes_relayed'] == 0
                return
        subprocess.run([*engine, 'logs', '--tail', '5', cid], timeout=10)
        raise RuntimeError('missing held state on offline boot', snap.stderr if snap.returncode else status)
    finally:
        subprocess.run([*engine, 'rm', '-fv', cid], check=True, stdout=subprocess.DEVNULL)


for cpu, platform in [('x86_64','linux/amd64'),('aarch64','linux/arm64')]:
    image = io.BytesIO()
    with tarfile.open(root/f'meow-resident-{cpu}.tar.gz') as tar:
        assert sorted(tar.getnames()) == ['openwrt/meow-resident','systemd/meow-resident.service','usr/bin/meow-resident']
        raw=tar.extractfile('usr/bin/meow-resident').read()
        for init in ['openwrt/meow-resident','systemd/meow-resident.service']:
            unit=tar.extractfile(init).read()
            assert b'meowresident' in unit and b'edge.json' in unit
            assert not any(key in unit for key in (b'iptables',b'nft ',b'uci ',b'ip route',b'dnsmasq'))
    cfg = json.dumps(dict(version=1,device_token='dev-synthetic',edge_id='a'*64,
         controller_url='https://test.invalid',terms_version='test',agreement_version='test')).encode()
    with tarfile.open(fileobj=image,mode='w') as tar:
        files = [('monitor',0o555,raw),('test.json',0o600,cfg),('unsafe.json',0o644,cfg)]
        if forward:
            files.extend(appliance(cfg))
            folder = tarfile.TarInfo('run/meow-resident')
            folder.type = tarfile.DIRTYPE
            folder.uid = folder.gid = 65532
            folder.mode = 0o700
            tar.addfile(folder)
        for name,mode,data in files:
            item=tarfile.TarInfo(name)
            item.uid=item.gid=65532
            item.size=len(data)
            item.mode=mode
            tar.addfile(item,io.BytesIO(data))
    ident=subprocess.check_output([*engine,'import','--platform',platform,'-'],input=image.getvalue()).decode().strip()
    assert ident.startswith('sha256:')
    run = [*engine,'run','--pull','never','--platform',platform,
           '--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
           '--user','65532:65532']
    try:
        for name,memory,success in [('test.json','128m',True),('test.json','32m',True),
                                    ('unsafe.json','128m',False),('absent','128m',False)]:
            r=subprocess.run([*run,'--rm','--memory',memory,ident,'/monitor','check','/'+name],
                capture_output=True,text=True,timeout=30)
            assert r.returncode == (0 if success else 1), (r.returncode,r.stderr)
            if success:
                assert f'arch={cpu}' in r.stdout and 'dispatch=false credit=false' in r.stdout
                if memory=='32m':
                    assert 'health=low_memory' in r.stdout, r.stdout
            else:
                assert 'insecure or invalid enrollment' in r.stderr
            print(cpu,name,memory,r.stdout.strip() if success else 'rejected')
        if forward:
            r=subprocess.run([*run,'--rm','--memory','128m',ident,'/monitor','check-forward','/test.json'],
                capture_output=True,text=True,timeout=30)
            assert r.returncode == 1 and 'forwarding disabled' in r.stderr, r.stderr
            print(cpu,'no opt-in: forwarding disabled')
            offline_start(run, ident)
            print(cpu,'offline boot: held, eight stream cap, zero bytes')
    finally:
        subprocess.run([*engine,'image','rm',ident],check=True,stdout=subprocess.DEVNULL)
