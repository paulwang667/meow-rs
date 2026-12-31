"""Offline, unprivileged startup tests from the staged release archives."""
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

engine = ['docker', '--context', 'desktop-linux']
root = Path(sys.argv[1])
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
        for name,mode,data in [('monitor',0o555,raw),('test.json',0o600,cfg),('unsafe.json',0o644,cfg)]:
            item=tarfile.TarInfo(name)
            item.uid=item.gid=65532
            item.size=len(data)
            item.mode=mode
            tar.addfile(item,io.BytesIO(data))
    ident=subprocess.check_output([*engine,'import','--platform',platform,'-'],input=image.getvalue()).decode().strip()
    assert ident.startswith('sha256:')
    try:
        for name,memory,success in [('test.json','128m',True),('test.json','32m',True),
                                    ('unsafe.json','128m',False),('absent','128m',False)]:
            r=subprocess.run([*engine,'run','--rm','--pull','never','--platform',platform,
                '--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
                '--user','65532:65532','--memory',memory,ident,'/monitor','check','/'+name],
                capture_output=True,text=True,timeout=30)
            assert r.returncode == (0 if success else 1), (r.returncode,r.stderr)
            if success:
                assert f'arch={cpu}' in r.stdout and 'dispatch=false credit=false' in r.stdout
                if memory=='32m':
                    assert 'health=low_memory' in r.stdout, r.stdout
            else:
                assert 'insecure or invalid enrollment' in r.stderr
            print(cpu,name,memory,r.stdout.strip() if success else 'rejected')
    finally:
        subprocess.run([*engine,'image','rm',ident],check=True,stdout=subprocess.DEVNULL)
