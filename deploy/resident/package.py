"""Stage release binaries without calling an installer or collecting any device files."""
import argparse
import gzip
import hashlib
import io
from pathlib import Path
import tarfile

here=Path(__file__).resolve().parent
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--target',type=Path,required=True)
p.add_argument('--out',type=Path,required=True)
args=p.parse_args()
args.out.mkdir(parents=True,exist_ok=True)
installer=args.out/'install.sh'
installer.write_bytes((here/'install.sh').read_bytes())
lines=[hashlib.sha256(installer.read_bytes()).hexdigest()+'  install.sh\n']
for cpu,machine in [('x86_64',62),('aarch64',183)]:
    raw=(args.target/f'{cpu}-unknown-linux-musl/release/meow-resident').read_bytes()
    if raw[:6] != b'\x7fELF\x02\x01' or int.from_bytes(raw[18:20],'little')!=machine:
        raise ValueError('unexpected Linux binary architecture')
    archive=args.out/f'meow-resident-{cpu}.tar.gz'
    with gzip.GzipFile(filename='',fileobj=archive.open('wb'),mode='wb',mtime=0) as gz, tarfile.open(mode='w',fileobj=gz) as tar:
        for name,mode,data in [
            ('usr/bin/meow-resident',0o755,raw),
            ('openwrt/meow-resident',0o755,(here/'meow-resident.init').read_bytes()),
            ('systemd/meow-resident.service',0o644,(here/'meow-resident.service').read_bytes())]:
            info=tarfile.TarInfo(name)
            info.size=len(data)
            info.mode=mode
            tar.addfile(info,io.BytesIO(data))
    lines.append(hashlib.sha256(archive.read_bytes()).hexdigest()+'  '+archive.name+'\n')
(args.out/'SHA256SUMS').write_text(''.join(lines))
