"""Use only a disposable, non-user Android emulator with Wi-Fi and power on."""
import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

serial=os.environ['ANDROID_SERIAL']
assert re.fullmatch(r'emulator-\d+',serial)
adb=[os.environ['ADB'],'-P',os.environ['ANDROID_ADB_SERVER_PORT'],'-s',serial]
def shell(*args):
    return subprocess.check_output([*adb,'shell',*args],timeout=15,text=True).strip()
if shell('getprop','ro.kernel.qemu')!='1' or 'MewEdgeLab' not in shell('getprop','ro.boot.qemu.avd_name'):
    raise RuntimeError('dedicated MewEdgeLab required')

def wait(label):
    for _ in range(10):
        shell('uiautomator','dump','/data/local/tmp/mewedge.xml')
        view=ET.fromstring(shell('cat','/data/local/tmp/mewedge.xml'))
        for n in view.iter('node'):
            if n.get('package')=='org.mewedge.standby' and label in n.get('text',''):
                return n
        time.sleep(.3)
    raise RuntimeError('missing '+label)
def tap(label):
    n=wait(label)
    assert n.get('enabled')=='true'
    x,y,r,b=map(int,re.findall(r'\d+',n.get('bounds')))
    shell('input','tap',str((x+r)//2),str((y+b)//2))
def ready():
    wait('设备已就绪')
    assert wait('开始待机演练').get('enabled')=='false'
def arm():
    tap('我已获准')
    tap('开始待机演练')
    wait('正在待机演练')
def launch():
    shell('am','start','-W','-n','org.mewedge.standby/.StandbyActivity')
def shot(label):
    if 'M5_OUTPUT' in os.environ:
        path=Path(os.environ['M5_OUTPUT'])/(label+'.png')
        path.write_bytes(subprocess.check_output([*adb,'exec-out','screencap','-p'],timeout=10))
try:
    launch()
    ready()
    shot('ready')
    arm()
    shot('armed')
    shell('dumpsys','battery','unplug')
    wait('请接入电源')
    shot('unplugged')
    shell('dumpsys','battery','reset')
    ready()
    print('PASS unplug stops and replug requires manual consent')
    arm()
    shell('cmd','thermalservice','override-status','3')
    wait('等待降温')
    shell('cmd','thermalservice','reset')
    ready()
    print('PASS thermal stop and recovery')
    arm()
    shell('svc','wifi','disable')
    wait('请检查网络')
    shot('wifi-off')
    shell('svc','wifi','enable')
    ready()
    print('PASS Wi-Fi loss stops and restoration requires fresh consent')
    arm()
    shell('input','keyevent','KEYCODE_HOME')
    launch()
    ready()
    arm()
    tap('停止演练')
    ready()
    print('PASS background exit and manual stop')
finally:
    shell('dumpsys','battery','reset')
    shell('cmd','thermalservice','reset')
    shell('svc','wifi','enable')
