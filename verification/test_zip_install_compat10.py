from pathlib import Path
import zipfile, subprocess, json, datetime

BASE=Path(__file__).resolve().parents[1]
ZIP=BASE/'delivery/TSOSS-3.1.0-199-compat.10-arm64.zip'
RUN=Path('/mnt/c/1_generation_temp_50_runs/tee-ta-20261101')/('zip-install-compat10-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))
RUN.mkdir()
with zipfile.ZipFile(ZIP) as z: files={n:z.read(n) for n in z.namelist() if not n.endswith('/')}
checks=[]
for name,arch,existing in [('existing','arm64',True),('fresh','arm64',False),('unsupported','arm',False)]:
    root=RUN/name;root.mkdir();module=root/'module';module.mkdir();temp=root/'temp';temp.mkdir()
    adb=root/'data-adb';config=adb/'tricky_store';config.mkdir(parents=True)
    expected={}
    if existing:
        expected={'keybox.xml':b'<user-config-fixture/>','target.txt':b'com.keep.target!\n','security_patch.txt':b'system=202610\n'}
        for n,d in expected.items():(config/n).write_bytes(d)
    (temp/'module.prop').write_bytes(files['module.prop'])
    script=root/'customize-mapped.sh'
    script.write_text(files['customize.sh'].decode().replace('/data/adb',str(adb)),encoding='utf-8')
    wrapper=root/'install.sh'
    wrapper.write_text(f'''#!/bin/sh
BOOTMODE=true
KSU=true
KSU_VER_CODE=41116
API=36
ARCH={arch}
MODPATH='{module}'
TMPDIR='{temp}'
ZIPFILE='{ZIP}'
ui_print() {{ printf '%s\\n' "$*"; }}
abort() {{ printf '%s\\n' "$*" >&2; exit 97; }}
getprop() {{ echo 36; }}
grep_prop() {{ sed -n "s/^$1=//p" "$2"; }}
. '{script}'
''',encoding='utf-8')
    result=subprocess.run(['sh',str(wrapper)],capture_output=True,timeout=30)
    (root/'stdout.txt').write_bytes(result.stdout);(root/'stderr.txt').write_bytes(result.stderr)
    if arch!='arm64':
        assert result.returncode==97 and not (module/'classes.dex').exists()
        checks.append('unsupported ABI aborts before daemon installation');continue
    assert result.returncode==0,(result.stdout,result.stderr)
    assert (module/'classes.dex').read_bytes()==files['classes.dex']
    assert (module/'inject').read_bytes()==files['lib/arm64-v8a/libinject.so']
    assert (module/'libTrickyStoreOSS.so').read_bytes()==files['lib/arm64-v8a/libTrickyStoreOSS.so']
    for n,d in expected.items():assert (config/n).read_bytes()==d,n
    if not existing:
        for n in ('keybox.xml','target.txt'):assert (config/n).read_bytes()==files[n]
    checks.append('existing config retained and all ARM64 module files installed' if existing else 'fresh install includes complete ARM64 module and default config')
report={'passed':3,'checks':checks,'phone_tested':False,'scope':'actual delivered customize.sh, Android paths mapped into isolated WSL fixtures'}
(BASE/'delivery/TSOSS199-compat.10-安装验证.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
print(json.dumps(report,ensure_ascii=False))
