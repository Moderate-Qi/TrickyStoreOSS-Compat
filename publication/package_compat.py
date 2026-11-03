"""Assemble a compat module using the retained TSOSS199 native CI components."""
from pathlib import Path
import argparse
import zipfile

root=Path(__file__).resolve().parent.parent
p=argparse.ArgumentParser()
p.add_argument('--base',required=True,type=Path,help='Original TSOSS199 upstream ZIP')
p.add_argument('--apk',required=True,type=Path,help='Rebuilt app release APK')
p.add_argument('--output',required=True,type=Path)
a=p.parse_args()
with zipfile.ZipFile(a.base) as z:files={n:z.read(n) for n in z.namelist() if not n.endswith('/')}
files={n:data for n,data in files.items() if not n.startswith('lib/') or n.startswith('lib/arm64-v8a/')}
with zipfile.ZipFile(a.apk) as z:
    dex=[n for n in z.namelist() if n.startswith('classes') and n.endswith('.dex')]
    if dex!=['classes.dex']:raise SystemExit('Expected a single release DEX')
    files['classes.dex']=z.read('classes.dex')
for name in ('module.prop','post-fs-data.sh'):
    files[name]=(root/'module'/name).read_bytes()
files['customize.sh']=(root/'publication/module-template/customize.sh').read_bytes()
for name in ('LICENSE','NOTICE','NOTICE.md'):
    files[name]=(root/name).read_bytes()
files['LOCAL_BUILD.md']=(root/'CHANGELOG_LOCAL.md').read_bytes()
a.output.parent.mkdir(parents=True,exist_ok=True)
with zipfile.ZipFile(a.output,'x',zipfile.ZIP_DEFLATED) as z:
    for name,data in sorted(files.items()):
        i=zipfile.ZipInfo(name);i.create_system=3
        i.external_attr=(0o100755 if name.endswith('.sh') or name.endswith('update-binary') or name=='daemon' else 0o100644)<<16
        i.compress_type=zipfile.ZIP_DEFLATED
        z.writestr(i,data)
print(a.output)
