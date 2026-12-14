"""Offline diagnostic packaging qualification; never deploys containers."""
import hashlib, json, pathlib, sys, tempfile, zipfile
from recovery26 import config
PINS = {'Dockerfile':'60b4814ce8d524ba09850437da86cd2dc47ec9882909e811dc46dd0a117c2186','doctor.py':'5408094bd0f94d410e0cce7adc8f8b50286a6c9c1fc4c8eb10f8cae594eb53a2','.dockerignore':'3c30c7ea4b589c3d6f88de9e433ed8c13b539014bf4ebebde25f14daabeacfe9','compose.json':'9c6b9edf98f8fae254c650095f8447878d40f58ff2a1986b753d0ddca969843e'}
def qualify(root):
    root = pathlib.Path(root).resolve(strict=True)
    for name, pin in PINS.items():
        p = root / name
        if p.is_symlink() or not p.is_file() or p.stat().st_size > 65536:
            raise ValueError('unsafe diagnostic component: '+name)
        raw = p.read_bytes()
        if hashlib.sha256(raw).hexdigest() != pin:
            raise ValueError('component digest mismatch: '+name)
        if name == 'compose.json':
            config(raw)
    return {'static_configuration':'PASS','runtime':'NOT_RUN','production':'BLOCKED/NO-GO'}
def evidence(root, output):
    status = 0
    try:
        report = qualify(root)
    except (OSError, ValueError) as exc:
        report = {'static_configuration':'FAIL','error':str(exc),'runtime':'NOT_RUN','production':'BLOCKED/NO-GO'}
        status = 1
    raw = json.dumps(report, sort_keys=True).encode()+b'\n'
    manifest = (hashlib.sha256(raw).hexdigest()+'  report.json\n').encode()
    with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('report.json',raw)
        z.writestr('SHA256SUMS.txt',manifest)
    return status
if __name__ == '__main__':
    if len(sys.argv)!=2: sys.exit(2)
    sys.exit(evidence(pathlib.Path(__file__).parent,sys.argv[1]))
