"""Publish legacy evidence under a unique descriptive name, retaining originals."""
import datetime, hashlib, json, os, platform, re, sys, zipfile
from pathlib import Path

def publish(run, mode, rc):
    p=Path(run)
    token=lambda s: re.sub(r'[^A-Z0-9]+','_',s.upper()).strip('_') or 'UNKNOWN'
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    name='CyberSecurity_2.0_R66_5_33_'+token('INSTALLATION_CLOSURE' if mode=='build-local' else mode)+'_'+token(platform.system())+'_'+token(platform.machine())+'_'+stamp+'_'+token(p.name.rsplit('.',1)[-1])+'_Evidence.zip'
    target=p/name
    legacy=p/'Evidence.zip'
    if legacy.exists():
        raw=legacy.read_bytes()
        with zipfile.ZipFile(legacy) as z:
            if z.testzip() is not None: raise ValueError('legacy CRC failure')
        with target.open('xb') as f: f.write(raw)
    else:
        files={f.name:f.read_bytes() for f in p.iterdir() if f.is_file() and not f.name.endswith(('.zip','.sha256')) and f.name!='SHA256SUMS.txt'}
        files.setdefault('status.json',json.dumps({'exit':rc,'production':'BLOCKED/NO-GO','build':'UNCONFIRMED'}).encode())
        with zipfile.ZipFile(target,'x',zipfile.ZIP_DEFLATED) as z:
            for n,b in sorted(files.items()): z.writestr(n,b)
            z.writestr('SHA256SUMS.txt',''.join(hashlib.sha256(b).hexdigest()+'  '+n+'\n' for n,b in sorted(files.items())))
    with Path(str(target)+'.sha256').open('x') as f: f.write(hashlib.sha256(target.read_bytes()).hexdigest()+'  '+name+'\n')
    return target
if __name__=='__main__': print(publish(sys.argv[1],sys.argv[2],int(sys.argv[3])))
