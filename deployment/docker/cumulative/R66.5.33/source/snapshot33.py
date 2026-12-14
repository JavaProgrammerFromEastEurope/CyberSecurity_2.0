"""Offline deterministic diagnostic context snapshot; never invokes Docker."""
import hashlib, io, json, os, stat, sys, tarfile
from installer33 import PINS
from recovery26 import config

def snapshot(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        if stat.S_IMODE(os.fstat(fd).st_mode)!=0o700 or set(os.listdir(fd))!=set(PINS):
            raise ValueError('invalid context')
        data={}
        for name,pin in sorted(PINS.items()):
            with os.fdopen(os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd),'rb') as f:
                s=os.fstat(f.fileno())
                if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or stat.S_IMODE(s.st_mode)!=0o400:
                    raise ValueError('unsafe component')
                raw=f.read(65537)
            if len(raw)>65536 or hashlib.sha256(raw).hexdigest()!=pin: raise ValueError('digest mismatch')
            data[name]=raw
        if set(os.listdir(fd))!=set(PINS): raise ValueError('context changed')
        config(data['compose.json'])
    finally: os.close(fd)
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode='w',format=tarfile.USTAR_FORMAT) as t:
        for name,raw in data.items():
            info=tarfile.TarInfo(name); info.size=len(raw); info.mode=0o444
            t.addfile(info,io.BytesIO(raw))
    return out.getvalue()

def write_snapshot(path,dest):
    raw=snapshot(path)
    with open(dest,'xb') as f: f.write(raw)
    return {'snapshot':'PASS','sha256':hashlib.sha256(raw).hexdigest(),'components':PINS,'target':'linux/arm64','build':'NOT_RUN','runtime':'NOT_RUN','production':'BLOCKED/NO-GO'}

if __name__=='__main__':
    try: print(json.dumps(write_snapshot(sys.argv[1],sys.argv[2]),sort_keys=True))
    except (OSError,ValueError,IndexError) as e:
        print(json.dumps({'snapshot':'FAIL','error':str(e),'build':'NOT_RUN','production':'BLOCKED/NO-GO'})); sys.exit(1)
