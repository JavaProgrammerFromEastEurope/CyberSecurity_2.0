"""Offline validation of the four-file diagnostic context. No Docker calls."""
import hashlib,json,os,stat,sys
from installer33 import PINS
from recovery26 import config

def validate(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        if set(os.listdir(fd))!=set(PINS):
            raise ValueError('unexpected or missing context entry')
        if stat.S_IMODE(os.fstat(fd).st_mode)!=0o700:
            raise ValueError('context must be private')
        for name,pin in PINS.items():
            f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
            with os.fdopen(f,'rb') as stream:
                s=os.fstat(stream.fileno())
                if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or stat.S_IMODE(s.st_mode)!=0o400:
                    raise ValueError('unsafe component: '+name)
                raw=stream.read(65537)
            if len(raw)>65536 or hashlib.sha256(raw).hexdigest()!=pin:
                raise ValueError('digest mismatch: '+name)
            if name=='compose.json': config(raw)
        if set(os.listdir(fd))!=set(PINS): raise ValueError('context changed')
    finally: os.close(fd)
    return {'context':'PASS','components':PINS,'target':'linux/arm64','build':'NOT_RUN','runtime':'NOT_RUN','production':'BLOCKED/NO-GO'}

if __name__=='__main__':
    try: print(json.dumps(validate(sys.argv[1]),sort_keys=True))
    except (OSError,ValueError,IndexError) as e:
        print(json.dumps({'context':'FAIL','error':str(e),'build':'NOT_RUN','production':'BLOCKED/NO-GO'})); sys.exit(1)
