"""Read-only qualification of the exact accepted diagnostic snapshot."""
import hashlib, json, os, stat, sys
from installer33 import PINS
EXPECTED='0156849a3e36db9b26bc6b240109c9ae0580ed9113455559da2cf9f4ea0a344d'
def verify(path):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size!=10240:
            raise ValueError('unsafe snapshot')
        raw=f.read(10241)
    if len(raw)!=10240 or hashlib.sha256(raw).hexdigest()!=EXPECTED:
        raise ValueError('snapshot digest mismatch')
    return {'snapshot_integrity':'PASS','sha256':EXPECTED,'components':PINS,'target':'linux/arm64','build':'NOT_RUN','runtime':'NOT_RUN','production':'BLOCKED/NO-GO'}
if __name__=='__main__':
    try: print(json.dumps(verify(sys.argv[1]),sort_keys=True))
    except (OSError,ValueError,IndexError) as e:
        print(json.dumps({'snapshot_integrity':'FAIL','error':str(e),'build':'NOT_RUN','production':'BLOCKED/NO-GO'})); sys.exit(1)
