"""Prepare a private, pinned diagnostic build context; no daemon operations."""
import hashlib, json, os, pathlib, shutil, stat, sys, tempfile
from installer33 import PINS, qualify

def stage(root, destination):
    root = pathlib.Path(root).resolve(strict=True)
    destination = pathlib.Path(destination)
    qualify(root)
    destination.mkdir(mode=0o700, exist_ok=False)
    try:
        for name, pin in PINS.items():
            fd = os.open(root / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError('not regular')
                raw = stream.read(65537)
            if len(raw)>65536 or hashlib.sha256(raw).hexdigest()!=pin:
                raise ValueError('component mismatch: '+name)
            with (destination/name).open('xb') as out:
                out.write(raw)
            (destination/name).chmod(0o400)
        qualify(destination)
    except BaseException:
        shutil.rmtree(destination)
        raise
    return {'staging':'PASS','runtime':'NOT_RUN','production':'BLOCKED/NO-GO','components':PINS}

if __name__=='__main__':
    if len(sys.argv)!=2: sys.exit(2)
    print(json.dumps(stage(pathlib.Path(__file__).parent,sys.argv[1]),sort_keys=True))
