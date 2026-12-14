"""Bounded read-only local file verification, no extraction or network."""
import os, stat, hashlib, gzip, re
from contextlib import contextmanager
@contextmanager
def opened(root, relative):
    parts=relative.split('/')
    if any(p in ('','.','..') for p in parts): raise ValueError('unsafe path')
    fds=[]
    try:
        fds.append(os.open(str(root),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW))
        for p in parts[:-1]: fds.append(os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fds[-1]))
        fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fds[-1]); fds.append(fd)
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode): raise ValueError('not regular')
        with os.fdopen(os.dup(fd),'rb') as f: yield f
        after=os.fstat(fd)
        if (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns): raise ValueError('changed file')
    except OSError as e: raise ValueError('file access denied') from e
    finally:
        for fd in reversed(fds): os.close(fd)
def digest(f,limit):
    h=hashlib.sha256(); n=0
    while True:
        b=f.read(65536)
        if not b: break
        n+=len(b)
        if n>limit: raise ValueError('limit')
        h.update(b)
    return 'sha256:'+h.hexdigest(),n
def layer(root,d,expected,limit=1024**3):
    from integrity import LAYERS
    if d['mediaType'] not in LAYERS or not re.fullmatch('sha256:[0-9a-f]{64}',d['digest']) or type(d['size']) is not int or not 0<=d['size']<=limit: raise ValueError('descriptor')
    with opened(root,'blobs/sha256/'+d['digest'][7:]) as f:
        if digest(f,d['size'])!=(d['digest'],d['size']): raise ValueError('blob integrity')
        f.seek(0)
        if d['mediaType'].endswith('+gzip'):
            with gzip.GzipFile(fileobj=f) as g: actual,_=digest(g,limit)
        else: actual,_=digest(f,limit)
        if actual!=expected: raise ValueError('diff_id mismatch')
