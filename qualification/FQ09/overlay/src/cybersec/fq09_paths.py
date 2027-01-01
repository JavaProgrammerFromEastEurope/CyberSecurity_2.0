"""POSIX descriptor-based path checks. Detection, not SQLite VFS confinement."""
import os, stat, subprocess, sys, json
from contextlib import contextmanager, ExitStack
from pathlib import Path

def identity(st):
    return st.st_dev, st.st_ino

def stamp(st):
    return (*identity(st), st.st_ctime_ns, st.st_mtime_ns, st.st_size, st.st_nlink)

@contextmanager
def parent(path):
    p=Path(os.path.abspath(path))
    if not p.name: raise ValueError('missing basename')
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    with ExitStack() as stack:
        fd=os.open('/',flags); stack.callback(os.close,fd)
        for part in p.parts[1:-1]:
            fd=os.open(part,flags,dir_fd=fd); stack.callback(os.close,fd)
        yield p,fd

def open_regular(fd,name):
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    try:
        st=os.fstat(f)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1: raise ValueError('regular single-link file required')
        return f
    except BaseException:
        os.close(f); raise

def entry(fd,name):
    try: st=os.stat(name,dir_fd=fd,follow_symlinks=False)
    except FileNotFoundError: return None
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1: raise ValueError('unsafe file entry')
    return identity(st)

@contextmanager
def guard(path,*,sqlite=False):
    with parent(path) as (p,d), ExitStack() as stack:
        # Never open/close a second descriptor for SQLite files in this
        # process: POSIX record locks can be released by closing ANY fd.
        parent_stamp=stamp(os.fstat(d))
        original=entry(d,p.name)
        if original is None: raise ValueError('missing file')
        initial=stamp(os.stat(p.name,dir_fd=d,follow_symlinks=False))
        f=None
        suffixes=('-wal','-shm','-journal') if sqlite else ()
        sides={s:entry(d,p.name+s) for s in suffixes}
        if sqlite:
            if sides['-journal'] is not None: raise ValueError('rollback journal present')
            if sides['-wal'] is None or sides['-shm'] is None:
                # Header inspection in a separate process preserves local SQLite locks.
                code="import os,sys,json,stat; f=os.open(sys.argv[2],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=int(sys.argv[1])); s=os.fstat(f); print(json.dumps([s.st_dev,s.st_ino,os.pread(f,100,0).hex()])); os.close(f)"
                proc=subprocess.run([sys.executable,'-I','-c',code,str(d),p.name],pass_fds=(d,),capture_output=True,timeout=5)
                if proc.returncode: raise ValueError('header read failed')
                dev,ino,raw=json.loads(proc.stdout);header=bytes.fromhex(raw)
                if (dev,ino)!=original or len(header)<100 or header[:16]!=b'SQLite format 3\0' or header[18:20]!=b'\x01\x01': raise ValueError('WAL sidecars must already exist')
                if any(i is not None for i in sides.values()): raise ValueError('partial sidecars')
        else:
            f=open_regular(d,p.name);stack.callback(os.close,f)
            if identity(os.fstat(f))!=original: raise ValueError('file replaced')
        def check():
            with parent(p) as (_,current):
                if stamp(os.fstat(current))!=parent_stamp or stamp(os.fstat(d))!=parent_stamp: raise ValueError('parent changed')
                if entry(current,p.name)!=original: raise ValueError('file replaced')
                # Non-WAL file contents must remain stable; WAL writers may legitimately change database metadata.
                if (not sqlite or sides.get('-wal') is None) and stamp(os.stat(p.name,dir_fd=current,follow_symlinks=False))!=initial: raise ValueError('file changed')
                if f is not None and stamp(os.fstat(f))!=initial: raise ValueError('descriptor changed')
                if any(entry(current,p.name+s)!=i for s,i in sides.items()): raise ValueError('sidecar replaced')
        check()
        yield p,f,check
        check()
