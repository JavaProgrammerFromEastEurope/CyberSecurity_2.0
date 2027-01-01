"""Strict rollback-mode snapshot reader. No SQLite VFS open of the source.

WAL and hot journals are deliberately denied in required mode. The normal
R5 diagnostic mode remains compatible and makes no confinement claim.
"""
import os, sqlite3, subprocess, sys, json
from pathlib import Path
from contextlib import contextmanager, closing
from .fq09_paths import guard, parent, stamp, entry

MAX_BYTES=64*1024*1024
# Separate process: closing a source FD in the caller can release its POSIX locks.
_READER=r'''import os,sys,stat,fcntl,json
fd=int(sys.argv[1]); name=sys.argv[2]; expected=tuple(json.loads(sys.argv[3])); limit=int(sys.argv[4])
f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
def stamp(s):return (s.st_dev,s.st_ino,s.st_ctime_ns,s.st_mtime_ns,s.st_size,s.st_nlink)
def sidecars():
 for ext in ('-wal','-shm','-journal'):
  try:os.stat(name+ext,dir_fd=fd,follow_symlinks=False)
  except FileNotFoundError:continue
  raise ValueError('sidecar present')
try:
 s=os.fstat(f)
 if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or stamp(s)!=expected or not 100<=s.st_size<=limit:raise ValueError('source identity/size')
 # SQLite unix rollback locking protocol: PENDING byte then SHARED range.
 fcntl.lockf(f,fcntl.LOCK_SH|fcntl.LOCK_NB,1,0x40000000)
 fcntl.lockf(f,fcntl.LOCK_SH|fcntl.LOCK_NB,510,0x40000002)
 fcntl.lockf(f,fcntl.LOCK_UN,1,0x40000000)
 sidecars()
 raw=bytearray()
 while len(raw)<s.st_size:
  b=os.read(f,min(1048576,s.st_size-len(raw)))
  if not b:raise ValueError('short read')
  raw.extend(b)
 if os.read(f,1) or stamp(os.fstat(f))!=expected:raise ValueError('source changed')
 sidecars()
 if raw[:16]!=b'SQLite format 3\0' or raw[18:20]!=b'\x01\x01':raise ValueError('rollback-mode image required')
 sys.stdout.buffer.write(raw)
finally:os.close(f)
'''

def mode():
    value=os.environ.get('CYBERSEC_FQ09_VFS_MODE','diagnostic')
    if value not in ('diagnostic','required','kernel-required'): raise ValueError('unknown VFS mode')
    return value

@contextmanager
def snapshot(path):
    if os.name!='posix' or not hasattr(sqlite3.Connection,'deserialize'):raise ValueError('snapshot capability unavailable')
    with guard(path,sqlite=True) as (p,_,check), parent(p) as (_,d):
        sides=[entry(d,p.name+s) for s in ('-wal','-shm','-journal')]
        if any(i is not None for i in sides):
            if mode()!='kernel-required' or sides[0] is None or sides[1] is None or sides[2] is not None:
                raise ValueError('strict WAL/journal confinement not established')
            expected=[entry(d,p.name),*sides[:2]]
            worker=Path(__file__).with_name('fq09_landlock_worker.py')
            proc=subprocess.run([sys.executable,'-I','-B','-W','error::ResourceWarning','-W','error::DeprecationWarning',str(worker),str(d),p.name,json.dumps(expected)],pass_fds=(d,),capture_output=True,timeout=10)
            if proc.returncode or not 100<=len(proc.stdout)<=MAX_BYTES:
                raise ValueError('kernel WAL snapshot denied')
            check()
            yield p,proc.stdout,check
            check()
            return
        expected=stamp(os.stat(p.name,dir_fd=d,follow_symlinks=False))
        proc=subprocess.run([sys.executable,'-I','-B','-c',_READER,str(d),p.name,json.dumps(expected),str(MAX_BYTES)],pass_fds=(d,),capture_output=True,timeout=10)
        if proc.returncode or len(proc.stdout)!=expected[4]:raise ValueError('snapshot reader denied')
        check()
        yield p,proc.stdout,check
        check()


def _authorize(action,a,b,db,trigger):
    if action in (sqlite3.SQLITE_SELECT,sqlite3.SQLITE_READ,sqlite3.SQLITE_TRANSACTION):return sqlite3.SQLITE_OK
    if action==sqlite3.SQLITE_PRAGMA and ((a in ('integrity_check','foreign_key_check') and b is None) or (a=='query_only' and b in ('ON','on','1'))):return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY

@contextmanager
def memory_connection(raw):
    if not 100<=len(raw)<=MAX_BYTES or raw[:16]!=b'SQLite format 3\0' or raw[18:20]!=b'\x01\x01':raise ValueError('invalid rollback-mode snapshot')
    with closing(sqlite3.connect(':memory:')) as c:
        c.deserialize(raw)
        if hasattr(c,'setconfig') and hasattr(sqlite3,'SQLITE_DBCONFIG_DEFENSIVE'):
            c.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE,True)
        c.execute('PRAGMA trusted_schema=OFF')
        c.execute('PRAGMA temp_store=MEMORY')
        c.execute('PRAGMA query_only=ON')
        c.set_authorizer(_authorize)
        yield c

@contextmanager
def read_connection(path):
    if mode() in ('required','kernel-required'):
        with snapshot(path) as (_,raw,check), memory_connection(raw) as c:
            yield c,check
    else:
        with guard(path,sqlite=True) as (p,_,check), closing(sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
            c.execute('PRAGMA query_only=ON')
            c.execute('PRAGMA trusted_schema=OFF')
            yield c,check
