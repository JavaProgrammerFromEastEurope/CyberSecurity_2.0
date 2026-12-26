"""Linux Landlock read-only WAL snapshot worker. Standalone isolated subprocess.
No SQLite access to the source before restriction; no fallback.
"""
import ctypes, errno, json, os, platform, sqlite3, stat, sys, struct
from contextlib import ExitStack, closing
from pathlib import Path

MAX_BYTES = 64 * 1024 * 1024
READ_FILE = 1 << 2
SYSCALLS = (444, 445, 446)  # Linux asm-generic and x86_64
LIB = ctypes.CDLL(None, use_errno=True)
LIB.syscall.restype = ctypes.c_long

class Ruleset(ctypes.Structure):
    _fields_ = [('handled_access_fs', ctypes.c_uint64)]

# Linux UAPI struct landlock_path_beneath_attr is packed: u64 at 0,
# signed s32 at 8, total 12 bytes. Native byte order, standard widths,
# no alignment padding. Avoid ctypes' platform-dependent packed layout.
_PATH_FORMAT = struct.Struct('=Qi')

def path_beneath_bytes(access, parent_fd):
    if _PATH_FORMAT.size != 12:
        raise ValueError('unsupported Landlock path ABI')
    return _PATH_FORMAT.pack(access, parent_fd)

def path_beneath_buffer(access, parent_fd):
    raw = path_beneath_bytes(access, parent_fd)
    return (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)


def syscall(n, *args):
    result = LIB.syscall(ctypes.c_long(n), *args)
    if result < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return result

def abi():
    if sys.platform != 'linux' or platform.machine() not in ('x86_64', 'aarch64') or not hasattr(os, 'O_PATH'):
        raise OSError(errno.ENOSYS, 'unsupported Landlock platform')
    return syscall(SYSCALLS[0], ctypes.c_void_p(), ctypes.c_size_t(0), ctypes.c_uint(1))

def restrict(fds):
    version = abi()
    if version < 3:
        raise OSError(errno.ENOTSUP, 'Landlock ABI 3 required for truncate denial')
    # ABI 3 covers all filesystem rights through TRUNCATE; ABI 5 adds IOCTL_DEV.
    mask = (1 << (16 if version >= 5 else 15)) - 1
    rules = Ruleset(mask)
    if ctypes.sizeof(rules) != 8 or Ruleset.handled_access_fs.offset != 0:
        raise ValueError('unsupported Landlock ruleset ABI')
    fd = syscall(SYSCALLS[0], ctypes.byref(rules), ctypes.c_size_t(ctypes.sizeof(rules)), ctypes.c_uint(0))
    try:
        for f in fds:
            attr = path_beneath_buffer(READ_FILE, f)
            syscall(SYSCALLS[1], ctypes.c_int(fd), ctypes.c_int(1), ctypes.byref(attr), ctypes.c_uint(0))
        # PR_SET_NO_NEW_PRIVS; inherited by descendants, cannot be reversed.
        if LIB.prctl(38, ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
            err = ctypes.get_errno(); raise OSError(err, os.strerror(err))
        syscall(SYSCALLS[2], ctypes.c_int(fd), ctypes.c_uint(0))
        if LIB.prctl(39, ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 1:
            raise ValueError('no_new_privs not set')
    finally:
        os.close(fd)
    return version

def inode(st):
    return (st.st_dev, st.st_ino)

def pin(d, names, expected, stack):
    fds = []
    for name, identity in zip(names, expected, strict=True):
        f = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=d)
        stack.callback(os.close, f)
        s = os.fstat(f)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or inode(s) != tuple(identity) or not 0 <= s.st_size <= MAX_BYTES:
            raise ValueError('unsafe pinned file')
        fds.append(f)
    if len(set(map(tuple, expected))) != len(names):
        raise ValueError('duplicate file identity')
    return fds

def check(d, names, expected):
    for name, identity in zip(names, expected, strict=True):
        s = os.stat(name, dir_fd=d, follow_symlinks=False)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or inode(s) != tuple(identity) or s.st_size > MAX_BYTES:
            raise ValueError('file identity changed')
    try:
        os.stat(names[0]+'-journal', dir_fd=d, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise ValueError('journal present')

def wal_snapshot(d, name, expected):
    if not name or '/' in name or name in ('.','..'):
        raise ValueError('basename required')
    names = [name, name+'-wal', name+'-shm']
    uri = (Path(f'/proc/self/fd/{d}') / name).as_uri()+'?mode=ro&vfs=unix'
    # Load SQLite/Python machinery before confinement, but never open the source.
    with closing(sqlite3.connect(':memory:')) as memory:
        with ExitStack() as stack:
            fds = pin(d, names, expected, stack)
            check(d, names, expected)
            restrict(fds)
        check(d, names, expected)
        # Descriptor-relative pathname. SQLite may canonicalize it; only pinned
        # inodes have kernel READ_FILE authorization, including through aliases.
        for n in names:
            f=os.open(n,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=d);os.close(f)
            try:
                f=os.open(n,os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=d)
            except OSError as exc:
                if exc.errno not in (errno.EACCES,errno.EPERM):raise
            else:
                os.close(f);raise ValueError('kernel write denial not established')
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as source:
            source.execute('PRAGMA trusted_schema=OFF')
            source.execute('PRAGMA query_only=ON')
            source.execute('PRAGMA temp_store=MEMORY')
            source.execute('BEGIN')
            if source.execute('PRAGMA journal_mode').fetchone() != ('wal',):
                raise ValueError('WAL mode required')
            # Pin the SQLite read snapshot, including committed WAL pages.
            pages = source.execute('PRAGMA page_count').fetchone()[0]
            size = source.execute('PRAGMA page_size').fetchone()[0]
            if not 100 <= pages*size <= MAX_BYTES:
                raise ValueError('snapshot size')
            source.backup(memory, pages=128, sleep=.01)
            source.rollback()
        check(d, names, expected)
        raw = bytearray(memory.serialize())
    if not 100 <= len(raw) <= MAX_BYTES or raw[:16] != b'SQLite format 3\0' or raw[18:20] not in (b'\x02\x02', b'\x01\x01'):
        raise ValueError('invalid serialized snapshot')
    # SQLite backup copies WAL header flags. Normalize ONLY the private copy
    # for deserialize (which cannot consume a WAL-mode image).
    raw[18:20] = b'\x01\x01'
    return raw

if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['--abi']:
            print(abi()); sys.exit(0)
        if len(sys.argv) != 4:
            raise ValueError('worker arguments')
        sys.stdout.buffer.write(wal_snapshot(int(sys.argv[1]), sys.argv[2], json.loads(sys.argv[3])))
    except (OSError, ValueError, sqlite3.Error, TypeError, OverflowError) as e:
        print(f'{type(e).__name__}: {e}', file=sys.stderr); sys.exit(1)
