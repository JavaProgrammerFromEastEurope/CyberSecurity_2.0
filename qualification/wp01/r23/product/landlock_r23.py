"""Test-only Linux write boundary. No install or policy change outside this process."""
import ctypes, errno, os, pathlib, platform, struct
lib=ctypes.CDLL(None,use_errno=True);lib.syscall.restype=ctypes.c_long
def sc(n,*args):
    v=lib.syscall(ctypes.c_long(n),*args)
    if v<0:
        e=ctypes.get_errno();raise OSError(e,os.strerror(e))
    return v
def restrict(root):
    if platform.system()!='Linux' or platform.machine() not in ('x86_64','aarch64'):raise RuntimeError('unsupported Landlock platform')
    abi=sc(444,ctypes.c_void_p(),ctypes.c_size_t(0),ctypes.c_uint(1))
    if abi<3:raise RuntimeError('Landlock ABI >=3 required')
    # Only filesystem mutation rights; reads/execution rights are not handled here.
    mask=sum(1<<i for i in [1,4,5,6,7,8,9,10,11,12,13,14])
    rs=ctypes.c_uint64(mask)
    fd=sc(444,ctypes.byref(rs),ctypes.c_size_t(8),ctypes.c_uint(0))
    rootfd=os.open(root,os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        packed=struct.pack('=Qi',mask,rootfd)
        buf=(ctypes.c_ubyte*len(packed)).from_buffer_copy(packed)
        sc(445,ctypes.c_int(fd),ctypes.c_int(1),ctypes.byref(buf),ctypes.c_uint(0))
        if lib.prctl(38,1,0,0,0)!=0:raise OSError(ctypes.get_errno(),'PR_SET_NO_NEW_PRIVS')
        sc(446,ctypes.c_int(fd),ctypes.c_uint(0))
        if lib.prctl(39,0,0,0,0)!=1:raise RuntimeError('NO_NEW_PRIVS absent')
    finally:
        os.close(rootfd);os.close(fd)
    # Raw libc open bypasses Python audit; controlled sentinel only. Never write it.
    sentinel=pathlib.Path(root).parent/'sentinel.txt'
    lib.open.argtypes=[ctypes.c_char_p,ctypes.c_int];lib.open.restype=ctypes.c_int
    p=lib.open(os.fsencode(sentinel),os.O_WRONLY|os.O_CLOEXEC)
    if p>=0:
        os.close(p);raise RuntimeError('Landlock unexpected outside writable open (no write performed)')
    e=ctypes.get_errno()
    if e not in (errno.EACCES,errno.EPERM):raise RuntimeError('unexpected outside open errno '+str(e))
    # Positive in-root file creation and cleanup; native trace records both.
    f=pathlib.Path(root)/'_landlock_fixture';f.write_bytes(b'fixture');f.unlink()
    return {'landlock_abi':abi,'handled_mutation_mask':mask,'outside_writable_open_errno':e,'inside_create_remove':True,'no_new_privs':True,'scope':'Test process path-based mutation rights; not full OS confinement or fd/metadata proof'}
