"""Linux test-only kernel network and execution denial; never product admission."""
import ctypes,errno,os,platform,socket

def install():
    if platform.system()!='Linux': raise RuntimeError('Linux seccomp required')
    lib=ctypes.CDLL('libseccomp.so.2',use_errno=True)
    lib.seccomp_init.argtypes=[ctypes.c_uint32];lib.seccomp_init.restype=ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes=[ctypes.c_char_p];lib.seccomp_syscall_resolve_name.restype=ctypes.c_int
    lib.seccomp_rule_add.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_int,ctypes.c_uint];lib.seccomp_rule_add.restype=ctypes.c_int
    lib.seccomp_load.argtypes=[ctypes.c_void_p];lib.seccomp_load.restype=ctypes.c_int
    lib.seccomp_release.argtypes=[ctypes.c_void_p]
    names=('socket','socketpair','connect','bind','listen','accept','accept4','sendto','sendmsg','sendmmsg','execve','execveat','io_uring_setup','io_uring_enter','io_uring_register')
    ctx=lib.seccomp_init(0x7fff0000)
    if not ctx: raise RuntimeError('seccomp init')
    try:
        for name in names:
            nr=lib.seccomp_syscall_resolve_name(name.encode())
            if nr<0 or lib.seccomp_rule_add(ctx,0x50000|errno.EPERM,nr,0)!=0: raise RuntimeError('seccomp rule '+name)
        if lib.seccomp_load(ctx)!=0: raise RuntimeError('seccomp load')
    finally: lib.seccomp_release(ctx)
    try: s=socket.socket()
    except OSError as e:
        if e.errno!=errno.EPERM:raise
    else:
        s.close();raise RuntimeError('socket unexpectedly allowed')
    try: os.execve('/nonexistent-wp01-fixture', ['fixture'], {})
    except OSError as e:
        if e.errno!=errno.EPERM: raise
    return {'filter':'seccomp','socket_denial_errno':errno.EPERM,'exec_denial_errno':errno.EPERM,'rules':list(names)}
