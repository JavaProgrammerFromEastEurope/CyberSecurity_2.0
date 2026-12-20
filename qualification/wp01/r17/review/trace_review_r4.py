"""Conservative reviewer of strace -ff -yy output. Unknown/ambiguous = REVIEW_REQUIRED.
This is observation, not confinement; lexical path ops cannot establish race-free resolution.
"""
import collections, json, pathlib, posixpath, re
FD_WRITE={'write','writev','pwrite64','pwritev','pwritev2','ftruncate','fallocate','fsync','fdatasync','fchmod','fchown','fsetxattr','fremovexattr'}
# Calls where read-like semantics are known; no general claim for absent categories.
READ={'read','readv','pread64','preadv','preadv2','close','lseek','fstat','newfstatat','stat','lstat','statx','access','faccessat','faccessat2','readlink','readlinkat','getcwd','getdents','getdents64','fstatfs','statfs','getxattr','lgetxattr','fgetxattr','listxattr','llistxattr','flistxattr','brk','munmap','mprotect','msync','madvise','mremap','exit','exit_group','execve','execveat','arch_prctl','getpid','gettid','getrlimit','prlimit64','futex','rseq','set_tid_address','set_robust_list','sigaltstack','rt_sigaction','rt_sigprocmask','rt_sigreturn','getrandom','poll','ppoll','select','pselect6','epoll_wait','epoll_pwait','epoll_pwait2','getuid','geteuid','getgid','getegid','sched_getaffinity','getcpu','gettimeofday','clock_gettime','nanosleep','clock_nanosleep','sysinfo','uname','getgroups','dup','dup2','dup3'}
PATH_ONE={'mkdir','rmdir','unlink','truncate','chmod','chown','lchown','setxattr','lsetxattr','removexattr','lremovexattr','mknod','utime','utimes'}
PATH_AT={'mkdirat','unlinkat','fchmodat','fchmodat2','fchownat','mknodat','utimensat','futimesat'}
NETWORK={'socket','socketpair','connect','bind','listen','accept','accept4','sendto','sendmsg','sendmmsg','recvfrom','recvmsg','recvmmsg','shutdown','getsockname','getpeername','setsockopt','getsockopt'}
FD=re.compile(r'^(?:-?\d+|AT_FDCWD)(?:<([^<>]+)>)?')
def split_args(s):
    out=[];start=0;depth=0;quote=False;escape=False;angle=0
    for i,c in enumerate(s):
        if quote:
            if escape:escape=False
            elif c=='\\':escape=True
            elif c=='"':quote=False
        elif c=='"':quote=True
        elif c=='<':angle+=1
        elif c=='>':angle-=1
        elif not angle and c in '([{':depth+=1
        elif not angle and c in ')]}':depth-=1
        elif not angle and not depth and c==',':out.append(s[start:i].strip());start=i+1
    if quote or depth or angle:raise ValueError('unbalanced args')
    out.append(s[start:].strip());return out
def fdpath(s):
    m=FD.match(s)
    if not m or not m[1] or not m[1].startswith('/') or '\\' in m[1] or ' (deleted)' in m[1]:raise ValueError('unresolved fd')
    return m[1]
def pathname(s,base=None):
    if not re.fullmatch(r'"[^"\\]*"',s):raise ValueError('unresolved/truncated/escaped pathname')
    p=s[1:-1]
    if not p:raise ValueError('empty pathname')
    if p.startswith('/'):return p
    if not base:raise ValueError('unresolved relative path')
    return posixpath.join(base,p)
def review(text,root):
    root=posixpath.normpath(root);counts=collections.Counter();unknown=[];outside=[];writes=[];network=[];execs=0;exits=0
    def record(op,path,line,failed,kind):
        p=posixpath.normpath(path);inside=p==root or p.startswith(root+'/');writes.append({'op':op,'path':p,'failed':failed,'kind':kind,'inside':inside})
        if not inside:outside.append(line)
    for line in text.splitlines():
        if not line.strip():continue
        m=re.fullmatch(r'(?:\d+\s+)?(\w+)\((.*)\)\s+=\s+(.*)',line)
        if not m:unknown.append(line);continue
        op,raw,ret=m.groups();counts[op]+=1;failed=ret.startswith('-1 ')
        try:
            a=split_args(raw)
            if op in NETWORK:network.append(line);continue
            if op in ('execve','execveat'):
                execs+=1;continue
            if op in ('exit_group','exit'):
                exits+=1
                if a[0]!='0':unknown.append(line)
                continue
            if op in FD_WRITE:record(op,fdpath(a[0]),line,failed,'fd');continue
            if op in ('mmap','mmap2'):
                # Any file-backed shared mapping: track even initially read-only (later mprotect).
                if 'MAP_SHARED' in a[3] and 'MAP_ANONYMOUS' not in a[3]:record(op,fdpath(a[4]),line,failed,'shared_file_mapping')
                continue
            if op in ('open','openat','openat2','creat'):
                flags=a[1] if op=='open' else a[2] if op!='creat' else 'O_CREAT'
                if not re.search(r'\bO_(?:WRONLY|RDWR|CREAT|TRUNC|TMPFILE|APPEND)\b',flags):continue
                if not failed:record(op,fdpath(ret),line,failed,'resolved_open_fd')
                else:
                    p=pathname(a[1],fdpath(a[0]) if not a[1].startswith('"/') else None) if op.startswith('openat') else pathname(a[0]);record(op,p,line,failed,'lexical_failed_open')
                continue
            if op in PATH_ONE:record(op,pathname(a[0]),line,failed,'lexical_path');continue
            if op in PATH_AT:record(op,pathname(a[1],fdpath(a[0]) if not a[1].startswith('"/') else None),line,failed,'lexical_path');continue
            if op in ('renameat','renameat2','linkat'):
                for i in (0,2):record(op,pathname(a[i+1],fdpath(a[i]) if not a[i+1].startswith('"/') else None),line,failed,'lexical_path')
                continue
            if op in ('rename','link'):
                for i in (0,1):record(op,pathname(a[i]),line,failed,'lexical_path')
                continue
            if op in ('symlink','symlinkat'):
                # The symlink target string isn't a write; the link location is.
                path=pathname(a[-1],fdpath(a[1]) if op=='symlinkat' and not a[-1].startswith('"/') else None);record(op,path,line,failed,'lexical_link_location');continue
            if op=='fcntl':
                # Locks and fd duplication do not modify file data; unknown commands unclassified.
                if len(a)>1 and a[1] in {'F_GETFD','F_SETFD','F_GETFL','F_SETFL','F_GETLK','F_SETLK','F_SETLKW','F_DUPFD','F_DUPFD_CLOEXEC','F_OFD_GETLK','F_OFD_SETLK','F_OFD_SETLKW'}:continue
            if op in READ:continue
            # ioctl, splice, io_uring, unknown syscalls etc are deliberately not silently accepted.
            unknown.append(line)
        except (ValueError,IndexError):unknown.append(line)
    boundary=execs==exits==1
    return {'status':'SCOPED_TRACE_REVIEW_PASS' if not (unknown or outside or network) and boundary else 'REVIEW_REQUIRED','lines':sum(counts.values()),'syscalls':dict(counts),'write_intents':len(writes),'fd_write_intents':sum(x['kind']=='fd' for x in writes),'shared_file_mmaps':sum(x['kind']=='shared_file_mapping' for x in writes),'failed_intents':sum(x['failed'] for x in writes),'outside':outside,'unknown':unknown,'network':network,'one_exec_one_exit':boundary,'writes':writes,'limitations':'Single traced process; incomplete syscall families or ambiguous fd/path fail closed; lexical operations are not race-free symlink proof; no production credit.'}
