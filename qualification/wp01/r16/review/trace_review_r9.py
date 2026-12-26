"""Strict observed R8 trace review. No execution of recorded commands.
Exact failed guard probes and captured stderr are separately classified.
An accepted scoped trace is not a full OS audit, path-race proof or host attestation.
"""
import collections, hashlib, json, posixpath, re
import trace_review_r4 as old
import trace_review_r5 as prior

OPS=set('newfstatat fstat lseek read ioctl openat close mmap mremap getdents64 munmap mprotect write pwrite64 pread64 fdatasync brk readlinkat madvise fcntl execve faccessat epoll_create1 mkdirat chdir exit_group unlinkat linkat symlinkat getcwd socket'.split())
RO_FLAGS={'O_RDONLY','O_CLOEXEC','O_NOFOLLOW','O_NONBLOCK','O_DIRECTORY'}
RW_FLAGS={'O_RDWR','O_WRONLY','O_CREAT','O_TRUNC','O_NOFOLLOW','O_CLOEXEC'}
FD_FIRST=set('fstat lseek read ioctl close getdents64 write pwrite64 pread64 fdatasync fcntl'.split())
FD_MUT={'write','pwrite64','fdatasync'}
FD_AT={'openat':(0,), 'newfstatat':(0,), 'readlinkat':(0,), 'faccessat':(0,), 'mkdirat':(0,), 'unlinkat':(0,), 'linkat':(0,2), 'symlinkat':(1,)}
SOCKET='socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_IP) = -1 EPERM (Operation not permitted)'
EXEC_PROBE=re.compile(r'execve\("/nonexistent-wp01-fixture", \["fixture"\], 0x[0-9a-f]+ /\* 0 vars \*/\) = -1 EPERM \(Operation not permitted\)')
PIPE=re.compile(r'pipe:\[(\d+)\]')
FD=re.compile(r'(\d+)<([^<>]+|/dev/urandom<char 1:9>)>')
CWD=re.compile(r'AT_FDCWD<([^<>]+)>')
LOCK_RANGES={'F_RDLCK':{(1073741824,1),(1073741826,510)},'F_WRLCK':{(1073741824,1),(1073741825,1),(1073741826,510)},'F_UNLCK':{(0,0),(1073741824,1),(1073741824,2)}}
LOCK=re.compile(r'\{l_type=(F_RDLCK|F_WRLCK|F_UNLCK), l_whence=SEEK_SET, l_start=(\d+), l_len=(\d+)\}')
WRITE=re.compile(r'("(?:[^"\\]|\\["\\nrt])*"), (\d+)')
RET_INT=re.compile(r'\d+')
def inside(p,root):return p==root or p.startswith(root+'/')
def sha(b):return hashlib.sha256(b).hexdigest()
def review(text,root,stderr,argv,stdout=b''):
    root=posixpath.normpath(root);problems=[];c=collections.Counter();syscalls=collections.Counter();fds={};pipes={};fifo=set();chunks=[];strip=[];resolved=[];cwd=root;pids=set();probes=[];last=None
    def issue(n,reason,line):problems.append({'line_number':n,'reason':reason,'line':line[:600]})
    def fd(s,n,line):
        m=FD.fullmatch(s)
        if not m:raise ValueError('missing descriptor annotation')
        number=int(m[1]);name=m[2]
        if number in (0,1,2):
            q=PIPE.fullmatch(name)
            if not q:raise ValueError('stdio is not captured pipe')
            if number in pipes and pipes[number]!=name:raise ValueError('stdio pipe identity changed')
            if name in pipes.values() and pipes.get(number)!=name:raise ValueError('stdio pipes aliased')
            pipes[number]=name
            return number,name,None
        if number not in fds or fds[number][0]!=name:raise ValueError('stale/unobserved fd')
        return number,name,fds[number][1]
    def dirfd(s,n,line):
        m=CWD.fullmatch(s)
        if m:
            if m[1]!=cwd:raise ValueError('dirfd cwd annotation mismatch')
            return cwd
        _,p,flags=fd(s,n,line)
        if not flags or 'O_DIRECTORY' not in flags:raise ValueError('non-directory dirfd')
        return p
    if not root.startswith('/') or root=='/' or not isinstance(argv,list) or not argv:return {'status':'REVIEW_REQUIRED','problems':[{'reason':'invalid scope'}]}
    lines=text.splitlines()
    for n,line in enumerate(lines,1):
        m=prior.LINE.fullmatch(line)
        if not m:issue(n,'unparsed syscall',line);continue
        pid,op,raw,ret=m.groups();pids.add(pid);syscalls[op]+=1;last=op
        if op not in OPS:issue(n,'unapproved syscall category',line);continue
        try:
            a=old.split_args(raw);failed=ret.startswith('-1 ')
            if op=='execve':
                if n==1 and ret=='0' and len(a)==3 and a[0]==json.dumps(argv[0]) and json.loads(a[1])==argv:
                    c['initial_exec']+=1;strip.append(line);continue
                if EXEC_PROBE.fullmatch(line.split(' ',1)[1]) and probes==['socket'] and not resolved:
                    probes.append('exec');c['denied_exec_probe']+=1;continue
                raise ValueError('unexpected exec transition')
            if op=='socket':
                if line.split(' ',1)[1]==SOCKET and not probes and not resolved:
                    probes.append('socket');c['denied_socket_probe']+=1;continue
                raise ValueError('unexpected network syscall')
            strip.append(line)
            if op=='exit_group':
                if n!=len(lines) or a!=['0'] or ret!='?':raise ValueError('unexpected exit boundary')
                c['normal_exit']+=1;continue
            if op=='chdir':
                candidate=posixpath.normpath(old.pathname(a[0],cwd))
                if len(a)!=1 or ret!='0' or not inside(candidate,root):raise ValueError('unproven cwd transition')
                cwd=candidate;c['cwd_transitions']+=1
            if op in FD_AT:
                bases={i:dirfd(a[i],n,line) for i in FD_AT[op]}
                if op in {'mkdirat','unlinkat','linkat','symlinkat'}:
                    for idx in bases:
                        p=posixpath.normpath(old.pathname(a[idx+1],bases[idx]))
                        if not inside(p,root):raise ValueError('mutation outside fixture')
                    if op=='symlinkat':
                        dest=posixpath.normpath(old.pathname(a[2],bases[1]))
                        target=posixpath.normpath(old.pathname(a[0],posixpath.dirname(dest)))
                        if not inside(target,root):raise ValueError('external symlink target')
            if op=='openat':
                flags=frozenset(a[2].split('|'));r=FD.fullmatch(ret)
                if flags<=RO_FLAGS and 'O_RDONLY' in flags:writeable=False
                elif flags<=RW_FLAGS and len(flags&{'O_RDWR','O_WRONLY'})==1:writeable=True
                else:raise ValueError('unrecognized open flags')
                if writeable:
                    path=posixpath.normpath(old.pathname(a[1],bases[0]))
                    if not inside(path,root):raise ValueError('write-intent path outside fixture')
                if failed:continue
                if not r:raise ValueError('open without resolved fd')
                num=int(r[1]);path=r[2]
                if num<=2 or num in fds or not path.startswith('/') or ' (deleted)' in path:raise ValueError('descriptor allocation collision')
                if '<' in path and (path!='/dev/urandom<char 1:9>' or writeable):raise ValueError('unapproved device descriptor')
                if writeable and not inside(posixpath.normpath(path),root):raise ValueError('writable resolved fd outside fixture')
                fds[num]=(path,flags);c['observed_open']+=1;continue
            if op=='epoll_create1':
                r=FD.fullmatch(ret)
                if not r or r[2]!='anon_inode:[eventpoll]' or int(r[1])<=2 or int(r[1]) in fds or a not in (['0'],['EPOLL_CLOEXEC']):raise ValueError('unproven epoll allocation')
                fds[int(r[1])]=(r[2],frozenset());continue
            if op in FD_FIRST:
                num,path,flags=fd(a[0],n,line)
                if op=='close':
                    if num<=2 or ret!='0':raise ValueError('unexpected close')
                    del fds[num];c['closed_fd']+=1;continue
                if op=='fstat' and num<=2 and len(a)==2 and re.fullmatch(r'\{st_mode=S_IFIFO\|[0-7]+, st_size=0, \.\.\.\}',a[1]) and ret=='0':fifo.add(num)
                if op=='fcntl':
                    if len(a)==2 and a[1]=='F_GETFD' and (ret=='0' or ret=='0x1 (flags FD_CLOEXEC)'):continue
                    if len(a)==2 and a[1]=='F_GETFL' and RET_INT.fullmatch(ret):continue
                    if a[1:]==['F_SETFD','FD_CLOEXEC'] and ret=='0':continue
                    lock=LOCK.fullmatch(a[2]) if len(a)==3 and a[1]=='F_SETLK' else None
                    if not lock or (int(lock[2]),int(lock[3])) not in LOCK_RANGES.get(lock[1],set()) or ret!='0' or num<=2 or not inside(path,root) or not path.endswith('/cybersec.db') or (lock[1]=='F_WRLCK' and not flags&{'O_RDWR','O_WRONLY'}):raise ValueError('unreviewed fcntl lock')
                    c['sqlite_lock']+=1;continue
                if path=='/dev/urandom<char 1:9>' and op not in {'read','fstat'}:raise ValueError('unreviewed device operation')
                if op in FD_MUT:
                    if num==2 and op=='write':
                        data=WRITE.fullmatch(', '.join(a[1:]))
                        if not data or num not in fifo or probes!=['socket','exec'] or not RET_INT.fullmatch(ret):raise ValueError('unproven stderr write')
                        rawbytes=json.loads(data[1]).encode('ascii')
                        if not rawbytes or len(rawbytes)!=int(data[2]) or int(data[2])!=int(ret) or len(rawbytes)>256:raise ValueError('incomplete stderr write')
                        chunks.append(rawbytes);resolved.append(line);c['stderr_write']+=1;continue
                    if op=='fdatasync' and num>2 and 'O_RDONLY' in flags and inside(path,root) and ret=='0':
                        c['readonly_fixture_sync']+=1;continue
                    if num<=2 or not flags&{'O_RDWR','O_WRONLY'} or not inside(path,root):raise ValueError('write/sync fd not writable in fixture')
                    if op=='fdatasync' and ret!='0':raise ValueError('sync not successful')
                    if op in {'write','pwrite64'} and (len(a)!=(3 if op=='write' else 4) or not RET_INT.fullmatch(ret) or ret!=a[2]):raise ValueError('partial or ambiguous file write')
                    c['verified_fd_mutation']+=1
            if op=='mmap':
                if len(a)!=6:raise ValueError('mmap arity')
                flags=set(a[3].split('|'));allowed={'MAP_SHARED','MAP_PRIVATE','MAP_FIXED','MAP_ANONYMOUS','MAP_DENYWRITE','MAP_DROPPABLE'}
                if not flags<=allowed or len(flags&{'MAP_SHARED','MAP_PRIVATE','MAP_DROPPABLE'})!=1:raise ValueError('unknown mmap flags')
                if 'MAP_ANONYMOUS' in flags:
                    if a[4]!='-1' or a[5]!='0' or 'MAP_SHARED' in flags:raise ValueError('anonymous mapping contract')
                else:
                    num,p,mode=fd(a[4],n,line)
                    if num<=2 or not mode:raise ValueError('unobserved file mmap')
                    if 'MAP_SHARED' in flags and (flags!={'MAP_SHARED'} or a[2]!='PROT_READ' or 'O_RDONLY' not in mode):raise ValueError('non-readonly shared file map')
                c['checked_mmap']+=1
        except (ValueError,TypeError,IndexError,KeyError,UnicodeError) as e:issue(n,str(e),line)
    if len(pids)!=1 or None in pids or c['initial_exec']!=1 or c['normal_exit']!=1 or last!='exit_group':issue(0,'single successful process boundary','')
    if probes!=['socket','exec'] or c['denied_socket_probe']!=1 or c['denied_exec_probe']!=1:issue(0,'missing exact denied probes','')
    if b''.join(chunks)!=stderr or not stderr or stdout or 2 not in fifo:issue(0,'captured stderr/stdout mismatch','')
    # Preserve the old write/path/mmap analysis, with only the two exact
    # failed guard probes projected out; classify, never erase, their raw bytes.
    base=prior.review('\n'.join(strip)+'\n',root)
    if collections.Counter(base['remaining_unknown'])!=collections.Counter(resolved):issue(0,'unresolved previous classifications','')
    if base['remaining_outside'] or base['network'] or base['delta_problems'] or not base['one_exec_one_exit']:issue(0,'previous reviewer blocking finding','')
    return {'status':'SCOPED_TRACE_REVIEW_PASS' if not problems else 'REVIEW_REQUIRED','trace_sha256':sha(text.encode()),'lines':len(lines),'syscalls':dict(syscalls),'classified':dict(c),'stderr_sha256':sha(stderr),'stderr_bytes':len(stderr),'stderr_writes':len(resolved),'pipe_identifiers':pipes,'remaining_fd_at_exit':{str(k):v[0] for k,v in fds.items()},'prior_review_counts':{k:base[k] for k in ('r4_write_intents','r4_failed_intents','fd_write_intents','shared_file_mmaps','r4_unknown_count','r4_outside_count','classified')},'external_readonly_mappings':base['readonly_external_mappings'],'remaining_unknown_count':len(base['remaining_unknown'])-len(resolved) if not problems else len(base['remaining_unknown']),'remaining_outside_count':len(base['remaining_outside']),'probes':probes,'problems':problems,'scope':'Single recorded process, exact stderr bytes and denied fixture probes, tracked FD/cwd/SQLite locks and prior conservative mmap lifetime review. No complete syscall-family tracing, independent host attestation, race-free path identity, pipe receiver custody, or whole-product audit.'}
