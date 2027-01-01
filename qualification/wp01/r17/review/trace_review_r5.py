"""Conservative delta reviewer for a single strace -f -qq -yy process.
R4 classifications remain the baseline. Read-only shared external mappings
are accepted only with observed matching O_RDONLY open and tracked lifetime.
Not a kernel enforcement or whole-product audit.
"""
import collections, hashlib, posixpath, re
import trace_review_r4 as old
LINE=re.compile(r'(?:(\d+)\s+)?(\w+)\((.*)\)\s+=\s+(.*)')
FDNUM=re.compile(r'^(\d+)(?:<.*>)?$')
RET_FD=re.compile(r'^(\d+)<(.*)>$')
PROTS={'PROT_NONE','PROT_READ','PROT_WRITE','PROT_EXEC'}

def integer(s):
    if not re.fullmatch(r'(?:0x[0-9a-fA-F]+|[0-9]+)',s):raise ValueError('noninteger')
    return int(s,16 if s.startswith('0x') else 10)
def span(a,b):
    start,n=integer(a),integer(b)
    if n<=0 or start+n>2**64:raise ValueError('range')
    return start,start+n

def overlap(a,b):return a[0]<b[1] and b[0]<a[1]
def prot(s):
    parts=set(s.split('|'))
    if not parts or not parts<=PROTS or ('PROT_NONE' in parts and len(parts)>1):raise ValueError('unknown protection')
    return parts

def review(text,root):
    base=old.review(text,root);root=posixpath.normpath(root);fds={};active=[];ro=[];classified=collections.Counter();problems=[];resolved_unknown=collections.Counter();resolved_outside=collections.Counter();pids=set();exec_seen=False
    def inside(p):return p==root or p.startswith(root+'/')
    def issue(line,reason):problems.append({'reason':reason,'line':line})
    def clear(line,kind):resolved_unknown[line]+=1;classified[kind]+=1
    for line in text.splitlines():
        if not line.strip():continue
        m=LINE.fullmatch(line)
        if not m:continue # R4 keeps parse failures
        pid,op,raw,ret=m.groups();pids.add(pid);failed=ret.startswith('-1 ')
        try:
            a=old.split_args(raw)
            if op in ('execve','execveat'):
                if exec_seen or failed:issue(line,'unexpected exec transition')
                exec_seen=True;fds.clear();active.clear();continue
            if op in ('open','openat','openat2','creat') and not failed:
                f=RET_FD.fullmatch(ret)
                if not f and re.fullmatch(r'\d+',ret):fds.pop(int(ret),None)
                if f:
                    flags=a[1] if op=='open' else a[2] if op!='creat' else 'O_CREAT|O_WRONLY'
                    fs=set(flags.split('|'));fds[int(f[1])]=(f[2],fs=={'O_RDONLY'} or 'O_RDONLY' in fs and fs<={'O_RDONLY','O_CLOEXEC','O_NOFOLLOW','O_NONBLOCK','O_LARGEFILE','O_DIRECTORY','O_NOCTTY'})
                continue
            if op=='close':
                f=FDNUM.fullmatch(a[0]);
                if f:fds.pop(int(f[1]),None)
                continue
            if op in ('dup','dup2','dup3') or op=='fcntl' and len(a)>1 and a[1] in ('F_DUPFD','F_DUPFD_CLOEXEC'):
                if not failed:
                    f=RET_FD.fullmatch(ret);src=FDNUM.fullmatch(a[0]);
                    if not f and re.fullmatch(r'\d+',ret):fds.pop(int(ret),None)
                    if f:
                        val=fds.get(int(src[1])) if src else None;fds.pop(int(f[1]),None)
                        if val and val[0]==f[2]:fds[int(f[1])]=val
                continue
            if op=='ioctl':
                # Only observed, read-only terminal queries that failed ENOTTY,
                # and FIOCLEX (sets close-on-exec on the descriptor, not file data).
                if len(a)==3 and a[1] in {'TIOCGWINSZ','TCGETS2'} and ret.startswith('-1 ENOTTY ') and FDNUM.fullmatch(a[0]):clear(line,'ioctl_read_query_ENOTTY')
                elif len(a)==2 and a[1]=='FIOCLEX' and ret=='0' and FDNUM.fullmatch(a[0]):clear(line,'ioctl_fd_cloexec')
                continue
            if op=='epoll_create1':
                f=RET_FD.fullmatch(ret)
                if len(a)==1 and a[0] in ('0','EPOLL_CLOEXEC') and f and f[2]=='anon_inode:[eventpoll]':fds.pop(int(f[1]),None);clear(line,'epoll_anon_descriptor')
                continue
            if op=='chdir':
                if len(a)==1 and ret=='0' and inside(posixpath.normpath(old.pathname(a[0]))):clear(line,'chdir_inside_lexical')
                continue
            if op in ('mmap','mmap2'):
                if failed:continue
                flags=set(a[3].split('|'));shared=bool(flags&{'MAP_SHARED','MAP_SHARED_VALIDATE'});anon='MAP_ANONYMOUS' in flags
                region=span(ret,a[1]);
                types=flags&{'MAP_SHARED','MAP_SHARED_VALIDATE','MAP_PRIVATE','MAP_DROPPABLE'}
                if len(types)!=1 or any(re.fullmatch(r'(?:0x[0-9a-fA-F]+|[0-9]+)',x) for x in flags):issue(line,'unknown or contradictory mmap flags')
                # Keep uncertain tails conservatively (ARM64 up to 64 KiB pages).
                if 'MAP_FIXED' in flags or 'MAP_FIXED_NOREPLACE' in flags:
                    if any(overlap(region,x['range']) for x in active):issue(line,'fixed replacement overlaps externally shared mapping')
                if not shared or anon:continue
                path=old.fdpath(a[4]);p=posixpath.normpath(path)
                if inside(p):continue
                protections=prot(a[2]);f=FDNUM.fullmatch(a[4]);fd=fds.get(int(f[1])) if f else None
                if flags!={'MAP_SHARED'} or protections!={'PROT_READ'} or not fd or fd!=(path,True):
                    issue(line,'external shared mapping not proven read-only with matching descriptor');continue
                # The original R4 outside observation is retained verbatim in its original evidence.
                resolved_outside[line]+=1;classified['external_readonly_shared_mmap']+=1
                row={'line':line,'path':path,'requested_range':list(region),'range':(region[0],region[1]+65535),'later_protection_events':0,'unmap_proven':False};ro.append(row);active.append(row)
                continue
            if op in ('mprotect','pkey_mprotect','munmap','mremap','madvise','msync'):
                region=span(a[0],a[1]);hits=[x for x in active if overlap(region,x['range'])]
                if op in ('mprotect','pkey_mprotect'):
                    # Reject any attempted writable transition overlapping the conservative interval.
                    if hits:
                        protections=prot(a[2]);
                        for x in hits:x['later_protection_events']+=1
                        if 'PROT_WRITE' in protections:issue(line,'external shared mapping writable protection attempt')
                    continue
                if op=='munmap' and not failed:
                    for x in hits:
                        if region[0]<=x['range'][0] and region[1]>=x['range'][1]:x['unmap_proven']=True;active.remove(x)
                    continue
                if op=='mremap' and not failed:
                    new=span(ret,a[2]);
                    if hits or any(overlap(new,x['range']) for x in active):issue(line,'ambiguous external shared mapping remap')
                    continue
                if hits and op=='msync':issue(line,'external shared mapping sync requires review')
                if hits and op=='madvise' and a[2] not in {'MADV_NORMAL','MADV_RANDOM','MADV_SEQUENTIAL','MADV_WILLNEED','MADV_DONTNEED','MADV_HUGEPAGE','MADV_NOHUGEPAGE'}:issue(line,'external shared mapping advice requires review')
                continue
        except (ValueError,IndexError,TypeError) as e:issue(line,'delta parser: '+str(e))
    def subtract(items,c):
        out=[];c=c.copy()
        for item in items:
            if c[item]:c[item]-=1
            else:out.append(item)
        return out
    unknown=subtract(base['unknown'],resolved_unknown);outside=subtract(base['outside'],resolved_outside)
    if len(pids)!=1 or None in pids or not exec_seen or not root.startswith('/'):issue('','single-process trace boundary not established')
    result={'status':'SCOPED_TRACE_REVIEW_PASS' if not (unknown or outside or base['network'] or problems) and base['one_exec_one_exit'] else 'REVIEW_REQUIRED','trace_sha256':hashlib.sha256(text.encode()).hexdigest(),'lines':len(text.splitlines()),'parsed_lines':base['lines'],'r4_status':base['status'],'r4_write_intents':base['write_intents'],'r4_failed_intents':base['failed_intents'],'fd_write_intents':base['fd_write_intents'],'shared_file_mmaps':base['shared_file_mmaps'],'r4_unknown_count':len(base['unknown']),'r4_outside_count':len(base['outside']),'classified':dict(classified),'remaining_unknown':unknown,'remaining_outside':outside,'network':base['network'],'delta_problems':problems,'readonly_external_mappings':ro,'one_exec_one_exit':base['one_exec_one_exit'],'limitations':'Observed single-process R4 traces only. Conservative 64 KiB tail for uncertain page rounding; lexical paths, FD annotation and incomplete syscall categories do not prove kernel confinement, race-free resolution, or all possible writes. No formal or production credit.'}
    return result
