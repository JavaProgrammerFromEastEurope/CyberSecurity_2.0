"""R16 offline, conservative review of R15 strace receipts.

No command from a receipt is executed. Event intervals are preserved; successful
open is installed at completion, successful close retires the FD at entry, and
a fork snapshots at entry (only after validating its recorded return). An
operation that cannot be placed with observed provenance is not repaired by
trusting the printed FD annotation. The trace is an observation, not OS confinement.
"""
from __future__ import annotations
import collections, dataclasses, hashlib, json, posixpath as p, re
from trace_review_r4 import split_args
from trace_review_r5 import integer, span, overlap, prot

LINE = re.compile(r'(\d+)\s+(.*)')
CALL = re.compile(r'(\w+)\((.*)\)\s+=\s+(.*)')
RESUME = re.compile(r'<\.\.\. (\w+) resumed>(.*)')
SIGNAL = re.compile(r'--- SIGCHLD \{si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=(\d+), si_uid=\d+, si_status=0, si_utime=\d+(?: /\* [0-9.]+ s \*/)?[,] si_stime=\d+(?: /\* [0-9.]+ s \*/)?\} ---')
FD = re.compile(r'(\d+)<([^<>]+|/dev/urandom<char 1:9>)>')
CWD = re.compile(r'AT_FDCWD<([^<>]+)>')
PIPE = re.compile(r'pipe:\[\d+\]')
TEMP = re.compile(r'\.(history\.jsonl|package\.json)\.[0-9a-f]{24}\.tmp')
THREAD_FLAGS = 'CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID'
FORK_FLAGS = 'CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD'
RO = {'O_RDONLY','O_CLOEXEC','O_NOFOLLOW','O_NONBLOCK','O_DIRECTORY'}
DIRECT = {'O_WRONLY','O_CREAT','O_TRUNC','O_CLOEXEC'}
EXCL = {'O_WRONLY','O_CREAT','O_EXCL','O_NOFOLLOW','O_CLOEXEC'}
APPEND = {'O_WRONLY','O_CREAT','O_APPEND','O_CLOEXEC'}
MAP_FLAGS={'MAP_PRIVATE','MAP_SHARED','MAP_DROPPABLE','MAP_ANONYMOUS','MAP_FIXED','MAP_DENYWRITE','MAP_STACK'}
FD_FIRST={'fstat','read','write','close','lseek','ioctl','fcntl','getdents64','flock','fsync'}
META={'newfstatat','readlinkat','faccessat','statx'}
PATH_OP={'mkdirat','unlinkat','renameat','linkat','symlinkat'}
MEM={'mmap','mprotect','munmap','mremap','madvise','brk'}
INVALID_HISTORY={'test_history_duplicate_sequence_denied','test_history_boolean_sequence_denied','test_history_export_invalid_no_output','test_history_append_invalid_no_output','test_lock_release_after_failure'}
PKG_TAMPER={'test_package_false_claim_denied','test_package_wrong_schema_denied','test_package_changed_history_digest'}
LINK_CASES={'test_history_parent_symlink_denied','test_report_parent_symlink_denied','test_export_parent_symlink_denied','test_readonly_package_parent_symlink_denied'}
DIRECT_EXTRA={
 'test_report_parent_symlink_denied/real/report.json',
 'test_library_protected_db_denial/state/cybersec.db',
 'test_library_protected_journal_denial/state/cybersec.db-wal',
 'test_export_library_protected_db_denial/state/cybersec.db',
 'test_destination_replaced_before_commit/intervention',
}
DIR_EXTRA={
 'test_nested_parent_create_only_after_validation/nested',
 'test_nested_parent_create_only_after_validation/nested/more',
 'test_cli_nested_append_export_verify_no_db/new',
 'test_explicit_parent_traversal_denied/child',
 'test_parent_replaced_before_commit/dir',
 'test_library_protected_db_denial/state',
 'test_library_protected_journal_denial/state',
 'test_export_library_protected_db_denial/state',
} | {k+'/real' for k in LINK_CASES}
# Derived from test source, not a path captured from the trace. All other
# publication destinations, missing expected transactions and extra writes fail.
CONTRACT_RENAMES={
 'test_concurrent_threads_no_lost_updates/history.jsonl':8,
 'test_concurrent_fork_processes/history.jsonl':4,
 'test_lock_timeout_no_mutation/history.jsonl':1,
 'test_lock_release_after_failure/history.jsonl':1,
 'test_nested_parent_create_only_after_validation/nested/more/history.jsonl':1,
 'test_history_hardlink_input_denied/history.jsonl':1,
 'test_export_library_protected_db_denial/history.jsonl':1,
 'test_export_parent_symlink_denied/history.jsonl':1,
 'test_readonly_package_parent_symlink_denied/history.jsonl':1,
 'test_readonly_package_parent_symlink_denied/real/package.json':1,
 'test_file_and_directory_fsync/history.jsonl':1,
 'test_post_rename_sync_failure_is_uncertain/history.jsonl':1,
 'test_destination_replaced_before_commit/history.jsonl':1,
 'test_parent_replaced_before_commit/dir/history.jsonl':1,
 'test_partial_write_loop/history.jsonl':1,
 'test_failed_file_sync_leaves_prior_chain/history.jsonl':1,
 'test_cli_nested_append_export_verify_no_db/history.jsonl':1,
 'test_cli_nested_append_export_verify_no_db/new/package.json':1,
}
COMPAT_RENAMES={k+'/history.jsonl':2 for k in (
 'test_history_two_entry_chain','test_history_duplicate_sequence_denied','test_history_boolean_sequence_denied',
 'test_package_verify_no_write_even_temporary','test_package_false_claim_denied','test_package_wrong_schema_denied',
 'test_package_changed_history_digest','test_history_library_output_alias_denied')}
COMPAT_RENAMES.update({k+'/package.json':1 for k in PKG_TAMPER|{'test_package_verify_no_write_even_temporary'}})
COMPAT_RENAMES['test_history_export_input_alias/history.jsonl']=1

def need(ok,msg):
    if not ok: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def inside(path,root):return path==root or path.startswith(root+'/')
def abs_path(s):return isinstance(s,str) and s.startswith('/') and p.normpath(s)==s and '\\' not in s and '\x00' not in s
def quoted(s):
    # For paths, do not accept escaped, truncated, or ambiguous representations.
    need(re.fullmatch(r'"[^"\\]*"',s) is not None,'ambiguous path')
    return s[1:-1]
def bytes_capture(s):
    """strace -s 256 C escaping. A suffix ... is a captured prefix, not invented bytes."""
    truncated=s.endswith('...')
    if truncated:s=s[:-3]
    need(len(s)>=2 and s[0]==s[-1]=='"','malformed write capture')
    out=bytearray();i=1
    while i<len(s)-1:
        ch=s[i];i+=1
        if ch!='\\':
            need(ord(ch)<128 and ch!='"','non-ASCII/invalid trace capture');out.append(ord(ch));continue
        need(i<len(s)-1,'incomplete escape');ch=s[i];i+=1
        if ch in '01234567':
            v=ch
            while i<len(s)-1 and len(v)<3 and s[i] in '01234567':v+=s[i];i+=1
            need(int(v,8)<=255,'octal overflow');out.append(int(v,8))
        else:
            d={'n':10,'r':13,'t':9,'b':8,'f':12,'v':11,'a':7,'\\':92,'"':34}
            need(ch in d,'unknown capture escape');out.append(d[ch])
    return bytes(out),truncated

@dataclasses.dataclass
class Event:
    pid:int; op:str; args:str; ret:str; start:int; end:int

def reconstruct(text):
    """Pair only exact same-PID and same-op starts/resumes; retain raw line positions."""
    pending={};events=[];errors=[];signals=[]
    for n,line in enumerate(text.splitlines(),1):
        m=LINE.fullmatch(line)
        if not m:errors.append((n,'missing PID'));continue
        pid=int(m[1]);body=m[2]
        if body.startswith('---'):
            s=SIGNAL.fullmatch(body)
            if s:signals.append((n,pid,int(s[1])))
            else:errors.append((n,'unapproved signal'))
            continue
        r=RESUME.fullmatch(body)
        if r:
            prev=pending.pop(pid,None)
            if not prev or prev[0]!=r[1]:
                errors.append((n,'orphan/mismatched resume'));continue
            op,head,start=prev
            body=head+r[2]
        else:
            start=n
            if pid in pending:errors.append((n,'new call with unfinished prior call'));continue
        if body.endswith(' <unfinished ...>'):
            h=body[:-len(' <unfinished ...>')];m=re.match(r'(\w+)\(',h)
            if not m:errors.append((n,'invalid unfinished call'));continue
            pending[pid]=(m[1],h,n);continue
        m=CALL.fullmatch(body)
        if not m:errors.append((n,'unparsed syscall'));continue
        events.append(Event(pid,m[1],m[2],m[3],start,n))
    errors.extend((v[2],'unterminated syscall') for v in pending.values())
    return sorted(events,key=lambda e:e.start),signals,errors

@dataclasses.dataclass
class Description:
    path:str; flags:frozenset; owner:int; opened:int
    fifo:bool=False
    written:int=0; sync:bool=False; size:int|None=None; closed:int|None=None
    prefix:bytes=b''; lock_id:int|None=None; parent:'Description|None'=None
    initial_empty:bool=False; synced_size:bool=False
    read_seen:int=0; eof:bool=False; stat_seen:int=0; restat:int=0

@dataclasses.dataclass
class Process:
    table:dict; cwd:list; maps:list; parent:int|None; kind:str; born:int; exited:int|None=None

class Review:
    def __init__(self,root,argv,stderr,stdout,roster,result,suite):
        need(abs_path(root) and root!='/' and suite in ('contracts','compat'),'invalid fixture root/suite')
        self.root=root;self.argv=argv;self.stderr=stderr;self.stdout=stdout;self.roster=set(roster);self.result=result;self.suite=suite
        self.expected=CONTRACT_RENAMES if suite=='contracts' else COMPAT_RENAMES
        self.problems=[];self.counts=collections.Counter();self.ops=collections.Counter();self.procs={};self.pipes={};self.probes=[];self.errchunks=[];self.temps={};self.renamed=[];self.pending_sync={};self.locks={};self.lock_intervals=[];self.waited=set();self.sig=set();self.moves=[];self.dirs=set();self.direct=collections.Counter();self.pubs=collections.Counter();self.abort=collections.Counter();self.readback=collections.Counter();self.rootpid=None;self.result_writes=[];self.pending_end={};self.created=[];self.stack_regions={};self.lock_failed_cases=collections.Counter();self.last_stat={};self.package_state={};self.guarded_reads=collections.Counter()
    def issue(self,e,msg):
        n=e.start if isinstance(e,Event) else e
        self.problems.append({'line_number':n,'reason':str(msg),'pid':e.pid if isinstance(e,Event) else None,'op':e.op if isinstance(e,Event) else None})
    def rel(self,path):
        need(inside(path,self.root),'mutation outside fixture root')
        return p.relpath(path,self.root)
    def case(self,path):
        x=self.rel(path);c=x.split('/')[0]
        need(c in self.roster,'path outside executed test roster')
        return c
    def fd(self,s,pr,e):
        m=FD.fullmatch(s);need(m is not None,'missing/invalid FD annotation')
        number=int(m[1]);path=m[2]
        if number<=2:
            need(PIPE.fullmatch(path) is not None,'unapproved inherited descriptor')
            old=self.pipes.get(number)
            need((old is None or old.path==path) and all(k==number or v.path!=path for k,v in self.pipes.items()),'stdio identity mismatch/alias')
            if old is None:
                old=Description(path,frozenset({'O_RDONLY'} if number==0 else {'O_WRONLY'}),self.rootpid,0);self.pipes[number]=old
            return number,old
        d=pr.table.get(number)
        need(d is not None and d.path==path,'stale/unobserved FD or mismatched annotation')
        return number,d
    def base(self,s,pr,e,allow_file=False):
        m=CWD.fullmatch(s)
        if m:
            need(m[1]==pr.cwd[0],'cwd annotation mismatch')
            return pr.cwd[0],None
        _,d=self.fd(s,pr,e)
        if not allow_file:need('O_DIRECTORY' in d.flags,'non-directory dirfd')
        return d.path,d
    def path(self,arg,base,mutation=False,empty=False):
        v=quoted(arg)
        if empty and not v:return base
        need(bool(v),'empty path')
        if mutation:need('..' not in v.split('/') and '.' not in v.split('/') and '//' not in v,'noncanonical mutation path')
        x=p.normpath(v if v.startswith('/') else p.join(base,v))
        need(abs_path(x),'invalid resolved path')
        return x
    def exact_dir(self,s,pr,e):
        path,d=self.base(s,pr,e);need(d is not None and d.flags==frozenset({'O_RDONLY','O_NOFOLLOW','O_CLOEXEC','O_DIRECTORY'}),'publication requires nofollow directory FD')
        return path,d
    def locked(self,d,e):
        need(d.opened in self.locks and self.locks[d.opened][0]==e.pid,'no same-actor directory lock')
    def allocate(self,e,pr,d,num):
        need(num>2 and num not in pr.table,'live FD allocation collision')
        pr.table[num]=d;self.created.append(d);self.counts['fd_open']+=1
    def schedule(self,e,fn):
        if e.end==e.start:fn()
        else:self.pending_end[e.end]=(e,fn)
    def clone(self,e,pr):
        ret=int(e.ret);need(ret>0 and ret not in self.procs,'clone child identity')
        if e.op=='clone3':
            pat=r'\{flags='+re.escape(THREAD_FLAGS)+r', child_tid=0x[0-9a-f]+, parent_tid=0x[0-9a-f]+, exit_signal=0, stack=0x[0-9a-f]+, stack_size=0x[0-9a-f]+, tls=0x[0-9a-f]+\} => \{parent_tid=\['+str(ret)+r'\]\}, 88'
            need(re.fullmatch(pat,e.args) is not None,'unapproved clone3 flags/result')
            need(self.suite=='contracts' and self.rel(pr.cwd[0])=='test_concurrent_threads_no_lost_updates' and e.pid==self.rootpid,'clone3 outside concurrency fixture')
            child=Process(pr.table,pr.cwd,pr.maps,e.pid,'thread',e.start)
        else:
            pat=r'child_stack=NULL, flags='+re.escape(FORK_FLAGS)+r', child_tidptr=0x[0-9a-f]+'
            need(re.fullmatch(pat,e.args) is not None,'unapproved fork flags')
            need(self.suite=='contracts' and self.rel(pr.cwd[0])=='test_concurrent_fork_processes' and e.pid==self.rootpid,'fork outside concurrency fixture')
            # The only persistent non-stdio FD is the observed readonly loader FD.
            need(all(x.path=='/usr/lib/aarch64-linux-gnu/libffi.so.8.5.0' and x.flags=={'O_RDONLY','O_CLOEXEC'} for x in pr.table.values()) and len(pr.table)==1 and not self.locks,'fork snapshots live unqualified resources')
            self.counts['fork_inherited_readonly_libffi']+=1
            child=Process(pr.table.copy(),pr.cwd.copy(),pr.maps.copy(),e.pid,'fork',e.start)
        self.procs[ret]=child;self.counts[child.kind+'_created']+=1
    def open(self,e,pr,a):
        need(len(a) in (3,4),'openat arity')
        base,par=self.base(a[0],pr,e);flags=frozenset(a[2].split('|'));readonly=flags<=RO and 'O_RDONLY' in flags
        need(readonly or flags in (DIRECT,EXCL,APPEND),'unapproved open flags')
        path=self.path(a[1],base,not readonly);failed=e.ret.startswith('-1 ')
        if readonly:need(len(a)==3,'read-only create mode')
        else:
            rel=self.rel(path);need(self.probes==['socket','exec'],'write intent before guard probes')
            if flags==EXCL:
                self.case(path);m=TEMP.fullmatch(p.basename(path))
                need(m and a[3:]==['0600'] and par is not None and quoted(a[1])==p.basename(path),'exclusive publication path/flags')
                need(par.path==p.dirname(path) and par.flags==frozenset({'O_RDONLY','O_NOFOLLOW','O_CLOEXEC','O_DIRECTORY'}),'exclusive parent provenance')
                self.locked(par,e)
                dest=p.join(p.dirname(path),m[1]);need(self.rel(dest) in self.expected and path not in self.temps,'unapproved/reused publication target')
            elif flags==APPEND:
                need(rel=='collision_observations.jsonl' and self.suite=='compat' and a[3:]==['0666'],'unapproved append')
            else:
                need(a[3:]==['0666'] and (rel=='result.json' or
                      (rel in DIRECT_EXTRA and self.case(path)) or
                      (p.basename(path)=='report.json' and p.dirname(rel) in self.roster) or
                      (p.basename(path)=='history.jsonl' and p.dirname(rel) in self.roster&INVALID_HISTORY) or
                      (p.basename(path)=='package.json' and p.dirname(rel) in self.roster&PKG_TAMPER)),'unapproved direct fixture write')
        if failed:
            need(re.match(r'-1 (ENOENT|ENOTDIR|ELOOP|EACCES) \(',e.ret) is not None,'unreviewed failed open')
            self.counts['failed_open']+=1;return
        m=FD.fullmatch(e.ret);need(m is not None,'open without annotated return')
        actual=m[2];need(abs_path(actual) or actual=='/dev/urandom<char 1:9>','unexpected FD identity')
        if not readonly or 'O_NOFOLLOW' in flags:need(actual==path,'resolved open mismatch')
        if actual!=path:self.counts['readonly_resolved_alias']+=1
        d=Description(actual,flags,e.pid,e.start,parent=par if flags==EXCL else None)
        def done():
            self.allocate(e,pr,d,int(m[1]))
            if flags==EXCL:self.temps[path]=d
            elif not readonly:self.direct[self.rel(path)]+=1
        self.schedule(e,done)
    def fd_op(self,e,pr,a):
        num,d=self.fd(a[0],pr,e);op=e.op;ret=e.ret;failed=ret.startswith('-1 ')
        if op=='close':
            need(len(a)==1 and num>2 and ret=='0','invalid close')
            need(d.opened not in self.pending_sync,'close with unresolved dir sync')
            if d.flags==frozenset(DIRECT) and d.path.endswith('/package.json'):
                need(d.written>0 and d.path in self.package_state and d.prefix.startswith(b'{"format": "cybersec-revalidation-audit-package",'),'invalid direct package fixture')
                self.package_state[d.path]=(d.written,d.prefix)
            if 'O_RDONLY' in d.flags and d.path in self.package_state:
                need(d.stat_seen>=1 and d.eof and d.read_seen==self.package_state[d.path][0],'incomplete package readback')
                if 'O_NOFOLLOW' in d.flags:
                    need(d.flags=={'O_RDONLY','O_NONBLOCK','O_NOFOLLOW','O_CLOEXEC'} and d.stat_seen>=2,'unguarded package readback')
                    self.guarded_reads[self.rel(d.path)]+=1
            if 'O_WRONLY' in d.flags:need(d.written>0,'empty writable fixture descriptor')
            if d.opened in self.locks:
                need(self.rel(d.path)=='test_lock_timeout_no_mutation' and self.locks[d.opened][0]==e.pid and self.lock_failed_cases[d.path]>0 and self.counts['implicit_lock_release']==0,'close with unresolved lock')
                self.locks.pop(d.opened);self.counts['implicit_lock_release']+=1
            # close can release the integer before its resumed return is printed.
            del pr.table[num];d.closed=e.end;self.counts['fd_close']+=1;return
        if op=='fstat':
            need(len(a)==2 and ret=='0' and a[1].startswith('{st_mode='),'unreviewed fstat')
            if num<=2:
                need(a[1].startswith('{st_mode=S_IFIFO|') and 'st_size=0,' in a[1],'stdio not proven FIFO');d.fifo=True
            if 'O_RDONLY' in d.flags and d.path in self.package_state:
                need(a[1]==f'{{st_mode=S_IFREG|0600, st_size={self.package_state[d.path][0]}, ...}}','package readback stat mismatch')
                d.stat_seen+=1
            if d.flags==frozenset(EXCL):
                m=re.fullmatch(r'\{st_mode=S_IFREG\|0600, st_size=(\d+), \.\.\.\}',a[1])
                need(m and int(m[1])==d.written,'temporary fstat size/type mismatch');d.size=int(m[1])
                if d.written==0:d.initial_empty=True
                if d.sync:d.synced_size=True
            return
        if op=='ioctl':
            need((len(a)==3 and a[1] in {'TCGETS2','TIOCGWINSZ'} and ret=='-1 ENOTTY (Inappropriate ioctl for device)') or
                 (len(a)==2 and a[1]=='FIOCLEX' and ret=='0' and num>2),'unapproved ioctl')
            return
        if op=='fcntl':
            need((a[1:]==['F_GETFD'] and ret in ('0','0x1 (flags FD_CLOEXEC)')) or (a[1:]==['F_SETFD','FD_CLOEXEC'] and ret=='0' and num>2),'unapproved fcntl command');return
        if op=='flock':
            need(len(a)==2 and num>2 and 'O_DIRECTORY' in d.flags and inside(d.path,self.root) and self.case(d.path),'unproven lock FD')
            if a[1]=='LOCK_EX|LOCK_NB':
                if ret=='-1 EAGAIN (Resource temporarily unavailable)':self.counts['lock_contention']+=1;self.lock_failed_cases[d.path]+=1;return
                need(ret=='0' and d.opened not in self.locks,'lock acquire result/reacquire')
                def grant():
                    need(not any(v[1]==d.path for v in self.locks.values()),'simultaneous exclusive lock interval')
                    self.locks[d.opened]=(e.pid,d.path,e.end);self.counts['lock_acquire']+=1
                self.schedule(e,grant);return
            need(a[1]=='LOCK_UN' and ret=='0','unapproved flock command')
            self.locked(d,e)
            if d.opened in self.pending_sync:
                row=self.pending_sync[d.opened]
                need(row['rel']=='test_post_rename_sync_failure_is_uncertain/history.jsonl','missing directory fsync before unlock')
                row['state']='uncertain_injected';del self.pending_sync[d.opened];self.counts['injected_missing_dir_sync']+=1
            v=self.locks.pop(d.opened);self.lock_intervals.append((v[1],v[2],e.start,e.pid));self.counts['lock_release']+=1;return
        if op=='fsync':
            need(len(a)==1 and ret=='0' and num>2 and inside(d.path,self.root),'unproven fsync')
            if d.flags==frozenset(EXCL):
                need(d.owner==e.pid and d.written>0 and not d.sync and d.initial_empty,'file sync without exclusive write')
                self.locked(d.parent,e)
                def sync():d.sync=True;self.counts['file_fsync']+=1
                self.schedule(e,sync);return
            need('O_DIRECTORY' in d.flags,'fsync not fixture directory')
            if d.opened in self.pending_sync:
                self.locked(d,e);row=self.pending_sync[d.opened]
                need(row.get('destination_stat_line',0)>row['rename_line'],'missing post-rename descriptor-relative stat')
                def syncdir():
                    row['state']='dir_synced';row['directory_fsync_line']=e.end;del self.pending_sync[d.opened];self.counts['directory_fsync']+=1
                self.schedule(e,syncdir);return
            need(any(p.dirname(x)==d.path for x in self.dirs),'directory fsync without publication/creation')
            self.counts['directory_creation_sync']+=1;return
        if op=='write':
            need(len(a)==3 and a[2].isdigit() and ret.isdigit() and int(ret)==int(a[2]) and int(ret)>0,'incomplete write')
            data,trunc=bytes_capture(a[1]);n=int(ret)
            need((len(data)==256 and n>256) if trunc else len(data)==n,'write capture/length mismatch')
            if num==2:
                need(e.pid==self.rootpid and d.fifo and self.probes==['socket','exec'] and not trunc,'unproven stderr write')
                self.errchunks.append(data);return
            need(num>2 and 'O_WRONLY' in d.flags and inside(d.path,self.root) and d.owner==e.pid,'write without scoped writable FD')
            if d.flags==frozenset(EXCL):
                self.locked(d.parent,e);need(not d.sync and d.initial_empty,'write outside temporary write lifecycle')
                if not d.written:
                    need(data.startswith(b'{"entry_sha256":') if '.history.jsonl.' in d.path else data.startswith(b'{\n  "format": "cybersec-revalidation-audit-package",'),'publication prefix mismatch')
                if len(d.prefix)<256:d.prefix=(d.prefix+data)[:256]
            elif d.path.endswith('/package.json'):
                d.prefix=(d.prefix+data)[:256]
            elif d.path==self.root+'/result.json':
                self.result_writes.append((data,n,trunc))
            elif d.path.endswith('/state/cybersec.db') or d.path.endswith('/state/cybersec.db-wal'):
                need(data==b'protected' and not trunc,'non-fixture protected DB write')
            elif d.path.endswith('/intervention'):
                need(data==b'external change' and not trunc,'unexpected interference payload')
            d.written+=n;self.counts['file_write']+=1;return
        if op=='read':
            need(len(a)==3 and 'O_RDONLY' in d.flags and a[2].isdigit() and (ret.isdigit() and int(ret)<=int(a[2]) or failed),'unproven read')
            if d.path in self.package_state:
                need(not failed and d.stat_seen>=1 and not d.eof,'unproven package read')
                n=int(ret);data,trunc=bytes_capture(a[1]);size,prefix=self.package_state[d.path]
                need((len(data)==256 and n>256) if trunc else len(data)==n,'package read capture length')
                if not n:
                    need(d.read_seen==size,'premature package EOF');d.eof=True
                else:
                    need(d.read_seen==0 and n==size and data==prefix,'package readback prefix/size mismatch')
                    d.read_seen=n;self.readback[self.rel(d.path)]+=1
            return
        if op=='lseek':need(len(a)==3 and (ret.isdigit() or ret=='-1 ESPIPE (Illegal seek)'),'unreviewed lseek');return
        if op=='getdents64':need(num>2 and 'O_DIRECTORY' in d.flags and len(a)==3 and ret.isdigit(),'directory read provenance');return
        raise ValueError('unknown FD operation')
    def meta(self,e,pr,a):
        need(len(a)>=2,'metadata arity')
        path,d=self.base(a[0],pr,e,allow_file=True)
        allow_empty=e.op in ('newfstatat','statx') and (a[-1]=='AT_EMPTY_PATH' or 'AT_EMPTY_PATH' in a[2])
        v=self.path(a[1],path,empty=allow_empty)
        if d and 'O_DIRECTORY' not in d.flags:need(allow_empty and quoted(a[1])=='','metadata non-directory base')
        if e.op=='statx':
            need(len(a)==5 and a[3]=='STATX_ALL' and e.ret=='0' and (v==f'/proc/{e.pid}/cgroup' or (v.startswith('/sys/fs/cgroup/') and p.basename(v) in {'cgroup.controllers','cpu.max'})),'unreviewed statx')
        if e.op=='newfstatat':
            need(len(a)==4 and a[3] in ('0','AT_SYMLINK_NOFOLLOW','AT_EMPTY_PATH'),'unapproved stat flags')
            if a[3]=='AT_SYMLINK_NOFOLLOW':
                self.last_stat[(e.pid,v)]=(e.end,e.ret,a[2])
                t=self.temps.get(v)
                if t is not None and t.closed and t.owner==e.pid and d is t.parent and e.ret=='0' and a[2]==f'{{st_mode=S_IFREG|0600, st_size={t.written}, ...}}':t.restat=e.end
                if d and d.opened in self.pending_sync:
                    row=self.pending_sync[d.opened]
                    if self.root+'/'+row['rel']==v and e.ret=='0' and a[2]==f'{{st_mode=S_IFREG|0600, st_size={row["bytes"]}, ...}}':row['destination_stat_line']=e.end
        if e.op=='readlinkat':need(len(a)==4,'readlinkat arity')
        if e.op=='faccessat':need(len(a)==3 and a[2]=='R_OK','unapproved access mode')
        self.counts['metadata_query']+=1
    def mutation(self,e,pr,a):
        op=e.op;ret=e.ret
        def at(i):
            base,d=self.base(a[i],pr,e);return self.path(a[i+1],base,True),d
        if op=='symlinkat':
            dest,d=at(1);c=self.case(dest);need(c in LINK_CASES and self.rel(dest)==c+'/alias' and quoted(a[0])==self.root+'/'+c+'/real' and ret=='0','unexpected symlink fixture')
            self.counts['fixture_symlink']+=1;return
        x,d=at(0);rel=self.rel(x);case=self.case(x)
        if op=='mkdirat':
            need(len(a)==3 and (rel in self.roster and a[2]=='0777' or rel in DIR_EXTRA and a[2] in ('0700','0777')),'unapproved mkdir path/mode')
            need(ret=='0' or ret=='-1 EEXIST (File exists)','unreviewed mkdir result')
            if ret=='0':self.dirs.add(x)
            self.counts['mkdir']+=1;return
        if op=='linkat':
            y,dd=at(2)
            need(case=='test_history_hardlink_input_denied' and rel==case+'/history.jsonl' and self.rel(y)==case+'/alias' and a[4:]==['AT_SYMLINK_FOLLOW'] and ret=='0','unexpected hardlink fixture')
            self.counts['fixture_hardlink']+=1;return
        if op=='unlinkat':
            need(len(a)==3 and a[2]=='0' and ret=='0','unproven unlink')
            if rel=='test_lock_release_after_failure/history.jsonl':return
            temp=self.temps.get(x)
            need(temp is not None and temp.parent is d and temp.closed is not None and temp.owner==e.pid and case in {'test_failed_file_sync_leaves_prior_chain','test_destination_replaced_before_commit','test_parent_replaced_before_commit'},'unproven temp cleanup')
            self.locked(d,e)
            need(temp.written>0 and (temp.sync==(case!='test_failed_file_sync_leaves_prior_chain')),'injected failure cleanup mismatch')
            del self.temps[x];self.abort[case]+=1;return
        need(op=='renameat' and len(a)==4 and ret=='0','unapproved mutation')
        y,dd=at(2);dst=self.rel(y)
        if rel=='test_destination_replaced_before_commit/intervention' and dst=='test_destination_replaced_before_commit/history.jsonl':
            need(self.direct[rel]==1 and any(x.parent is not None and x.sync and x.parent.path==p.dirname(y) and x.closed is None for x in self.temps.values()),'fixture intervention phase')
            self.counts['fixture_destination_intervention']+=1;return
        if rel=='test_parent_replaced_before_commit/dir' and dst=='test_parent_replaced_before_commit/moved':
            need(any(t.parent and t.parent.path==x and t.sync and t.closed is None for t in self.temps.values()),'fixture parent intervention phase')
            # Observed directory move changes the annotation of *the same*
            # open descriptions, not an arbitrary matching new FD.
            for obj in self.created:
                if inside(obj.path,x):obj.path=y+obj.path[len(x):]
            for k,t in list(self.temps.items()):
                if inside(k,x):del self.temps[k];self.temps[y+k[len(x):]]=t
            for k,v in list(self.locks.items()):
                if inside(v[1],x):self.locks[k]=(v[0],y+v[1][len(x):],v[2])
            self.moves.append((x,y));self.counts['fixture_parent_intervention']+=1;return
        t=self.temps.get(x);m=TEMP.fullmatch(p.basename(x))
        need(m and dst in self.expected and p.basename(y)==m[1] and p.dirname(x)==p.dirname(y) and d is dd and d is not None and t and t.parent is d and t.owner==e.pid,'rename without exact temp/parent provenance')
        need(quoted(a[1])==p.basename(x) and quoted(a[3])==p.basename(y),'publication must be descriptor-relative')
        self.locked(d,e)
        need(t.closed is not None and t.closed<e.start and t.sync and t.written>0 and t.size==t.written and t.synced_size and d.opened not in self.pending_sync,'rename without closed, file-synced complete temp')
        pre=self.last_stat.get((e.pid,y))
        need(t.restat>t.closed and pre and pre[0]>t.closed and (pre[1]=='0' and pre[2].startswith('{st_mode=S_IFREG|') or pre[1]=='-1 ENOENT (No such file or directory)'),'missing pre-rename temp/destination stat')
        row={'rel':dst,'pid':e.pid,'temp_open_line':t.opened,'rename_line':e.end,'bytes':t.written,'prefix_sha256':sha(t.prefix),'state':'pending_directory_sync'}
        def done():
            self.pubs[dst]+=1;self.renamed.append(row);
            if y.endswith('/package.json'):self.package_state[y]=(t.written,t.prefix)
            self.pending_sync[d.opened]=row;del self.temps[x]
        self.schedule(e,done)
    def memory(self,e,pr,a):
        op=e.op;ret=e.ret;success=not ret.startswith('-1 ')
        if op=='brk':need(len(a)==1 and re.fullmatch(r'0x[0-9a-f]+',ret),'unreviewed brk');return
        if op=='mmap':
            need(len(a)==6,'mmap arity');flags=set(a[3].split('|'))
            extra_bit=a[2]=='PROT_READ|PROT_EXEC|0x10'
            protections=prot('PROT_READ|PROT_EXEC' if extra_bit else a[2])
            if extra_bit:need(flags=={'MAP_PRIVATE','MAP_FIXED','MAP_DENYWRITE'},'unapproved ARM64 private RX protection bit')
            need(flags<=MAP_FLAGS and len(flags&{'MAP_PRIVATE','MAP_SHARED','MAP_DROPPABLE'})==1,'unknown mmap flag')
            shared='MAP_SHARED' in flags
            if 'MAP_ANONYMOUS' in flags:
                need(not extra_bit,'numeric protection on anonymous map')
                need(a[4]=='-1' and a[5]=='0' and not shared,'anonymous map provenance')
                need('MAP_STACK' not in flags or flags=={'MAP_PRIVATE','MAP_ANONYMOUS','MAP_STACK'},'invalid stack map')
            else:
                num,d=self.fd(a[4],pr,e);need(num>2 and 'O_RDONLY' in d.flags,'file map not readonly FD')
                if extra_bit:
                    need((d.path.startswith('/usr/lib/aarch64-linux-gnu/') or d.path.startswith('/usr/lib/python3.14/lib-dynload/')) and '.so' in p.basename(d.path),'unapproved numeric protection source')
                    self.counts['arm64_private_rx_extra_bit']+=1
                if shared:need(flags=={'MAP_SHARED'} and protections=={'PROT_READ'} and d.path=='/usr/lib/aarch64-linux-gnu/gconv/gconv-modules.cache','unqualified shared file map')
            if not success:return
            region=span(ret,a[1])
            if 'MAP_FIXED' in flags:need(not any(overlap(region,r) for r in pr.maps),'fixed replacement overlaps shared map')
            if 'MAP_STACK' in flags:self.stack_regions.setdefault(id(pr.maps),[]).append(region)
            if shared:
                # Unknown page size: retain conservative 64 KiB tail for entire
                # active lifetime unless fully covered by a successful unmap.
                pr.maps.append((region[0],region[1]+65535));self.counts['readonly_shared_mmap']+=1
            return
        need(len(a)>=2,'memory range arity');region=span(a[0],a[1]);hits=[r for r in pr.maps if overlap(region,r)]
        if op=='mprotect':
            need(len(a)==3,'mprotect arity');protection=prot(a[2]);need(not hits or 'PROT_WRITE' not in protection,'writable protection on file-shared mapping');return
        if op=='munmap':
            need(len(a)==2,'munmap arity')
            if success:pr.maps[:]=[r for r in pr.maps if not (region[0]<=r[0] and region[1]>=r[1])]
            return
        if op=='mremap':
            need(len(a)==4 and a[3]=='MREMAP_MAYMOVE','unreviewed mremap flags')
            if success:need(not hits and not any(overlap(span(ret,a[2]),r) for r in pr.maps),'remap overlaps shared mapping')
            return
        if op=='madvise':
            if len(a)==3 and a[2]=='MADV_GUARD_INSTALL':
                need(not hits and e.pid==self.rootpid and self.suite=='contracts' and self.rel(pr.cwd[0])=='test_concurrent_threads_no_lost_updates' and region[1]-region[0]==65536 and any(region[0]==r[0] and region[1]<=r[1] for r in self.stack_regions.get(id(pr.maps),[])) and ret=='0','unproven stack guard')
                self.counts['stack_guard_install']+=1;return
            need(len(a)==3 and a[2] in {'MADV_NORMAL','MADV_RANDOM','MADV_SEQUENTIAL','MADV_WILLNEED','MADV_DONTNEED','MADV_HUGEPAGE','MADV_NOHUGEPAGE','MADV_FREE'} and (not hits or a[2]!='MADV_FREE'),'unapproved memory advice');return
        raise ValueError('unapproved memory syscall')
    def event(self,e):
        op=e.op;self.ops[op]+=1
        if self.rootpid is None:
            need(e.start==1 and op=='execve' and e.ret=='0','missing initial exec')
            a=split_args(e.args);need(len(a)==3 and quoted(a[0])==self.argv[0] and json.loads(a[1])==self.argv,'exec argv mismatch')
            self.rootpid=e.pid;self.procs[e.pid]=Process({},[self.root],[],None,'root',1);self.counts['initial_exec']+=1;return
        pr=self.procs.get(e.pid);need(pr and pr.exited is None,'unproven or exited PID')
        if op in ('clone','clone3'):self.clone(e,pr);return
        a=split_args(e.args)
        if op=='socket':
            need(e.pid==self.rootpid and not self.probes and a==['AF_INET','SOCK_STREAM|SOCK_CLOEXEC','IPPROTO_IP'] and e.ret=='-1 EPERM (Operation not permitted)','unexpected network syscall');self.probes.append('socket');return
        if op=='execve':
            need(e.pid==self.rootpid and self.probes==['socket'] and a[:2]==['"/nonexistent-wp01-fixture"','["fixture"]'] and len(a)==3 and re.fullmatch(r'0x[0-9a-f]+ /\* 0 vars \*/',a[2]) and e.ret=='-1 EPERM (Operation not permitted)','unexpected exec');self.probes.append('exec');return
        if op in ('exit','exit_group'):
            need(a==['0'] and e.ret=='?' and ((pr.kind=='thread')==(op=='exit')),'unproven exit')
            if pr.kind!='thread':
                need(len(pr.table)==1 and all(x.path=='/usr/lib/aarch64-linux-gnu/libffi.so.8.5.0' and x.flags=={'O_RDONLY','O_CLOEXEC'} for x in pr.table.values()),'live unexpected FD at process exit')
                self.counts['readonly_loader_fd_released_on_process_exit']+=1;pr.table.clear()
            need(not any(v[0]==e.pid for v in self.locks.values()),'exit with held lock')
            if pr.kind=='root':need(all(x.exited is not None for k,x in self.procs.items() if k!=e.pid),'root exits with live descendant')
            pr.exited=e.start;self.counts[pr.kind+'_exit']+=1;return
        if op=='wait4':
            need(e.pid==self.rootpid and len(a)==4 and a[0].isdigit() and a[2:]==['WNOHANG','NULL'],'unexpected wait')
            child=int(a[0]);ch=self.procs.get(child);need(ch and ch.kind=='fork' and ch.parent==e.pid and child not in self.waited,'wait not for live/unreaped child')
            if e.ret=='0':need(re.fullmatch(r'0x[0-9a-f]+',a[1]),'wait poll metadata');return
            need(e.ret==str(child) and a[1]=='[{WIFEXITED(s) && WEXITSTATUS(s) == 0}]','wait result')
            def done():
                need(ch.exited is not None and ch.exited<=e.end,'wait before child exit');self.waited.add(child)
            self.schedule(e,done);return
        if op=='chdir':
            need(len(a)==1 and e.ret=='0','unapproved chdir');v=self.path(a[0],pr.cwd[0]);need(inside(v,self.root),'cwd outside fixture')
            pr.cwd[0]=v;return
        if op=='getcwd':
            need(len(a)==2 and quoted(a[0])==pr.cwd[0] and e.ret==str(len(pr.cwd[0].encode())+1),'getcwd mismatch');return
        if op=='openat':self.open(e,pr,a);return
        if op=='epoll_create1':
            m=FD.fullmatch(e.ret);need(m and m[2]=='anon_inode:[eventpoll]' and a in (['0'],['EPOLL_CLOEXEC']),'epoll allocation')
            self.allocate(e,pr,Description(m[2],frozenset(),e.pid,e.start),int(m[1]));return
        if op in FD_FIRST:self.fd_op(e,pr,a);return
        if op in META:self.meta(e,pr,a);return
        if op in PATH_OP:self.mutation(e,pr,a);return
        if op in MEM:self.memory(e,pr,a);return
        raise ValueError('unapproved syscall category '+op)
    def run(self,text):
        ev,sig,errors=reconstruct(text)
        for n,msg in errors:self.issue(n,msg)
        self.counts['reconstructed_calls']=len(ev);self.counts['resumed_calls']=sum(e.start!=e.end for e in ev)
        # Ordered start/completion events. No state created from a mere -yy label.
        work={e.start:e for e in ev};ends={e.end for e in ev if e.end!=e.start};signals={n:(pid,child) for n,pid,child in sig}
        for n in sorted(set(work)|ends|set(signals)):
            try:
                if n in work:self.event(work[n])
                elif n in self.pending_end:
                    e,fn=self.pending_end.pop(n);fn()
                elif n in signals:
                    pid,child=signals[n];ch=self.procs.get(child)
                    need(pid==self.rootpid and ch and ch.kind=='fork' and child not in self.sig and ch.exited is not None and ch.exited<=n,'unproven SIGCHLD');self.sig.add(child)
            except (ValueError,TypeError,IndexError,KeyError,UnicodeError,AttributeError) as exc:self.issue(work.get(n,n),str(exc))
        def final(ok,msg):
            if not ok:self.issue(0,msg)
        final(not self.pending_end,'unfinished state transitions')
        final(len(ev)+self.counts['resumed_calls']+len(sig)==len(text.splitlines()),'raw line accounting')
        final(bool(ev) and ev[-1].op=='exit_group' and ev[-1].pid==self.rootpid and self.counts['root_exit']==1,'root exit boundary')
        final(self.probes==['socket','exec'],'denied probe roster')
        final(not self.stdout and bool(self.stderr) and b''.join(self.errchunks)==self.stderr,'stderr capture mismatch')
        final(not self.locks and not self.pending_sync and not self.temps,'unresolved locks/publications')
        final(self.pubs==self.expected,'publication roster mismatch')
        final(self.waited==self.sig=={k for k,v in self.procs.items() if v.kind=='fork'},'fork wait/signal roster')
        final(self.counts['thread_created']==self.counts['thread_exit']==(8 if self.suite=='contracts' else 0),'thread roster')
        final(self.counts['fork_created']==self.counts['fork_exit']==(4 if self.suite=='contracts' else 0),'fork roster')
        final(self.abort==({'test_failed_file_sync_leaves_prior_chain':1,'test_parent_replaced_before_commit':1,'test_destination_replaced_before_commit':1} if self.suite=='contracts' else {}),'injected cleanup roster')
        final(self.counts['implicit_lock_release']==(1 if self.suite=='contracts' else 0),'timeout lock cleanup roster')
        final(self.counts['injected_missing_dir_sync']==(1 if self.suite=='contracts' else 0),'injected uncertain result roster')
        final(all(x['state'] in ('dir_synced','uncertain_injected') for x in self.renamed),'publication final state')
        expected_direct=collections.Counter({'result.json':1})
        expected_read={}
        if self.suite=='contracts':
            expected_direct.update({c+'/report.json':3 if c=='test_nested_parent_create_only_after_validation' else 1 for c in self.roster})
            expected_direct.update(DIRECT_EXTRA|{'test_lock_release_after_failure/history.jsonl'})
            expected_read={'test_cli_nested_append_export_verify_no_db/new/package.json':3}
            expected_arithmetic={'fixture_symlink':4,'fixture_hardlink':1,'fixture_destination_intervention':1,'fixture_parent_intervention':1}
        else:
            expected_direct.update({c+'/report.json':1 for c in self.roster-{'test_delivery_config_valid_no_state','test_delivery_config_mismatch_no_state','test_history_export_invalid_no_output'}})
            expected_direct.update(c+'/history.jsonl' for c in self.roster&INVALID_HISTORY)
            expected_direct.update(c+'/package.json' for c in self.roster&PKG_TAMPER)
            expected_direct['collision_observations.jsonl']=2
            expected_read={c+'/package.json':4 for c in PKG_TAMPER}
            expected_read['test_package_verify_no_write_even_temporary/package.json']=3
            expected_arithmetic={'fixture_symlink':0,'fixture_hardlink':0,'fixture_destination_intervention':0,'fixture_parent_intervention':0}
        final(self.direct==expected_direct,'exact direct fixture roster mismatch')
        final(self.readback==expected_read and self.guarded_reads=={k:1 for k in expected_read},'package readback roster mismatch')
        final(all(self.counts[k]==v for k,v in expected_arithmetic.items()),'fixture intervention roster mismatch')
        final(self.direct['result.json']==1 and sum(n for _,n,_ in self.result_writes)==len(self.result) and all(self.result[sum(x[1] for x in self.result_writes[:i]):].startswith(b) for i,(b,n,tr) in enumerate(self.result_writes)),'result capture mismatch')
        # A read-only mapping and captured write prefixes are not complete
        # whole-product/OS provenance; retain explicit scope limits.
        return {'schema':'WP01-R16-TRACE/1','status':'SCOPED_TRACE_REVIEW_PASS' if not self.problems else 'REVIEW_REQUIRED','trace_sha256':sha(text.encode()),'lines':len(text.splitlines()),'counts':dict(self.counts),'syscalls':dict(self.ops),'problem_counts':dict(collections.Counter(x['reason'] for x in self.problems)),'problems':self.problems,'publication_roster':dict(self.pubs),'atomic_publications':self.renamed,'abort_roster':dict(self.abort),'processes':{str(k):{'parent':v.parent,'kind':v.kind,'born':v.born,'exited':v.exited} for k,v in self.procs.items()},'direct_write_roster':dict(self.direct),'package_readback_observed':dict(self.readback),'scope':'Observed R15 fixture only; no inode or kernel confinement attestation, no whole OS audit, no proof of power-loss durability, strace 256-byte prefixes, no independent release binding.'}

def review(text,root,argv,stderr,stdout,roster,result,suite):
    return Review(root,argv,stderr,stdout,roster,result,suite).run(text)
