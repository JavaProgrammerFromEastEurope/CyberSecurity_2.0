"""Service-owned AF_UNIX diagnostic transport. No scanner, permit or policy changes.
Requires independently provisioned, enforced MAC policy and trusted supervisor identities.
Unconfined hosts, missing proc metadata and inaccessible endpoints fail closed.
"""
import dataclasses, json, os, pathlib, re, secrets, socket, stat, struct, subprocess, time
P=pathlib.Path
MAX_FRAME=1024
TIMEOUT=2.0
GATE={'production':'BLOCKED/NO-GO','general_scanner_admission':'BLOCKED','audit_admission':'BLOCKED','scanner_starts':0,'scope':'DIAGNOSTIC_ONLY'}
class Denied(ValueError): pass
def require(ok,why):
    if not ok: raise Denied(why)
@dataclasses.dataclass(frozen=True)
class Identity:
    pid:int; uid:int; gid:int; start:int; label:str
    def __post_init__(self):
        require(all(type(v) is int and v>0 for v in (self.pid,self.uid,self.gid,self.start)),'IDENTITY_NUMERIC')
        require(type(self.label) is str and re.fullmatch(r'day04-[a-z0-9-]{8,100}(?://&unconfined)? \(enforce\)',self.label) is not None,'IDENTITY_LABEL')
def proc_identity(pid):
    base=P('/proc')/str(pid)
    def start():
        return int((base/'stat').read_text().rsplit(')',1)[1].split()[19])
    a=start(); status=dict(l.split(':',1) for l in (base/'status').read_text().splitlines() if ':' in l)
    uid=list(map(int,status['Uid'].split())); gid=list(map(int,status['Gid'].split())); label=(base/'attr/current').read_text().strip('\x00\n')
    require(len(set(uid))==len(set(gid))==1 and status['NoNewPrivs'].strip()=='1' and status['Seccomp'].strip()=='2','PROCESS_CONFINEMENT')
    require(a==start(),'PID_REUSE'); return Identity(pid,uid[0],gid[0],a,label)
def manager_guard(expected):
    """Require live system manager and cgroup enforcement, never set properties."""
    base=P('/proc')/str(expected.pid)
    cg=(base/'cgroup').read_text().strip()
    require(re.fullmatch(r'0::/system.slice/day04-[a-z0-9-]{8,100}\.service',cg) is not None,'SERVICE_CGROUP')
    path=cg[3:]; unit=P(path).name
    require((P('/sys/fs/cgroup')/path.lstrip('/')/'pids.max').read_text().strip()=='384','PID384_REQUIRED')
    props={'MainPID':str(expected.pid),'ControlGroup':path,'DynamicUser':'yes','PrivateNetwork':'yes','NoNewPrivileges':'yes','TasksMax':'384','KillMode':'control-group','SendSIGKILL':'yes','ProtectSystem':'strict','ProtectHome':'yes','ProtectControlGroups':'yes','RestrictNamespaces':'yes','Restart':'no'}
    q=subprocess.run(['/usr/bin/systemctl','--system','show',unit,*['--property='+k for k in props]],capture_output=True,text=True,timeout=2,env={'PATH':'/usr/bin:/bin','LANG':'C','SYSTEMD_PAGER':'cat'})
    require(q.returncode==0 and dict(l.split('=',1) for l in q.stdout.splitlines())==props,'SERVICE_PROPERTIES')
    require(proc_identity(expected.pid)==expected,'SERVICE_IDENTITY_CHANGED')

def namespace_guard(a,b):
    for kind in ('net','mnt'):
        left=os.readlink('/proc/'+str(a.pid)+'/ns/'+kind);right=os.readlink('/proc/'+str(b.pid)+'/ns/'+kind)
        require(left!=right,'NAMESPACE_NOT_DISTINCT')

def self_guard(expected):
    require((P('/sys/module/apparmor/parameters/enabled').read_text().strip()=='Y'),'APPARMOR_REQUIRED')
    require(proc_identity(os.getpid())==expected,'SELF_IDENTITY')
    require(re.search(r'\[(?:integrity|confidentiality)\]',P('/sys/kernel/security/lockdown').read_text()) is not None,'LOCKDOWN_REQUIRED')
    manager_guard(expected)
def peer_guard(conn,expected):
    pid,uid,gid=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    require((pid,uid,gid)==(expected.pid,expected.uid,expected.gid),'PEER_CREDENTIALS')
    label=conn.getsockopt(socket.SOL_SOCKET,getattr(socket,'SO_PEERSEC',31),512).decode('utf-8','strict').rstrip('\x00\n')
    # SO_PEERSEC can omit mode; /proc must independently report enforce.
    require(label in (expected.label,expected.label.removesuffix(' (enforce)')),'PEER_MAC_LABEL')
    require(proc_identity(pid)==expected,'PEER_PROCESS_IDENTITY')
    manager_guard(expected)
def distinct(a,b):
    require(a.pid!=b.pid and a.uid!=b.uid and a.label!=b.label,'SEPARATE_SERVICES')
def recv_frame(conn):
    deadline=time.monotonic()+TIMEOUT; data=bytearray()
    while True:
        left=deadline-time.monotonic(); require(left>0,'FRAME_TIMEOUT');conn.settimeout(left)
        chunk=conn.recv(1); require(bool(chunk),'FRAME_EOF')
        if chunk==b'\n': break
        data.extend(chunk);require(len(data)<=MAX_FRAME,'FRAME_SIZE')
    def unique(pairs):
        out={}
        for k,v in pairs:
            require(k not in out,'DUPLICATE_KEY');out[k]=v
        return out
    r=json.loads(data,object_pairs_hook=unique);require(type(r) is dict,'FRAME_TYPE');return r
def send_frame(conn,data):
    raw=json.dumps(data,sort_keys=True,separators=(',',':')).encode();require(len(raw)<=MAX_FRAME,'FRAME_SIZE');conn.settimeout(TIMEOUT);conn.sendall(raw+b'\n')
def validate_request(request,nonce):
    require(request=={'operation':'DIAGNOSTIC_PING','nonce':nonce},'REQUEST_OR_REPLAY')
def exchange_server(conn,expected):
    peer_guard(conn,expected); nonce=secrets.token_hex(32);send_frame(conn,{'challenge':nonce});validate_request(recv_frame(conn),nonce);peer_guard(conn,expected)
    result={'result':'DIAGNOSTIC_PONG','nonce':nonce,**GATE};send_frame(conn,result);return result

def dir_identity(path,owner):
    st=path.lstat();require(stat.S_ISDIR(st.st_mode) and st.st_uid==owner and st.st_mode&0o027==0,'RUNTIME_DIRECTORY');return (st.st_dev,st.st_ino)
def endpoint_identity(path,owner):
    st=path.lstat();require(stat.S_ISSOCK(st.st_mode) and st.st_uid==owner and stat.S_IMODE(st.st_mode)==0o660,'SOCKET_IDENTITY');return(st.st_dev,st.st_ino)
class ServiceEndpoint:
    """One-shot service-owned socket; no unlink of preexisting or replaced endpoint."""
    def __init__(self,path,owner): self.path=P(path);self.owner=owner;self.sock=None;self.identity=None;self.directory=None
    def __enter__(self):
        require(self.path.is_absolute() and self.path.parent.parent==P('/run') and self.path.name=='diagnostic.sock','FIXED_RUNTIME_PATH')
        require(os.geteuid()==self.owner and self.owner>0,'SERVICE_OWNER');self.directory=dir_identity(self.path.parent,self.owner)
        require(re.search(r'^Umask:\s+0077$',P('/proc/self/status').read_text(),re.M) is not None,'UMASK_REQUIRED')
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        try:
            self.sock.bind(str(self.path)); st=self.path.lstat();self.identity=(st.st_dev,st.st_ino)
            # Refuse path replacement; service-owned directory excludes other writers.
            require(dir_identity(self.path.parent,self.owner)==self.directory,'RUNTIME_REPLACED')
            os.chmod(self.path,0o660);require(endpoint_identity(self.path,self.owner)==self.identity,'SOCKET_REPLACED');self.sock.listen(1);self.sock.settimeout(TIMEOUT);return self
        except BaseException:
            self.close();raise
    def close(self):
        if self.sock is not None:self.sock.close();self.sock=None
        if self.identity is not None:
            try:
                st=self.path.lstat();require(dir_identity(self.path.parent,self.owner)==self.directory and (st.st_dev,st.st_ino)==self.identity and stat.S_ISSOCK(st.st_mode),'CLEANUP_IDENTITY');self.path.unlink()
            except FileNotFoundError:pass
            self.identity=None
    def __exit__(self,*args):self.close()
def serve_once(path,self_id,peer_id):
    distinct(self_id,peer_id);self_guard(self_id);manager_guard(peer_id);namespace_guard(self_id,peer_id)
    with ServiceEndpoint(path,self_id.uid) as endpoint:
        conn,_=endpoint.sock.accept()
        with conn:
            return exchange_server(conn,peer_id)
def ping(path,self_id,peer_id):
    distinct(self_id,peer_id);self_guard(self_id);manager_guard(peer_id);namespace_guard(self_id,peer_id);path=P(path);d=dir_identity(path.parent,peer_id.uid);i=endpoint_identity(path,peer_id.uid)
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
        conn.settimeout(TIMEOUT);conn.connect(str(path));peer_guard(conn,peer_id)
        require(d==dir_identity(path.parent,peer_id.uid) and i==endpoint_identity(path,peer_id.uid),'ENDPOINT_CHANGED')
        challenge=recv_frame(conn); nonce=challenge.get('challenge');require(set(challenge)=={'challenge'} and type(nonce) is str and re.fullmatch('[a-f0-9]{64}',nonce),'CHALLENGE')
        send_frame(conn,{'operation':'DIAGNOSTIC_PING','nonce':nonce});reply=recv_frame(conn);peer_guard(conn,peer_id)
        require(reply=={'result':'DIAGNOSTIC_PONG','nonce':nonce,**GATE},'REPLY');return reply
