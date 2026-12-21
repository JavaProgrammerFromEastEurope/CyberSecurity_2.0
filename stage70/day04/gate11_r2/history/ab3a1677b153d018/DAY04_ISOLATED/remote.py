"""Fixed local marker smoke test only. Does not grant scanner admission."""
import hashlib,json,os,pathlib,platform,re,stat,subprocess,tempfile,uuid,sys,fcntl,signal
BIN='f27098e0be0cc370af52274611608ad61896d7f0a024e35b136327d39e725477'
IMAGE='sha256:2ea78c019e6896e39afdb39bc494738ca517d7b58b0f38d6c05018ff76c01f1f'
PINS={'marker.yaml':'d1d5f615b6f75af4414fe5d20908f761f6da82962d23e922071226c77ba2619d','container.sh':'adc76d8e5bab71e0412650581f3cb30b7cade7de9cec553ebccdaa4f433645a4','nginx.conf':'d6039a97f9f0f1c8a275cc66d9d039420a201c52b6ba75379b3884bfba180d32'}
MAX=131072
LABEL='cybersec.day04.marker'

def sha(raw):return hashlib.sha256(raw).hexdigest()
def require(ok,reason):
    if not ok:raise ValueError(reason)
def checked_file(path,pin):
    s=path.lstat();require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and not s.st_mode&0o022,'BINARY_MODE')
    require(s.st_size<=200_000_000 and os.access(path,os.X_OK),'BINARY_SIZE_OR_MODE');raw=path.read_bytes();require(sha(raw)==pin,'BINARY_PIN');return raw

def docker(args,timeout=15):
    try:
        p=subprocess.run(['/usr/bin/docker','--host','unix:///var/run/docker.sock']+args,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout,env={'PATH':'/usr/bin:/bin','HOME':str(pathlib.Path.home()),'LANG':'C'})
        require(len(p.stdout)+len(p.stderr)<=MAX,'DOCKER_OUTPUT_LIMIT')
        return {'code':p.returncode,'out':p.stdout.decode('utf-8','strict'),'err':p.stderr.decode('utf-8','replace')}
    except subprocess.TimeoutExpired as e:
        return {'code':124,'out':(e.stdout or b'')[:MAX].decode('utf-8','replace'),'err':(e.stderr or b'')[:MAX].decode('utf-8','replace')}

def good(r):require(type(r['code']) is int and r['code']==0,'DOCKER_COMMAND_FAILED');return r['out']
def one_json(r):
    x=json.loads(good(r));require(type(x) is list and len(x)==1 and type(x[0]) is dict,'DOCKER_INSPECT_SCHEMA');return x[0]
def create_args(name,work):
    return ['create','--pull=never','--name',name,'--label',LABEL+'='+name,'--network=none','--cgroupns=private','--pids-limit=384','--user=101:101','--cap-drop=ALL','--security-opt=no-new-privileges=true','--read-only','--memory=768m','--memory-swap=768m','--cpus=1','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777','--mount','type=bind,src='+str(work)+',dst=/lab,readonly','--entrypoint','/bin/sh',IMAGE,'/lab/container.sh']
def inspect_policy(x,name,work):
    h=x['HostConfig'];c=x['Config'];m=x['Mounts']
    require(x['Image']==IMAGE and c['Image']==IMAGE and c['User']=='101:101' and c['Entrypoint']==['/bin/sh'] and c['Cmd']==['/lab/container.sh'] and c['Labels'][LABEL]==name,'IMAGE_COMMAND_OR_USER')
    require(h['NetworkMode']=='none' and h['CgroupnsMode']=='private' and h['PidsLimit']==384 and h['ReadonlyRootfs'] is True and h['Privileged'] is False,'OS_POLICY')
    require(h.get('PidMode','') in ('','private') and h.get('IpcMode','') not in ('host','shareable') and not h.get('PortBindings') and not h.get('PublishAllPorts') and not h.get('CapAdd') and not h.get('Devices') and not h.get('DeviceRequests') and not h.get('VolumesFrom') and not h.get('Binds'),'EXTRA_ACCESS')
    require(h.get('CapDrop')==['ALL'] and h.get('SecurityOpt') in (['no-new-privileges=true'],['no-new-privileges:true'],['no-new-privileges']),'CAP_SECURITY')
    require(h.get('Memory')==805306368 and h.get('MemorySwap')==805306368 and h.get('NanoCpus')==1000000000,'RESOURCE_LIMIT')
    require(set(h.get('Tmpfs') or {})=={'/tmp'} and set(h['Tmpfs']['/tmp'].split(','))=={'rw','noexec','nosuid','nodev','size=128m','mode=1777'},'TMPFS_POLICY')
    # Docker may include the declared tmpfs in Mounts; no extra bind/volume allowed.
    binds=[v for v in m if v.get('Type')!='tmpfs'];require(len(binds)==1,'MOUNT_COUNT');b=binds[0]
    require(b.get('Type')=='bind' and b.get('Source')==str(work) and b.get('Destination')=='/lab' and b.get('RW') is False and all(v.get('Destination')=='/tmp' for v in m if v.get('Type')=='tmpfs'),'MOUNT_POLICY')
    return {'network':'none','pid_limit':384,'user':'101:101','read_only':True,'memory':805306368,'cpu':1,'cap_drop':'ALL','no_new_privileges':True,'bind_read_only':True}

def acquire_lock(path):
    fd=os.open(path,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR|os.O_NONBLOCK,0o600)
    try:
        st=os.fstat(fd);require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,'FIXTURE_LOCK_UNSAFE')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);return fd
    except BaseException:os.close(fd);raise

def run(files):
    result={'classification':'FIXED_MARKER_DIAGNOSTIC_ONLY','active_scan':'NOT_RUN','general_scanner_admission':'BLOCKED','lab_admission':'BLOCKED','day03_matrix':'1/12','production':'BLOCKED/NO-GO','stage71':'NOT_OPENED','day05':'NOT_OPENED','marker_runtime':'BLOCKED','cleanup':'NOT_STARTED','source_identity':'REMOTE_SELF_REPORT','commands':{}}
    name='day04-marker-'+uuid.uuid4().hex;result['run_id']=name;attempted=False;cid=None;owner=None;lock=None
    def record(key,args,timeout=15):
        r=docker(args,timeout);result['commands'][key]=r;return r
    try:
        require(platform.system()=='Linux' and platform.machine()=='aarch64' and os.geteuid()!=0,'LINUX_ARM64_NONROOT_REQUIRED')
        require(set(files)==set(PINS) and all(sha(files[k])==PINS[k] for k in PINS),'PAYLOAD_PIN')
        lock=acquire_lock(pathlib.Path.home()/'.day04-marker-fixture.lock')
        raw=checked_file(pathlib.Path.home()/'.local/opt/nuclei-3.11.1/nuclei',BIN)
        result.update(binary_sha256=BIN,template_sha256=PINS['marker.yaml'],image=IMAGE,architecture='aarch64')
        require(good(record('running_before',['ps','--no-trunc','--format','{{.ID}}'])).strip()=='','OTHER_RUNNING_CONTAINERS')
        require(good(record('stale_before',['ps','-a','--filter','label='+LABEL,'--format','{{.ID}}'])).strip()=='','STALE_MARKER_CONTAINER')
        require(good(record('cgroup',['info','--format','{{.CgroupVersion}}'])).strip()=='2','CGROUP_V2_REQUIRED')
        im=one_json(record('image',['image','inspect',IMAGE]));require(im['Id']==IMAGE and im['Os']=='linux' and im['Architecture']=='arm64','IMAGE_PIN')
        owner=tempfile.TemporaryDirectory(prefix='day04_marker_',dir='/tmp');td=owner.name
        work=pathlib.Path(td)/'lab';work.mkdir(mode=0o755);work.chmod(0o755)
        for k,v in dict(files,nuclei=raw).items():
            f=work/k;f.write_bytes(v);f.chmod(0o555 if k=='nuclei' else 0o444)
        attempted=True
        r=record('create',create_args(name,work),25);cid=good(r).strip();require(re.fullmatch('[a-f0-9]{64}',cid) is not None,'CONTAINER_ID')
        x=one_json(record('before',['inspect',cid]));require(x['Id']==cid and x['Name']=='/'+name and x['State']['Status']=='created','CONTAINER_IDENTITY')
        result['policy']=inspect_policy(x,name,work)
        result['marker_runtime']='ATTEMPTED'
        r=record('execute',['start','-a',cid],65)
        y=one_json(record('after',['inspect',cid]));require(y['Id']==cid and y['State']['Running'] is False and y['State']['OOMKilled'] is False and type(y['State']['ExitCode']) is int and y['State']['ExitCode']==0,'CONTAINER_EXIT')
        inspect_policy(y,name,work);good(r)
        result['marker_runtime']='EXIT_ZERO_UNVALIDATED'
    except (ValueError,OSError,KeyError,TypeError,IndexError) as e:result['reason']=str(e)
    finally:
        if attempted:
            try:
                # Query the unique label, not a global prune or arbitrary container name.
                found=good(record('owned',['ps','-a','--no-trunc','--filter','label='+LABEL+'='+name,'--format','{{.ID}}'])).splitlines()
                require(len(found)<=1 and all(re.fullmatch('[a-f0-9]{64}',v) for v in found),'OWNED_CONTAINER_AMBIGUOUS')
                if found:
                    require(cid is None or cid==found[0],'OWNED_ID_MISMATCH');good(record('remove',['rm','-f',found[0]],20))
                require(not good(record('owned_after',['ps','-a','--filter','label='+LABEL+'='+name,'--format','{{.ID}}'])).strip(),'CONTAINER_REMAINS')
                if cid is not None and re.fullmatch('[a-f0-9]{64}',cid):require(not good(record('id_after',['ps','-a','--filter','id='+cid,'--format','{{.ID}}'])).strip(),'CONTAINER_ID_REMAINS')
                require(not good(record('running_after',['ps','--no-trunc','--format','{{.ID}}'])).strip(),'OTHER_RUNNING_CONTAINERS_AFTER')
                result['cleanup']='POINT_IN_TIME_ABSENCE'
            except (ValueError,OSError,KeyError,TypeError) as e:result['cleanup']='UNVERIFIED';result['cleanup_reason']=str(e)
        if owner is not None:
            try:owner.cleanup()
            except OSError as e:result['cleanup']='UNVERIFIED';result['cleanup_reason']=str(e)
        if lock is not None:os.close(lock)
    ok=result['marker_runtime']=='EXIT_ZERO_UNVALIDATED' and result['cleanup']=='POINT_IN_TIME_ABSENCE' and 'reason' not in result
    return result,0 if ok else 4
