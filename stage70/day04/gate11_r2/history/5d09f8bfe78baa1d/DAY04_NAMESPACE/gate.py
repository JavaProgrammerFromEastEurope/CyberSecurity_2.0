"""Fail-closed OS observations for the fixed watchdog fixture, no network requests."""
import ipaddress,json,os,pathlib,re,socket,subprocess,tempfile,time
P=pathlib.Path

def require(ok,reason):
    if not ok: raise ValueError(reason)

def route_ok(r,version):
    if not isinstance(r,dict) or any(k in r for k in ('gateway','via','multipath','nexthops','nhid','encap')):return False
    if r.get('dev')!='lo' or r.get('type','unicast') not in ('local','broadcast','unicast'):return False
    try:
        net=ipaddress.ip_network(r['dst'],strict=False)
        allowed=ipaddress.ip_network('127.0.0.0/8' if version==4 else '::1/128')
        return net.version==version and net.subnet_of(allowed)
    except (ValueError,KeyError,TypeError):return False

def ipv6_ok(line):
    a=line.split()
    if len(a)!=10 or a[-1]!='lo':return False
    try:
        dest,prefix,src,sp,hop,metric,ref,use,flags,dev=a
        if not (len(dest)==len(src)==len(hop)==32 and int(src,16)==int(sp,16)==int(hop,16)==0):return False
        f=int(flags,16)
        # Linux's unreachable default sentinel (RTF_REJECT, not RTF_UP), not a usable route.
        if int(dest,16)==int(prefix,16)==0:return f==0x00200200 and int(metric,16)==0xffffffff
        return int(dest,16)==1 and int(prefix,16)==128 and bool(f&1) and not bool(f&0x200)
    except ValueError:return False

def resolve_cgroup(raw,mountinfo,unit):
    require(re.fullmatch(r'day04-ns-[0-9a-f]{32}\.service',unit) is not None,'UNIT_NAME')
    expected='/system.slice/'+unit
    require(raw.strip()=='0::'+expected,'CGROUP_IDENTITY')
    matches=[]
    for line in mountinfo.splitlines():
        a,sep,b=line.partition(' - ')
        if sep and b.split()[0]=='cgroup2':
            v=a.split()
            if v[4]=='/sys/fs/cgroup' and v[3] in ('/',expected):matches.append(v[3])
    require(len(matches)==1,'CGROUP_MOUNT')
    return expected,P('/sys/fs/cgroup')/(expected.lstrip('/') if matches[0]=='/' else '')

def capture():
    d={'raw':{},'errors':{},'host_namespace':os.environ.get('DAY04_HOST_NET'),'unit':os.environ.get('DAY04_UNIT'),'expected_uid':os.environ.get('DAY04_UID'),'pid':os.getpid()}
    def get(key,fn):
        try:d['raw'][key]=fn()
        except Exception as e:d['errors'][key]=type(e).__name__+': '+str(e)[:500]
    for name,path in [('cgroup','/proc/self/cgroup'),('mountinfo','/proc/self/mountinfo'),('status','/proc/self/status'),('proc_net_dev','/proc/net/dev'),('ipv4','/proc/net/route'),('ipv6','/proc/net/ipv6_route'),('apparmor','/proc/self/attr/current')]:
        get(name,lambda path=path:P(path).read_text())
    get('namespace',lambda:os.readlink('/proc/self/ns/net'))
    get('sysfs',lambda:sorted(p.name for p in P('/sys/class/net').iterdir()))
    get('socket_interfaces',lambda:sorted(n for _,n in socket.if_nameindex()))
    get('uid',lambda:list(os.getresuid()))
    for k,args in [('links',['link','show']),('routes4',['-4','route','show','table','all']),('routes6',['-6','route','show','table','all'])]:
        def ip(args=args):
            p=subprocess.run(['/usr/sbin/ip','-j',*args],stdin=subprocess.DEVNULL,capture_output=True,timeout=2,env={'PATH':'/usr/bin:/usr/sbin','LC_ALL':'C'})
            return {'exit_code':p.returncode,'stdout':p.stdout.decode(),'stderr':p.stderr.decode()}
        get(k,ip)
    try:
        path,root=resolve_cgroup(d['raw']['cgroup'],d['raw']['mountinfo'],d['unit']);d['path']=path
        for k in ('pids.max','pids.current','pids.peak','pids.events','memory.events'):
            get(k,lambda k=k:(root/k).read_text())
    except Exception as e:d['errors']['cgroup_resolution']=str(e)
    # Persist raw observations before any gate evaluates. Includes failed reads.
    directory=P(os.environ['DAY04_EVIDENCE_DIR'])
    with tempfile.NamedTemporaryFile(mode='w',prefix='preflight-',suffix='.json',dir=directory,delete=False) as f:
        json.dump(d,f,sort_keys=True);f.flush();os.fsync(f.fileno())
    return normalize(d)

def normalize(d):
    require(not d['errors'],'OS_OBSERVATION_FAILED')
    raw=d['raw'];path,_=resolve_cgroup(raw['cgroup'],raw['mountinfo'],d['unit']);require(d.get('path')==path,'CGROUP_IDENTITY')
    status=dict(l.split(':',1) for l in raw['status'].splitlines() if ':' in l)
    def kv(v):return {a:int(b) for a,b in (l.split() for l in v.splitlines())}
    def ip(k):
        x=raw[k];require(x['exit_code']==0 and not x['stderr'],'NETLINK_FAILED');v=json.loads(x['stdout']);require(isinstance(v,list),'NETLINK_SCHEMA');return v
    links=ip('links');proc=sorted(l.split(':',1)[0].strip() for l in raw['proc_net_dev'].splitlines()[2:] if ':' in l)
    require(re.fullmatch(r'net:\[\d+\]',raw['namespace']) and re.fullmatch(r'net:\[\d+\]',d['host_namespace'] or '') and raw['namespace']!=d['host_namespace'],'HOST_NAMESPACE_REUSED')
    require(raw['sysfs']==raw['socket_interfaces']==proc==[x['ifname'] for x in links]==['lo'] and links[0].get('link_type')=='loopback' and 'LOOPBACK' in links[0].get('flags',[]) and 'UP' in links[0].get('flags',[]),'NETWORK_INTERFACES')
    require(not raw['ipv4'].splitlines()[1:] and raw['ipv4'].splitlines()[0].startswith('Iface'),'IPV4_PROC_ROUTES')
    require(all(ipv6_ok(l) for l in raw['ipv6'].splitlines()),'IPV6_PROC_ROUTES')
    require(all(route_ok(x,4) for x in ip('routes4')) and all(route_ok(x,6) for x in ip('routes6')),'NETLINK_ROUTES')
    uid=int(d['expected_uid']);require(uid>0 and raw['uid']==[uid]*3 and list(map(int,status['Uid'].split()))==[uid]*4,'NONROOT_UID')
    require(status['NoNewPrivs'].strip()=='1' and status['Seccomp'].strip()=='2' and int(status['Seccomp_filters'])>=1 and all(int(status[k],16)==0 for k in ('CapEff','CapPrm','CapBnd','CapAmb')),'SECURITY_STATUS')
    result={'path':path,'pids_max':raw['pids.max'].strip(),'pids_current':int(raw['pids.current']),'pids_peak':int(raw['pids.peak']),'pids_events':kv(raw['pids.events']),'interfaces':proc,'ipv4_routes':[],'no_new_privs':'1','namespace':raw['namespace'],'host_namespace':d['host_namespace'],'seccomp':2,'uid':uid,'memory_events':kv(raw['memory.events'])}
    verify(result);return result

def verify(d):
    require(d['pids_max']=='384' and 0<d['pids_current']<=d['pids_peak']<=384 and d['pids_events'].get('max')==0,'PID384_NOT_ENFORCED')
    require(d['memory_events'].get('oom')==d['memory_events'].get('oom_kill')==0,'OOM_EVENT')
    require(d['interfaces']==['lo'] and not d['ipv4_routes'] and d['namespace']!=d['host_namespace'] and d['seccomp']==2 and d['uid']>0 and d['no_new_privs']=='1','OS_GATE')
