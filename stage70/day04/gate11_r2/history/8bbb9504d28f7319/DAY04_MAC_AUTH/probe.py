"""Confined worker, only local synthetic authority IPC and safe negative probes."""
import errno,json,os,pathlib,socket,sys
from authority import ask,read_token,require,GATE
P=pathlib.Path
EXPECTED=['DENY_TOKEN','DENY_OPERATION','REFERENCE_CONSUMED','DENY_REPLAY','DENY_OPERATION']
def denied(fn,allowed=(errno.EACCES,errno.EPERM)):
 try:fn()
 except OSError as e:
  require(e.errno in allowed,'UNEXPECTED_ERRNO '+str(e.errno));return e.errno
 raise ValueError('UNEXPECTED_ACCESS')
def access(path,flags):
 fd=os.open(path,flags);os.close(fd)
def snapshot():
 st=dict(x.split(':',1) for x in P('/proc/self/status').read_text().splitlines() if ':' in x);cg=P('/proc/self/cgroup').read_text().strip().split(':',2)[2];d=P('/sys/fs/cgroup')/cg.lstrip('/')
 return {'uid':os.geteuid(),'groups':os.getgroups(),'namespace':os.readlink('/proc/self/ns/net'),'profile':P('/proc/self/attr/current').read_text().strip(),'interfaces':[x.split(':')[0].strip() for x in P('/proc/net/dev').read_text().splitlines()[2:]],'ipv4':P('/proc/net/route').read_text(),'ipv6':P('/proc/net/ipv6_route').read_text(),'cgroup':cg,'pids_max':(d/'pids.max').read_text().strip(),'pids_events':(d/'pids.events').read_text(),'memory_events':(d/'memory.events').read_text(),'nnp':st['NoNewPrivs'].strip(),'seccomp':st['Seccomp'].strip(),'caps':st['CapEff'].strip(),'bounding':st['CapBnd'].strip()}
def verify(s,profile,host):
 require(s['uid']>0 and s['namespace']!=host and s['profile']==profile+' (enforce)' and s['interfaces']==['lo'],'NAMESPACE_MAC')
 require(s['pids_max']=='384' and s['nnp']=='1' and s['seccomp']=='2' and int(s['caps'],16)==int(s['bounding'],16)==0,'OS_POLICY')
 require(all(x.split()[0]=='lo' for x in s['ipv4'].splitlines()[1:] if x.strip()) and all(x.split()[-1]=='lo' for x in s['ipv6'].splitlines() if x.strip()),'ROUTES')
 require(dict(x.split() for x in s['pids_events'].splitlines()).get('max')=='0','PID_DENIAL');m=dict(x.split() for x in s['memory_events'].splitlines());require(m.get('oom')==m.get('oom_kill')=='0','OOM')
def run(path,db,token,marker,control,profile,host):
 s=snapshot();print(json.dumps({'preflight':s}),flush=True);verify(s,profile,host)
 require(P(control).read_text()=='CONTROL\n','CONTROL_READ');mac=denied(lambda:access(marker,os.O_RDONLY));dac=denied(lambda:access(db,os.O_RDONLY));write=denied(lambda:access(db,os.O_WRONLY))
 def tcp():
  with socket.socket(socket.AF_INET,socket.SOCK_STREAM):pass
 api=denied(tcp,(errno.EACCES,errno.EPERM,errno.EAFNOSUPPORT));docker={}
 for p in ('/run/docker.sock','/var/run/docker.sock'):
  try:os.stat(p)
  except OSError as e:require(e.errno in (errno.ENOENT,errno.EACCES,errno.EPERM),'DOCKER_PATH_ERROR');docker[p]=e.errno
  else:
   require(not os.access(p,os.R_OK|os.W_OK),'DOCKER_PATH_ACCESSIBLE');docker[p]='INACCESSIBLE_BY_ACCESS_CHECK'
 calls=[('REFERENCE_ONLY','0'*64),('ZAP_START',token),('REFERENCE_ONLY',token),('REFERENCE_ONLY',token),('ACTIVE_SCAN',token)]
 rows=[ask(path,*x) for x in calls];require([r['decision'] for r in rows]==EXPECTED,'DECISIONS');uids={r['authority_uid'] for r in rows};require(len(uids)==1 and next(iter(uids)) not in (0,os.geteuid()),'UID_SEPARATION')
 end=snapshot();print(json.dumps({'postflight':end}),flush=True);verify(end,profile,host);require(end['namespace']==s['namespace'],'NAMESPACE_CHANGED')
 return {'worker_uid':os.geteuid(),'authority_uid':next(iter(uids)),'decisions':EXPECTED,'mac_errno':mac,'ledger_read_errno':dac,'ledger_write_errno':write,'api_socket_errno':api,'docker_paths':docker,**GATE}
if __name__=='__main__':
 try:
  require(len(sys.argv)==8,'ARGS');p,db,t,m,c,profile,host=sys.argv[1:];print(json.dumps({'result':run(p,db,read_token(t),m,c,profile,host)},sort_keys=True),flush=True)
 except Exception as e:print(type(e).__name__+': '+str(e),file=sys.stderr);raise SystemExit(4)
