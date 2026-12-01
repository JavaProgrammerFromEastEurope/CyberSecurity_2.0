"""One isolated transient diagnostic. Never changes existing services or Docker."""
import hashlib,json,os,pathlib,platform,re,secrets,subprocess,sys,time
from authority import GATE,require
P=pathlib.Path
FILES=('authority.py','probe.py','remote.py')
SUDO=['/usr/bin/sudo','-n'];SYSTEMCTL='/usr/bin/systemctl';SYSTEMD='/usr/bin/systemd-run';PARSER='/usr/sbin/apparmor_parser'
def call(argv,timeout=15):
 p=subprocess.run(argv,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout);return {'exit_code':p.returncode,'stdout':p.stdout.decode(errors='replace'),'stderr':p.stderr.decode(errors='replace')}
def checked(r,argv,timeout=15):
 v=call(argv,timeout);r.append({'argv':argv,**v});require(v['exit_code']==0,'COMMAND_FAILED '+argv[0]);return v
def properties(unit):
 return [*SUDO,SYSTEMD,'--system','--unit='+unit,'--wait','--pipe','--collect',*[f'--property={x}' for x in ('DynamicUser=yes','TasksMax=384','PrivateNetwork=yes','NoNewPrivileges=yes','CapabilityBoundingSet=','AmbientCapabilities=','RestrictAddressFamilies=AF_UNIX','RestrictNamespaces=yes','ProtectSystem=strict','ProtectHome=yes','ProtectControlGroups=yes','RuntimeMaxSec=45s','TimeoutStopSec=3s','KillMode=control-group','SendSIGKILL=yes','Restart=no','InaccessiblePaths=-/run/docker.sock')]]
def profile_text(profile,root):
 return f'profile {profile} {{\n file,\n /** ix,\n network,\n unix,\n signal (receive),\n deny {root}/legacy-marker r,\n deny /run/docker.sock rw,\n deny /var/run/docker.sock rw,\n deny network inet,\n deny network inet6,\n}}\n'
def run(work,tag):
 stem='day04-ma-'+tag;root=P('/run')/stem;auth=stem+'-auth';worker=stem+'-worker';profile=stem;state=P('/var/lib/private')/auth/'ledger.sqlite';sock=P('/run')/auth/'authority.sock';report={**GATE,'tag':tag,'commands':[],'cleanup':[]};logs=report['commands'];created=False;loaded=False;started=False;proc=None;rc=4
 try:
  require(sys.platform=='linux' and platform.machine()=='aarch64' and os.geteuid()!=0,'ARM64_NONROOT_REQUIRED');require(P('/proc/1/comm').read_text().strip()=='systemd','SYSTEMD_REQUIRED');require(P('/sys/module/apparmor/parameters/enabled').read_text().strip()=='Y','APPARMOR_REQUIRED');require(P(PARSER).is_file(),'APPARMOR_PARSER_REQUIRED')
  report['source_pins']={k:hashlib.sha256((work/k).read_bytes()).hexdigest() for k in FILES};report['host_namespace']=os.readlink('/proc/self/ns/net');report['sudo_exit_code']=subprocess.run(['/usr/bin/sudo','-v'],timeout=90).returncode;require(report['sudo_exit_code']==0,'SUDO_REQUIRED')
  # Unique root-owned staging. No user-writable Python is executed with root identity.
  checked(logs,[*SUDO,'/usr/bin/mkdir','-m','0755',str(root)]);created=True
  for k in ('authority.py','probe.py'):checked(logs,[*SUDO,'/usr/bin/install','-o','root','-g','root','-m','0444',str(work/k),str(root/k)])
  for k,content,mode in [('permit',secrets.token_hex(32)+'\n','0400'),('legacy-marker','LEGACY\n','0444'),('control-marker','CONTROL\n','0444')]:
   p=work/k
   with p.open('x') as f:f.write(content)
   p.chmod(0o600);checked(logs,[*SUDO,'/usr/bin/install','-o','root','-g','root','-m',mode,str(p),str(root/k)]);p.unlink()
  # Diagnostic profile only, never attach to an existing executable globally.
  text=profile_text(profile,root)
  (work/'profile').write_text(text);checked(logs,[*SUDO,'/usr/bin/install','-o','root','-g','root','-m','0444',str(work/'profile'),str(root/'profile')]);report['profile_text']=text
  checked(logs,[*SUDO,PARSER,'-a','-K',str(root/'profile')]);loaded=True
  q=call([*SUDO,'/usr/bin/cat','/sys/kernel/security/apparmor/profiles']);require(q['exit_code']==0,'PROFILE_LIST');report['profile_loaded']=profile+' (enforce)' in q['stdout'].splitlines();require(report['profile_loaded'],'PROFILE_ENFORCE')
  for k in ('authority.py','probe.py'):
   v=checked(logs,['/usr/bin/sha256sum',str(root/k)]);require(v['stdout'].split()[0]==report['source_pins'][k],'ROOT_COPY_PIN')
  report['marker_stat']=checked(logs,['/usr/bin/stat','-c','%u:%g:%a',str(root/'legacy-marker')])['stdout'].strip();require(report['marker_stat']=='0:0:444','MARKER_DAC')
  acmd=properties(auth)+['--property=AppArmorProfile='+profile,'--setenv=DAY04_AUTH_SYSTEMD=1','--setenv=DAY04_PROFILE='+profile,'--setenv=DAY04_HOST_NAMESPACE='+report['host_namespace'],'--property=RuntimeDirectory='+auth,'--property=RuntimeDirectoryMode=0755','--property=StateDirectory='+auth,'--property=StateDirectoryMode=0700','--property=LoadCredential=permit:'+str(root/'permit'),'/usr/bin/python3','-E','-s','-B',str(root/'authority.py'),str(sock),'/var/lib/'+auth+'/ledger.sqlite','/run/credentials/'+auth+'.service/permit']
  wcmd=properties(worker)+['--property=AppArmorProfile='+profile,'--property=LoadCredential=permit:'+str(root/'permit'),'/usr/bin/python3','-E','-s','-B',str(root/'probe.py'),str(sock),str(state),'/run/credentials/'+worker+'.service/permit',str(root/'legacy-marker'),str(root/'control-marker'),profile,report['host_namespace']]
  report['authority_command']=acmd;report['worker_command']=wcmd
  with (work/'authority.stdout').open('wb') as out,(work/'authority.stderr').open('wb') as err:
   proc=subprocess.Popen(acmd,stdin=subprocess.DEVNULL,stdout=out,stderr=err);started=True
   for _ in range(100):
    if sock.is_socket():break
    require(proc.poll() is None,'AUTHORITY_EARLY_EXIT');time.sleep(.1)
   else:raise ValueError('AUTHORITY_NOT_READY')
   report['worker']=call(wcmd,55);report['authority_exit_code']=proc.wait(timeout=55)
  require(report['worker']['exit_code']==0 and report['authority_exit_code']==0,'SERVICE_FAILURE');rc=0
 except (Exception,KeyboardInterrupt) as e:report['error']=type(e).__name__+': '+str(e)
 finally:
  if started:
   for name in (worker,auth):
    try:
     report['cleanup'].append({'unit':name,'stop':call([*SUDO,SYSTEMCTL,'--system','stop',name],10),'state':call([SYSTEMCTL,'--system','show',name,'-p','LoadState','-p','ActiveState','-p','SubState'],10)})
    except Exception as e:report['cleanup'].append({'unit':name,'error':str(e)})
   if proc is not None and proc.poll() is None:
    proc.terminate()
    try:proc.wait(3)
    except subprocess.TimeoutExpired:proc.kill();proc.wait()
  for k in ('authority.stdout','authority.stderr'):
   if (work/k).exists():report[k]=(work/k).read_text(errors='replace')
  for _ in range(30):
   if all(not (P('/sys/fs/cgroup/system.slice')/(n+'.service')).exists() for n in (worker,auth)):break
   time.sleep(.1)
  report['cgroup_absent']={n:not (P('/sys/fs/cgroup/system.slice')/(n+'.service')).exists() for n in (worker,auth)}
  if loaded:
   try:report['profile_remove']=call([*SUDO,PARSER,'-R',str(root/'profile')]);require(report['profile_remove']['exit_code']==0,'PROFILE_CLEANUP');q=call([*SUDO,'/usr/bin/cat','/sys/kernel/security/apparmor/profiles']);require(q['exit_code']==0,'PROFILE_LIST');report['profile_absent']=not any(x.startswith(profile+' ') for x in q['stdout'].splitlines());require(report['profile_absent'],'PROFILE_REMAINS')
   except Exception as e:report['cleanup_error']=str(e);rc=4
  if created and (not loaded or report.get('profile_remove',{}).get('exit_code')==0):
   try:report['staging_remove']=call([*SUDO,'/usr/bin/rm','-r','--',str(root)]);require(report['staging_remove']['exit_code']==0,'STAGING_CLEANUP')
   except Exception as e:report['cleanup_error']=str(e);rc=4
  report['state_directory_retained']=str(state.parent);(work/'report.json').write_text(json.dumps(report,sort_keys=True));return rc
if __name__=='__main__':
 if len(sys.argv)!=2 or not re.fullmatch('[0-9a-f]{32}',sys.argv[1]):raise SystemExit(4)
 raise SystemExit(run(P(__file__).resolve().parent,sys.argv[1]))
