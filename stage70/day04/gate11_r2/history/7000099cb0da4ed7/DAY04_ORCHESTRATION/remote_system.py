"""Operator-owned fixed diagnostic. Only systemd manager invocation uses sudo."""
import hashlib,json,os,pathlib,platform,pwd,re,subprocess,sys,time
P=pathlib.Path
GATE={'production':'BLOCKED/NO-GO','active_scan':'NOT_RUN','general_scanner_admission':'BLOCKED','lab_admission':'BLOCKED','day03_matrix':'1/12','day05':'NOT_OPENED','stage71':'NOT_OPENED'}

def call(cmd,timeout):
    try:
        p=subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout);return {'exit_code':p.returncode,'stdout':p.stdout.decode(errors='replace'),'stderr':p.stderr.decode(errors='replace')}
    except subprocess.TimeoutExpired as e:return {'exit_code':124,'stdout':(e.stdout or b'').decode(errors='replace'),'stderr':(e.stderr or b'').decode(errors='replace')}
    except OSError as e:return {'exit_code':125,'stdout':'','stderr':str(e)}

def command(work,unit,host,uid):
    return ['/usr/bin/sudo','-n','/usr/bin/systemd-run','--system','--wait','--pipe','--collect','--unit='+unit,'--slice=system.slice','--property=User=cyberadmin','--property=TasksMax=384','--property=PrivateNetwork=yes','--property=PrivateUsers=yes','--property=NoNewPrivileges=yes','--property=RuntimeMaxSec=45s','--property=TimeoutStopSec=3s','--property=KillMode=control-group','--property=SendSIGKILL=yes','--property=Restart=no','--property=CapabilityBoundingSet=','--property=AmbientCapabilities=','--property=RestrictNamespaces=yes','--property=ProtectControlGroups=yes','--property=SystemCallFilter=~@mount @module @reboot @swap @raw-io','--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK','--setenv=DAY04_HOST_NET='+host,'--setenv=DAY04_UNIT='+unit,'--setenv=DAY04_UID='+str(uid),'--setenv=DAY04_EVIDENCE_DIR='+str(work/'raw'),'/usr/bin/python3','-E','-s','-B','-W','error::ResourceWarning','-W','error::DeprecationWarning',str(work/'watchdog.py'),'isolated']
# -I intentionally not used for original sibling imports: -E -s ignores user site/PYTHON env, retains script dir.

def run(work,unit):
    report={'unit':unit,**GATE};rc=4;attempted=False
    try:
        if platform.machine()!='aarch64' or sys.platform!='linux' or os.getuid()==0 or pwd.getpwuid(os.getuid()).pw_name!='cyberadmin':raise ValueError('ARM64_NONROOT_OPERATOR_REQUIRED')
        host=os.readlink('/proc/self/ns/net');report['host_namespace']=host;report['uid']=os.getuid()
        report['source_sha256']={k:hashlib.sha256((work/k).read_bytes()).hexdigest() for k in ('watchdog.py','meter.py','reference_runtime.py','gate.py','remote_system.py')}
        report['host_observations']={k:call(c,5) for k,c in {'links':['/usr/sbin/ip','-j','link','show'],'routes4':['/usr/sbin/ip','-j','-4','route','show','table','all'],'routes6':['/usr/sbin/ip','-j','-6','route','show','table','all']}.items()}
        if any(x['exit_code']!=0 for x in report['host_observations'].values()):raise ValueError('HOST_OBSERVATION_FAILED')
        print('Manual Ubuntu sudo authentication for transient non-root service:',flush=True)
        report['sudo_exit_code']=subprocess.run(['/usr/bin/sudo','-v'],timeout=90).returncode
        if report['sudo_exit_code']!=0:raise ValueError('SUDO_REFUSED')
        cmd=command(work,unit,host,os.getuid());report['command']=cmd
        attempted=True;report['service']=call(cmd,65)
    except (Exception,KeyboardInterrupt) as e:report['error']=type(e).__name__+': '+str(e)
    finally:
        if attempted:
            if report.get('service',{}).get('exit_code')!=0:report['stop']=call(['/usr/bin/sudo','-n','/usr/bin/systemctl','--system','stop',unit],10)
            report['unit_state']=call(['/usr/bin/systemctl','--system','show',unit,'--property=LoadState','--property=ActiveState','--property=SubState'],10)
            state=report['unit_state']['stdout'].splitlines();report['unit_absent_or_inactive']='ActiveState=inactive' in state and ('LoadState=not-found' in state or 'SubState=dead' in state)
            cg=P('/sys/fs/cgroup/system.slice')/unit
            for i in range(20):
                if not cg.exists():break
                time.sleep(.1)
            report['cgroup_absent']=not cg.exists() and cg.parent.is_dir()
        report['raw_snapshots']={}
        for p in sorted((work/'raw').glob('preflight-*.json')):
            try:report['raw_snapshots'][p.name]=json.loads(p.read_text())
            except Exception as e:report['raw_snapshots'][p.name]={'unparsed':p.read_text(errors='replace'),'error':str(e)}
        if report.get('service',{}).get('exit_code')==0 and report.get('unit_absent_or_inactive') and report.get('cgroup_absent') and 'error' not in report:rc=0
        report['remote_exit_code']=rc
        (work/'report.json').write_text(json.dumps(report,sort_keys=True))
    return rc
if __name__=='__main__':
    unit=sys.argv[1];assert re.fullmatch(r'day04-ns-[0-9a-f]{32}\.service',unit)
    raise SystemExit(run(P(__file__).resolve().parent,unit))
