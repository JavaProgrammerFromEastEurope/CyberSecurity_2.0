"""Fixed systemd deadline test, separate from successful watchdog implementation."""
import hashlib,json,os,pathlib,platform,pwd,re,subprocess,sys,time
import remote_system as old
P=pathlib.Path

def command(work,unit,host,uid):
    cmd=old.command(work,unit,host,uid)
    cmd.remove('--collect')
    cmd[cmd.index('--property=RuntimeMaxSec=45s')]='--property=RuntimeMaxSec=5s'
    cmd[cmd.index('--property=TimeoutStopSec=3s')]='--property=TimeoutStopSec=1s'
    assert cmd[-2:]==[str(work/'watchdog.py'),'isolated']
    return cmd[:-2]+[str(work/'deadline_worker.py')]

def run(work,unit):
    r={'unit':unit,**old.GATE};attempted=False;rc=4
    try:
        if platform.machine()!='aarch64' or sys.platform!='linux' or os.getuid()==0 or pwd.getpwuid(os.getuid()).pw_name!='cyberadmin':raise ValueError('ARM64_NONROOT_OPERATOR_REQUIRED')
        r['host_namespace']=os.readlink('/proc/self/ns/net');r['uid']=os.getuid()
        r['source_sha256']={k:hashlib.sha256((work/k).read_bytes()).hexdigest() for k in ('gate.py','remote_system.py','deadline_worker.py','deadline_remote.py','watchdog.py','meter.py','reference_runtime.py')}
        r['sudo_exit_code']=subprocess.run(['/usr/bin/sudo','-v'],timeout=90).returncode
        if r['sudo_exit_code']!=0:raise ValueError('SUDO_REFUSED')
        r['command']=command(work,unit,r['host_namespace'],r['uid']);attempted=True
        start=time.monotonic();r['service']=old.call(r['command'],20);r['elapsed_ms']=round((time.monotonic()-start)*1000)
        r['unit_result']=old.call(['/usr/bin/systemctl','--system','show',unit,'--property=Result','--property=ExecMainCode','--property=ExecMainStatus','--property=ActiveState','--property=SubState','--property=ControlGroup','--property=RuntimeMaxUSec','--property=KillMode'],10)
    except (Exception,KeyboardInterrupt) as e:r['error']=type(e).__name__+': '+str(e)
    finally:
        if attempted:
            r['stop']=old.call(['/usr/bin/sudo','-n','/usr/bin/systemctl','--system','stop',unit],10)
            r['reset']=old.call(['/usr/bin/sudo','-n','/usr/bin/systemctl','--system','reset-failed',unit],10)
            r['unit_state']=old.call(['/usr/bin/systemctl','--system','show',unit,'--property=LoadState','--property=ActiveState','--property=SubState'],10)
            cg=P('/sys/fs/cgroup/system.slice')/unit
            for _ in range(30):
                if not cg.exists():break
                time.sleep(.1)
            r['cgroup_absent']=cg.parent.is_dir() and not cg.exists()
        r['raw_snapshots']={}
        for p in (work/'raw').glob('preflight-*.json'):
            try:r['raw_snapshots'][p.name]=json.loads(p.read_text())
            except Exception as e:r['raw_snapshots'][p.name]={'error':str(e)}
        try:r['meter']=json.loads((work/'raw/meter.json').read_text())
        except Exception as e:r['meter_error']=str(e)
        try:
            r['ready']=json.loads((work/'raw/ready.json').read_text())
            for _ in range(30):
                if all(not P('/proc',str(r['ready'][k])).exists() for k in ('worker','child')):break
                time.sleep(.1)
            r['processes_absent']={k:not P('/proc',str(r['ready'][k])).exists() for k in ('worker','child')}
        except Exception as e:r['ready_error']=str(e)
        # Remote exit denotes report creation, not successful deadline acceptance.
        (work/'report.json').write_text(json.dumps(r,sort_keys=True));rc=0 if attempted and 'error' not in r else 4
    return rc
if __name__=='__main__':
    if len(sys.argv)!=2 or not re.fullmatch(r'day04-ns-[0-9a-f]{32}\.service',sys.argv[1]):raise SystemExit(4)
    raise SystemExit(run(P(__file__).resolve().parent,sys.argv[1]))
