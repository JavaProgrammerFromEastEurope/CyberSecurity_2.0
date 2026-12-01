"""Remote fixed transient service, no installation or scanner invocation."""
import hashlib,json,pathlib,platform,subprocess,sys,tempfile,uuid

def run(files):
    report={'classification':'REFERENCE_SERVICE_DIAGNOSTIC','production':'BLOCKED/NO-GO','active_scan':'NOT_RUN','day03_matrix':'1/12','lab_admission':'BLOCKED','stage71':'NOT_OPENED','day05':'NOT_OPENED'}
    if platform.machine()!='aarch64' or sys.platform!='linux':report['error']='ARM64_LINUX_REQUIRED';return report,4
    unit='day04-watchdog-'+uuid.uuid4().hex+'.service';report['unit']=unit
    with tempfile.TemporaryDirectory(prefix='day04_watchdog_service_') as td:
        work=pathlib.Path(td)
        for name,raw in files.items():
            if name not in ('watchdog.py','meter.py','reference_runtime.py'):raise ValueError('FILE_SCOPE')
            (work/name).write_bytes(raw)
        report['source_sha256']={k:hashlib.sha256(v).hexdigest() for k,v in files.items()}
        cmd=['systemd-run','--user','--wait','--pipe','--collect','--unit='+unit,'--property=TasksMax=384','--property=PrivateNetwork=yes','--property=PrivateUsers=yes','--property=NoNewPrivileges=yes','--property=RuntimeMaxSec=45s','--property=TimeoutStopSec=3s','--property=KillMode=control-group','--property=SendSIGKILL=yes','--property=Restart=no',sys.executable,'-B','-W','error::ResourceWarning','-W','error::DeprecationWarning',str(work/'watchdog.py'),'isolated']
        def call(cmd,timeout):
            try:
                p=subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout);return {'exit_code':p.returncode,'stdout':p.stdout.decode(errors='replace')[:65536],'stderr':p.stderr.decode(errors='replace')[:65536]}
            except subprocess.TimeoutExpired as e:return {'exit_code':124,'stdout':(e.stdout or b'').decode(errors='replace')[:65536],'stderr':(e.stderr or b'').decode(errors='replace')[:65536]}
            except OSError as e:return {'exit_code':125,'stdout':'','stderr':str(e)}
        report['service']=call(cmd,65)
        if report['service']['exit_code']!=0:report['stop']=call(['systemctl','--user','stop',unit],10)
        report['unit_state']=call(['systemctl','--user','show',unit,'--property=LoadState','--property=ActiveState','--property=SubState'],10)
        state=report['unit_state']['stdout'].splitlines();report['unit_absent_or_inactive']=('ActiveState=inactive' in state and ('LoadState=not-found' in state or 'SubState=dead' in state))
        if report['service']['exit_code']==0:
            try:
                d=json.loads(report['service']['stdout']);paths={x['os_after']['path'] for x in d['cases']};report['cgroup_absent']=len(paths)==1 and all(p.startswith('/') and p!='/' and '..' not in pathlib.PurePosixPath(p).parts and not (pathlib.Path('/sys/fs/cgroup')/p.lstrip('/')).exists() for p in paths)
            except (ValueError,KeyError,TypeError):report['cgroup_absent']=False
        return report,0 if report['service']['exit_code']==0 and report['unit_absent_or_inactive'] and report.get('cgroup_absent') else 4
