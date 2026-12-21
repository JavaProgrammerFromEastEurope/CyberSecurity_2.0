"""Read exact Git object from existing checkout, run fixed negative fixture in systemd."""
import pathlib,hashlib,json,os,platform,pwd,re,subprocess,sys,time,base64
import boundary as b,remote_system as old
P=pathlib.Path
FILES=('boundary.py','worker.py','remote.py','gate.py','remote_system.py','watchdog.py','meter.py','reference_runtime.py')
def run(work,unit):
    r={'unit':unit,**b.GATE};attempt=False;rc=4
    try:
        if sys.platform!='linux' or platform.machine()!='aarch64' or os.getuid()==0 or pwd.getpwuid(os.getuid()).pw_name!='cyberadmin':raise ValueError('ARM64_NONROOT_REQUIRED')
        r['source_sha256']={k:hashlib.sha256((work/k).read_bytes()).hexdigest() for k in FILES}
        repo=P.home()/'CyberSecurity_2.0_Day03_R6'
        p=subprocess.run(['/usr/bin/git','-C',str(repo),'show',b.COMMIT+':src/cybersec/scanners.py'],capture_output=True,timeout=10,stdin=subprocess.DEVNULL)
        r['git_read']={'exit_code':p.returncode,'stderr':p.stderr.decode(errors='replace'),'blob':b.blob(p.stdout)}
        if p.returncode!=0 or b.blob(p.stdout)!=b.BLOB:raise ValueError('ORIGINAL_GIT_BLOB_REQUIRED')
        (work/'scanners_original.py').write_bytes(p.stdout);r['original_b64']=base64.b64encode(p.stdout).decode();r['original_sha256']=hashlib.sha256(p.stdout).hexdigest();r['candidate_sha256']=hashlib.sha256(b.candidate(p.stdout)).hexdigest()
        r['host_namespace']=os.readlink('/proc/self/ns/net');r['uid']=os.getuid()
        r['sudo_exit_code']=subprocess.run(['/usr/bin/sudo','-v'],timeout=90).returncode
        if r['sudo_exit_code']!=0:raise ValueError('SUDO_REFUSED')
        cmd=old.command(work,unit,r['host_namespace'],r['uid']);assert cmd[-2:]==[str(work/'watchdog.py'),'isolated'];r['command']=cmd[:-2]+[str(work/'worker.py')];attempt=True
        r['service']=old.call(r['command'],65)
    except (Exception,KeyboardInterrupt) as e:r['error']=type(e).__name__+': '+str(e)
    finally:
        if attempt:
            if r.get('service',{}).get('exit_code')!=0:r['stop']=old.call(['/usr/bin/sudo','-n','/usr/bin/systemctl','--system','stop',unit],10)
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
        try:r['boundary']=json.loads((work/'raw/boundary.json').read_text())
        except Exception as e:r['boundary_error']=str(e)
        (work/'report.json').write_text(json.dumps(r,sort_keys=True));rc=0 if attempt and 'error' not in r else 4
    return rc
if __name__=='__main__':
    if len(sys.argv)!=2 or not re.fullmatch(r'day04-ns-[0-9a-f]{32}\.service',sys.argv[1]):raise SystemExit(4)
    raise SystemExit(run(P(__file__).resolve().parent,sys.argv[1]))
