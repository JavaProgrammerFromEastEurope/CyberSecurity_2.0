"""Fresh installed-wheel cycles, strict warnings and no product network/exec.
Native mode records Linux strace for future qualification; no scans.
"""
import argparse,hashlib,json,os,pathlib,platform,shutil,subprocess,sys
STRICT=['-B','-W','error::ResourceWarning','-W','error::DeprecationWarning','-W','error::SyntaxWarning']
PIN='e6a3788a13d163e890d9b4d9b70472c508dbdca423e540f35b31f174e87f644a'
HERE=pathlib.Path(__file__).resolve().parent
SUITES=[('contracts','test_contracts_r23.py',22,'WP01_R17_SANDBOX')]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(cmd,cwd,env,log,timeout=180):
    cmd=list(map(str,cmd)); log.with_suffix('.command.json').write_text(json.dumps(cmd))
    try:
        p=subprocess.run(cmd,cwd=cwd,env=env,capture_output=True,timeout=timeout,close_fds=True);rc,o,e=p.returncode,p.stdout,p.stderr
    except subprocess.TimeoutExpired as x:rc,o,e=124,x.stdout or b'',(x.stderr or b'')+b'\nTIMEOUT\n'
    for k,data in [('exit',(str(rc)+'\n').encode()),('stdout',o),('stderr',e)]:log.with_suffix('.'+k).write_bytes(data)
    if rc!=0:raise RuntimeError(f'{log.name}: {rc}')
def main():
    a=argparse.ArgumentParser()
    for k in ('wheel','work','logs'):a.add_argument('--'+k,required=True,type=pathlib.Path)
    a.add_argument('--native',action='store_true');a=a.parse_args()
    wheel=a.wheel.resolve();work=a.work.resolve();logs=a.logs.resolve()
    if sha(wheel)!=PIN or platform.system()!='Linux':raise ValueError('exact wheel and Linux seccomp required')
    trace=shutil.which('strace') if a.native else None
    if a.native and not trace:raise RuntimeError('strace is required for native receipts; do not install dependencies automatically')
    work.mkdir(parents=True,exist_ok=False);logs.mkdir(parents=True,exist_ok=False)
    env={k:v for k,v in os.environ.items() if not k.startswith(('CYBERSEC_','PYTHON','PIP_','WP01_'))}
    env.update(PYTHONDONTWRITEBYTECODE='1',PIP_NO_INDEX='1',PIP_DISABLE_PIP_VERSION_CHECK='1',PIP_CONFIG_FILE=os.devnull,LC_ALL='C.UTF-8')
    summaries=[]
    for i in (1,2,3):
        d=work/f'run{i}';d.mkdir();l=logs/f'run{i}';l.mkdir();venv=d/'venv'
        shutil.copyfile(wheel,l/wheel.name)
        run([sys.executable,*STRICT,'-m','venv','--system-site-packages',venv],d,env,l/'venv')
        py=venv/'bin/python'
        run([py,*STRICT,'-m','pip','install','--no-index','--no-deps','--no-compile',wheel],d,env,l/'install')
        run([py,*STRICT,'-m','pip','check'],d,env,l/'pip_check')
        run([py,*STRICT,HERE/'verify_installed_r8.py','--wheel',wheel],d,env,l/'identity')
        run([py,*STRICT,'-c','import json,importlib.metadata as m,sys,platform; print(json.dumps({"python":sys.version,"machine":platform.machine(),"system":platform.system(),"host_dependency_versions":{n:m.version(n) for n in ("cryptography","reportlab","pillow","charset-normalizer","cffi","pycparser","setuptools","wheel")}}))'],d,env,l/'dependencies')
        counts=[]
        for tag,script,count,var in SUITES:
            f=d/tag;f.mkdir();(f/'sentinel.txt').write_text('external sentinel');sand=f/'sandbox';sand.mkdir()
            sd=l/tag;sd.mkdir();en=dict(env,HOME=str(f),TMPDIR=str(sand),**{var:str(sand)})
            cmd=[py,*STRICT,HERE/script]
            if trace:en['WP01_R23_LANDLOCK']='required';cmd=[trace,'-f','-qq','-yy','-s','256','-o',sd/'trace.log',*cmd]
            try:run(cmd,sand,en,sd/'test',timeout=300)
            finally:
                for name in ('result.json','collision_observations.jsonl'):
                    if (sand/name).is_file():shutil.copy2(sand/name,sd/name)
            x=json.loads((sand/'result.json').read_text())
            if not (len(x['selected'])==count and len(x['passed_cases'])==count and len(x['contract_receipts'])==count and x['tests']==count and x['success'] is True and x['failures']==x['errors']==x['skipped']==x['scans']==0 and x['installed_payload_unchanged'] and x['outside_sentinel_unchanged'] and not x['blocked_events'] and (not a.native or x['landlock'] is not None)):raise ValueError('suite result')
            counts.append(count)
        summary={'run':i,'wheel_sha256':sha(wheel),'new_contract_pass':15,'changed_dependency_pass':7,'total_pass':sum(counts),'failures':0,'errors':0,'skipped':0,'scans':0,'user_native_capture':a.native,'trace_review':'PENDING' if trace else 'NOT_CAPTURED','dependency_scope':'host-installed dependencies; fresh venv exact wheel installation'}
        (l/'summary.json').write_text(json.dumps(summary,indent=2));summaries.append(summary);print(json.dumps(summary),flush=True)
    (logs/'summary.json').write_text(json.dumps(summaries,indent=2))
if __name__=='__main__':main()
