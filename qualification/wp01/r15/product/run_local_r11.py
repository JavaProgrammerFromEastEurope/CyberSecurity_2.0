"""Reproducible local cycles using host-installed deps; no network, no scans.
Fresh venv each cycle, exact wheel install and identity, strict tests + verifier.
"""
import argparse, hashlib, importlib.metadata, json, os, pathlib, shutil, subprocess, sys
STRICT=['-B','-W','error::ResourceWarning','-W','error::DeprecationWarning']
PIN='ff4f629754d0665a109b71c1d25677edf9f3d15cac1fc065624f11c2374e46e8'
HERE=pathlib.Path(__file__).resolve().parent
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(cmd,cwd,env,log,timeout=180):
    cmd=list(map(str,cmd)); log.with_suffix('.command.json').write_text(json.dumps(cmd))
    try:
        p=subprocess.run(cmd,cwd=cwd,env=env,capture_output=True,timeout=timeout,close_fds=True);rc,o,e=p.returncode,p.stdout,p.stderr
    except subprocess.TimeoutExpired as x:rc,o,e=124,x.stdout or b'',(x.stderr or b'')+b'\nTIMEOUT\n'
    for k,data in [('exit',(str(rc)+'\n').encode()),('stdout',o),('stderr',e)]:log.with_suffix('.'+k).write_bytes(data)
    if rc!=0:raise RuntimeError(f'{log.name}: {rc}')
    return o
def main():
    a=argparse.ArgumentParser();a.add_argument('--wheel',required=True,type=pathlib.Path);a.add_argument('--work',required=True,type=pathlib.Path);a.add_argument('--logs',required=True,type=pathlib.Path);a=a.parse_args()
    wheel=a.wheel.resolve(); assert sha(wheel)==PIN; work=a.work.resolve();logs=a.logs.resolve(); work.mkdir(parents=True,exist_ok=False);logs.mkdir(parents=True,exist_ok=False)
    env={k:v for k,v in os.environ.items() if not k.startswith(('CYBERSEC_','PYTHON','PIP_','WP01_'))};env.update(PYTHONDONTWRITEBYTECODE='1',PIP_NO_INDEX='1',PIP_DISABLE_PIP_VERSION_CHECK='1',PIP_CONFIG_FILE=os.devnull,LC_ALL='C.UTF-8')
    summaries=[]
    for i in (1,2,3):
        d=work/f'run{i}';d.mkdir();l=logs/f'run{i}';l.mkdir();venv=d/'venv'
        run([sys.executable,*STRICT,'-m','venv','--system-site-packages',venv],d,env,l/'venv')
        py=venv/'bin/python'
        run([py,*STRICT,'-m','pip','install','--no-index','--no-deps','--no-compile',wheel],d,env,l/'install')
        run([py,*STRICT,'-m','pip','check'],d,env,l/'pip_check')
        run([py,*STRICT,HERE/'verify_installed_r8.py','--wheel',wheel],d,env,l/'identity')
        run([py,*STRICT,'-c','import json,importlib.metadata as m,sys; print(json.dumps({"python":sys.version,"host_dependency_versions":{n:m.version(n) for n in ("cryptography","reportlab","pillow","charset-normalizer","cffi","pycparser","setuptools","wheel")}}))'],d,env,l/'dependencies')
        counts=[]
        for tag,script,env_name,result_name,count in [
            ('r8_delta','test_offline_r8.py','WP01_R8_SANDBOX','result.json',18),
            ('contracts','test_contracts_r9.py','WP01_R9_SANDBOX','result.json',12),
            ('collisions','test_output_safety_r9.py','WP01_R9_SANDBOX','collision_result.json',10),
            ('extended','test_output_extended_r9.py','WP01_R9_SANDBOX','extended_result.json',6),('r11_contracts','test_contracts_r11.py','WP01_R9_SANDBOX','result.json',33)]:
            fixture=d/tag;fixture.mkdir();(fixture/'sentinel.txt').write_text('external sentinel');sand=fixture/'sandbox';sand.mkdir()
            local=dict(env,HOME=str(fixture),TMPDIR=str(sand),**{env_name:str(sand)})
            try:run([py,*STRICT,HERE/script],sand,local,l/tag)
            finally:
                for name in (result_name,'collision_observations.jsonl'):
                    if (sand/name).is_file():shutil.copy2(sand/name,l/(tag+'.'+name))
            x=json.loads((sand/result_name).read_text());assert x['tests']==count and x['success'] is True and x['failures']==x['errors']==x['skipped']==0 and x['scans']==0
            counts.append(count)
        summary={'run':i,'wheel_sha256':sha(wheel),'local_product_pass':sum(counts),'validator_pass':0,'total_pass':sum(counts),'failures':0,'errors':0,'skipped':0,'scans':0,'native':False,'dependency_scope':'host-installed dependencies; fresh venv product installation'}
        (l/'summary.json').write_text(json.dumps(summary,indent=2));summaries.append(summary);print(json.dumps(summary),flush=True)
    (logs/'summary.json').write_text(json.dumps(summaries,indent=2))
if __name__=='__main__':main()
