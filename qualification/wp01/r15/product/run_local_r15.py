"""Three strict cycles for exact R15 installed wheel. Only changed dependencies."""
import argparse, hashlib, importlib.metadata, json, os, pathlib, shutil, sys
from run_local_r11 import run, STRICT as BASE_STRICT
STRICT=BASE_STRICT+['-W','error::SyntaxWarning']
HERE=pathlib.Path(__file__).resolve().parent
PIN='afe3441e6ed026c23e0a99eccf36c8cf7351021a5a127039dfeaa959a3d8d1b6'
SUITES=[('contracts','test_contracts_r15.py',38),('compat','test_compat_r15.py',15)]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    a=argparse.ArgumentParser()
    for k in ('wheel','work','logs'):a.add_argument('--'+k,required=True,type=pathlib.Path)
    a=a.parse_args();wheel=a.wheel.resolve();work=a.work.resolve();logs=a.logs.resolve()
    if sha(wheel)!=PIN:raise ValueError('wheel pin')
    work.mkdir(parents=True,exist_ok=False);logs.mkdir(parents=True,exist_ok=False)
    env={k:v for k,v in os.environ.items() if not k.startswith(('CYBERSEC_','PYTHON','PIP_','WP01_'))}
    env.update(PYTHONDONTWRITEBYTECODE='1',PIP_NO_INDEX='1',PIP_DISABLE_PIP_VERSION_CHECK='1',PIP_CONFIG_FILE=os.devnull,LC_ALL='C.UTF-8')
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
        for tag,script,count in SUITES:
            f=d/tag;f.mkdir();(f/'sentinel.txt').write_text('external sentinel');sand=f/'sandbox';sand.mkdir()
            en=dict(env,HOME=str(f),TMPDIR=str(sand),WP01_R9_SANDBOX=str(sand))
            try:run([py,*STRICT,HERE/script],sand,en,l/tag)
            finally:
                for name in ('result.json','collision_observations.jsonl'):
                    if (sand/name).is_file():shutil.copy2(sand/name,l/(tag+'.'+name))
            x=json.loads((sand/'result.json').read_text())
            if not (x['tests']==count and x['success'] is True and x['failures']==x['errors']==x['skipped']==x['scans']==0 and x['installed_payload_unchanged'] and x['outside_sentinel_unchanged'] and not x['blocked_events']):raise ValueError('suite result')
            counts.append(count)
        summary={'run':i,'wheel_sha256':sha(wheel),'new_contract_pass':counts[0],'changed_dependency_pass':counts[1],'total_pass':sum(counts),'failures':0,'errors':0,'skipped':0,'scans':0,'native':False,'dependency_scope':'host-installed dependencies; fresh venv product installation'}
        (l/'summary.json').write_text(json.dumps(summary,indent=2));summaries.append(summary);print(json.dumps(summary),flush=True)
    (logs/'summary.json').write_text(json.dumps(summaries,indent=2))
if __name__=='__main__':main()
