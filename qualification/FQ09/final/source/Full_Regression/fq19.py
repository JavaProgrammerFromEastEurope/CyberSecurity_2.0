#!/usr/bin/env python3
"""Pinned offline cumulative qualification. Never grants production access."""
import argparse, concurrent.futures, hashlib, io, json, os, platform, re, shutil, signal, stat, subprocess, sys, tempfile, time, zipfile
from pathlib import Path, PurePosixPath
ROOT=Path(__file__).resolve().parent
PIN='06a3546e5f9095db4dd1b1b2789af7df45c6b3377a8d6603bd231761188c26ff'
EVPIN='cda709f46a2d12360a0684e81fd677e2ff98ea603cc8172221856e0f18a93ebe'
EVNAME='FQ09_Productr9_20261216T212938Z_tmp.suxhmm2mRu_Evidence.zip'
LOCALNAME='FQ09_Productr9_20261216T212802Z_tmp.QwvvxtS1uK_Evidence.zip'
FLAGS=['-B','-W','error::ResourceWarning','-W','error::DeprecationWarning']
def sha(b):return hashlib.sha256(b).hexdigest()
def need(v,msg):
    if not v:raise ValueError(msg)
def readzip(raw,limit=40_000_000):
    need(len(raw)<=limit,'archive compressed size')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=set();f={};need(len(z.infolist())<=5000 and sum(i.file_size for i in z.infolist())<=limit,'archive expansion')
        for i in z.infolist():
            n=i.filename.rstrip('/');p=PurePosixPath(n)
            need(n and n not in names and p.as_posix()==n and not p.is_absolute() and '..' not in p.parts and '\\' not in n and '\x00' not in i.orig_filename and not i.flag_bits&1,'unsafe archive member')
            names.add(n);typ=stat.S_IFMT(i.external_attr>>16)
            need(typ in ((0,stat.S_IFDIR) if i.is_dir() else (0,stat.S_IFREG)),'unsafe member type')
            if not i.is_dir():f[n]=z.read(i)
        return f
def manifest(f):
    m={}
    for line in f['SHA256SUMS.txt'].decode().splitlines():
        hit=re.fullmatch(r'([a-f0-9]{64})  (?:\./)?(.+)',line);need(hit,'manifest format');h,n=hit.groups();need(n not in m,'duplicate manifest');m[n]=h
    need(set(m)==set(f)-{'SHA256SUMS.txt'},'manifest inventory')
    for n,h in m.items():need(sha(f[n])==h,'manifest digest: '+n)
    return m
def makezip(f):
    f=dict(f);f['SHA256SUMS.txt']=''.join(f'{sha(b)}  ./{n}\n' for n,b in sorted(f.items()) if n!='SHA256SUMS.txt').encode();out=io.BytesIO()
    with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for n,b in sorted(f.items()):z.writestr(n,b)
    return out.getvalue()
def extract(f,root):
    for n,b in f.items():
        p=root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
def source_files():
    f={str(p.relative_to(ROOT)):p.read_bytes() for p in ROOT.rglob('*') if p.is_file() and '__pycache__' not in p.parts};manifest(f);return f
def lineage(raw,matrix):
    need(sha(raw)==PIN,'R9 external pin');out={}
    for i,rec in enumerate(matrix['chain']):
        need(sha(raw)==rec['sha256'],'historical pin: '+rec['name']);f=readzip(raw);need(len(manifest(f))==rec['entries'],'historical manifest count');out[rec['name']]=f
        if i+1<len(matrix['chain']):raw=f['history/'+matrix['chain'][i+1]['name']]
    return out
def execute(args,cwd,env,timeout=180):
    start=time.monotonic()
    with subprocess.Popen(args,cwd=cwd,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True) as p:
        try:out,err=p.communicate(timeout=timeout);rc=p.returncode
        except subprocess.TimeoutExpired:
            os.killpg(p.pid,signal.SIGKILL);out,err=p.communicate();rc=124
    return rc,out,err,round(time.monotonic()-start,6)
def classify(job,rc,stderr):
    expected=set(job['tests']);seen={};bad=False
    lines=stderr.decode('utf-8',errors='replace').splitlines()
    regex=r'(test_\w+) \(__main__\.'+re.escape(job['class'])+r'\.\1\) \.\.\. (ok|FAIL|ERROR|skipped.*|expected failure|unexpected success)'
    for line in lines:
        m=re.fullmatch(regex,line)
        if m:
            name,status=m.groups()
            if name in seen or name not in expected:bad=True
            seen[name]={'ok':'PASS','FAIL':'FAIL','ERROR':'ERROR'}.get(status,'OTHER')
    statuses={t:seen.get(t,'UNOBSERVED') for t in sorted(expected)}
    count=len(expected);summary=(len(lines)==count+5 and lines[count:count+2]==['','-'*70] and re.fullmatch(rf'Ran {count} tests? in \d+(?:\.\d+)?s',lines[count+2]) and lines[count+3:]==['','OK'])
    # Warnings/extra traceback lines cannot be accepted even if all case names say ok.
    ok=(rc==0 and not bad and summary and len(seen)==count and all(x=='PASS' for x in statuses.values()))
    return statuses,bool(ok)
def run_one(i,archives,matrix,source,outdir):
    with tempfile.TemporaryDirectory(prefix=f'fq19-run-{i}-') as d:
        base=Path(d); roots={};env={k:v for k,v in os.environ.items() if not k.startswith('CYBERSEC_FQ09_') and k not in ('PYTHONPATH','PYTHONHOME','PYTHONSTARTUP')};env['PYTHONDONTWRITEBYTECODE']='1'
        for n,f in archives.items():
            root=base/n[:-4];extract(f,root);roots[n]=root
        r9=roots['FQ09_productr9_qualification.zip'];git=base/'git.zip';prod=base/'product';prod.mkdir()
        rc,stdout,stderr,_=execute([sys.executable,*FLAGS,str(r9/'restore_product_r9.py'),str(r9),str(git)],r9,env)
        (outdir/f'run_{i}/setup.stdout').write_bytes(stdout);(outdir/f'run_{i}/setup.stderr').write_bytes(stderr);(outdir/f'run_{i}/setup.exit').write_text(str(rc)+'\n')
        if rc:raise ValueError('product restore failed')
        extract(readzip(git.read_bytes()),prod);shutil.copytree(r9/'overlay',prod,dirs_exist_ok=True)
        # Verify the exact previously accepted evidence using the original R9 verifier.
        for n in ('verify_r9.py','verify_r5.py'):need((r9/n).is_file(),'original verifier missing')
        prior_ev=base/EVNAME;prior_ev.write_bytes(source['history/'+EVNAME]);(base/(EVNAME+'.sha256')).write_bytes(source['history/'+EVNAME+'.sha256']);r9zip=base/'FQ09_productr9_qualification.zip';r9zip.write_bytes(BASERAW);(base/(r9zip.name+'.sha256')).write_text(PIN+'  '+r9zip.name+'\n')
        args=[sys.executable,*FLAGS,str(r9/'verify_r9.py'),str(prior_ev),'--source',str(r9zip),'--source-pin',PIN,'--require-ubuntu'];rc,o,e,_=execute(args,r9,env)
        for suffix,data in [('stdout',o),('stderr',e),('exit',str(rc).encode()+b'\n')]: (outdir/f'run_{i}/prior.{suffix}').write_bytes(data)
        if rc:raise ValueError('prior acceptance failed')
        rows=[]
        for j in matrix['jobs']:
            root=roots[j['archive']];e=dict(env)
            if j['product_env']:e['PYTHONPATH']=str(prod/'src')
            script=root/j['script']
            if j.get('new'):
                script.write_bytes(source[j['script']]);(root/'fq19.py').write_bytes(source['fq19.py']);(root/'matrix.json').write_bytes(source['matrix.json'])
            rc,o,er,t=execute([sys.executable,*FLAGS,str(script)],root,e)
            prefix=outdir/f'run_{i}'/j['id'];prefix.with_suffix('.stdout').write_bytes(o);prefix.with_suffix('.stderr').write_bytes(er);prefix.with_suffix('.exit').write_text(str(rc)+'\n')
            statuses,ok=classify(j,rc,er);row={'id':j['id'],'exit':rc,'seconds':t,'tests':statuses,'accepted':ok};rows.append(row);print(f'run {i} {j["id"]}: {sum(v=="PASS" for v in statuses.values())}/{len(statuses)} exit={rc}',flush=True)
        (outdir/f'run_{i}/results.json').write_text(json.dumps(rows,indent=2)+'\n');return rows
def gate(f,source,sourcepin,baseline,require_ubuntu=False):
    manifest(f);manifest(source);need(sha(baseline)==PIN,'baseline pin');need(f['source_pin.txt']==(sourcepin+'\n').encode(),'source pin binding');need(f['source_manifest.txt']==source['SHA256SUMS.txt'],'source manifest binding');need(f['baseline_pin.txt']==(PIN+'\n').encode(),'baseline binding');need(f['overall.exit']==b'0\n','overall nonzero')
    matrix=json.loads(source['matrix.json']);expected={'source_pin.txt','source_manifest.txt','baseline_pin.txt','environment.txt','overall.exit','schema.txt','SHA256SUMS.txt'};need(f['schema.txt']==b'FQ09-FULL-REGRESSION/1\n','schema');env=f['environment.txt'].decode();need('host_attestation=NOT_ESTABLISHED' in env,'host scope');ubuntu='Ubuntu' in env and 'aarch64' in env
    if require_ubuntu:need(ubuntu,'Ubuntu ARM64 not reported')
    for i in (1,2,3):
        pre=f'run_{i}/';expected.update(pre+n for n in ('setup.stdout','setup.stderr','setup.exit','prior.stdout','prior.stderr','prior.exit','results.json'));need(f[pre+'setup.exit']==f[pre+'prior.exit']==b'0\n','setup/lineage exit');need(not f[pre+'setup.stderr'] and not f[pre+'prior.stderr'],'setup/lineage stderr');prior=json.loads(f[pre+'prior.stdout']);need(prior['result']=='STRUCTURAL_PASS' and prior['ubuntu_candidate'] is True and prior['evidence'][0]['sha256']==EVPIN and prior['evidence'][0]['pass']==30,'R9 acceptance report')
        rows=json.loads(f[pre+'results.json']);need(len(rows)==len(matrix['jobs']),'suite count')
        for j,r in zip(matrix['jobs'],rows):
            name=pre+j['id'];expected.update(name+'.'+s for s in ('stdout','stderr','exit'));need(f[name+'.exit']==b'0\n','nonzero suite exit: '+name);status,ok=classify(j,0,f[name+'.stderr']);need(ok,'test inventory/status: '+name);need(r['id']==j['id'] and r['exit']==0 and r['accepted'] is True and r['tests']==status,'result/log discrepancy: '+name)
    need(set(f)==expected,'evidence inventory');return {'result':'STRUCTURAL_PASS','runs':3,'tests':sum(len(j['tests']) for j in matrix['jobs'])*3,'ubuntu_reported':ubuntu,'host_attestation':'NOT_ESTABLISHED','production':'BLOCKED/NO-GO','credit':'MANUAL_ACCEPTANCE_REQUIRED'}
def run(a):
    global BASERAW
    source=source_files();matrix=json.loads(source['matrix.json']);BASERAW=a.baseline.read_bytes();archives=lineage(BASERAW,matrix);need(sha(source['history/'+EVNAME])==EVPIN,'prior Ubuntu evidence pin');need(a.out.parent.is_dir(),'output parent missing');need(re.fullmatch('[a-f0-9]{64}',a.source_pin),'source pin format');need(not a.out.exists(),'output exists')
    with tempfile.TemporaryDirectory(prefix='fq19-evidence-') as d:
        e=Path(d);(e/'source_manifest.txt').write_bytes(source['SHA256SUMS.txt']);(e/'source_pin.txt').write_text(a.source_pin+'\n');(e/'baseline_pin.txt').write_text(PIN+'\n');(e/'schema.txt').write_text('FQ09-FULL-REGRESSION/1\n');(e/'environment.txt').write_text(' '.join(platform.uname())+'\n'+sys.version+'\nhost_attestation=NOT_ESTABLISHED\n');results=[]
        for i in (1,2,3):(e/f'run_{i}').mkdir()
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.parallel) as pool:
            futures=[pool.submit(run_one,i,archives,matrix,source,e) for i in (1,2,3)]
            for i,future in enumerate(futures,1):
                try:results.append(future.result())
                except Exception as exc:(e/f'run_{i}/runner_error.txt').write_text(repr(exc)+'\n');print(repr(exc),file=sys.stderr)
        ok=len(results)==3 and all(r['accepted'] for rows in results for r in rows);(e/'overall.exit').write_text('0\n' if ok else '1\n');files={str(p.relative_to(e)):p.read_bytes() for p in e.rglob('*') if p.is_file()};raw=makezip(files);need(len(raw)<10_000_000,'evidence archive size');a.out.write_bytes(raw);a.out.with_name(a.out.name+'.sha256').write_text(sha(raw)+'  '+a.out.name+'\n');print('Evidence',a.out,sha(raw));return 0 if ok else 1
if __name__=='__main__':
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='cmd',required=True);r=sub.add_parser('run');r.add_argument('--baseline',type=Path,required=True);r.add_argument('--out',type=Path,required=True);r.add_argument('--source-pin',required=True);r.add_argument('--parallel',type=int,choices=(1,2,3),default=1);v=sub.add_parser('verify');v.add_argument('--source',type=Path,required=True);v.add_argument('--source-pin',required=True);v.add_argument('--baseline',type=Path,required=True);v.add_argument('--evidence',type=Path,required=True);v.add_argument('--require-ubuntu',action='store_true');a=p.parse_args()
    try:
        if a.cmd=='run':sys.exit(run(a))
        raw=a.source.read_bytes();need(sha(raw)==a.source_pin,'external source pin');ev=a.evidence.read_bytes();need(a.evidence.with_name(a.evidence.name+'.sha256').read_text().strip()==sha(ev)+'  '+a.evidence.name,'evidence sidecar');print(json.dumps(gate(readzip(ev),readzip(raw),a.source_pin,a.baseline.read_bytes(),a.require_ubuntu),indent=2))
    except (ValueError,OSError,KeyError,TypeError,zipfile.BadZipFile,RuntimeError) as exc:print(json.dumps({'result':'DENIED','reason':str(exc),'production':'BLOCKED/NO-GO'}),file=sys.stderr);sys.exit(1)
