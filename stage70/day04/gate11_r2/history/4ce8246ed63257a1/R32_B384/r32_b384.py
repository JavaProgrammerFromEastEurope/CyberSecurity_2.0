#!/usr/bin/env python3
"""R31 recovery candidate: original R31 read-only admission and original R9 B-control.
No paired execution; only read-only local review by default. A B-control remains NO-GO.
"""
from __future__ import annotations
import argparse, contextlib, fcntl, hashlib, io, json, lzma, os, re, shutil, signal, stat, subprocess, sys, tempfile, time, uuid, zipfile
from pathlib import Path, PurePosixPath
from receipt_patch import patch_copy, sha, PIN_R21
from r21_ajax_contract import validate_trial
ROOT=Path(__file__).resolve().parent
BASE='Stage70_V75_R31_R22_ProvenAJAX_256_384'
PINS={'SOURCE_LT10MB':'38960443a7c643119fc993e47733edc1cca397ac77e0a17467b4cfa14a37a3d8','QA_AND_EVIDENCE':'6e9bc18cf1a1acb1524da8f6da46885738301da0f546a44c61516f84b062f7e4','SHA256_CHECKSUM':'46d8438ccd64209d7cfe883548121d306e5cacb78c429fcce67635b7a97d1113'}
LINEAGE={22:'77fd5053747b8a9e083359178f62f5d820ad04f6239927df44aaa105f1796951',21:'af6cfc335e0674d6783caaedc719fa2916d8f3d886f6d71d34cdbbab35726d15',20:'79bb9b85d520808fca36858e85a7bae21798b03f82313cb2306ce878e1404711',19:'adbe950b34f2bd5762e197eb164f78226f04d8909d2ac1bb391f45af60c21beb',18:'3bbed76ea13aeb9823e3a5b4946ef5d3f1e804eefffb388683280cbf6922472b',17:'b2b61d9e64ca6487bf8a9a8c9e93d2a8fd9c470d2849de94af587a74bd83523f',16:'e9720525419f23a19907df061b84b35dac55dcebb10d62eaa7bca510a2c496a3',15:'15de8a7066674f6d667494de5afef670cb3cd99fe7839e4ef8cb34cbb4506c53',14:'49a8f39ea71fd4e60128fdb6b6ca12927bc4d329c0009589d8f97d546d312798',13:'3529435a3caf2f4d2d604842ace29733f36787745ad3fc9e1871b409b0b1b1d7',12:'b9faed8214963a6c71108ebcdea0139ddf4afbb453b376fcd31d9337af9b34d8',11:'1f51162be0d3c233652d2186417363baaf74a4e7ff9300ab91ba81bd276edb2d',10:'ec3085a3afc28e21fb9f20ef9a7854d129d174679af4b648b3b97824efa73d9f',9:'ae98d33f6a3c228a4f7af761a841f01a730c3959f0b0345ac8f594aafdf3520d'}
R8_NAME='EVIDENCE(20261127-145844).zip'; PIN_R8='914bf0d866ce907a22a13c78d496e526fcb8cb30b4e704d82fee955b8e639687'
R9_EVIDENCE='EVIDENCE(20261127-151621).zip'; PIN_R9_EVIDENCE='2d17dfc9806c0fa2ad534dad057a2080951457c6c82161021b42967d2728dd80'
PIN_R20='1eef4a3024c08166a1099e43706839cd9c7413a0c29600db0cb9dcac994fc6a7'
PIN_R9_LAUNCHER='144a73c3d395b2baaafc39100783373c27339504887cd672a0308627f7222325'

def check(ok,msg):
    if not ok: raise ValueError(msg)

def checked(z):
    infos=z.infolist(); check(0<len(infos)<=6000 and len({i.filename for i in infos})==len(infos),'R32_ZIP_DUPLICATE_OR_LIMIT')
    check(sum(i.file_size for i in infos)<=200_000_000,'R32_ZIP_SIZE')
    for i in infos:
        p=PurePosixPath(i.filename); m=i.external_attr>>16
        check(not p.is_absolute() and '..' not in p.parts and '\\' not in i.filename and not stat.S_ISLNK(m) and stat.S_IFMT(m) in (0,stat.S_IFREG,stat.S_IFDIR) and i.file_size<=60_000_000,'R32_ZIP_MEMBER')
    check(z.testzip() is None,'R32_ZIP_CRC')

def extract(raw,d):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        checked(z)
        for i in z.infolist():
            p=d.joinpath(*PurePosixPath(i.filename).parts)
            if i.is_dir():p.mkdir(parents=True,exist_ok=True);continue
            p.parent.mkdir(parents=True,exist_ok=True)
            with z.open(i) as inp,p.open('xb') as out:shutil.copyfileobj(inp,out)

def unique(z,predicate):
    names=[n for n in z.namelist() if predicate(n)]
    check(len(names)==1,'R32_EXACT_MEMBER_MISSING_OR_AMBIGUOUS')
    return names[0]

def pinned(path,digest):
    check(path.is_file() and not path.is_symlink(),'R32_PIN_FILE_MISSING:'+path.name)
    raw=path.read_bytes();check(sha(raw)==digest,'R32_PIN_MISMATCH:'+path.name);return raw

def restore(bundle,d):
    d=Path(d);bundle=Path(bundle)
    raws={k:pinned(bundle/(BASE+'_'+k+'.zip'),v) for k,v in PINS.items()}
    for raw in raws.values():
        with zipfile.ZipFile(io.BytesIO(raw)) as z:checked(z)
    r31base=d/'r31';r31base.mkdir();extract(raws['SOURCE_LT10MB'],r31base);extract(raws['QA_AND_EVIDENCE'],r31base)
    r31=r31base/(BASE+'_LT10MB')
    src=(r31/'r22_exact.zip').read_bytes();qa=pinned(r31base/'R22_QA_EXACT.zip','895b8305b268f9bf3daf98012524c885cd8ecd5eea32d847258b0deb23292719')
    r8=None;r9ev=None
    for n in range(22,8,-1):
        check(sha(src)==LINEAGE[n],f'R32_R{n}_PIN')
        with zipfile.ZipFile(io.BytesIO(src)) as z:
            checked(z)
            if n==21:check(sha(z.read(unique(z,lambda x:x.endswith('/r21_ajax_contract.py'))))==PIN_R21,'R32_R21_CONTRACT')
            if n==20:check(sha(z.read(unique(z,lambda x:x.endswith('/r20_terminal.py'))))==PIN_R20,'R32_R20_TERMINAL')
            if n==9:
                extract(src,d/'r9');break
            if n>=15:
                src=z.read(unique(z,lambda x:x.endswith(f'/r{n-1}_exact.zip')))
                with zipfile.ZipFile(io.BytesIO(qa)) as a:
                    checked(a)
                    if n==22:r8=a.read(R8_NAME);check(sha(r8)==PIN_R8,'R32_R8_EVIDENCE_PIN')
                    qa=a.read(f'R{n-1}_QA_AND_EVIDENCE_IMMUTABLE.zip')
            elif n in (14,13):
                with zipfile.ZipFile(io.BytesIO(qa)) as a:
                    checked(a)
                    src=z.read(unique(z,lambda x:x.endswith(f'r{n-1}_exact.part00')))+a.read(unique(a,lambda x:x.endswith(f'r{n-1}_exact.part01')))
                    qa=a.read(f'R{n-1}_QA_AND_EVIDENCE_IMMUTABLE.zip')
            elif n==12:
                with zipfile.ZipFile(io.BytesIO(qa)) as a:
                    checked(a)
                    ns=[x for x in a.namelist() if x.endswith('/'+R9_EVIDENCE) or x==R9_EVIDENCE]
                    if len(ns)==1:
                        r9ev=a.read(ns[0]);check(sha(r9ev)==PIN_R9_EVIDENCE,'R32_R9_EVIDENCE_PIN')
                src=lzma.decompress(z.read(unique(z,lambda x:x.endswith('r11_original.zip.xz'))))
            else:src=z.read(unique(z,lambda x:x.endswith('.zip') and '/originals/' in x))
    r9=next((d/'r9').glob('Stage70*LT10MB'));check(r8 is not None,'R32_R8_NOT_RESTORED')
    (r9.parent/R8_NAME).write_bytes(r8)
    check(r9ev is not None,'R32_R9_HISTORICAL_EVIDENCE_MISSING')
    (r9.parent/R9_EVIDENCE).write_bytes(r9ev)
    pinned(r9/'r9_launcher.py',PIN_R9_LAUNCHER)
    pinned(ROOT/'r21_ajax_contract.py',PIN_R21)
    pinned(ROOT/'r20_terminal_original.py',PIN_R20)
    return r31,r9

def clean_env():
    env=os.environ.copy()
    for k in ('PYTHONPATH','PYTHONHOME','PYTHONUSERBASE'):env.pop(k,None)
    env['PYTHONDONTWRITEBYTECODE']='1'
    return env

def run_local(script,mode,home=None):
    env=clean_env()
    if home is not None:env['HOME']=str(home)
    cmd=[sys.executable,'-B','-W','error::ResourceWarning','-W','error::DeprecationWarning',script.name,'--mode',mode]
    return subprocess.run(cmd,cwd=script.parent,env=env,stdin=subprocess.DEVNULL,timeout=300,check=False).returncode

def local_preflight(r31,r9,d):
    check(run_local(r31/'r31_driver.py','preflight')==0,'R32_ORIGINAL_R31_PREFLIGHT')
    check(run_local(r9/'r9_launcher.py','integrity')==0,'R32_ORIGINAL_R9_INTEGRITY')
    proof=patch_copy(r9,ROOT/'r21_ajax_contract.py'); print('R32_RECEIPT_PATCH '+json.dumps(proof),flush=True)
    check(run_local(r9/'r9_launcher.py','integrity')==0,'R32_PATCHED_R9_INTEGRITY')
    home=d/'review_home';home.mkdir(mode=0o700)
    check(run_local(r9/'r9_launcher.py','review',home)==0,'R32_PATCHED_R9_REVIEW')
    archives=list((home/'Documents/CyberSecurity_2.0/EVIDENCE').glob('STAGE70_V75_PID_AUTORUN_*.zip'))
    check(len(archives)==1,'R32_REVIEW_PROOF_ARCHIVE')
    with zipfile.ZipFile(archives[0]) as z:
        checked(z); proof=json.loads(z.read(unique(z,lambda x:x.endswith('/R9_AJAX_MESSAGE_ID_POLICY.json'))))
    engine=proof['patched_sha256'];check(re.fullmatch('[a-f0-9]{64}',engine) is not None,'R32_REVIEW_ENGINE_PIN')
    check(re.fullmatch('[a-f0-9]{64}',proof.get('r32_mac_b_only_sha256','')) is not None,'R32_REVIEW_B_ONLY_GUARD')
    print('R32_LOCAL_MAC_B_ONLY_SHA256='+proof['r32_mac_b_only_sha256'],flush=True)
    print('R32_LOCAL_REVIEW_PASS_ENGINE_SHA256='+engine,flush=True)
    return engine

def strict_json(raw):
    def pairs(xs):
        d={}
        for k,v in xs:check(k not in d,'R32_DUPLICATE_JSON_KEY');d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda s:(_ for _ in ()).throw(ValueError('R32_JSON_CONSTANT')))

def sidecar(raw,name,digest):
    m=re.fullmatch(r'([a-f0-9]{64})\s+\*?([^\r\n]+)',raw.decode('utf-8').strip())
    check(m is not None and m.group(1)==digest and m.group(2)==name,'R32_EVIDENCE_SIDECAR')

def manifest(z):
    n=unique(z,lambda x:x.endswith('/SHA256SUMS.txt'));prefix=n.rsplit('/',1)[0]+'/'
    seen=set()
    for l in z.read(n).decode('utf-8').splitlines():
        m=re.fullmatch(r'([a-f0-9]{64})  (.+)',l);check(m is not None,'R32_EVIDENCE_MANIFEST_LINE')
        name=prefix+m.group(2);check(name not in seen and name in z.namelist() and sha(z.read(name))==m.group(1),'R32_EVIDENCE_MANIFEST_HASH');seen.add(name)
    check(seen=={i.filename for i in z.infolist() if not i.is_dir()}-{n},'R32_EVIDENCE_MANIFEST_FILESET')
    return prefix

def verify_mac_evidence(path,engine):
    pinned(ROOT/'r21_ajax_contract.py',PIN_R21)
    check(re.fullmatch('[a-f0-9]{64}',engine) is not None,'R32_ENGINE_PIN_FORMAT')
    raw=path.read_bytes();sidecar(path.with_suffix('.zip.sha256').read_bytes(),path.name,sha(raw))
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        checked(z);prefix=manifest(z);s=strict_json(z.read(prefix+'V75_AB_SUMMARY.json'))
        check(s.get('status')=='BLOCKED' and s.get('reason')=='R8_B_CONTROL_COMPLETED_NOT_AB_ACCEPTANCE' and s.get('production')=='BLOCKED/NO-GO' and s.get('day04')=='NOT_RUN' and s.get('stage71')=='NOT_OPENED','R32_B_CONTROL_RESULT')
        trials=s.get('trials');check(type(trials) is list and len(trials)==1,'R32_NOT_SINGLE_TRIAL')
        t=trials[0];check(t.get('arm')=='B' and type(t.get('pid_budget')) is int and t['pid_budget']==384 and type(t.get('replicate')) is int and t['replicate']==1 and type(t.get('vm_exit_code')) is int and t['vm_exit_code']==0,'R32_NOT_SUCCESSFUL_B384')
        vn=unique(z,lambda n:n.startswith(prefix+'R1_B/') and n.endswith('.zip'));vm=z.read(vn);sidecar(z.read(vn+'.sha256'),PurePosixPath(vn).name,sha(vm))
    with zipfile.ZipFile(io.BytesIO(vm)) as z:
        checked(z);prefix=manifest(z);s=strict_json(z.read(prefix+'ZAP_FOCUSED_STATUS.json'));c=s['checks']
        check(c.get('r32_engine_sha256')==engine and c.get('r32_receipts_before_second_passive')=='PASS','R32_ENGINE_OR_RECEIPT_ATTESTATION')
        verdict=validate_trial(s,'B',1,c['ajax_diagnostic']['r32_raw_ajax_receipts'])
        for k,v in (('pids_max',384),('pids_denied',0),('pids_denied_local',0),('oom',0),('oom_kill',0),('seccomp',2),('no_new_privs',1)):
            x=c['v75_container_pid_numeric_after'].get(k);check(type(x) is int and x==v,'R32_PID_SANDBOX_'+k)
        check(c.get('v75_compose_quiescence')=='PASS','R32_COMPOSE_QUIESCENCE')
        a=c.get('docker_after_cleanup');check(type(a) is dict and set(a)=={'cybersec-day03-zap','cybersec-day03-target'} and all(type(v) is dict and v.get('present') is False for v in a.values()),'R32_RESIDUAL_CONTAINER')
    return dict(verdict,mac_zip_sha256=sha(raw),vm_zip_sha256=sha(vm),source_identity='SELF_REPORTED_HASH_MATCH_NOT_REMOTE_ATTESTATION',matrix='INCOMPLETE')

def terminal_module():
    # Original R20 PTY implementation; only command allowlist for a separate, fixed B-control route.
    raw=pinned(ROOT/'r20_terminal_original.py',PIN_R20);s=raw.decode('utf-8')
    old="if mode not in ('remote-audit', 'paired-diagnostic') or argv != ['r18_driver.py', '--mode', mode]:"
    check(s.count(old)==1,'R32_TERMINAL_ALLOWLIST_ANCHOR')
    s=s.replace(old,"if mode != 'b-control' or argv != ['r9_launcher.py', '--mode', 'b-control']:",1)
    import types
    mod=types.ModuleType('r32_b_terminal');exec(compile(s,'r32_b_terminal.py','exec'),mod.__dict__);return mod

def remote_preconditions():
    check(sys.platform=='darwin','R32_B_CONTROL_REQUIRES_MACOS')
    check(os.isatty(0) and os.isatty(1),'R32_REAL_TTY_REQUIRED')
    check(not any(k.startswith(('CYBERSEC_R','R22_','R29_','R30_')) for k in os.environ),'R32_PRESET_SECURITY_ENV_REFUSED')

@contextlib.contextmanager
def operator_lock(path):
    fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd);check(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and not s.st_mode&0o077,'R32_OPERATOR_LOCK_UNSAFE')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
    finally:os.close(fd)

def b_control(r31,r9,engine):
    remote_preconditions()
    env=clean_env(); oldenv=os.environ.copy(); os.environ.clear();os.environ.update(env)
    evidence=Path.home()/'Documents/CyberSecurity_2.0/EVIDENCE'
    report={'schema':'stage70-r32-b384-review-v1','production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED','engine_sha256':engine,'status':'BLOCKED','pre_run_quiescence':'UNVERIFIED','post_run_quiescence':'UNVERIFIED','remote_contract':'NOT_VERIFIED'}
    def audit():
        return subprocess.call([sys.executable,'-B','-W','error::ResourceWarning','-W','error::DeprecationWarning','r31_driver.py','--mode','remote-audit'],cwd=r31,env=env)
    try:
        with operator_lock(ROOT/'.r32_b384_operator.lock'):
            check(audit()==0,'R32_FRESH_R31_QUIESCENCE_REQUIRED')
            report['pre_run_quiescence']='POINT_IN_TIME_PASS'
            before=set(evidence.glob('ZAP_FOCUSED_MAC_V75_PID_AB_*.zip'))
            print('R32 ORIGINAL R9 B-CONTROL: one B=384 trial only; legacy 256 is an inert plan field, never an executed A trial.',flush=True)
            old_term=signal.getsignal(signal.SIGTERM)
            def on_term(s,f):raise KeyboardInterrupt
            signal.signal(signal.SIGTERM,on_term)
            try:r=terminal_module().run_with_pty(['r9_launcher.py','--mode','b-control'],r9,'b-control')
            finally:signal.signal(signal.SIGTERM,old_term)
            report['process']=r
            print('R32_B_CONTROL_PROCESS '+json.dumps(r,sort_keys=True),flush=True)
            if r.get('interrupted'):raise KeyboardInterrupt
            if r.get('local_process_group')!='GONE':raise ValueError('R32_REMOTE_QUIESCENCE_UNVERIFIED_REAUDIT_REQUIRED')
            check(audit()==0,'R32_POST_RUN_QUIESCENCE_REQUIRED')
            report['post_run_quiescence']='POINT_IN_TIME_PASS'
            check(r.get('exit_code')==4,'R32_EXPECTED_B_CONTROL_BLOCKED_EXIT')
            fresh=set(evidence.glob('ZAP_FOCUSED_MAC_V75_PID_AB_*.zip'))-before
            check(len(fresh)==1,'R32_NEW_MAC_EVIDENCE_NOT_UNIQUE')
            path=next(iter(fresh));report['evidence_zip']=path.name;verdict=verify_mac_evidence(path,engine)
            report['remote_contract']=verdict
            verdict['post_run_readonly_quiescence']='POINT_IN_TIME_PASS'; print('R32_B384_CONTRACT '+json.dumps(verdict,sort_keys=True),flush=True)
            print('R32_EVIDENCE='+str(path),flush=True)
            return 4 # B-only diagnostic is never aggregate or production acceptance.
    except (Exception,KeyboardInterrupt) as exc:
        report['error']=type(exc).__name__+': '+str(exc)
        raise
    finally:
        os.environ.clear();os.environ.update(oldenv)
        if evidence.is_dir() and not evidence.is_symlink():
            path=evidence/('R32_B384_REVIEW_'+uuid.uuid4().hex+'.json')
            try:
                with path.open('x',encoding='utf-8') as f:json.dump(report,f,indent=2,sort_keys=True)
                print('R32_REVIEW_EVIDENCE='+str(path),flush=True)
            except OSError:print('R32_REVIEW_EVIDENCE_WRITE_FAILED',file=sys.stderr,flush=True)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--mode',choices=('preflight','b-control','verify-evidence'),default='preflight');p.add_argument('--bundle',type=Path,default=ROOT.parent);p.add_argument('--evidence',type=Path);p.add_argument('--engine-sha256')
    a=p.parse_args(argv)
    if a.mode=='verify-evidence':
        check(a.evidence is not None and a.engine_sha256 is not None,'R32_VERIFY_ARGS');print(json.dumps(verify_mac_evidence(a.evidence,a.engine_sha256),sort_keys=True));return 0
    if a.mode=='b-control':remote_preconditions()
    with tempfile.TemporaryDirectory(prefix='r32_r31_exact_') as td:
        d=Path(td);r31,r9=restore(a.bundle,d);engine=local_preflight(r31,r9,d)
        if a.mode=='preflight':return 0
        return b_control(r31,r9,engine)
if __name__=='__main__':
    try:raise SystemExit(main())
    except KeyboardInterrupt:
        print('R32_INTERRUPTED_REMOTE_QUIESCENCE_UNVERIFIED',file=sys.stderr);raise SystemExit(130)
    except (ValueError,OSError,RuntimeError,zipfile.BadZipFile,KeyError,TypeError,subprocess.TimeoutExpired) as e:
        print('R32_BLOCKED '+type(e).__name__+': '+str(e),file=sys.stderr);raise SystemExit(4)
