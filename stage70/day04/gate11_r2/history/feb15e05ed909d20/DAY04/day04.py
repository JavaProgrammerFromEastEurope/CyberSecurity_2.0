#!/usr/bin/env python3
"""DAY-04 offline policy and evidence candidate. No scanner execution or network I/O."""
from __future__ import annotations
import argparse, datetime as dt, hashlib, io, json, os, re, stat, subprocess, sys, tempfile, zipfile
from pathlib import Path, PurePosixPath

BASE='Stage70_V75_R32_R31_BASE_B384_RECEIPTS_CANDIDATE'
PINS={'SOURCE_LT10MB':'4ce8246ed63257a1646ce23c7be8afcf883b78aee57564be7e0af23a01a85d81','QA_AND_EVIDENCE':'265ca031acdf8acb0257b503c1de3d9566af4fb83bdf3cb8348f54628f373a73','SHA256_CHECKSUM':'620362e9e5730643d6dedfb9f535450564d41252f0a55b73d315564731acabe4'}
EV='EVIDENCE(20261128-173953).zip'
EV_SHA='009ec1ec39a283fc57f197c12126d0ec26620ad5e091e68059b309c63978e62f'
ENGINE='7a96bee75c00c9441e7b304d57f476da5ed855ad3e04d04ab0a84e51753751af'
COMMIT='006b408acce88de0f95bb753192f59034222b92f'
TARGET='http://day03-target:8080/'
ROLES=('NO_CLIENT','ONE_CLIENT','THREE_CLIENTS','WEBDRIVER')
ROOT=Path(__file__).resolve().parent
HEX=re.compile(r'[0-9a-f]{64}\Z')

def req(condition,code):
    if not condition: raise ValueError('DAY04_'+code)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def digest(x): return type(x) is str and HEX.fullmatch(x) is not None
def json_strict(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            req(k not in d,'DUPLICATE_JSON_KEY');d[k]=v
        return d
    def reject(s): raise ValueError('DAY04_JSON_CONSTANT')
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=reject)
def read_regular(p,limit):
    p=Path(p)
    # O_NOFOLLOW available on supported POSIX hosts. Never follow a final symlink.
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno());req(stat.S_ISREG(s.st_mode) and s.st_size<=limit,'FILE_TYPE_OR_SIZE')
        raw=f.read(limit+1);req(len(raw)<=limit,'FILE_SIZE');return raw

def checked_zip(raw):
    z=zipfile.ZipFile(io.BytesIO(raw))
    try:
        infos=z.infolist();req(0<len(infos)<=6000 and sum(i.file_size for i in infos)<=200_000_000,'ZIP_BOUNDS')
        req(len({i.filename for i in infos})==len(infos),'ZIP_DUPLICATE')
        for i in infos:
            p=PurePosixPath(i.filename); m=i.external_attr>>16
            req(not p.is_absolute() and '..' not in p.parts and '\\' not in i.filename and stat.S_IFMT(m) in (0,stat.S_IFREG,stat.S_IFDIR),'ZIP_PATH')
        req(z.testzip() is None,'ZIP_CRC');return z
    except BaseException:z.close();raise

def verify_inputs(bundle):
    bundle=Path(bundle); result={}
    for suffix,pin in PINS.items():
        name=BASE+'_'+suffix+'.zip';raw=read_regular(bundle/name,10_000_000);req(sha(raw)==pin,'BASE_HASH_'+suffix)
        with checked_zip(raw):pass
        result[suffix]=pin
    raw=read_regular(bundle/EV,1_000_000);req(sha(raw)==EV_SHA,'EVIDENCE_PIN')
    with checked_zip(raw):pass
    return result

def extract_base(bundle,work):
    # All bytes already pinned; still validate path and refuse overwrite.
    for suffix in ('SOURCE_LT10MB','QA_AND_EVIDENCE'):
        raw=read_regular(Path(bundle)/(BASE+'_'+suffix+'.zip'),10_000_000)
        req(sha(raw)==PINS[suffix],'BASE_CHANGED')
        with checked_zip(raw) as z:
            for i in z.infolist():
                p=Path(work).joinpath(*PurePosixPath(i.filename).parts)
                if i.is_dir():p.mkdir(parents=True,exist_ok=True);continue
                p.parent.mkdir(parents=True,exist_ok=True)
                with p.open('xb') as f:f.write(z.read(i))

def verify_baseline(bundle):
    verify_inputs(bundle)
    with tempfile.TemporaryDirectory(prefix='day04_audit_') as td:
        work=Path(td);extract_base(bundle,work)
        # Execute only the original read-only evidence validator. No SSH or scanner entrypoint.
        raw=read_regular(Path(bundle)/EV,1_000_000);req(sha(raw)==EV_SHA,'EVIDENCE_PIN')
        with checked_zip(raw) as z:
            name='EVIDENCE/ZAP_FOCUSED_MAC_V75_PID_AB_20261128T173738Z.zip'
            mac=work/'mac';mac.mkdir(); p=mac/PurePosixPath(name).name
            p.write_bytes(z.read(name));p.with_suffix('.zip.sha256').write_bytes(z.read(name+'.sha256'))
            an='EVIDENCE/STAGE70_V75_R6_REMOTE_QUIESCENCE_20261128T173850_459232Z.zip'
            audit=z.read(an);side=z.read(an+'.sha256').decode().split()
            req(side==[sha(audit),PurePosixPath(an).name],'POST_AUDIT_SIDECAR')
            with checked_zip(audit) as az:
                prefix=PurePosixPath(an).stem+'/'
                ar=az.read(prefix+'AUDIT.json'); sm=az.read(prefix+'SHA256SUMS.txt').decode().split()
                req(sm==[sha(ar),'AUDIT.json'],'POST_AUDIT_MANIFEST')
                a=json_strict(ar);r=a['report']
                req(a['classification']=='REMOTE_POINT_IN_TIME_QUIESCENCE_PASS' and r['container_count']==0 and r['docker_query']=='PASS' and r['unreadable_proc_count']==0 and r['inspection']=='POINT_IN_TIME_ONLY' and all(type(x) is int and x==0 for x in r['counts'].values()),'POST_AUDIT')
        env={k:v for k,v in os.environ.items() if k not in ('PYTHONPATH','PYTHONHOME','PYTHONUSERBASE')}
        cp=subprocess.run([sys.executable,'-B','-W','error::ResourceWarning','-W','error::DeprecationWarning',str(work/'R32_B384/r32_b384.py'),'--mode','verify-evidence','--evidence',str(p),'--engine-sha256',ENGINE],env=env,capture_output=True,stdin=subprocess.DEVNULL,timeout=60,check=False)
        req(cp.returncode==0,'R32_VALIDATOR_FAILED');v=json_strict(cp.stdout)
        req(v['message_ids_verified']==3 and v['pid_budget']==384 and v['active_scan'] is False,'BASELINE_VERDICT')
        with checked_zip(p.read_bytes()) as mz:
            ns=[n for n in mz.namelist() if '/R1_B/' in n and n.endswith('.zip')];req(len(ns)==1,'VM_ZIP')
            with checked_zip(mz.read(ns[0])) as vz:
                sn=[n for n in vz.namelist() if n.endswith('/ZAP_FOCUSED_STATUS.json')];req(len(sn)==1,'VM_STATUS')
                s=json_strict(vz.read(sn[0]));c=s['checks'];pid=c['v75_container_pid_numeric_after']
                req(type(pid['pids_peak']) is int and 0<pid['pids_peak']<=384,'PID_PEAK')
                return {'classification':'HISTORICAL_REAL_LAB_PASS_NOT_NEW_E2E','commit':COMMIT,'archive_sha256':EV_SHA,'validator':v,'pid_peak':pid['pids_peak'],'pid_budget':384,'post_run_quiescence':'POINT_IN_TIME_PASS','api_readiness':c['api_readiness_diagnostic'],'technology':{'http_reachable':True,'technology_hints':[],'reason':'RESPONSE_HEADERS_NOT_RETAINED'},'matrix':{'verified':1,'required':12,'missing':11,'roles':list(ROLES)},'full_regression':'PENDING','source_attestation':'SELF_REPORTED_NOT_INDEPENDENT','production':'BLOCKED/NO-GO'}

# WP10: reviewable, bounded policy draft. Validation is never permission to run.
def utc(s):
    req(type(s) is str and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',s) is not None,'UTC_FORMAT')
    return dt.datetime.strptime(s,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc)
def validate_policy(p,now):
    keys={'schema','mode','target','pid_budget','active_scan_requested','max_duration_seconds','max_requests','max_concurrency','approval_id','requested_by','reviewed_by','issued_at','expires_at','baseline_sha256'}
    req(type(p) is dict and set(p)==keys,'POLICY_FIELDS')
    req(p['schema']=='stage70-day04-policy-v1' and p['mode']=='LAB_ONLY' and p['target']==TARGET,'POLICY_SCOPE')
    req(type(p['pid_budget']) is int and p['pid_budget']==384,'POLICY_PID')
    req(p['active_scan_requested'] is True,'EXPLICIT_REQUEST_REQUIRED')
    for k,cap in [('max_duration_seconds',60),('max_requests',100),('max_concurrency',1)]:req(type(p[k]) is int and 1<=p[k]<=cap,'POLICY_BOUND_'+k)
    for k in ('approval_id','requested_by','reviewed_by'):req(type(p[k]) is str and re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',p[k]) is not None,'POLICY_ID')
    req(p['requested_by'].casefold()!=p['reviewed_by'].casefold(),'POLICY_SEPARATION')
    issued,expiry=utc(p['issued_at']),utc(p['expires_at']);req(now.tzinfo is not None and issued<=now<expiry and expiry-issued<=dt.timedelta(minutes=15),'POLICY_EXPIRY')
    req(p['baseline_sha256']==PINS['SOURCE_LT10MB'],'POLICY_BASELINE')
    return {'policy_sha256':sha(json.dumps(p,sort_keys=True,separators=(',',':')).encode()),'classification':'DRAFT_VALIDATED_NOT_AUTHORIZATION','identity_verified':False,'execution_allowed':False,'production':'BLOCKED/NO-GO'}

# WP11: passive, evidence-driven classification. No HTTP requests; no claims of verified versions.
def fingerprint(observation):
    req(type(observation) is dict and set(observation)=={'target','response_status','response_headers','artifact_sha256'},'FINGERPRINT_SCHEMA')
    req(observation['target']==TARGET and digest(observation['artifact_sha256']),'FINGERPRINT_SCOPE_OR_PROVENANCE')
    status=observation['response_status'];req(type(status) is int and 200<=status<300,'FINGERPRINT_STATUS')
    headers=observation['response_headers'];req(type(headers) is dict and len(headers)<=32,'FINGERPRINT_HEADERS')
    normalized={}
    for k,v in headers.items():
        req(type(k) is str and re.fullmatch(r'[A-Za-z0-9-]{1,64}',k) is not None and k.lower() not in normalized,'FINGERPRINT_HEADER_NAME')
        req(type(v) is str and len(v)<=1024 and all(32<=ord(c)<127 for c in v),'FINGERPRINT_HEADER_VALUE');normalized[k.lower()]=v.lower()
    hints=[]
    for field,product in [('server','nginx'),('server','apache'),('server','caddy'),('x-powered-by','php'),('x-powered-by','express')]:
        if re.search(r'(?<![a-z0-9])'+product+r'(?![a-z0-9])',normalized.get(field,'')):hints.append({'technology':product,'source_header':field,'confidence':'UNVERIFIED_HINT'})
    return {'technology_hints':hints,'artifact_sha256':observation['artifact_sha256'],'classification':'OFFLINE_HINTS_NOT_VERIFIED_TECHNOLOGY'}

# Verify pinned template bytes only. Pin must be provisioned by a separate trusted authority;
# matching bytes do not imply template safety or actual Nuclei parser compatibility.
def verify_template_inventory(root,manifest_raw,expected_sha256):
    req(digest(expected_sha256) and sha(manifest_raw)==expected_sha256 and len(manifest_raw)<=100_000,'TEMPLATE_MANIFEST_PIN')
    m=json_strict(manifest_raw);req(type(m) is dict and set(m)=={'schema','templates'} and m['schema']=='stage70-day04-template-inventory-v1','TEMPLATE_SCHEMA')
    entries=m['templates'];req(type(entries) is list and 0<len(entries)<=32,'TEMPLATE_COUNT')
    root=Path(root);req(root.is_dir() and not root.is_symlink(),'TEMPLATE_ROOT')
    names=set();ids=set();result=[]
    for e in entries:
        req(type(e) is dict and set(e)=={'id','file','sha256','technology'},'TEMPLATE_ENTRY')
        name=e['file'];tid=e['id'];tech=e['technology']
        req(type(name) is str and re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,80}\.ya?ml',name) is not None and name not in names,'TEMPLATE_PATH')
        req(type(tid) is str and re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,80}',tid) is not None and tid not in ids,'TEMPLATE_ID')
        req(type(tech) is str and tech in ('nginx','apache','caddy','php','express','generic') and digest(e['sha256']),'TEMPLATE_META')
        raw=read_regular(root/name,256_000);req(sha(raw)==e['sha256'],'TEMPLATE_CONTENT_PIN')
        names.add(name);ids.add(tid);result.append({'id':tid,'technology':tech,'sha256':e['sha256']})
    req({p.name for p in root.iterdir()}==names,'TEMPLATE_EXTRA_FILES')
    return {'classification':'BYTE_INVENTORY_VERIFIED_NOT_TRUST_OR_EXECUTION','manifest_sha256':expected_sha256,'templates':result,'execution_allowed':False}

def select_candidates(inventory,fingerprints):
    req(inventory.get('classification')=='BYTE_INVENTORY_VERIFIED_NOT_TRUST_OR_EXECUTION' and fingerprints.get('classification')=='OFFLINE_HINTS_NOT_VERIFIED_TECHNOLOGY','CANDIDATE_INPUT')
    tech={x['technology'] for x in fingerprints['technology_hints']}
    return {'candidate_ids':sorted(x['id'] for x in inventory['templates'] if x['technology'] in tech or x['technology']=='generic'),'classification':'REVIEW_ONLY_NOT_EXECUTION','execution_allowed':False}

def acceptance(baseline):
    # This release has no independent authority, complete matrix or verified runner.
    # No caller-supplied PASS flags can open a runtime path.
    return {'day04':'DEVELOPMENT_CANDIDATE','wp10':'POLICY_DRAFT_VALIDATOR_ONLY','wp11':'OFFLINE_FINGERPRINT_AND_PIN_INVENTORY_ONLY','wp12':'BASELINE_AUDIT_ONLY','day03_matrix':baseline['matrix'],'active_scan':'NOT_RUN','nuclei':'NOT_RUN','lab_admission':'BLOCKED','blockers':['DAY03_MATRIX_INCOMPLETE','FINAL_CUMULATIVE_REGRESSION_PENDING','INDEPENDENT_APPROVAL_AUTHORITY_NOT_INTEGRATED','TRUSTED_NUCLEI_TEMPLATE_SET_NOT_PROVIDED','LIVE_RUNTIME_POLICY_AND_E2E_NOT_IMPLEMENTED'],'production':'BLOCKED/NO-GO','stage71':'NOT_OPENED'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,default=ROOT.parent)
    p.add_argument('--mode',choices=('audit','preflight','utm-audit','day04-lab','policy-review','fingerprint','inventory-review'),default='audit')
    p.add_argument('--input',type=Path);p.add_argument('--template-root',type=Path);p.add_argument('--manifest-sha256');p.add_argument('--observation',type=Path)
    a=p.parse_args()
    if a.mode in ('policy-review','fingerprint','inventory-review'):
        req(a.input is not None,'INPUT_REQUIRED');raw=read_regular(a.input,100_000)
        if a.mode=='policy-review':result=validate_policy(json_strict(raw),dt.datetime.now(dt.timezone.utc))
        elif a.mode=='fingerprint':result=fingerprint(json_strict(raw))
        else:
            req(a.template_root is not None and a.manifest_sha256 is not None,'INVENTORY_ARGS')
            result=verify_template_inventory(a.template_root,raw,a.manifest_sha256)
            if a.observation is not None:result['selection']=select_candidates(result,fingerprint(json_strict(read_regular(a.observation,100_000))))
        print(json.dumps(result,indent=2,sort_keys=True));return 0
    b=verify_baseline(a.bundle);print(json.dumps({'baseline':b,'acceptance':acceptance(b)},indent=2,sort_keys=True),flush=True)
    if a.mode=='day04-lab':return 4
    if a.mode in ('preflight','utm-audit'):
        if a.mode=='utm-audit':
            req(sys.platform=='darwin' and os.isatty(0) and os.isatty(1),'UTM_MAC_TTY_REQUIRED')
            req(not any(k.startswith(('CYBERSEC_R','R22_','R29_','R30_')) for k in os.environ),'UTM_PRESET_ENV_REFUSED')
        env={k:v for k,v in os.environ.items() if k not in ('PYTHONPATH','PYTHONHOME','PYTHONUSERBASE')}
        with tempfile.TemporaryDirectory(prefix='day04_r32_preflight_') as td:
            work=Path(td);extract_base(a.bundle,work)
            cmd=[sys.executable,'-B','-W','error::ResourceWarning','-W','error::DeprecationWarning']
            rc=subprocess.run(cmd+[str(work/'R32_B384/r32_b384.py'),'--mode','preflight'],env=env,stdin=subprocess.DEVNULL,timeout=600,check=False).returncode
            if rc or a.mode=='preflight':return rc
            # Reuse original R32 restoration and exact R31 read-only path. No new remote runner.
            script = """import sys, tempfile, pathlib, subprocess
import r32_b384 as b
b.remote_preconditions()
with tempfile.TemporaryDirectory(prefix='day04_r31_audit_') as td:
    r31, _ = b.restore(b.ROOT.parent, pathlib.Path(td))
    raise SystemExit(subprocess.call([sys.executable, '-B', '-W', 'error::ResourceWarning', '-W', 'error::DeprecationWarning', 'r31_driver.py', '--mode', 'remote-audit'], cwd=r31, env=b.clean_env()))
"""
            return subprocess.call(cmd+['-c',script],cwd=work/'R32_B384',env=env)
    return 0
if __name__=='__main__':
    try:raise SystemExit(main())
    except KeyboardInterrupt:print('DAY04_INTERRUPTED',file=sys.stderr);raise SystemExit(130)
    except (ValueError,OSError,KeyError,TypeError,zipfile.BadZipFile,subprocess.TimeoutExpired) as e:print('DAY04_BLOCKED '+type(e).__name__+': '+str(e),file=sys.stderr);raise SystemExit(4)
