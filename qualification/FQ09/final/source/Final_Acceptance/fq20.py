#!/usr/bin/env python3
"""Final offline gate. No production authorization and no scan execution."""
import argparse, collections, json, math, os, platform, re, sys, tempfile, zipfile
from pathlib import Path
import fq19 as q
ROOT=Path(__file__).resolve().parent
BASE='FQ09_productr9_qualification.zip'
REG='FQ09_full_regression.zip'
UB='FQ09_Full_Regression_20261216T214402Z_e763d8b01737_Evidence.zip'
LOCAL='FQ09_Full_Regression_Local_Evidence.zip'
PINS={BASE:'06a3546e5f9095db4dd1b1b2789af7df45c6b3377a8d6603bd231761188c26ff',REG:'5d8f64ddbfa3839ec9dcfca169ff0689542c1a04f507d048f84858bc555fe872',UB:'53dd26e28b4a948682a9d0e4f38977b58b83d57649e2bfa7fa5d5b076569a327',LOCAL:'51b706c049e3c237c8838afcf91f3721033494e55248891829886c7a83634d3f'}
COUNTS={'historical_tests':6345,'product_pass':5354,'validator_pass':126,'error':103,'fail':3,'launch_error':3}
NAMES=['Evidence Provenance','Canonical Envelope','Source Binding','Ed25519 Signature Verification','Trusted Public Key Registry','Key Lifecycle and Revocation','Signer Identity and Authorization','Trust Domain Separation','Independent Verifier Contract','Protected Key Custody','Independent Hardware Root','Trusted Time Verification','Monotonic State Verification','Rollback Resistance','Replay Resistance','Durable Trust Receipts','Evidence Chain Reconciliation','Read-only Product Integration','Full FQ09 Regression','Final FQ09 Acceptance']
# None of these guarantees may be inferred from structural evidence or offline fixtures.
UNPROVEN=['independent_host_attestation','protected_key_custody','independent_hardware_root','trusted_time','protected_monotonic_state','independent_protected_receipt_ledger','production_rollback_resistance','production_replay_resistance','complete_TOCTOU_elimination','SHM_byte_immutability','full_product_acceptance']
TESTS=['test_accounting_drift','test_all_directions','test_archive_pin_tampering','test_evidence_extra_member','test_evidence_false_summary','test_evidence_missing_test','test_evidence_nonzero_exit','test_final_gate_missing_run','test_final_gate_rehashed_failure','test_final_gate_wrong_host','test_history_and_negative','test_local_evidence_not_ubuntu','test_manifest_duplicate','test_no_production_credit','test_positive']
JOB={'class':'FinalGate','tests':TESTS}
need=q.need

def jbytes(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
def pinned(raw,name):need(q.sha(raw)==PINS[name],'external pin: '+name);return q.readzip(raw)
def load(source,sourcepin):
    raw=source.read_bytes();need(re.fullmatch('[a-f0-9]{64}',sourcepin) and q.sha(raw)==sourcepin,'final release pin');f=q.readzip(raw);q.manifest(f)
    need(f['fq20.py']==Path(__file__).read_bytes() and f['fq19.py']==Path(q.__file__).read_bytes(),'executing code not bound to release')
    need(set(f)=={'fq20.py','fq19.py','test_gate.py','README.md','accounting.json','SHA256SUMS.txt',*('history/'+n for n in (REG,UB,LOCAL))},'final source inventory')
    return f

def validate_accounting(prior):
    # The inherited counters are a fixed declared checkpoint, not a reconstruction of every historical execution.
    need(prior==COUNTS and all(type(v) is int for v in prior.values()),'accounting drift')

def check_negative(f,source,matrix):
    q.manifest(f);need(f['source_pin.txt']==(PINS[REG]+'\n').encode() and f['source_manifest.txt']==source['SHA256SUMS.txt'] and f['baseline_pin.txt']==(PINS[BASE]+'\n').encode(),'negative source binding')
    need(f['overall.exit']==b'1\n' and f['schema.txt']==b'FQ09-FULL-REGRESSION/1\n','negative overall');total=collections.Counter();classes=collections.Counter();expected={'SHA256SUMS.txt','source_pin.txt','source_manifest.txt','baseline_pin.txt','environment.txt','overall.exit','schema.txt'}
    for i in (1,2,3):
        pre=f'run_{i}/';expected.update(pre+n for n in ('setup.stdout','setup.stderr','setup.exit','prior.stdout','prior.stderr','prior.exit','results.json'))
        need(f[pre+'setup.exit']==f[pre+'prior.exit']==b'0\n','negative setup');rows=json.loads(f[pre+'results.json']);need(len(rows)==23,'negative suite inventory');count=collections.Counter()
        for job,row in zip(matrix['jobs'],rows):
            name=pre+job['id'];expected.update(name+'.'+s for s in ('stdout','stderr','exit'));rc=int(f[name+'.exit']);status,ok=q.classify(job,rc,f[name+'.stderr']);need(row['id']==job['id'] and row['exit']==rc and row['tests']==status and row['accepted'] is ok,'negative result/log mismatch');count.update(status.values())
            for test,v in status.items():
                if v=='PASS':classes['validator' if job['kind']=='audit' or test in job.get('audit_tests',[]) else 'product']+=1
            if job['id'] in ('18-r8','18-r9'):
                need(rc==1 and not ok and list(status.values()).count('ERROR')==4 and b'Function not implemented' in f[name+'.stderr'],'negative kernel evidence missing')
            else:need(ok,'unexpected negative suite result')
        need(count=={'PASS':281,'ERROR':8},'negative count drift');total.update(count)
    need(set(f)==expected,'negative inventory');need(classes=={'product':807,'validator':36},'negative classification');return {'counts':dict(total),'pass_classification':dict(classes)}

def evidence_rows(f,source,matrix,baseline):
    report=q.gate(f,source,PINS[REG],baseline,True);need(report['tests']==867 and report['runs']==3,'full regression count');out=[];tot=collections.Counter()
    for i in (1,2,3):
        rows=json.loads(f[f'run_{i}/results.json']);count=collections.Counter()
        for job,row in zip(matrix['jobs'],rows):
            seconds=row['seconds'];need(type(seconds) in (float,int) and math.isfinite(seconds) and 0<=seconds<=181,'suite timing')
            for name in row['tests']:
                kind='validator' if job['kind']=='audit' or name in job.get('audit_tests',[]) else 'product';count[kind]+=1
        need(count=={'product':277,'validator':12},'test classification');tot.update(count);out.append(dict(count))
    need(tot=={'product':831,'validator':36},'credit classification');return out

def history_audit(archives,matrix):
    inventory=[];seen=set();nested_count=0;manifest_count=0
    # Chain members have pins from the immutable #19 matrix. Additional nested originals
    # are transitively bound by parent manifests. Nonstandard historical manifests remain opaque.
    for rec in matrix['chain']:
        f=archives[rec['name']];inventory.append({'name':rec['name'],'sha256':rec['sha256'],'manifest_entries':rec['entries']})
    chain_pins={x['sha256'] for x in matrix['chain']}
    def walk(f,depth=0):
        nonlocal nested_count,manifest_count
        need(depth<64,'history depth')
        for name,raw in sorted(f.items()):
            if not name.endswith('.zip'):continue
            h=q.sha(raw)
            if h in seen or h in chain_pins:continue
            seen.add(h);need(len(seen)<=512,'history archive count');inner=q.readzip(raw,80_000_000);nested_count+=1
            # Historical archive formats are not uniform. Check CRC/inventory on all;
            # verify standard complete SHA256SUMS manifests where present, explicitly record others.
            standard=False
            if 'SHA256SUMS.txt' in inner:
                try:q.manifest(inner);standard=True;manifest_count+=1
                except (ValueError,KeyError,UnicodeError):pass
            inventory.append({'name':name,'sha256':h,'crc':'PASS','standard_complete_manifest':standard});walk(inner,depth+1)
    for f in archives.values():walk(f)
    return {'chain_count':len(archives),'additional_zip_count':nested_count,'additional_standard_manifest_count':manifest_count,'inventory':inventory}

def audit(f,baseline):
    validate_accounting(json.loads(f['accounting.json']));s=pinned(f['history/'+REG],REG);q.manifest(s);need(f['fq19.py']==s['fq19.py'],'historical verifier substitution');need(q.sha(baseline)==PINS[BASE],'R9 external pin');matrix=json.loads(s['matrix.json']);need(len(matrix['chain'])==26 and len(matrix['jobs'])==23,'matrix inventory');need(set(j['direction'] for j in matrix['jobs'])==set(range(1,20)),'direction coverage');archives=q.lineage(baseline,matrix);h=history_audit(archives,matrix);need(h['additional_zip_count']==84 and h['additional_standard_manifest_count']==82,'nested history inventory')
    r7=archives['FQ09_productr8_qualification.zip']['history/FQ09_Productr7_20261216T211321Z_tmp.zUnJr0qG3n_Evidence.zip'];need(q.sha(r7)=='99d107e1a4735cda8501fd52aa365fae1771e31e8e6ae1c49b679be9df02d540','R7 negative pin');r7e=q.readzip(r7);q.manifest(r7e);need(r7e['overall.exit']==b'1\n' and all(r7e[f'run_{i}.exit']==b'1\n' and b'DeprecationWarning' in r7e[f'run_{i}.stderr'] and b'PathBeneath' in r7e[f'run_{i}.stderr'] for i in (1,2,3)),'R7 launch errors')
    u=pinned(f['history/'+UB],UB);l=pinned(f['history/'+LOCAL],LOCAL);rows=evidence_rows(u,s,matrix,baseline);negative=check_negative(l,s,matrix)
    # Existing #19 baseline counters plus actual local/Ubuntu classification.
    prior=json.loads(s['accounting.json']);need({k:prior[k] for k in COUNTS}=={'historical_tests':6345,'product_pass':3716,'validator_pass':54,'error':79,'fail':3,'launch_error':3},'prior checkpoint drift')
    need(COUNTS=={'historical_tests':prior['historical_tests'],'product_pass':prior['product_pass']+807+831,'validator_pass':prior['validator_pass']+36+36,'error':prior['error']+24,'fail':prior['fail'],'launch_error':prior['launch_error']},'cumulative arithmetic')
    directions=[]
    for i,n in enumerate(NAMES,1):
        jobs=[j for j in matrix['jobs'] if j['direction']==i];directions.append({'id':i,'name':n,'offline_status':'CLOSED_OFFLINE_INHERITED' if i<20 else 'FINAL_GATE_CANDIDATE','suite_ids':[j['id'] for j in jobs],'prior_test_executions':3*sum(len(j['tests']) for j in jobs)})
    return {'schema':'FQ09-FINAL-AUDIT/1','result':'STRUCTURAL_PASS','pins':PINS,'directions':directions,'history':h,'prior_ubuntu':rows,'prior_local_negative':negative,'r7_launch_errors_verified':3,'accounting':COUNTS,'qualification':{'fq09_percent':95,'global_percent':17.73,'credit':'MANUAL_ACCEPTANCE_REQUIRED'},'unproven':UNPROVEN,'host_attestation':'NOT_ESTABLISHED','production':'BLOCKED/NO-GO','fq10':'NOT_OPENED','r34':'NOT_OPENED'}

def host_info():
    try:osr=platform.freedesktop_os_release()
    except (OSError,AttributeError):osr={}
    return {'system':platform.system(),'machine':platform.machine(),'os_id':osr.get('ID','unknown'),'python':platform.python_version(),'kernel':platform.release(),'host_attestation':'NOT_ESTABLISHED'}
def ubuntu(host):return host.get('system')=='Linux' and host.get('machine') in ('aarch64','arm64') and host.get('os_id')=='ubuntu'

def final_gate(e,f,sourcepin,expected,require_ubuntu=True):
    q.manifest(e);need(e['schema.txt']==b'FQ09-FINAL-EVIDENCE/1\n','schema');need(e['source_pin.txt']==(sourcepin+'\n').encode() and e['source_manifest.txt']==f['SHA256SUMS.txt'] and e['baseline_pin.txt']==(PINS[BASE]+'\n').encode(),'final source binding');need(e['overall.exit']==b'0\n','overall nonzero');need(e['audit.json']==jbytes(expected),'audit report drift');host=json.loads(e['environment.json']);need(set(host)==set(host_info()) and host['host_attestation']=='NOT_ESTABLISHED' and all(isinstance(v,str) and v for v in host.values()),'host metadata');is_ubuntu=ubuntu(host)
    if require_ubuntu:need(is_ubuntu,'Ubuntu ARM64 not reported')
    names={'SHA256SUMS.txt','schema.txt','source_pin.txt','source_manifest.txt','baseline_pin.txt','overall.exit','audit.json','environment.json'}
    for i in (1,2,3):
        p=f'run_{i}/';names.update(p+n for n in ('stdout','stderr','exit'));need(e[p+'exit']==b'0\n' and not e[p+'stdout'],'run exit/stdout');_,ok=q.classify(JOB,0,e[p+'stderr']);need(ok,'final test inventory/status')
    need(set(e)==names,'final evidence inventory');return {'result':'STRUCTURAL_PASS','ubuntu_reported':is_ubuntu,'tests':3*len(TESTS),'qualification':'OFFLINE_CLOSURE_CANDIDATE' if is_ubuntu else 'LOCAL_ONLY','credit':'MANUAL_ACCEPTANCE_REQUIRED','fq09_percent':95,'global_percent':17.73,'production':'BLOCKED/NO-GO','host_attestation':'NOT_ESTABLISHED','fq10':'NOT_OPENED','r34':'NOT_OPENED'}

def run(a,f,b,report):
    need(not a.out.exists() and not Path(str(a.out)+'.sha256').exists(),'output already exists');e={'schema.txt':b'FQ09-FINAL-EVIDENCE/1\n','source_pin.txt':(a.source_pin+'\n').encode(),'source_manifest.txt':f['SHA256SUMS.txt'],'baseline_pin.txt':(PINS[BASE]+'\n').encode(),'environment.json':jbytes(host_info()),'audit.json':jbytes(report)};overall=0
    with tempfile.TemporaryDirectory(prefix='fq20-') as d:
        for i in (1,2,3):
            root=Path(d)/str(i);root.mkdir();q.extract(f,root);env={k:v for k,v in os.environ.items() if not k.startswith('PYTHON')};env['PYTHONDONTWRITEBYTECODE']='1';env['FQ20_BASELINE']=str(a.baseline.resolve());env['FQ20_SOURCE_PIN']=a.source_pin
            rc,o,er,t=q.execute([sys.executable,*q.FLAGS,str(root/'test_gate.py')],root,env,timeout=180);p=f'run_{i}/';e[p+'stdout']=o;e[p+'stderr']=er;e[p+'exit']=f'{rc}\n'.encode();statuses,ok=q.classify(JOB,rc,er);overall|=int(not ok or bool(o));print(f'run {i}: {sum(v=="PASS" for v in statuses.values())}/{len(TESTS)} exit={rc} time={t:.3f}s',flush=True)
    e['overall.exit']=f'{overall}\n'.encode();raw=q.makezip(e);need(len(raw)<10_000_000,'evidence size');a.out.write_bytes(raw);Path(str(a.out)+'.sha256').write_text(q.sha(raw)+'  '+a.out.name+'\n');return overall

def main():
    p=argparse.ArgumentParser();p.add_argument('mode',choices=('audit','run','verify'));p.add_argument('--source',type=Path,required=True);p.add_argument('--source-pin',required=True);p.add_argument('--baseline',type=Path,required=True);p.add_argument('--out',type=Path);p.add_argument('--evidence',type=Path);p.add_argument('--allow-local',action='store_true');a=p.parse_args()
    try:
        f=load(a.source,a.source_pin);b=a.baseline.read_bytes();report=audit(f,b)
        if a.mode=='audit':print(jbytes(report).decode(),end='');return 0
        if a.mode=='run':need(a.out is not None,'missing output');return run(a,f,b,report)
        need(a.evidence is not None,'missing evidence');raw=a.evidence.read_bytes();need(Path(str(a.evidence)+'.sha256').read_text()==q.sha(raw)+'  '+a.evidence.name+'\n','evidence sidecar');print(jbytes(final_gate(q.readzip(raw),f,a.source_pin,report,not a.allow_local)).decode(),end='');return 0
    except Exception as exc:
        print(json.dumps({'result':'DENIED','reason':str(exc),'production':'BLOCKED/NO-GO','credit':'NONE'}),file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
