"""Pinned historical evidence QA, exact trial and 24-cell manifest reconciliation."""
from __future__ import annotations
import hashlib,io,json,re,stat,zipfile
from pathlib import Path,PurePosixPath
from urllib.parse import urlparse
from r16_phase_final import classify

PIN='87c2bfd977ff0c273cc3f804c1324ac9a45dd181ea1e41af9cb330da2031099a'
SERIES='EVIDENCE/ZAP_FOCUSED_MAC_V75_PID_AB_20261127T195417Z/'
ROLES=('NO_CLIENT','ONE_CLIENT','THREE_CLIENTS','WEBDRIVER')
RUNS=('R1_A','R1_B','R2_B','R2_A')

def digest(raw):return hashlib.sha256(raw).hexdigest()

def checked(z,max_entries=4000,max_member=60_000_000):
    infos=z.infolist()
    if len(infos)>max_entries or len({i.filename for i in infos})!=len(infos):raise ValueError('R16_ZIP_DUPLICATE_OR_TOO_MANY')
    for i in infos:
        p=PurePosixPath(i.filename);mode=(i.external_attr>>16)&65535
        if (p.is_absolute() or '..' in p.parts or '\\' in i.filename or
            i.file_size>max_member or stat.S_ISLNK(mode)):raise ValueError('R16_ZIP_UNSAFE_MEMBER')
    if z.testzip() is not None:raise ValueError('R16_ZIP_CRC')
    return len(infos)

def manifests(z):
    names=set(z.namelist());total=0
    for n in names:
        if not n.endswith('SHA256SUMS.txt'):continue
        prefix=n.rsplit('/',1)[0]+'/'
        for line in z.read(n).decode('ascii','strict').splitlines():
            m=re.fullmatch(r'([a-f0-9]{64})\s+\*?([^\r\n]+)',line)
            if not m:raise ValueError('R16_BAD_SHA256SUMS')
            rel=m.group(2).strip();p=PurePosixPath(rel)
            if p.is_absolute() or '..' in p.parts or '\\' in rel or prefix+rel not in names:
                raise ValueError('R16_SHA256SUMS_PATH')
            if digest(z.read(prefix+rel))!=m.group(1):raise ValueError('R16_SHA256SUMS_MISMATCH')
            total+=1
    return total

def load_status(outer,arm):
    matches=[n for n in outer.namelist() if n.startswith(SERIES+arm+'/') and n.endswith('.zip')]
    if len(matches)!=1:raise ValueError('R16_RUN_NOT_UNIQUE:'+arm)
    name=matches[0];blob=outer.read(name)
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        checked(z)
        status_files=[x for x in z.namelist() if x.endswith('/ZAP_FOCUSED_STATUS.json')]
        if len(status_files)!=1:raise ValueError('R16_STATUS_NOT_UNIQUE:'+arm)
        status=json.loads(z.read(status_files[0]))
        lab_files=[x for x in z.namelist() if x.endswith('/day03_lab.json')]
        if len(lab_files)>1:raise ValueError('R16_LAB_NOT_UNIQUE')
        lab=json.loads(z.read(lab_files[0])) if lab_files else None
    return status,lab

def matrix(summary):
    if summary.get('status')!='BLOCKED' or summary.get('production')!='BLOCKED/NO-GO' or summary.get('day04')!='NOT_RUN' or summary.get('stage71')!='NOT_OPENED':
        raise ValueError('R16_UNEXPECTED_SUMMARY_GATE')
    if summary.get('budget_a')!=256 or summary.get('budget_b')!=384:raise ValueError('R16_BUDGET_CHANGED')
    cells=summary.get('cells')
    if not isinstance(cells,list):raise ValueError('R16_CELLS_NOT_LIST')
    found={}
    for c in cells:
        if not isinstance(c,dict):raise ValueError('R16_BAD_CELL')
        key=(c.get('replicate'),c.get('arm'),c.get('role'))
        if key in found or key[0] not in (1,2,3) or key[1] not in ('A','B') or key[2] not in ROLES:
            raise ValueError('R16_DUPLICATE_OR_OUT_OF_SCOPE_CELL')
        if c.get('outcome') not in ('PASS','FAIL','UNKNOWN') or c.get('pid_denial') not in ('YES','NO','UNKNOWN'):
            raise ValueError('R16_UNRECOGNIZED_CELL')
        found[key]=c
    ledger=[]
    for replicate in (1,2,3):
        for arm in ('A','B'):
            for role in ROLES:
                key=(replicate,arm,role);c=found.get(key)
                ledger.append({'replicate':replicate,'arm':arm,'role':role,
                    'presence':'RECORDED' if c else 'MISSING',
                    'outcome':c['outcome'] if c else 'NOT_RUN',
                    'pid_denial':c['pid_denial'] if c else 'NOT_RUN',
                    'sandbox_verified':c['sandbox_verified'] if c else 'NOT_RUN',
                    'quiescence':c['quiescence'] if c else 'NOT_RUN',
                    'source':'EXACT_SUMMARY_CELL_ONLY' if c else 'NO_EVIDENCE'})
    return {'required':24,'present':len(cells),'classified':sum(x['outcome'] in ('PASS','FAIL') for x in ledger),
        'unknown':sum(x['outcome']=='UNKNOWN' for x in ledger),
        'missing':sum(x['presence']=='MISSING' for x in ledger),'cells':ledger,
        'admission':'BLOCKED_INCOMPLETE','no_imputed_cells':True}

def inspect_evidence(path,deep=True):
    p=Path(path)
    if p.is_symlink() or not p.is_file() or digest(p.read_bytes())!=PIN:raise ValueError('R16_PINNED_EVIDENCE_SHA256_MISMATCH')
    with zipfile.ZipFile(p) as outer:
        count=checked(outer)
        summary=json.loads(outer.read(SERIES+'V75_AB_SUMMARY.json'))
        ledger=matrix(summary)
        exp=[('R1_A',256,4,75,False),('R1_B',384,0,0,True),('R2_B',384,0,0,True),('R2_A',256,4,4,False)]
        if len(summary.get('trials',[]))!=len(exp):raise ValueError('R16_TRIAL_COUNT_MISMATCH')
        trials=[]
        for i,(arm,budget,exitcode,denials,positive) in enumerate(exp):
            t=summary['trials'][i]
            if (t.get('arm')!=arm[-1] or t.get('replicate')!=int(arm[1]) or t.get('pid_budget')!=budget or
                t.get('vm_exit_code')!=exitcode):raise ValueError('R16_TRIAL_ORDER_OR_GATE_CHANGED')
            status,lab=load_status(outer,arm);c=status['checks']
            if (status.get('active_scan') is not False or status.get('production')!='BLOCKED/NO-GO' or
                status.get('day04')!='NOT_RUN' or status.get('stage71')!='NOT_OPENED' or
                c['v75_ab']['pid_budget']!=budget or c['v75_ab']['arm']!=arm[-1] or
                c['v75_container_pid_numeric_after']['pids_denied']!=denials or
                c['v75_container_pid_numeric_after']['pids_max']!=budget or
                c['v75_container_pid_numeric_after']['seccomp']!=2 or
                c['v75_container_pid_numeric_after']['no_new_privs']!=1 or
                c['r14_docker_exec_bridge']['event_count']!=0):
                raise ValueError('R16_RUN_CONTRACT_MISMATCH:'+arm)
            original=c['r15_pid_browser_phase_boundary']
            if original.get('status')!='UNVERIFIED':raise ValueError('R16_ORIGINAL_R15_CHANGED')
            finalized=classify(c)
            if finalized['status']=='UNVERIFIED':raise ValueError('R16_FINAL_SAMPLES_UNVERIFIED:'+arm)
            if finalized['total_denials']!=denials:raise ValueError('R16_DENIALS_DISAGREE:'+arm)
            if arm=='R1_A' and (finalized['status']!='PREFLIGHT_ONLY_STOP_BEFORE_AJAX' or finalized['preflight_denials']!=75):
                raise ValueError('R16_EARLY_STOP_EXPECTATION')
            if arm=='R2_A' and (finalized['preflight_denials']!=2 or finalized['ajax_interval_denials']!=2):
                raise ValueError('R16_A_PHASE_SPLIT_EXPECTATION')
            url_count=0;resolved=False;passive=False
            if positive:
                if (status['overall']!='ZAP_FOCUSED_LAB_PASS_NOT_PRODUCTION' or status['ajax_spider']!='PASS_COMPLETED_FIREFOX_HEADLESS' or
                    status['passive']!='PASS_DRAINED_AFTER_SPIDER_AND_AJAX' or not isinstance(lab,dict) or
                    lab.get('active_scan') is not False or lab.get('passive_drained_after_ajax') is not True or lab.get('ajax_spider')!='completed' or
                    lab.get('ajax_result_count')!=3 or c.get('ajax_in_scope_result_count')!=3):
                    raise ValueError('R16_B_LAB_GATE_MISMATCH')
                urls=lab.get('ajax_in_scope_results')
                if not isinstance(urls,list) or len(urls)!=3 or len(set(urls))!=3 or any((urlparse(u).scheme!='http' or urlparse(u).netloc!='day03-target:8080' or urlparse(u).username or urlparse(u).password or urlparse(u).fragment) for u in urls):
                    raise ValueError('R16_B_AJAX_URL_SCOPE_MISMATCH')
                lookup=c['ajax_diagnostic'].get('r9_ajax_message_id_lookup',{})
                if (lookup.get('method')!='ZAP_CORE_VIEW_MESSAGE_READONLY' or lookup.get('resolved')!=3 or lookup.get('attempts')!=3):
                    raise ValueError('R16_B_ID_RESOLUTION_MISMATCH')
                url_count=3;resolved=True;passive=True
            else:
                if status.get('overall')!='BLOCKED/NO-GO' or (status.get('ajax_spider')!='NOT_RUN'):
                    raise ValueError('R16_A_FALSE_PASS')
            trials.append({'trial':arm,'pid_budget':budget,'vm_exit_code':exitcode,
                'original_r15':original['status'],'r16_post_finalized':finalized,
                'ajax_url_count':url_count,'url_resolution_verified':resolved,
                'second_passive_verified':passive,'lab_pass_not_production':positive,
                'no_active_scan':True})
        proof={'crc_outer_entries':count,'inner_zip_crc':0,'inner_sha256':0,'external_sha256sums':0,'nested_sha256sums':0}
        if deep:
            proof['external_sha256sums']=manifests(outer)
            names=set(outer.namelist())
            for n in sorted(names):
                if not n.endswith('.zip'):continue
                blob=outer.read(n);s=n+'.sha256'
                if s not in names:raise ValueError('R16_NESTED_SIDECAR_MISSING')
                m=re.fullmatch(r'([a-f0-9]{64})\s+\*?([^\r\n]+)\s*',outer.read(s).decode('ascii','strict'))
                if not m or m.group(1)!=digest(blob) or m.group(2).strip()!=n.split('/')[-1]:raise ValueError('R16_NESTED_SHA_MISMATCH')
                proof['inner_sha256']+=1
                with zipfile.ZipFile(io.BytesIO(blob)) as inner:
                    checked(inner);proof['inner_zip_crc']+=1;proof['nested_sha256sums']+=manifests(inner)
        return {'schema':'stage70-r16-immutable-post-final-evidence-v1','evidence_sha256':PIN,
            'integrity':proof,'matrix':ledger,'trials':trials,
            'original_r15_diagnostics_preserved':True,'r16_interpretation':'OFFLINE_AFTER_EVIDENCE_FINALIZATION',
            'reason_r15_inline_unverified':'INLINE_SNAPSHOT_BEFORE_FINAL_R11_SAMPLE_COLLECTION_CONSISTENT_WITH_EVIDENCE_NOT_PROVEN_BY_INSTRUMENTED_TRACE',
            'causal_claim':'NOT_PROVEN','stage70':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED','production':'BLOCKED/NO-GO',
            'ubuntu_r16_e2e':'NOT_RUN'}
