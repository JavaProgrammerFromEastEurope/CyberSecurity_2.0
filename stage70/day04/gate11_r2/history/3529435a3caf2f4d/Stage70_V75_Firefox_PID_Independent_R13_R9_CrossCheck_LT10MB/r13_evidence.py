"""Read-only evidentiary accounting; never infer causal proof from temporal association."""
import hashlib,io,json,re,zipfile
from pathlib import Path,PurePosixPath

def sha(x):return hashlib.sha256(x).hexdigest()
def classify(summary):
    if summary.get('schema')!='stage70-v75-finite-ab-v1':raise ValueError('R13_SUMMARY_SCHEMA')
    trials=summary.get('trials');cells=summary.get('cells')
    if not isinstance(trials,list) or not isinstance(cells,list):raise ValueError('R13_SUMMARY_STRUCTURE')
    result={'trials':[],'observed_cells':len(cells),'required_cells':24,'causality':'NOT_PROVEN',
            'stage70':'BLOCKED/NO-GO','production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED'}
    if summary.get('production')!='BLOCKED/NO-GO' or summary.get('day04')!='NOT_RUN' or summary.get('stage71')!='NOT_OPENED':
        raise ValueError('R13_GATE_MISMATCH')
    for t in trials:
        arm=t.get('arm');budget=t.get('pid_budget')
        if (arm,budget) not in [('A',256),('B',384)]:raise ValueError('R13_UNEXPECTED_ARM_BUDGET')
        cause=t.get('vm_error_category','UNKNOWN')
        a={'arm':arm,'pid_budget':budget,'vm_exit_code':t.get('vm_exit_code'),
           'vm_error_category':cause,'attribution':'UNKNOWN_NOT_CAUSAL'}
        if arm=='A' and cause=='AJAX_NO_RESULT_URLS_BROWSER_LAUNCH_UNPROVEN':
            d=t.get('r12_temporal_candidate',{})
            if d.get('causal_proof') is False and d.get('ajax_running_denial_increments',0)>0:
                a['attribution']='PID_AJAX_TEMPORAL_ASSOCIATION_ONLY'
                a['pid_denials_during_ajax']=d['ajax_running_denial_increments']
                a['ajax_results']='ZERO'
        if arm=='B' and cause=='FIREFOX_WEBDRIVER_SESSION_FAILED':
            a['attribution']='WEBDRIVER_SESSION_FAILURE_CAUSE_UNVERIFIED'
            a['browser_session']='FAILED'
        result['trials'].append(a)
    return result

def inspect_evidence(path):
    path=Path(path)
    with zipfile.ZipFile(path) as z:
        names=z.namelist();files={n for n in names if not n.endswith('/')}
        if len(names)!=len(set(names)) or z.testzip() is not None:raise ValueError('R13_EVIDENCE_CRC_OR_DUPLICATE')
        for n in names:
            q=PurePosixPath(n)
            if q.is_absolute() or '..' in q.parts or '\\' in n:raise ValueError('R13_UNSAFE_MEMBER')
        good=0;bad=[];nested=0
        for n in sorted(files):
            if n.endswith('.zip.sha256'):
                target=n[:-7]
                try:
                    m=re.fullmatch(r'([a-f0-9]{64})\s+\*?([^\n]+)',z.read(n).decode('ascii').strip())
                    if not m or target not in files or m.group(2).strip()!=target.split('/')[-1] or sha(z.read(target))!=m.group(1):
                        raise ValueError('SHA_MISMATCH')
                    good+=1
                except (KeyError,UnicodeDecodeError,ValueError) as e:bad.append([n,str(e)])
            if n.endswith('.zip'):
                try:
                    with zipfile.ZipFile(io.BytesIO(z.read(n))) as inner:
                        if inner.testzip() is not None:raise ValueError('CRC')
                    nested+=1
                except (ValueError,zipfile.BadZipFile) as e:bad.append([n,str(e)])
        summaries=[]
        for n in sorted(files):
            if n.endswith('/V75_AB_SUMMARY.json'):
                s=json.loads(z.read(n));summaries.append({'path':n,'summary':classify(s)})
        if bad:raise ValueError('R13_INTEGRITY_FAILURE:'+repr(bad[:5]))
        if not summaries:raise ValueError('R13_MISSING_AB_SUMMARY')
        return {'schema':'stage70-r13-independent-evidence-audit-v1','source_sha256':sha(path.read_bytes()),
           'outer_entries':len(names),'nested_zip_crc_pass':nested,'sha256_sidecars_verified':good,
           'summaries':summaries,'causality':'NOT_PROVEN','production':'BLOCKED/NO-GO',
           'day04':'NOT_RUN','stage71':'NOT_OPENED'}
