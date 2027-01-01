"""Structural check of R15 intake and pinned companions, no product tests/trace replay."""
import argparse,csv,io,json,pathlib,re,sys
ROOT=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'review'))
import qualification_r9 as q
PARENT='f88bde1096527e2928700f72d0bc99b07c05fd8558316c9af38da936b88ad4b1'
RAW='f1975c4ebe4031b383f72cc5b0fe3bb345b95ca74f83d0071717a07d172c6458'
MATRICES=(('RTM_WP01_R15_233.tsv','RTM_WP01_R15_INTAKE_233.tsv',233),('F01_WP01_R15_38.tsv','F01_WP01_R15_INTAKE_38.tsv',38),('CLI_R15_68.tsv','CLI_R15_INTAKE_68.tsv',68),('CONFIG_R15_26.tsv','CONFIG_R15_INTAKE_26.tsv',26))
def table(b):return list(csv.reader(io.StringIO(b.decode()),delimiter='\t'))
def verify(archive,pin,raw,companions):
    q.need(re.fullmatch('[0-9a-f]{64}',pin or '') is not None,'explicit intake pin')
    f=q.unpack(archive,pin);p=q.unpack(f['history/CyberSecurity_2.0_Accelerated_Roadmap_WP01_R15.zip'],PARENT);o=q.unpack(raw,RAW)
    man=q.obj(f['CUMULATIVE_INPUTS.json']);prev=q.obj(p['CUMULATIVE_INPUTS.json'])
    q.need(man['required_external'][:-1]==prev['required_external'] and man['required_external'][-1]['sha256']==RAW,'companion roster')
    for v in man['required_external'][:-1]:q.need(q.sha((companions/v['filename']).read_bytes())==v['sha256'],'historical pin '+v['filename'])
    for old,new,n in MATRICES:
        x,y=table(p[old]),table(f[new]);q.need(len(x)==len(y)==n+1 and all(b[:len(a)]==a and len(b)==len(a)+2 for a,b in zip(x,y)) and all(b[-1]=='0' for b in y[1:]),'matrix '+new)
    r=q.obj(f['INTAKE_RESULTS.json']);q.need(r['parent_sha256']==PARENT and r['native_test_pass']==159 and r['selected_pass_after_intake']==2802 and r['selected_native_after_intake']==978 and r['historical_scoped_traces']==48 and r['new_scoped_trace_pass']==0 and r['pending_trace_reviews']==6 and r['new_formal_credit']==r['native_reruns']==r['scans']==0 and not r['independent_release_binding'] and not r['full_os_write_audit'],'gate receipt')
    q.need(q.sha(o['NATIVE_STATUS.json'])==r['status_sha256'] and q.sha(o['WP01_R15_TRANSFER_20261218_205741.log'])==r['transfer_log_sha256'],'status/log binding')
    q.need([(x['run'],x['suite'],x['tests']) for x in r['rows']]==[(i,t,n) for i in (1,2,3) for t,n in [('contracts',38),('compat',15)]],'suite roster')
    for x in r['rows']:
        n=x['run'];t=x['suite'];m=q.unpack(o[f'WP01_R15_Native_Evidence_Run{n}.zip'],x['run_archive_sha256']);rr=f[f'logs/review_{n}_{t}.json'];j=q.obj(rr)
        q.need(q.sha(rr)==x['review_sha256'] and q.sha(m[t+'/trace.log'])==x['trace_sha256']==j['trace_sha256'] and q.sha(m[t+'/result.json'])==x['result_sha256'] and q.sha(m['identity.stdout'])==x['identity_sha256'] and q.sha(m[q.WHEEL])==r['wheel_sha256']==x['wheel_sha256'] and j['status']==x['trace_status']=='REVIEW_REQUIRED' and len(j['problems'])==x['review_findings'] and m[t+'/test.exit'].strip()==b'0','suite receipts')
    q.need(sum(x['review_findings'] for x in r['rows'])==r['legacy_reviewer_findings']==19900 and sum(x['trace_lines'] for x in r['rows'])==r['trace_lines']==209525,'trace totals')
    q.need(f['logs/intake.exit']==b'0\n','intake exit')
    return {'structural_integrity':'PASS','RTM':233,'F01':38,'CLI':68,'CONFIG':26,'selected_pass':2802,'native_pass_retained':978,'historical_scoped_traces':48,'pending_R15_trace_reviews':6,'new_formal_credit':0,'native_reruns':0,'scans':0,'independent_release_binding':False,'WP01':'BLOCKED_PARTIAL','WP02':'NOT_OPENED','production':'BLOCKED/NO-GO'}
if __name__=='__main__':
    a=argparse.ArgumentParser()
    for k in ('archive','raw','companions'):a.add_argument('--'+k,required=True,type=pathlib.Path)
    a.add_argument('--sha256',required=True);a.add_argument('--gate',action='store_true');a=a.parse_args()
    print(json.dumps(verify(a.archive.read_bytes(),a.sha256,a.raw.read_bytes(),a.companions),indent=2));sys.exit(2 if a.gate else 0)
