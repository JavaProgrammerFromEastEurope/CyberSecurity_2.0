"""Structural verification only: no product, native test, or trace replay."""
import argparse,pathlib,sys,json,re
ROOT=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'review'))
import qualification_r9 as q
import verify_parent_intake as old
from replay_r16 import PARENT,RAW
MATRICES=(('RTM_WP01_R15_INTAKE_233.tsv','RTM_WP01_R16_233.tsv',233),('F01_WP01_R15_INTAKE_38.tsv','F01_WP01_R16_38.tsv',38),('CLI_R15_INTAKE_68.tsv','CLI_R16_68.tsv',68),('CONFIG_R15_INTAKE_26.tsv','CONFIG_R16_26.tsv',26))
def verify(archive,pin,companions):
    q.need(re.fullmatch('[0-9a-f]{64}',pin or '') is not None,'explicit archive pin')
    f=q.unpack(archive,pin);parent=f['history/WP01_R15_Native_Evidence_Intake.zip']
    p=q.unpack(parent,PARENT)
    inp=q.obj(f['CUMULATIVE_INPUTS.json']);prior=q.obj(p['CUMULATIVE_INPUTS.json'])
    q.need(inp['required_external']==prior['required_external'] and inp['embedded'][0]['sha256']==PARENT,'input roster')
    raw=(companions/'WP01_R15_Native_Evidence_Raw.zip').read_bytes()
    old.verify(parent,PARENT,raw,companions)
    for a,b,n in MATRICES:
        x,y=old.table(p[a]),old.table(f[b]);q.need(len(x)==len(y)==n+1 and all(z[:len(u)]==u and len(z)==len(u)+2 for u,z in zip(x,y)) and all(z[-1]=='0' for z in y[1:]),'unchanged matrix history: '+b)
    receipt=q.obj(f['R16_REPLAY_RECEIPT.json']);status=q.obj(f['STATUS.json']);history=q.obj(p['INTAKE_RESULTS.json'])
    q.need(receipt['parent_sha256']==PARENT and receipt['raw_sha256']==RAW and receipt['wheel_sha256']==history['wheel_sha256'] and receipt['reviewer_sha256']==q.sha(f['review/trace_review_r16.py']),'receipt source binding')
    q.need(receipt['scoped_pass']==6 and receipt['trace_lines']==209525 and receipt['legacy_findings_retained']==19900 and receipt['native_reruns']==receipt['scans']==receipt['new_formal_credit']==0 and not receipt['independent_release_binding'] and not receipt['full_os_write_audit'],'scoped receipt')
    q.need(len(receipt['rows'])==len(history['rows'])==6,'six rows')
    for x,y in zip(receipt['rows'],history['rows']):
        q.need(all(x[k]==y[k] for k in ('run','suite','trace_sha256','result_sha256','wheel_sha256','trace_lines','review_sha256','review_findings','run_archive_sha256')),'original trace receipts preserved')
        raw_log=f[x['review_receipt']];z=q.obj(raw_log)
        q.need(q.sha(raw_log)==x['review_receipt_sha256'] and z['trace_sha256']==x['trace_sha256'] and z['lines']==x['trace_lines'] and z['status']==x['new_status']=='SCOPED_TRACE_REVIEW_PASS' and z['counts']==x['counts'] and z['problems']==[] and x['remaining_findings']==0,'trace review receipt')
    for i in (1,2,3):
        q.need(f[f'logs/regression_{i}.exit']==b'0\n' and re.search(rb'Ran 40 tests in [0-9.]+s\n\nOK\n$',f[f'logs/regression_{i}.log']) is not None,'strict regression result')
    q.need(f['logs/development_test_failure.exit']==b'1\n' and b'FAILED (failures=1)' in f['logs/development_test_failure.log'] and f['logs/replay.exit']==b'0\n','development failure/review retained')
    q.need(status['selected_pass_total']==2922 and status['selected_native_pass']==978 and status['cumulative_scoped_traces']==54 and status['new_r16_validator_pass']==120 and status['new_formal_credit']==0 and status['new_native_reruns']==status['scans']==0 and status['F01_formal_credited']==29 and status['F01_diagnostic_scoped']==33 and not status['independent_release_binding'] and not status['full_os_write_audit'] and status['WP01']=='BLOCKED_PARTIAL' and status['WP02']=='NOT_OPENED' and status['production']=='BLOCKED/NO-GO','gate state')
    binding=q.obj(f['R16_RELEASE_BINDING_REQUEST.json'])
    q.need(binding['state']=='UNSIGNED_REQUEST_NO_INDEPENDENT_ATTESTATION' and binding['release_binding_accepted'] is False and binding['wheel_sha256']==history['wheel_sha256'] and binding['receipt_sha256']==q.sha(f['R16_REPLAY_RECEIPT.json']) and binding['reviewer_sha256']==q.sha(f['review/trace_review_r16.py']),'unsigned binding')
    return {'structural_integrity':'PASS','RTM':233,'F01':38,'CLI':68,'CONFIG':26,'selected_pass':2922,'native_pass_retained':978,'scoped_traces':54,'R15_pending_trace_reviews':0,'new_formal_credit':0,'native_reruns':0,'scans':0,'independent_release_binding':False,'WP01':'BLOCKED_PARTIAL','WP02':'NOT_OPENED','production':'BLOCKED/NO-GO'}
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--archive',type=pathlib.Path,required=True);a.add_argument('--sha256',required=True);a.add_argument('--companions',type=pathlib.Path,required=True);a.add_argument('--gate',action='store_true');a=a.parse_args()
    print(json.dumps(verify(a.archive.read_bytes(),a.sha256,a.companions),indent=2));sys.exit(2 if a.gate else 0)
