"""Reproduce the six R15 fixture trace reviews offline, no native execution."""
import argparse,collections,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'review'))
import qualification_r9 as q
import trace_review_r16 as tr
import verify_parent_intake as old
PARENT='1d7217699db0cde2bd27a5547b72e1c12c876e1d8344d24fca3ec738e7ad0c2e'
RAW='f1975c4ebe4031b383f72cc5b0fe3bb345b95ca74f83d0071717a07d172c6458'
def replay(parent,raw,companions,out):
    old.verify(parent,PARENT,raw,companions)
    p=q.unpack(parent,PARENT);o=q.unpack(raw,RAW);r=q.obj(p['INTAKE_RESULTS.json']);status=q.obj(o['NATIVE_STATUS.json'])
    rows=[];total=collections.Counter()
    for x in r['rows']:
        i,s=x['run'],x['suite'];m=q.unpack(o[f'WP01_R15_Native_Evidence_Run{i}.zip'],x['run_archive_sha256'])
        prefix=s+'/';cmd=q.obj(m[prefix+'test.command.json']);work=status['raw_work'];root=f'{work}/work{i}/{s}/sandbox'
        q.need(cmd[:10]==['/usr/bin/strace','-f','-qq','-yy','-s','256','-e','trace=%file,%desc,%memory,%process,%network','-o',f'{work}/evidence{i}/{s}/trace.log'],'exact strace options')
        q.need(cmd[10]==f'{work}/work{i}/venv/bin/python' and cmd[11:18]==['-B','-W','error::ResourceWarning','-W','error::DeprecationWarning','-W','error::SyntaxWarning'],'strict argv')
        t=m[prefix+'trace.log'];q.need(q.sha(t)==x['trace_sha256'],'trace input')
        z=tr.review(t.decode('utf-8'),root,cmd[10:],m[prefix+'test.stderr'],m[prefix+'test.stdout'],[n.split('.')[-1] for n in x['test_roster']],m[prefix+'result.json'],s)
        q.need(z['trace_sha256']==x['trace_sha256'] and z['lines']==x['trace_lines'],'trace reconciliation')
        name=f'logs/trace_{i}_{s}.json';b=q.canonical(z)+b'\n';(out/name).write_bytes(b)
        row={k:x[k] for k in ('run','suite','trace_sha256','result_sha256','wheel_sha256','trace_lines','review_sha256','review_findings','run_archive_sha256')}
        row.update({'old_status':x['trace_status'],'new_status':z['status'],'review_receipt':name,'review_receipt_sha256':q.sha(b),'counts':z['counts'],'remaining_findings':len(z['problems'])})
        rows.append(row);total.update(z['counts']);print(i,s,z['status'],len(z['problems']),flush=True)
    receipt={'schema':'WP01-R16-REPLAY/1','parent_sha256':PARENT,'raw_sha256':RAW,'wheel_sha256':r['wheel_sha256'],'reviewer_sha256':q.sha((ROOT/'review/trace_review_r16.py').read_bytes()),'legacy_findings_retained':r['legacy_reviewer_findings'],'rows':rows,'total_counts':dict(total),'scoped_pass':sum(x['new_status']=='SCOPED_TRACE_REVIEW_PASS' for x in rows),'trace_lines':sum(x['trace_lines'] for x in rows),'native_reruns':0,'scans':0,'new_formal_credit':0,'independent_release_binding':False,'full_os_write_audit':False}
    (out/'R16_REPLAY_RECEIPT.json').write_bytes(q.canonical(receipt)+b'\n')
    return receipt
if __name__=='__main__':
    a=argparse.ArgumentParser()
    for k in ('parent','raw','companions','out'):a.add_argument('--'+k,type=pathlib.Path,required=True)
    a=a.parse_args();(a.out/'logs').mkdir(parents=True,exist_ok=True)
    r=replay(a.parent.read_bytes(),a.raw.read_bytes(),a.companions,a.out)
    sys.exit(0 if r['scoped_pass']==6 else 2)
