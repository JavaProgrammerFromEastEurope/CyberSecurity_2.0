"""Structural R17 verification: never execute product/native tests or replay traces."""
import argparse,collections,csv,io,json,pathlib,re,sys
ROOT=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'review'))
import qualification_r9 as q
import reconstruct_r17 as src
MATRICES=(('RTM_WP01_R16_233.tsv','RTM_WP01_R17_233.tsv',233),('F01_WP01_R16_38.tsv','F01_WP01_R17_38.tsv',38),('CLI_R16_68.tsv','CLI_R17_68.tsv',68),('CONFIG_R16_26.tsv','CONFIG_R17_26.tsv',26))
def table(b):return list(csv.reader(io.StringIO(b.decode()),delimiter='\t'))
def verify(raw,pin,companions):
    q.need(re.fullmatch('[0-9a-f]{64}',pin or '') is not None,'explicit archive pin')
    f=q.unpack(raw,pin);inp=q.obj(f['CUMULATIVE_INPUTS.json'])
    for row in inp['embedded']:q.need(q.sha(f[row['filename']])==row['sha256'],'embedded pin '+row['filename'])
    parent=f['history/CyberSecurity_2.0_Accelerated_Roadmap_WP01_R16.zip'];p=q.unpack(parent,src.PARENT)
    q.need(inp['required_external']==q.obj(p['CUMULATIVE_INPUTS.json'])['required_external'],'companion roster')
    for row in inp['required_external']:q.need(q.sha((companions/row['filename']).read_bytes())==row['sha256'],'companion SHA '+row['filename'])
    receipt=q.obj(f['history/WP01_R16_User_Structural_Intake_Receipt.json']);log=f['history/WP01_R16_User_Structural_Verification.log']
    q.need(q.sha(log)==receipt['source_sha256']=='a7b96c6c8cb5878ad0ff952c1649895dc3e0ab9ca089fe12daa250f0a8ea9e36' and receipt['r16_archive_sha256_checked_locally']==src.PARENT and receipt['byte_identical_reference'] and receipt['reported_gate_exit']==2 and receipt['reported_status']['structural_integrity']=='PASS','R16 user evidence consistency')
    s,n,z=src.source(parent,{name:f['overlay/'+name] for name in ('src/'+x for x in src.CHANGED)})
    delta=q.obj(f['SOURCE_DELTA.json']);w=f['installed/'+q.WHEEL];before=q.unpack(z['installed/'+q.WHEEL],src.OLD_WHEEL,False);after=q.unpack(w,src.WHEEL,False)
    q.need(set(before)==set(after) and len(after)==96,'wheel roster')
    q.need(set(k for k in before if before[k]!=after[k])==set(src.CHANGED)|{next(k for k in before if k.endswith('.dist-info/RECORD'))},'only intended wheel members changed')
    q.need(delta['source_manifest_before']=={k:q.sha(b) for k,b in s.items()} and delta['source_manifest_after']=={k:q.sha(b) for k,b in n.items()} and delta['build_pins']==[src.WHEEL]*3,'source/build proof')
    for k in src.CHANGED:q.need(after[k]==n['src/'+k],'wheel/source exact match')
    q.wheel(w,src.WHEEL)
    for i in (1,2,3):
        q.need(f[f'logs/builds/build{i}/build.exit']==b'0\n' and f[f'logs/builds/build{i}.pin'].strip().decode()==src.WHEEL,'three build receipts')
    for old,new,count in MATRICES:
        x,y=table(p[old]),table(f[new])
        q.need(len(x)==len(y)==count+1 and all(v[:len(u)]==u and len(v)==len(u)+2 for u,v in zip(x,y)) and all(v[-1]=='0' for v in y[1:]),'unchanged matrix history '+new)
    mat=table(f['CLI_SEMANTIC_ACCEPTANCE_R17_68.tsv']);paths=[r[0] for r in mat[1:]]
    q.need(len(paths)==68 and len(set(paths))==68 and paths==[r[0] for r in table(f['CLI_R17_68.tsv'])[1:]]==[r['path'] for r in q.obj(f['CLI_INVENTORY_R17.json'])],'68 installed CLI leaves')
    baseline=None
    for i in (1,2,3):
        base=f'logs/regressions/run{i}/'
        summary=q.obj(f[base+'summary.json']);identity=q.obj(f[base+'identity.stdout'])
        q.need(summary['wheel_sha256']==src.WHEEL and summary['new_contract_pass']==42 and summary['changed_dependency_pass']==5 and summary['total_pass']==47 and summary['failures']==summary['errors']==summary['skipped']==summary['scans']==0 and not summary['user_native_capture'],'run summary')
        q.need(identity['wheel_sha256']==src.WHEEL and identity['installed_original_members_checked']==95 and identity['installed_python_modules']==90 and identity['installed_record_original_hashes_match'],'installed wheel check')
        for tag,testcount in (('contracts',42),('compat',5)):
            b=base+tag+'/';r=q.obj(f[b+'result.json'])
            q.need(f[b+'test.exit']==b'0\n' and r['tests']==testcount and r['success'] and r['failures']==r['errors']==r['skipped']==r['scans']==0 and not r['blocked_events'] and r['installed_payload_unchanged'] and r['outside_sentinel_unchanged'] and r['kernel']['filter']=='seccomp','strict suite receipt')
            cmd=q.obj(f[b+'test.command.json']);q.need(cmd[1:8]==['-B','-W','error::ResourceWarning','-W','error::DeprecationWarning','-W','error::SyntaxWarning'],'strict argv')
            if tag=='contracts':
                q.need(len(r['passed_cases'])==len(set(r['passed_cases']))==42 and len(r['calls'])==80 and all(c['case'] in r['passed_cases'] and c['leaf'] in paths and c['expected_rc']==c['actual_rc'] for c in r['calls']) and r['network_transport']==r['live_service_starts']==0,'scenario receipts')
                calls=[(x['case'],x['leaf'],x['expected_rc'],x['actual_rc'],x['mode']) for x in r['calls']]
                if baseline is None:baseline=calls
                q.need(calls==baseline,'targeted roster stable')
    observed=collections.Counter(x[1] for x in baseline)
    q.need(len(observed)==48 and all(int(row[4])==observed[row[0]] and row[-1]=='0' for row in mat[1:]),'matrix vs actual calls')
    for row in mat[1:]:
        cases=sorted({x[0] for x in baseline if x[1]==row[0]})
        q.need(row[3]=='; '.join(cases),'per-leaf case mapping')
    previous=q.obj(f['logs/development/result.json'])
    q.need(previous['failures']==2 and not previous['success'] and f['logs/development/exit']==b'1\n' and b'FAILED (failures=2)' in f['logs/development/stderr'],'actual original wheel failures preserved')
    st=q.obj(f['STATUS.json']);pr=q.obj(p['STATUS.json'])
    q.need(pr['selected_pass_total']==2922 and st['selected_pass_total']==3063 and st['selected_native_pass']==978 and st['cumulative_scoped_traces']==54 and st['new_r17_local_pass']==141 and st['new_r17_native_pass']==0 and st['new_r17_native_pending']==141 and st['new_formal_credit']==st['scans']==0 and not st['independent_release_binding'] and not st['F01_09_05_full_acceptance'] and st['WP01']=='BLOCKED_PARTIAL' and st['WP02']=='NOT_OPENED' and st['production']=='BLOCKED/NO-GO','gate state')
    binding=q.obj(f['R17_RELEASE_BINDING_REQUEST.json'])
    q.need(binding['state']=='UNSIGNED_REQUEST_NO_INDEPENDENT_ATTESTATION' and not binding['release_binding_accepted'] and binding['wheel_sha256']==src.WHEEL and binding['matrix_sha256']==q.sha(f['CLI_SEMANTIC_ACCEPTANCE_R17_68.tsv']) and binding['source_delta_sha256']==q.sha(f['SOURCE_DELTA.json']),'unsigned release request')
    return {'structural_integrity':'PASS','RTM':233,'F01':38,'CLI':68,'CONFIG':26,'selected_pass':3063,'historical_native_pass_retained':978,'historical_scoped_traces':54,'R17_local_pass':141,'R17_native_pending':141,'R17_new_targeted_leaves':48,'R17_retained_leaves':20,'new_formal_credit':0,'scans':0,'wheel_sha256':src.WHEEL,'independent_release_binding':False,'WP01':'BLOCKED_PARTIAL','WP02':'NOT_OPENED','production':'BLOCKED/NO-GO'}
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--archive',type=pathlib.Path,required=True);a.add_argument('--sha256',required=True);a.add_argument('--companions',type=pathlib.Path,required=True);a.add_argument('--gate',action='store_true');a=a.parse_args()
    print(json.dumps(verify(a.archive.read_bytes(),a.sha256,a.companions),indent=2));sys.exit(2 if a.gate else 0)
