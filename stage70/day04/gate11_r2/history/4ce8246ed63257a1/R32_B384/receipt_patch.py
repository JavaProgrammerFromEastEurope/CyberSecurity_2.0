"""Copy-only delta to original R9: record only actual internal request-line receipts."""
from __future__ import annotations
import ast, hashlib, json, re
from pathlib import Path
PIN_RUNTIME='0f6a4c533de8ce827666175b583d3271c84677241cf622c10dd4899384292072'
PIN_R21='9b43b014c75ca6c83a662b8bbceda840d96cb6f0552f3f2540165bd4cab926ff'

def sha(raw): return hashlib.sha256(raw).hexdigest()

def once(text, old, new):
    if text.count(old)!=1: raise ValueError('R32_RECEIPT_ANCHOR_REFUSED')
    return text.replace(old,new,1)

def exact_resolver(contract):
    raw=Path(contract).read_bytes()
    if sha(raw)!=PIN_R21: raise ValueError('R32_R21_PIN')
    src=raw.decode('utf-8'); tree=ast.parse(src)
    code='from urllib.parse import urlsplit\n'+'\n\n'.join(ast.get_source_segment(src,n) for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in ('require','exact_type_int','resolve_message'))+'\n\n'
    for name in ('require','exact_type_int','resolve_message'):
        code=re.sub(r'\b'+name+r'\b','r32_'+name,code)
    return code

CAPTURE="""    if diagnostics is not None:
        receipt={'result_id':mid,'message':{'id':message.get('id'),'requestHeader':line}}
        r32_resolve_message(receipt)
        receipts=diagnostics.setdefault('r32_raw_ajax_receipts',[])
        gate(len(receipts)<200,'R32_RECEIPT_LIMIT')
        receipts.append(receipt)
        rec['resolved']+=1
    return url
"""
GATE="""        receipts=state['checks']['ajax_diagnostic'].get('r32_raw_ajax_receipts')
        gate(type(receipts) is list and len(receipts)==result['ajax_result_count'], 'R32_RAW_RECEIPTS_MISSING')
        pairs=[r32_resolve_message(item) for item in receipts]
        gate(len({mid for mid,url in pairs})==len(receipts) and len({url for mid,url in pairs})==len(receipts),'R32_DUPLICATE_RECEIPT')
        gate([url for mid,url in pairs]==result['ajax_in_scope_results'],'R32_RECEIPT_RESULT_MISMATCH')
        state['checks']['r32_receipts_before_second_passive']='PASS'
        state['checks']['r32_engine_sha256']=sha(Path(__file__))
"""

def patched_runtime(raw, contract):
    if sha(raw)!=PIN_RUNTIME: raise ValueError('R32_ORIGINAL_R9_RUNTIME_PIN')
    s=raw.decode('utf-8'); tree=ast.parse(s)
    helper=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='HELPER' for t in n.targets))
    helper=once(helper,"    if diagnostics is not None:rec['resolved']+=1\n    return url\n",CAPTURE)
    helper=exact_resolver(contract)+helper
    insertion='HELPER = '+repr(helper)+'\n\n'
    s=once(s,'def patch_zap(raw):\n',insertion+'def patch_zap(raw):\n')
    anchor='    return s\n\ndef apply_r9_runtime(project,record=None):'
    phase="        state['checks']['phase']='SECOND_PASSIVE'\n"
    line='    s=swap(s,'+repr(phase)+','+repr(GATE+phase)+",'r32_receipts_before_passive')\n"
    s=once(s,anchor,line+anchor)
    # Enforce the R8 B-only profile even if the historical environment flag is lost.
    mac_anchor="    path.write_bytes(after)\n    data['files'][path.name]=sha(after)\n"
    mac_delta="""    mac=project/'mac_pid_ab_runner.py'
    mac_before=mac.read_bytes()
    if sha(mac_before)!='1eed3637173f4dddab9d63c41662cd2766151d1f6e13bb3d13680ab276a93199' or data['files'].get(mac.name)!=sha(mac_before):
        raise ValueError('R32_R8_MAC_SOURCE_PIN')
    mac_after=swap(mac_before,"    gate(r8_mode in (None,'ONE_B_ONLY'),'R8_B_CONTROL_ENV_INVALID')\\n    r8_single_b=(r8_mode=='ONE_B_ONLY')\\n","    gate(r8_mode=='ONE_B_ONLY','R32_B_ONLY_REQUIRED')\\n    r8_single_b=True\\n",'r32_mandatory_b_only')
    mac.write_bytes(mac_after)
    data['files'][mac.name]=sha(mac_after)
"""
    s=once(s,mac_anchor,mac_anchor+mac_delta)
    proof_anchor="    if record is not None:(Path(record)/'R9_AJAX_MESSAGE_ID_POLICY.json')"
    s=once(s,proof_anchor,"    proof['r32_mac_b_only_sha256']=sha(mac_after)\n"+proof_anchor)
    compile(s,'r9_runtime_patch.py','exec')
    return s.encode('utf-8')

def patch_copy(root,contract):
    root=Path(root); p=root/'r9_runtime_patch.py'; m=root/'R9_SOURCE_SHA256.json'
    if p.is_symlink() or m.is_symlink(): raise ValueError('R32_R9_COPY_SYMLINK')
    old=p.read_bytes(); ledger=json.loads(m.read_text('utf-8'))
    if ledger['files'][p.name]!=PIN_RUNTIME: raise ValueError('R32_R9_LEDGER_PIN')
    new=patched_runtime(old,contract);p.write_bytes(new)
    ledger['files'][p.name]=sha(new); m.write_text(json.dumps(ledger,indent=2,sort_keys=True)+'\n','utf-8')
    return {'original':sha(old),'candidate':sha(new),'r21':PIN_R21}
