"""R13: additive verified temporary VM source patch; no changes to R12 security gates."""
from pathlib import Path as _R13Path
import hashlib as _r13_hashlib,json as _r13_json
_R13_OBSERVER_SOURCE = ''

def apply_r13_vm(project,record=None):
    p=_R13Path(project)/'zap_focus_vm.py';manifest=_R13Path(project)/'SOURCE_SHA256.json'
    data=_r13_json.loads(manifest.read_text('utf-8'))
    raw=p.read_bytes()
    if data.get('files',{}).get(p.name)!=_r13_hashlib.sha256(raw).hexdigest():
        raise ValueError('R13_VERIFIED_R11_VM_SOURCE_REQUIRED')
    src=raw.decode('utf-8','strict')
    anchors=[('def run_ajax_supported_api(',_R13_OBSERVER_SOURCE+'\n\ndef run_ajax_supported_api('),
      ("        globals()['_R11_ACTIVE_PROBE']=R11HostPIDMonitor().begin()\n",
       "        globals()['_R11_ACTIVE_PROBE']=R11HostPIDMonitor().begin()\n"
       "        globals()['_R13_ACTIVE_PROBE']=R13ProcessObserver().begin()\n"),
      ("        _r11_finished=globals().pop('_R11_ACTIVE_PROBE',None)\n",
       "        _r13_finished=globals().pop('_R13_ACTIVE_PROBE',None)\n"
       "        state['checks']['r13_firefox_process_observation']=(\n"
       "            _r13_finished.finish() if _r13_finished is not None\n"
       "            else {'status':'NOT_STARTED','schema':'stage70-r13-firefox-geckodriver-process-observation-v1'})\n"
       "        _r11_finished=globals().pop('_R11_ACTIVE_PROBE',None)\n")]
    for old,new in anchors:
        if src.count(old)!=1:raise ValueError('R13_VM_ANCHOR_MISMATCH:'+old[:25])
        src=src.replace(old,new,1)
    compiled=src.encode('utf-8');compile(compiled,p.name,'exec');p.write_bytes(compiled)
    digest=lambda b:_r13_hashlib.sha256(b).hexdigest()
    data['files'][p.name]=digest(compiled)
    ledger=_R13Path(project)/'SHA256SUMS.txt'
    rows=ledger.read_text('ascii').splitlines()
    names=[r.split('  ',1)[1] for r in rows if r.count('  ')==1]
    if len(names)!=len(rows) or len(names)!=len(set(names)) or set(names)|{'SHA256SUMS.txt'}!=set(data['files']):
        raise ValueError('R13_VM_LEDGER_FILESET_MISMATCH')
    ledger.write_text(''.join(digest((_R13Path(project)/n).read_bytes())+'  '+n+'\n' for n in names),'ascii')
    data['files']['SHA256SUMS.txt']=digest(ledger.read_bytes())
    manifest.write_text(_r13_json.dumps(data,sort_keys=True,indent=2)+'\n','utf-8')
    for n,h in data['files'].items():
        if digest((_R13Path(project)/n).read_bytes())!=h:raise ValueError('R13_VM_POSTPATCH_HASH_MISMATCH:'+n)
    return {'schema':'stage70-r13-temporary-additive-observer-v1','diagnostic_only':True,
        'original_r12':'IMMUTABLE','vm_source_sha256':digest(compiled),
        'admission':'UNCHANGED_R12','causality':'NOT_PROVEN','production':'BLOCKED/NO-GO'}
