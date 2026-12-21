"""Strict R13 additive patch at verified R12 transient R9 runtime boundary."""
import hashlib,json
from pathlib import Path

def inject(r9,root):
    r9=Path(r9);root=Path(root);p=r9/'r9_runtime_patch.py'
    src=p.read_text('utf-8','strict')
    observer=(root/'r13_observer.py').read_text('utf-8')
    patch=(root/'r13_runtime_patch.py').read_text('utf-8')
    anchor="_R13_OBSERVER_SOURCE = ''"
    if patch.count(anchor)!=1:raise ValueError('R13_OBSERVER_ANCHOR')
    patch=patch.replace(anchor,'_R13_OBSERVER_SOURCE = '+repr(observer))
    where='def apply_r9_runtime(project,record=None):'
    call="    proof['r13_independent_firefox']=apply_r13_vm(project,record)\n"
    old="    proof['r12_temporal_candidate']=apply_r12_paired(project,record)\n"
    if src.count(where)!=1 or src.count(old)!=1:raise ValueError('R13_RUNTIME_ANCHOR')
    src=src.replace(where,patch+'\n\n'+where,1).replace(old,old+call,1)
    compile(src,p.name,'exec');p.write_text(src,'utf-8')
    mf=r9/'R9_SOURCE_SHA256.json';d=json.loads(mf.read_text('utf-8'))
    if 'r9_runtime_patch.py' not in d.get('files',{}):raise ValueError('R13_R9_MANIFEST')
    d['files']['r9_runtime_patch.py']=hashlib.sha256(p.read_bytes()).hexdigest()
    mf.write_text(json.dumps(d,indent=2,sort_keys=True)+'\n','utf-8')
