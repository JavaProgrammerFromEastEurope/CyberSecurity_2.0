"""Attach R14 to the exact temporary R13->R12->R9 runtime chain."""
import hashlib,json
from pathlib import Path

def inject(r9, root):
    r9=Path(r9);root=Path(root)
    p=r9/'r9_runtime_patch.py'
    m=r9/'R9_SOURCE_SHA256.json'
    manifest=json.loads(m.read_text('utf8'))
    if p.is_symlink() or m.is_symlink() or manifest.get('files',{}).get(p.name)!=hashlib.sha256(p.read_bytes()).hexdigest():
        raise ValueError('R14_EXACT_R13_R9_OVERLAY_NOT_VERIFIED')
    src=p.read_text('utf8','strict')
    patch=(root/'r14_vm_patch.py').read_text('utf8','strict')
    snippet=(root/'r14_vm_observer.py').read_text('utf8','strict')
    placeholder="_R14_SNIPPET = ''"
    if patch.count(placeholder)!=1:raise ValueError('R14_VM_SOURCE_EMBED_ANCHOR')
    patch=patch.replace(placeholder,'_R14_SNIPPET = '+repr(snippet),1)
    entry='def apply_r9_runtime(project,record=None):'
    anchor="    proof['r13_independent_firefox']=apply_r13_vm(project,record)\n"
    if src.count(entry)!=1 or src.count(anchor)!=1:
        raise ValueError('R14_EXACT_R13_CHAIN_ANCHOR_REFUSED')
    src=src.replace(entry,patch+'\n\n'+entry,1)
    src=src.replace(anchor,anchor+"    proof['r14_docker_bridge']=apply_r14_vm(project,record)\n",1)
    compile(src,p.name,'exec');p.write_text(src,'utf8')
    manifest['files'][p.name]=hashlib.sha256(p.read_bytes()).hexdigest()
    m.write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n','utf8')
