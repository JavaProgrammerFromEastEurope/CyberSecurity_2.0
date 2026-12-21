"""Append R15 observer AFTER exact R14 overlay; never modify an original ZIP."""
import hashlib,json
from pathlib import Path

def inject(r9,root):
    r9=Path(r9);root=Path(root)
    p=r9/'r9_runtime_patch.py';m=r9/'R9_SOURCE_SHA256.json'
    if p.is_symlink() or m.is_symlink():raise ValueError('R15_PARENT_SYMLINK_REFUSED')
    manifest=json.loads(m.read_text('utf8'))
    digest=lambda raw:hashlib.sha256(raw).hexdigest()
    if manifest.get('files',{}).get(p.name)!=digest(p.read_bytes()):
        raise ValueError('R15_R14_R9_CHAIN_NOT_VERIFIED')
    s=p.read_text('utf8','strict')
    patch=(root/'r15_vm_patch.py').read_text('utf8','strict')
    observer=(root/'r15_phase_observer.py').read_text('utf8','strict')
    token="_R15_SNIPPET = ''"
    if patch.count(token)!=1:raise ValueError('R15_SNIPPET_ANCHOR_REFUSED')
    patch=patch.replace(token,'_R15_SNIPPET = '+repr(observer),1)
    entry='def apply_r9_runtime(project,record=None):'
    anchor="    proof['r14_docker_bridge']=apply_r14_vm(project,record)\n"
    if s.count(entry)!=1 or s.count(anchor)!=1:
        raise ValueError('R15_EXACT_R14_R9_ANCHOR_REFUSED')
    s=s.replace(entry,patch+'\n\n'+entry,1)
    s=s.replace(anchor,anchor+"    try:\n        proof['r15_pid_phase_boundaries']=apply_r15_vm(project,record)\n    except ValueError as exc:\n        print('[R15_VM_PATCH_REFUSED] '+str(exc),flush=True)\n        raise\n",1)
    # Temporary overlay: report no secrets; fail if anchor/source changes.
    compile(s,p.name,'exec')
    p.write_text(s,'utf8')
    manifest['files'][p.name]=digest(p.read_bytes())
    m.write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n','utf8')
