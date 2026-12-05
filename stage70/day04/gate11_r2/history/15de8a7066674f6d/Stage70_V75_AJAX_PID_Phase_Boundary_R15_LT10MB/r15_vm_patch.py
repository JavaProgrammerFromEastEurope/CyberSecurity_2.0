"""Verified R15 post-R14 overlay on a transient, pinned Ubuntu fixture source."""
import hashlib,json,stat
from pathlib import PurePosixPath
from pathlib import Path
_R15_SNIPPET = ''

def apply_r15_vm(project,record=None):
    root=Path(project)
    source=root/'zap_focus_vm.py'
    manifest=root/'SOURCE_SHA256.json'
    ledger=root/'SHA256SUMS.txt'
    for p in (source,manifest,ledger):
        if p.is_symlink() or not p.is_file():raise ValueError('R15_VM_REQUIRED_REGULAR_FILE')
    data=json.loads(manifest.read_text('utf8'))
    hashes=data.get('files',{})
    if not isinstance(hashes,dict) or not hashes:raise ValueError('R15_MANIFEST_EMPTY')
    names=[]
    for line in ledger.read_text('ascii').splitlines():
        if line.count('  ')!=1:raise ValueError('R15_LEDGER_FORMAT')
        h,n=line.split('  ',1)
        if len(h)!=64 or not all(c in '0123456789abcdef' for c in h):raise ValueError('R15_LEDGER_HASH_FORMAT')
        pp=PurePosixPath(n)
        if pp.is_absolute() or '..' in pp.parts or '\\' in n or n in ('','.', '..'):raise ValueError('R15_LEDGER_PATH')
        names.append(n)
    if len(names)!=len(set(names)) or set(names)|{'SHA256SUMS.txt'}!=set(hashes):
        raise ValueError('R15_LEDGER_FILESET_MISMATCH')
    digest=lambda b:hashlib.sha256(b).hexdigest()
    for n,h in hashes.items():
        p=root/n
        if p.is_symlink() or not p.is_file() or digest(p.read_bytes())!=h:
            raise ValueError('R15_PINNED_SOURCE_MISMATCH:'+n)
    for line in ledger.read_text('ascii').splitlines():
        h,n=line.split('  ',1)
        if hashes.get(n)!=h:raise ValueError('R15_LEDGER_HASH_MISMATCH:'+n)
    before=source.read_bytes();s=before.decode('utf8','strict')
    if 'r14_bridge_report()' not in s:raise ValueError('R15_R14_OVERLAY_MISSING')
    if 'r15_pid_browser_phase_boundary' in s:raise ValueError('R15_ALREADY_PATCHED')
    hooks=(
        ('def docker_http(payload:dict)->dict:',
         _R15_SNIPPET+'\n\ndef docker_http(payload:dict)->dict:'),
        ("        state['checks']['r14_docker_exec_bridge']=r14_bridge_report()\n",
         "        state['checks']['r14_docker_exec_bridge']=r14_bridge_report()\n"
         "        state['checks']['r15_pid_browser_phase_boundary']=r15_phase_boundary_report(state['checks'])\n")
    )
    for old,new in hooks:
        if s.count(old)!=1:raise ValueError('R15_VM_ANCHOR_REFUSED:'+old[:40])
        s=s.replace(old,new,1)
    after=s.encode('utf8');compile(after,str(source),'exec')
    # All checks before touching temporary verified files.
    source.write_bytes(after)
    hashes[source.name]=digest(after)
    ledger.write_text(''.join(digest((root/n).read_bytes())+'  '+n+'\n' for n in names),'ascii')
    hashes[ledger.name]=digest(ledger.read_bytes())
    manifest.write_text(json.dumps(data,sort_keys=True,indent=2)+'\n','utf8')
    for n,h in hashes.items():
        if digest((root/n).read_bytes())!=h:raise ValueError('R15_POSTPATCH_FAIL:'+n)
    return {'schema':'stage70-r15-vm-overlay-proof-v1',
            'before_sha256':digest(before),'after_sha256':digest(after),
            'monitor_type':'EXISTING_REPORT_SNAPSHOT_ONLY',
            'additional_network_or_docker_calls':0,
            'pid_budgets':[256,384],
            'scope':'UNCHANGED','active_scan':'UNCHANGED_PROHIBITED',
            'inherited_gates':'UNCHANGED','production':'BLOCKED/NO-GO'}
