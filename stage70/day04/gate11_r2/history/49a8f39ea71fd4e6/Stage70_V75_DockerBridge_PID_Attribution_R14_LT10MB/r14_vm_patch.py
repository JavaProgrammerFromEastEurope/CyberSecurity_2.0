"""R14: verified exact-anchor mutation of a temporary R13-patched VM source only."""
import hashlib,json
from pathlib import Path
_R14_SNIPPET = ''

def apply_r14_vm(project,record=None):
    root=Path(project)
    p=root/'zap_focus_vm.py'
    manifest=root/'SOURCE_SHA256.json'
    if p.is_symlink() or manifest.is_symlink():raise ValueError('R14_VM_SYMLINK_REFUSED')
    data=json.loads(manifest.read_text('utf8'))
    original=p.read_bytes()
    digest=lambda b:hashlib.sha256(b).hexdigest()
    if data.get('files',{}).get('zap_focus_vm.py')!=digest(original):
        raise ValueError('R14_EXPECTS_VERIFIED_R13_SOURCE')
    s=original.decode('utf8','strict')
    hooks=(
        ('def docker_http(payload:dict)->dict:',
         _R14_SNIPPET+'\n\ndef docker_http(payload:dict)->dict:'),
        ("    if p.returncode:raise Blocked('DOCKER_EXEC_API_BRIDGE_FAILED_EXIT_'+str(p.returncode))",
         "    if p.returncode:\n"
         "        r14_bridge_capture(payload,p.returncode,p.stderr)\n"
         "        raise Blocked('DOCKER_EXEC_API_BRIDGE_FAILED_EXIT_'+str(p.returncode))"),
        ("        _r13_finished=globals().pop('_R13_ACTIVE_PROBE',None)\n",
         "        state['checks']['r14_docker_exec_bridge']=r14_bridge_report()\n"
         "        _r13_finished=globals().pop('_R13_ACTIVE_PROBE',None)\n")
    )
    for old,new in hooks:
        if s.count(old)!=1:raise ValueError('R14_VM_ANCHOR_REFUSED:'+old[:40])
        s=s.replace(old,new,1)
    compiled=s.encode('utf8');compile(compiled,str(p),'exec')
    # Complete ledger must be pinned before writing. Atomic replacement is not
    # necessary: this is an isolated transient copy, and failure stops admission.
    ledger=root/'SHA256SUMS.txt'
    if ledger.is_symlink():raise ValueError('R14_VM_LEDGER_SYMLINK_REFUSED')
    lines=ledger.read_text('ascii').splitlines()
    names=[r.split('  ',1)[1] for r in lines if r.count('  ')==1]
    if len(names)!=len(lines) or len(set(names))!=len(names) or set(names)|{'SHA256SUMS.txt'}!=set(data['files']):
        raise ValueError('R14_VM_LEDGER_FILESET_MISMATCH')
    for n,h in data['files'].items():
        f=root/n
        if f.is_symlink() or not f.is_file() or digest(f.read_bytes())!=h:
            raise ValueError('R14_VM_SOURCE_PRECHECK_FAIL:'+n)
    p.write_bytes(compiled)
    data['files'][p.name]=digest(compiled)
    ledger.write_text(''.join(digest((root/n).read_bytes())+'  '+n+'\n' for n in names),'ascii')
    data['files']['SHA256SUMS.txt']=digest(ledger.read_bytes())
    manifest.write_text(json.dumps(data,sort_keys=True,indent=2)+'\n','utf8')
    for n,h in data['files'].items():
        if digest((root/n).read_bytes())!=h:raise ValueError('R14_VM_POSTPATCH_FAIL:'+n)
    return {'schema':'stage70-r14-bridge-return-attribution-v1',
            'verified_source_before':digest(original),'verified_source_after':digest(compiled),
            'new_docker_or_network_calls':0,'raw_stderr_persistence':'PROHIBITED',
            'pid_attribution':'TEMPORAL_ONLY','underlying_scan_gates':'UNCHANGED',
            'production':'BLOCKED/NO-GO'}
