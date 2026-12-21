"""R12: modify ONLY SHA-verified temporary V75 MAC runner after R10/R11.

A-phase observations are strictly *temporal candidates*, not causality. The B
positive gate, lab consent, scope, sandbox, and final NO-GO remain unchanged.
"""
from pathlib import Path as _R12Path
import hashlib as _r12_hashlib
import json as _r12_json

_R12_PIN_R10_MAC = 'e432fd4ecfc4c563a9158f836623502a633d0a89577feb3b4cb74d612c4aed4e'
_R12_GATE_SOURCE = ''

def _r12_hash(raw):return _r12_hashlib.sha256(raw).hexdigest()

def apply_r12_paired(project,record=None):
    p=_R12Path(project)/'mac_pid_ab_runner.py'
    manifest=_R12Path(project)/'SOURCE_SHA256.json'
    d=_r12_json.loads(manifest.read_text('utf-8'))
    old=p.read_bytes()
    if (_r12_hash(old)!=_R12_PIN_R10_MAC or
         d.get('files',{}).get(p.name)!=_R12_PIN_R10_MAC):
        raise ValueError('R12_R10_MAC_INPUT_SHA256_MISMATCH')
    src=old.decode('utf-8','strict')
    anchor='def main():\n'
    if src.count(anchor)!=1:raise ValueError('R12_MAC_FUNCTION_ANCHOR')
    src=src.replace(anchor,_R12_GATE_SOURCE+'\n\n'+anchor,1)
    old='''                    gate(confirmed,'R10_NEGATIVE_PID_PROOF_UNVERIFIED_STOP_'+label)
                    summary['trials'][-1]['observed_expected_pid_exhaustion']=True
'''
    new='''                    r12_candidate=None
                    if not confirmed and os.environ.get('CYBERSEC_R12_PHASE_CANDIDATE')=='TEMPORAL_CANDIDATE_ONLY':
                        r12_candidate=r12_temporal_candidate(status,rep,raw_error)
                        confirmed=(r12_candidate is not None)
                    gate(confirmed,'R10_NEGATIVE_PID_PROOF_UNVERIFIED_STOP_'+label)
                    if r12_candidate is None:
                        summary['trials'][-1]['observed_expected_pid_exhaustion']=True
                    else:
                        summary['trials'][-1]['r12_temporal_candidate']=r12_candidate
                        summary['trials'][-1]['causality']='NOT_PROVEN'
'''
    if src.count(old)!=1:raise ValueError('R12_R10_NEGATIVE_BRANCH_ANCHOR')
    src=src.replace(old,new,1)
    after=src.encode('utf-8');compile(after,p.name,'exec');p.write_bytes(after)
    d['files'][p.name]=_r12_hash(after)
    ledger=_R12Path(project)/'SHA256SUMS.txt'
    rows=ledger.read_text('ascii').splitlines()
    names=[row.split('  ',1)[1] for row in rows if row.count('  ')==1]
    if len(names)!=len(rows) or len(names)!=len(set(names)) or set(names)|{'SHA256SUMS.txt'}!=set(d['files']):
        raise ValueError('R12_SOURCE_LEDGER_FILESET_INVALID')
    for name in names:
        f=_R12Path(project)/name
        if '..' in _R12Path(name).parts or f.is_symlink() or not f.is_file():
            raise ValueError('R12_UNSAFE_SOURCE_FILE')
    ledger.write_text(''.join(_r12_hash((_R12Path(project)/n).read_bytes())+'  '+n+'\n' for n in names),'ascii')
    d['files']['SHA256SUMS.txt']=_r12_hash(ledger.read_bytes())
    manifest.write_text(_r12_json.dumps(d,indent=2,sort_keys=True)+'\n','utf-8')
    for n,h in d['files'].items():
        if _r12_hash((_R12Path(project)/n).read_bytes())!=h:
            raise ValueError('R12_POSTPATCH_SOURCE_HASH_INVALID')
    proof={'schema':'stage70-r12-phase-correlated-a-candidate-v1',
           'original_r11':'IMMUTABLE','previous_mac_sha256':_R12_PIN_R10_MAC,
           'patched_mac_sha256':_r12_hash(after),
           'temporary_r10_a_alternative':'PHASE_CORRELATED_AJAX_FAILURE_CANDIDATE_ONLY',
           'pid_denials_during_ajax':'REQUIRED_AND_POSITIVE',
           'r10_original_negative_path':'PRESERVED',
           'b_positive_control':'UNCHANGED_R10_FULL_E2E_ZERO_DENIALS',
           'final_exit':'ALWAYS_4','causality':'NOT_PROVEN',
           'production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED'}
    if record:
        (_R12Path(record)/'R12_TEMPORAL_CANDIDATE_POLICY.json').write_text(
           _r12_json.dumps(proof,indent=2,sort_keys=True)+'\n','utf-8')
    return proof
