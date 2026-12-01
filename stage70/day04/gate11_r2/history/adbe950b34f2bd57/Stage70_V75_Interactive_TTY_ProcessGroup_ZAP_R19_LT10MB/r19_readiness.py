"""Pinned historical evidence read-only examination; distinct from PID causality."""
from __future__ import annotations
import hashlib,io,json,re,stat,zipfile
from pathlib import Path,PurePosixPath
EVIDENCE_SHA='3b8aa7a82700e4965a1547fbfbe5ad95c70728f4309e8c71229d46a9d9b5ce9f'
TERMINAL_SHA=None # The source manifest SHA-pins this input; no live terminal capture.

def sha_file(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(1048576),b''):h.update(b)
    return h.hexdigest()

def checked(z,max_entries=4000,max_total=180_000_000):
    names=set();total=0
    for i in z.infolist():
        n=i.filename;p=PurePosixPath(n);mode=(i.external_attr>>16)&65535
        if (not n or n in names or p.is_absolute() or '..' in p.parts or '\\' in n or
            stat.S_ISLNK(mode) or i.file_size>50_000_000):raise ValueError('R19_UNSAFE_ZIP')
        total+=i.file_size
        if total>max_total:raise ValueError('R19_ZIP_EXPANSION_LIMIT')
        names.add(n)
    if len(names)>max_entries or z.testzip() is not None:raise ValueError('R19_ZIP_CRC_OR_DUPLICATE')
    return names

def manifest_check(z,names):
    count=0
    for n in names:
        if not n.endswith('SHA256SUMS.txt'):continue
        base=n.rsplit('/',1)[0] if '/' in n else ''
        for l in z.read(n).decode('utf-8-sig').splitlines():
            if not l.strip():continue
            m=re.fullmatch(r'([a-fA-F0-9]{64})\s+\*?([^\r\n]+)',l)
            if not m:raise ValueError('R19_INVALID_SHA256SUM')
            path=(base+'/' if base else '')+m.group(2).strip()
            if path not in names or hashlib.sha256(z.read(path)).hexdigest().lower()!=m.group(1).lower():
                raise ValueError('R19_MANIFEST_MISMATCH')
            count+=1
    return count

def investigate(path,terminal,audit_path):
    if sha_file(path)!=EVIDENCE_SHA:raise ValueError('R19_EVIDENCE_SHA_MISMATCH')
    audit=json.loads(Path(audit_path).read_text('utf8'))
    if audit.get('evidence_sha256')!=EVIDENCE_SHA or audit.get('r1_a_ubuntu_status',{}).get('budget')!=256:
        raise ValueError('R19_HISTORICAL_AUDIT_CHANGED')
    with zipfile.ZipFile(path) as z:
        names=checked(z)
        if len(names)!=185:raise ValueError('R19_EVIDENCE_ENTRIES_CHANGED')
        nested=0;sidecars=0
        for n in sorted(x for x in names if x.endswith('.zip')):
            b=z.read(n);s=n+'.sha256'
            if s not in names:raise ValueError('R19_SIDECAR_ABSENT')
            m=re.fullmatch(r'([a-f0-9]{64})\s+\*?([^\r\n]+)',z.read(s).decode().strip())
            if not m or m.group(1)!=hashlib.sha256(b).hexdigest() or m.group(2).strip()!=n.rsplit('/',1)[-1]:
                raise ValueError('R19_SIDECAR_MISMATCH')
            with zipfile.ZipFile(io.BytesIO(b)) as inner:checked(inner)
            nested+=1;sidecars+=1
        lines=manifest_check(z,names)
    if (nested,sidecars,lines)!=(10,10,149):raise ValueError('R19_AUDIT_COUNTS_CHANGED')
    # Terminal is only used for literal, anchored strings; do not include text
    # or paths in the output report.
    t=Path(terminal).read_text(encoding='utf-8',errors='replace')
    evidence_codes={
        'original_r9_gate':'R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE' in t,
        'operator_yes_prompt':'Введите YES' in t,
        'interrupt_signal':'^C' in t,
        'resource_warning':'ResourceWarning: subprocess 50404 is still running' in t,
        'readiness_timeout':'ZAP_API_READINESS_TIMEOUT_API_URL_UNAVAILABLE' in json.dumps(audit),
    }
    if not all(evidence_codes.values()):raise ValueError('R19_ORIGINAL_TERMINAL_EVIDENCE_MISSING')
    last=audit['last_interruption'];vm=audit['r1_a_ubuntu_status']
    if (last.get('code')!=130 or last.get('state')!='REMOTE_QUIESCENCE_UNVERIFIED_AFTER_INTERRUPT' or
        vm.get('api_readiness',{}).get('attempts')!=18 or
        vm['api_readiness'].get('elapsed_seconds')!=180 or
        vm.get('container_pid_denials')!=0 or vm.get('cleanup')!='PASS'):
        raise ValueError('R19_INCORRECT_HISTORIC_FAILURES')
    # Recovery is an admission decision, not an automatic ZAP restart.  A
    # historical cleanup PASS is scoped to the completed trial and cannot
    # certify Ubuntu after later keyboard interruption.  Keep the original
    # 180-second readiness budget unchanged; never turn URLError into PID proof.
    readiness_recovery = {
      'state':'BLOCKED_FRESH_POST_INTERRUPT_REMOTE_QUIESCENCE_REQUIRED',
      'original_readiness_timeout_seconds':180,
      'original_api_url_error_attempts':18,
      'observed_pid_denials':0,
      'failed_trial_cleanup':'PASS_ONLY_FOR_COMPLETED_R1_A',
      'fresh_remote_quiescence':'UNVERIFIED',
      'automatic_restart':False,
      'automatic_operator_yes':False,
      'readiness_timeout_extension':False,
      'retry_authorized':False,
      'operator_action':'FRESH_READONLY_REMOTE_AUDIT_THEN_ORIGINAL_MANUAL_ADMISSION',
      'separate_causes':['API_URL_UNAVAILABLE','DOCKER_BRIDGE_UNVERIFIED','PID_CAUSALITY_NOT_PROVEN']
    }
    return {'schema':'stage70-r19-historic-evidence-audit-v1','sha256':EVIDENCE_SHA,
      'integrity':{'outer_crc':'PASS','entries':185,'nested_zip_crc':nested,'nested_sha256':sidecars,'sha256sum_entries':lines},
      'r1_a':{'budget':256,'error':'ZAP_API_READINESS_TIMEOUT_API_URL_UNAVAILABLE',
        'attempts':18,'elapsed_seconds':180,'pid_denials_observed':0,
        'spider':'NOT_RUN','webdriver':'NOT_RUN','ajax':'NOT_RUN','cleanup':'PASS'},
      'mac_interruptions':2,'last_interrupt_exit':130,
      'last_remote_quiescence':'UNVERIFIED_AFTER_INTERRUPT',
      'mac_child_liveness':'UNVERIFIED_NOW',
      'r9_gate':'R8_PINNED_EVIDENCE_REQUIRED; DO_NOT_BYPASS',
      'terminal_indicators':evidence_codes,
      'api_cause':'UNVERIFIED_NOT_PID_PROOF','pid_causality':'NOT_PROVEN',
      'readiness_recovery':readiness_recovery,
      'matrix':'BLOCKED_INCOMPLETE','stage70':'BLOCKED/NO-GO',
      'production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED'}
