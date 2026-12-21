"""Offline evidence ingestion, not scanner execution or admission."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import stat
import sys
import zipfile

BIN = 'f27098e0be0cc370af52274611608ad61896d7f0a024e35b136327d39e725477'
TEMPLATE = 'd1d5f615b6f75af4414fe5d20908f761f6da82962d23e922071226c77ba2619d'
ENGINE = '7a96bee75c00c9441e7b304d57f476da5ed855ad3e04d04ab0a84e51753751af'
MEMBERS = {'stdout.json', 'stderr.txt', 'status.json', 'SHA256SUMS.txt'}
MAX = 1024 * 1024
FIXTURE = 'http://127.0.0.1:18080/'  # offline example only; no connection

class Rejected(ValueError):
    pass

def require(ok, reason):
    if not ok:
        raise Rejected(reason)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def pairs(items):
    d = {}
    for key, value in items:
        require(key not in d, 'DUPLICATE_JSON_KEY')
        d[key] = value
    return d

def obj(raw):
    def bad_constant(_):
        raise Rejected('NONFINITE_JSON')
    try:
        d = json.loads(raw, object_pairs_hook=pairs, parse_constant=bad_constant)
    except (ValueError, UnicodeError, RecursionError) as e:
        raise Rejected('INVALID_JSON') from e
    require(type(d) is dict, 'JSON_OBJECT_REQUIRED')
    return d

def exact_zero(x):
    return type(x) is int and x == 0

def command_text(rec):
    require(type(rec) is dict and set(rec) == {'exit_code','stdout','stderr'}, 'COMMAND_SCHEMA')
    require(exact_zero(rec['exit_code']), 'COMMAND_FAILED')
    require(type(rec['stdout']) is str and type(rec['stderr']) is str, 'COMMAND_TEXT')
    return rec['stdout'] + '\n' + rec['stderr']

def audit_parser(raw, sidecar, name):
    require(len(raw) <= MAX and len(sidecar) <= 1024, 'SIZE_LIMIT')
    require(re.fullmatch(r'DAY04_NATIVE_PARSER_[0-9a-f]{32}\.zip', name) is not None, 'ARCHIVE_NAME')
    require(sidecar == (sha(raw)+'  '+name+'\n').encode(), 'ARCHIVE_SHA')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = z.infolist()
        require(len(infos)==4 and {i.filename for i in infos}==MEMBERS, 'ARCHIVE_MEMBERS')
        require(sum(i.file_size for i in infos)<=MAX, 'EXPANDED_SIZE')
        for i in infos:
            require(not i.is_dir() and not i.flag_bits & 1 and stat.S_IFMT(i.external_attr >> 16) in (0,stat.S_IFREG), 'UNSAFE_MEMBER')
        require(z.testzip() is None, 'CRC')
        data = {n:z.read(n) for n in MEMBERS}
    expected = ''.join(sha(data[n])+'  '+n+'\n' for n in sorted(MEMBERS-{'SHA256SUMS.txt'})).encode()
    require(data['SHA256SUMS.txt']==expected,'MANIFEST')
    s=obj(data['status.json']); d=obj(data['stdout.json'])
    for x in (s,d):
        require(x.get('active_scan')==x.get('nuclei_scan')=='NOT_RUN','SCAN_CLAIM')
        require(x.get('production')=='BLOCKED/NO-GO' and x.get('lab_admission')=='BLOCKED','ADMISSION_CLAIM')
    require(exact_zero(s.get('ssh_exit_code')) and s.get('native_parser')=='PASS','SSH_OR_PARSER_FAILED')
    require(s.get('source_identity')=='REMOTE_SELF_REPORT' and s.get('remote_quiescence')=='UNVERIFIED','ATTESTATION_CLAIM')
    require(d.get('classification')=='NATIVE_PARSER_ONLY' and d.get('parser')=='PASS','PARSER_CLASSIFICATION')
    require(d.get('binary_sha256')==BIN and d.get('template_sha256')==TEMPLATE,'PIN_MISMATCH')
    require(d.get('architecture')=='aarch64' and d.get('stage71')=='NOT_OPENED','ARCH_OR_STAGE')
    require(type(d.get('pid_policy')) is int and d['pid_policy']==384 and d.get('day03_matrix')=='1/12','PID_OR_MATRIX')
    require(d.get('pid_os_enforcement')==d.get('egress_enforcement')=='NOT_VERIFIED','ENFORCEMENT_CLAIM')
    v=command_text(d.get('version')); p=command_text(d.get('validation'))
    require(re.search(r'(?<![\d.])v?3\.11\.1(?![\d.])',v) is not None,'VERSION')
    require('All templates validated successfully' in p and 'encountered errors while performing template validation' not in p,'PARSER_MARKER')
    return {'classification':'OPERATOR_PARSER_EVIDENCE_CONSISTENT_NOT_ATTESTED', 'archive_sha256':sha(raw), 'binary_sha256':BIN, 'template_sha256':TEMPLATE,'stderr_sha256':sha(data['stderr.txt']), 'parser':'REPORTED_PASS', 'lab_admission':'BLOCKED','production':'BLOCKED/NO-GO','active_scan':'NOT_RUN','nuclei_scan':'NOT_RUN','day03_matrix':'1/12','stage71':'NOT_OPENED'}

def marker_preview(raw):
    """Strict offline contract for one synthetic marker row. Never a Finding."""
    require(len(raw)<=16384,'JSONL_SIZE')
    rows=[line for line in raw.splitlines() if line.strip()]
    require(len(rows)==1,'ONE_MARKER_REQUIRED')
    d=obj(rows[0]); info=d.get('info')
    require(d.get('template-id')=='day04-reference-marker','TEMPLATE_ID')
    require(type(info) is dict and info.get('severity')=='info','SEVERITY')
    require(d.get('type')=='http' and d.get('matched-at')==FIXTURE,'FIXTURE_SCOPE')
    require(d.get('matcher-status') is True,'MATCH_NOT_PROVEN')
    return {'classification':'OFFLINE_MARKER_PREVIEW_NOT_EXECUTION', 'raw_sha256':sha(raw),'observation':{'template_id':'day04-reference-marker','url':FIXTURE,'severity':'Info','confidence':'Tentative','method':'GET','source_tool':'nuclei','kind':'fixture_marker'},'findings':[], 'lab_admission':'BLOCKED','production':'BLOCKED/NO-GO'}

def main():
    p=argparse.ArgumentParser(); p.add_argument('archive',type=Path); a=p.parse_args()
    try:
        side=a.archive.with_suffix('.zip.sha256')
        require(a.archive.stat().st_size<=MAX and side.stat().st_size<=1024,'SIZE_LIMIT')
        print(json.dumps(audit_parser(a.archive.read_bytes(),side.read_bytes(),a.archive.name),indent=2,sort_keys=True));return 0
    except (ValueError,OSError,zipfile.BadZipFile,RuntimeError,NotImplementedError) as e:
        print('BLOCKED: '+str(e),file=sys.stderr);return 4
if __name__=='__main__':
    raise SystemExit(main())
