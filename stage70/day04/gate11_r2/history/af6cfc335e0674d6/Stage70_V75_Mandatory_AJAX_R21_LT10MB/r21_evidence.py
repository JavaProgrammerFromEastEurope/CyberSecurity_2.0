"""Read-only CRC/SHA-256 and append-only evidence provenance for R21."""
from __future__ import annotations

import hashlib
import io
import json
import re
import stat
import zipfile
from pathlib import Path, PurePosixPath

SHA_NEW = '8292cb3ca4a97e941777103c0575b34e6258d3b2c4af8de37bbda9758f9c5db8'
SHA_PREV = '1a8c4126502d06a6c0f0ac27ea3089b16fda36695421ae3a25538d47dc98b302'
NEW_PREFIXES = (
  'EVIDENCE/STAGE70_V75_PID_AUTORUN_20261128T093730_035108Z/',
  'EVIDENCE/STAGE70_V75_PID_AUTORUN_20261128T095246_380878Z/',
  'EVIDENCE/STAGE70_V75_PID_AUTORUN_20261128T095255_327646Z/',
)


def sha_bytes(blob):
    return hashlib.sha256(blob).hexdigest()


def sha_file(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):
            h.update(b)
    return h.hexdigest()


def valid_zip(z, *, max_files=5000, max_total=180_000_000):
    names=set();total=0
    for entry in z.infolist():
        n=entry.filename;path=PurePosixPath(n)
        mode=(entry.external_attr >> 16) & 0xffff
        if (not n or n in names or path.is_absolute() or '..' in path.parts or
            '\\' in n or stat.S_ISLNK(mode) or entry.file_size>60_000_000):
            raise ValueError('R21_UNSAFE_ZIP_MEMBER')
        names.add(n);total+=entry.file_size
        if len(names)>max_files or total>max_total:
            raise ValueError('R21_ARCHIVE_BOUNDS')
    if z.testzip() is not None:
        raise ValueError('R21_ZIP_CRC_FAILED')
    return names


def regulars(z):
    return {i.filename:z.read(i) for i in z.infolist()
            if not i.is_dir() and not i.filename.startswith('__MACOSX/')
            and '/._' not in i.filename}


def manifest_count(z,names):
    count=0
    for n in sorted(name for name in names if name.endswith('/SHA256SUMS.txt') or name=='SHA256SUMS.txt'):
        base=n.rsplit('/',1)[0] if '/' in n else ''
        for line in z.read(n).decode('utf-8-sig').splitlines():
            if not line.strip():continue
            m=re.fullmatch(r'([A-Fa-f0-9]{64})\s+\*?([^\r\n]+)',line)
            if m is None:raise ValueError('R21_SHA_LEDGER_SCHEMA')
            rel=m.group(2).strip();p=PurePosixPath(rel)
            if p.is_absolute() or '..' in p.parts or '\\' in rel:
                raise ValueError('R21_SHA_LEDGER_TRAVERSAL')
            target=(base+'/' if base else '')+rel
            if target not in names or sha_bytes(z.read(target)).lower()!=m.group(1).lower():
                raise ValueError('R21_SHA_LEDGER_MISMATCH')
            count+=1
    return count


def audit(new_path, old_zip_bytes):
    if sha_file(new_path)!=SHA_NEW or sha_bytes(old_zip_bytes)!=SHA_PREV:
        raise ValueError('R21_UNPINNED_EVIDENCE_INPUT')
    with zipfile.ZipFile(new_path) as z, zipfile.ZipFile(io.BytesIO(old_zip_bytes)) as old:
        nn=valid_zip(z);pn=valid_zip(old)
        if len(nn)!=320:raise ValueError('R21_NEW_EVIDENCE_ENTRY_COUNT')
        prior=regulars(old);now=regulars(z)
        if len(prior)!=227 or len(now)-len(prior)!=78:
            raise ValueError('R21_HISTORY_COUNT_CHANGED')
        if any(now.get(n)!=v for n,v in prior.items()):
            raise ValueError('R21_HISTORICAL_EVIDENCE_MUTATED')
        nested=[name for name in sorted(now) if name.endswith('.zip')]
        if len(nested)!=15:raise ValueError('R21_NESTED_ZIP_COUNT_CHANGED')
        internal=0
        for name in nested:
            sidecar=name+'.sha256'
            m=re.fullmatch(r'([A-Fa-f0-9]{64})\s+\*?([^\r\n]+)',
                           now.get(sidecar,b'').decode('utf-8','strict').strip())
            if (not m or m.group(2).strip()!=PurePosixPath(name).name or
                    m.group(1).lower()!=sha_bytes(now[name])):
                raise ValueError('R21_NESTED_SHA256_SIDECAR_MISMATCH')
            with zipfile.ZipFile(io.BytesIO(now[name])) as inner:
                internal+=manifest_count(inner,valid_zip(inner))
        outer=manifest_count(z,nn)
        if (outer,internal)!=(264,272):
            raise ValueError('R21_MANIFEST_COUNT_CHANGED')
        new_runs={}
        for prefix in NEW_PREFIXES:
            status=prefix+'AUTORUN_STATUS.json'
            if status not in nn:raise ValueError('R21_MISSING_LOCAL_REVIEW')
            state=json.loads(z.read(status))
            if not(state.get('mode')=='review' and state.get('local_review')=='PASS' and
                   state.get('ab')=='NOT_RUN' and state.get('production')=='BLOCKED/NO-GO' and
                   state.get('day04')=='NOT_RUN' and state.get('stage71')=='NOT_OPENED'):
                raise ValueError('R21_LOCAL_REVIEW_STATUS_TAMPERED')
            for k in ('source_manifest','v74_original','evidence_audit','ab_read_only_review'):
                if z.read(prefix+k+'.exitcode').strip()!=b'0':
                    raise ValueError('R21_REVIEW_EXIT_CODE_FAIL')
            new_runs[prefix.split('/')[-2]]='LOCAL_REVIEW_PASS_NO_REMOTE'
    return {
        'schema':'stage70-r21-mandatory-ajax-independent-audit-v1',
        'evidence_sha256':SHA_NEW,'previous_evidence_sha256':SHA_PREV,
        'outer_crc':'PASS','outer_entries':320,
        'prior_regular_files_byte_exact':227,'added_regular_files':78,
        'nested_zip_crc_sha256_pass':15,
        'outer_manifest_sha256_verified':outer,'nested_manifest_sha256_verified':internal,
        'new_review_runs':new_runs,'new_ubuntu_ab':'NOT_RUN',
        'new_remote_quiescence':'UNVERIFIED',
        'historic_B384_lab_controls':'TWO_OLD_RUNS_NOT_NEW_E2E',
        'independent_ajax_url_proof_in_current_upload':'NOT_PRESENT',
        'matrix':'BLOCKED_INCOMPLETE','causality':'NOT_PROVEN',
        'manual_yes_real_mac':'NOT_VERIFIED','active_scan':False,
        'day04':'NOT_RUN','stage71':'NOT_OPENED','stage70':'BLOCKED/NO-GO',
        'production':'BLOCKED/NO-GO'
    }
