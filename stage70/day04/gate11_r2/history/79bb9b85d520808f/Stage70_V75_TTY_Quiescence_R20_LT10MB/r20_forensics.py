"""Independent, immutable local evidence audit. Never runs Ubuntu or ZAP."""
from __future__ import annotations

import hashlib
import io
import json
import re
import stat
import zipfile
from pathlib import Path, PurePosixPath

SHA_NEW = '1a8c4126502d06a6c0f0ac27ea3089b16fda36695421ae3a25538d47dc98b302'
SHA_PREVIOUS = '4b735370ee2e5ba0b78d7a4779071c6f87666e17069bb641f1e72fbc9cee8328'
LATEST = 'EVIDENCE/STAGE70_V75_PID_AUTORUN_20261128T093458_014550Z/'


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def validate_zip(z, *, max_files=4000, max_total=180_000_000):
    names = set()
    total = 0
    for item in z.infolist():
        n = item.filename
        path = PurePosixPath(n)
        mode = (item.external_attr >> 16) & 0xffff
        if (not n or n in names or path.is_absolute() or '..' in path.parts or
                '\\' in n or stat.S_ISLNK(mode) or item.file_size > 60_000_000):
            raise ValueError('R20_UNSAFE_ZIP')
        names.add(n)
        total += item.file_size
        if total > max_total or len(names) > max_files:
            raise ValueError('R20_ZIP_LIMIT')
    if z.testzip() is not None:
        raise ValueError('R20_CRC_FAILED')
    return names


def sha_manifest(z, names):
    count = 0
    for name in sorted(n for n in names if n.endswith('SHA256SUMS.txt')):
        base = name.rsplit('/',1)[0] if '/' in name else ''
        for line in z.read(name).decode('utf-8-sig').splitlines():
            if not line.strip():
                continue
            m = re.fullmatch(r'([a-fA-F0-9]{64})\s+\*?([^\r\n]+)', line)
            if not m:
                raise ValueError('R20_INVALID_MANIFEST')
            rel = m.group(2).strip()
            p = PurePosixPath(rel)
            if p.is_absolute() or '..' in p.parts or '\\' in rel:
                raise ValueError('R20_MANIFEST_TRAVERSAL')
            target = (base + '/' if base else '') + rel
            if target not in names or hashlib.sha256(z.read(target)).hexdigest().lower()!=m.group(1).lower():
                raise ValueError('R20_MANIFEST_SHA_MISMATCH')
            count += 1
    return count


def audit(new, old):
    if sha(new) != SHA_NEW:
        raise ValueError('R20_NEW_EVIDENCE_SHA_MISMATCH')
    if sha(old) != SHA_PREVIOUS:
        raise ValueError('R20_PREVIOUS_EVIDENCE_SHA_MISMATCH')
    with zipfile.ZipFile(new) as nz, zipfile.ZipFile(old) as oz:
        nn = validate_zip(nz)
        on = validate_zip(oz)
        if len(nn) != 239 or len(on) != 212 or not on.issubset(nn):
            raise ValueError('R20_EVIDENCE_SHAPE_OR_LOST_HISTORY')
        for n in on:
            if nz.read(n) != oz.read(n):
                raise ValueError('R20_HISTORIC_EVIDENCE_CHANGED:'+n)
        new_names = nn - on
        if len(new_names) != 27:
            raise ValueError('R20_UNEXPECTED_ADDITIONS')
        zipped = [n for n in sorted(nn) if n.endswith('.zip')]
        if len(zipped) != 12:
            raise ValueError('R20_NESTED_ZIP_COUNT_CHANGED')
        inner_manifest = 0
        for name in zipped:
            blob = nz.read(name)
            sidecar = name + '.sha256'
            if sidecar not in nn:
                raise ValueError('R20_MISSING_SIDECAR')
            match = re.fullmatch(r'([a-fA-F0-9]{64})\s+\*?([^\r\n]+)',
                                 nz.read(sidecar).decode('utf-8').strip())
            if not match or match.group(1).lower()!=hashlib.sha256(blob).hexdigest() or match.group(2).strip()!=name.rsplit('/',1)[-1]:
                raise ValueError('R20_NESTED_SHA_MISMATCH')
            with zipfile.ZipFile(io.BytesIO(blob)) as inner:
                inner_manifest += sha_manifest(inner, validate_zip(inner))
        outer_manifest = sha_manifest(nz, nn)
        if (outer_manifest, inner_manifest) != (195, 203):
            raise ValueError('R20_SHA_MANIFEST_COUNTS_CHANGED')
        status = json.loads(nz.read(LATEST+'AUTORUN_STATUS.json'))
        if not (status.get('mode') == 'review' and status.get('local_review') == 'PASS' and
                status.get('ab') == 'NOT_RUN' and status.get('day04') == 'NOT_RUN' and
                status.get('stage71') == 'NOT_OPENED' and status.get('production') == 'BLOCKED/NO-GO'):
            raise ValueError('R20_HISTORIC_REVIEW_CLASSIFICATION_CHANGED')
        exits = {}
        for key in ('source_manifest','v74_original','evidence_audit','ab_read_only_review'):
            target = LATEST + key + '.exitcode'
            if target not in nn:
                raise ValueError('R20_REVIEW_EXITCODE_MISSING')
            exits[key] = nz.read(target).decode().strip()
            if exits[key] != '0':
                raise ValueError('R20_REVIEW_FAIL')
    return {
        'schema': 'stage70-r20-independent-local-evidence-audit-v1',
        'new_sha256': SHA_NEW, 'previous_sha256': SHA_PREVIOUS,
        'zip_crc': 'PASS', 'entries': 239, 'previous_byte_exact': 212,
        'new_entries': 27, 'new_files': 26,
        'nested_zip_crc': 12, 'nested_zip_sha256': 12,
        'outer_sha256_entries': outer_manifest, 'inner_sha256_entries': inner_manifest,
        'latest_review_utc': '2026-11-28T09:34:58Z',
        'review_codes': exits, 'latest_local_review': 'PASS',
        'new_ubuntu_ab': 'NOT_RUN', 'new_post_interrupt_remote_quiescence':'UNVERIFIED',
        'operator_yes_real_mac':'NOT_VERIFIED',
        'historical_api_readiness_timeout_seconds': 180,
        'historical_url_errors': 18,
        'historical_pid_denials': 0,
        'historical_api_cause': 'UNVERIFIED_NOT_PID_PROOF',
        'historical_ctrl_c_exit_130_count': 2,
        'r9_r8_evidence_admission': 'PRESERVED_FAIL_CLOSED',
        'causality':'NOT_PROVEN', 'matrix':'BLOCKED_INCOMPLETE',
        'day04':'NOT_RUN','stage71':'NOT_OPENED',
        'stage70':'BLOCKED/NO-GO','production':'BLOCKED/NO-GO',
    }
