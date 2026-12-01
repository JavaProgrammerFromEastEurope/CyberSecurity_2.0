#!/usr/bin/env python3
"""R20 read-only evidence and guarded manual PTY overlay on exact R19.

A live remote mode requires the exact unmodified R19->R8 admission chain.
Only the R19 in-memory run_with_pty callback is replaced by R20's safer
operator-owned process-group relay. Original bytes and gates are immutable.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import signal
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

from r20_forensics import audit, sha, validate_zip
from r20_terminal import run_with_pty, require_operator_tty

ROOT = Path(__file__).resolve().parent
PARENT = 'r19_exact.zip'
PARENT_DIR = 'Stage70_V75_Interactive_TTY_ProcessGroup_ZAP_R19_LT10MB'
QA = 'R19_QA_AND_EVIDENCE_IMMUTABLE.zip'
EVIDENCE = 'EVIDENCE(20261128-093610).zip'
PREV = 'EVIDENCE(20261128-093151).zip'
SOURCE_FILES = {'README_RU.md','Run_Stage70_V75_AJAX_R20.command',
                'r20_driver.py','r20_terminal.py','r20_forensics.py',
                'tests/test_r20.py'}
MANUAL = ['READONLY','APPLY','256','384','LAB','SNAPSHOT','YES']
STATE = 'r20_operator_state.json'
LOCK = '.r20_operator_session.lock'


def integrity():
    p = ROOT/'R20_SOURCE_SHA256.json'
    if p.is_symlink() or not p.is_file():
        raise ValueError('R20_SOURCE_MANIFEST_ABSENT')
    m = json.loads(p.read_text('utf-8'))
    if (m.get('schema') != 'stage70-r20-pinned-cumulative-v1' or
            m.get('budgets') != [256,384] or m.get('manual_consent') != MANUAL or
            m.get('stage70') != 'BLOCKED/NO-GO' or m.get('production') != 'BLOCKED/NO-GO' or
            m.get('day04') != 'NOT_RUN' or m.get('stage71') != 'NOT_OPENED' or
            m.get('active_scan') is not False or m.get('r19_remote_runtime') != 'BYTE_EXACT' or
            m.get('new_ubuntu_r20_e2e') != 'NOT_RUN' or
            set(m.get('files',{})) != SOURCE_FILES):
        raise ValueError('R20_MANIFEST_GATE_CHANGED')
    pins = {PARENT: m['r19_exact_sha256'],QA:m['r19_qa_sha256'],
            EVIDENCE:m['evidence_sha256'], PREV:m['previous_evidence_sha256']}
    pins.update(m['files'])
    for name,digest in pins.items():
        loc = ROOT.parent/name if name in (QA,EVIDENCE,PREV) else ROOT/name
        if loc.is_symlink() or not loc.is_file() or sha(loc) != digest:
            raise ValueError('R20_SOURCE_PIN_MISMATCH:'+name)
        if name.endswith('.zip'):
            if loc.stat().st_size >= 10_000_000:
                raise ValueError('R20_PACKAGE_LIMIT')
            with zipfile.ZipFile(loc) as z:
                validate_zip(z,max_files=4500)
    with zipfile.ZipFile(ROOT/PARENT) as z:
        if PARENT_DIR+'/r19_driver.py' not in z.namelist():
            raise ValueError('R20_EXACT_R19_SOURCE_MISSING')
    return m


def safe_extract(path, dest):
    with zipfile.ZipFile(path) as z:
        validate_zip(z,max_files=4500)
        for info in z.infolist():
            p = PurePosixPath(info.filename)
            target = dest.joinpath(*p.parts)
            if info.is_dir():
                target.mkdir(parents=True,exist_ok=True)
                continue
            target.parent.mkdir(parents=True,exist_ok=True)
            with z.open(info) as inp, target.open('xb') as out:
                shutil.copyfileobj(inp,out)


def state_write(directory, state):
    """Durable, non-secret local admission state; never proof of remote safety."""
    if state not in ('UNVERIFIED_BEFORE_REMOTE_ACTION','UNVERIFIED_AFTER_ATTEMPT',
                     'UNVERIFIED_AFTER_INTERRUPT','LOCAL_AUDIT_ONLY_NOT_REUSABLE'):
        raise ValueError('R20_INVALID_ADMISSION_STATE')
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError('R20_UNSAFE_STATE_DIRECTORY')
    payload = (json.dumps({'schema':'stage70-r20-operator-admission-v1',
                           'state':state, 'production':'BLOCKED/NO-GO',
                           'reusable_remote_quiescence_proof':False,
                           'automatic_yes':False},sort_keys=True)+'\n').encode()
    fd,path = tempfile.mkstemp(prefix='.r20_state_',dir=directory)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'wb') as out:
            out.write(payload)
            out.flush()
            os.fsync(out.fileno())
        os.replace(path,directory/STATE)
        dfd = os.open(directory,os.O_RDONLY)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    finally:
        if os.path.exists(path):os.unlink(path)


def restored_r19_run(mode):
    # Both immutable ZIPs are restored only to a short-lived temp work tree.
    with tempfile.TemporaryDirectory(prefix='r20_restored_r19_') as td:
        d = Path(td)
        safe_extract(ROOT/PARENT,d)
        safe_extract(ROOT.parent/QA,d)
        r19 = d/PARENT_DIR
        if not (r19/'r19_driver.py').is_file():
            raise ValueError('R20_PINNED_R19_MISSING')
        if mode in ('remote-audit','paired-diagnostic'):
            # NO non-interactive fallback; an operator must type into a real TTY.
            require_operator_tty()
            sys.path.insert(0,str(r19))
            try:
                import r19_driver
                r19_driver.integrity()  # Includes immutable r18/QA/terminal CRC/SHA.
                r19_driver.run_with_pty = run_with_pty
                return r19_driver.main(['--mode',mode])
            finally:
                sys.path.remove(str(r19))
                for key in ('r19_driver','r19_terminal','r19_readiness'):
                    sys.modules.pop(key,None)
        # For local review, execute exact R19 without injected module state.
        proc = subprocess.run([sys.executable,'-W','error::ResourceWarning',
                    '-W','error::DeprecationWarning','r19_driver.py','--mode',mode],
                    cwd=r19,check=False)
        return proc.returncode


def remote_dispatch(mode):
    # Lock is in the actual R20 operator folder; unlike a temporary per-run
    # lock this serializes *all* concurrent invocations from this copy.
    fd = os.open(ROOT.parent/LOCK, os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    old_term = signal.getsignal(signal.SIGTERM)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require_operator_tty()
        state_write(ROOT.parent,'UNVERIFIED_BEFORE_REMOTE_ACTION')
        signal.signal(signal.SIGTERM,lambda s,f: (_ for _ in ()).throw(KeyboardInterrupt()))
        try:
            result = restored_r19_run(mode)
            # Even a successful point-in-time audit is NOT a durable permission
            # for later paired testing. The inherited paired mode runs its OWN
            # new remote-audit and manual READONLY admission immediately before.
            state_write(ROOT.parent,'LOCAL_AUDIT_ONLY_NOT_REUSABLE' if mode=='remote-audit' and result==0
                        else 'UNVERIFIED_AFTER_ATTEMPT')
            return result
        except KeyboardInterrupt:
            state_write(ROOT.parent,'UNVERIFIED_AFTER_INTERRUPT')
            raise
    finally:
        signal.signal(signal.SIGTERM,old_term)
        os.close(fd)


def main(argv=None):
    ap=argparse.ArgumentParser(description='R20 immutable R19, read-only forensic + manual PTY')
    ap.add_argument('--mode',choices=('integrity','audit','review','remote-audit','paired-diagnostic'),default='review')
    mode=ap.parse_args(argv).mode
    integrity()
    print('[R20] BYTE_EXACT_R19_R9_LINEAGE_AND_EVIDENCE_CRC_SHA256_PASS',flush=True)
    if mode=='integrity':return 0
    evidence=audit(ROOT.parent/EVIDENCE,ROOT.parent/PREV)
    print('[R20_EVIDENCE] '+json.dumps(evidence,sort_keys=True),flush=True)
    if mode=='audit':return 0
    if mode in ('remote-audit','paired-diagnostic'):
        print('[R20] OPERATOR_OWNED_TTY. NO AUTOMATED YES. POST_INTERRUPT_REMOTE_UNVERIFIED.',flush=True)
        return remote_dispatch(mode)
    print('[R20] LOCAL_READ_ONLY_REVIEW_NO_REMOTE_CLAIM',flush=True)
    return restored_r19_run(mode)


if __name__=='__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print('[R20] INTERRUPTED_LOCAL_GROUP_REAP_ATTEMPTED; REMOTE_QUIESCENCE_UNVERIFIED',file=sys.stderr,flush=True)
        raise SystemExit(130)
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,zipfile.BadZipFile,BlockingIOError) as exc:
        print('[R20] BLOCKED '+type(exc).__name__+': '+str(exc),file=sys.stderr,flush=True)
        raise SystemExit(4)
