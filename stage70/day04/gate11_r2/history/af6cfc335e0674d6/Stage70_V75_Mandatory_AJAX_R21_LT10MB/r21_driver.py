#!/usr/bin/env python3
"""R21 cumulative mandatory-AJAX contract + immutable R20 manual runner.

The original R20->R10 gate alone controls live lab actions. R21 is an
independent, stricter offline attestor. No new direct network or scan code.
"""
from __future__ import annotations
import argparse
import io
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

from r21_ajax_contract import MANUAL, matrix_gate, validate_trial
from r21_evidence import sha_file,sha_bytes,valid_zip,audit

ROOT=Path(__file__).resolve().parent
PARENT='r20_exact.zip'
PARENT_DIR='Stage70_V75_TTY_Quiescence_R20_LT10MB'
QA='R20_QA_AND_EVIDENCE_IMMUTABLE.zip'
EVIDENCE='EVIDENCE(20261128-095408).zip'
PROTOCOL='Stage70_V75_Remote_Manual_AJAX_Audit_20261128.md'
PROTOCOL_JSON='Stage70_V75_Remote_Manual_AJAX_Audit_20261128.json'
REFERENCES=('UPSTREAM_READONLY_REFERENCES/r10_runtime_patch.py',
            'UPSTREAM_READONLY_REFERENCES/r9_runtime_patch.py')
FILES={'README_RU.md','Run_Stage70_V75_AJAX_R21.command',
       'r21_driver.py','r21_evidence.py','r21_ajax_contract.py',
       'tests/test_r21.py'}


def integrity():
    path=ROOT/'R21_SOURCE_SHA256.json'
    if path.is_symlink() or not path.is_file():raise ValueError('R21_MISSING_SOURCE_MANIFEST')
    m=json.loads(path.read_text('utf-8'))
    if (m.get('schema')!='stage70-r21-pinned-cumulative-ajax-contract-v1' or
        m.get('budgets')!=[256,384] or m.get('manual_consent')!=list(MANUAL) or
        m.get('ajax_mandatory_for_success') is not True or
        m.get('positive_B_pid_denials')!=0 or
        m.get('r20_remote_runner')!='EXACT_UNMODIFIED' or
        m.get('active_scan') is not False or
        m.get('stage70')!='BLOCKED/NO-GO' or m.get('production')!='BLOCKED/NO-GO' or
        m.get('day04')!='NOT_RUN' or m.get('stage71')!='NOT_OPENED' or
        m.get('new_ubuntu_r21_e2e')!='NOT_RUN' or
        set(m.get('files',{}))!=FILES or
        set(m.get('read_only_references',{}))!=set(REFERENCES)):
        raise ValueError('R21_SOURCE_MANIFEST_OR_SECURITY_POLICY_TAMPERED')
    pins={PARENT:m['r20_exact_sha256'],QA:m['r20_qa_exact_sha256'],
          EVIDENCE:m['new_evidence_sha256'],PROTOCOL:m['protocol_md_sha256'],
          PROTOCOL_JSON:m['protocol_json_sha256']}
    pins.update(m['files']);pins.update(m['read_only_references'])
    for name,pinned in pins.items():
        loc=ROOT/name if name in FILES or name==PARENT else ROOT.parent/name
        if loc.is_symlink() or not loc.is_file() or sha_file(loc)!=pinned:
            raise ValueError('R21_SHA256_PIN_MISMATCH:'+name)
        if name.endswith('.zip'):
            if loc.stat().st_size>=10_000_000:raise ValueError('R21_ZIP_SIZE_LIMIT')
            with zipfile.ZipFile(loc) as z:valid_zip(z)
    with zipfile.ZipFile(ROOT/PARENT) as z:
        if PARENT_DIR+'/r20_driver.py' not in z.namelist():
            raise ValueError('R21_MISSING_R20_RUNNER')
        if PARENT_DIR+'/r19_exact.zip' not in z.namelist():
            raise ValueError('R21_MISSING_R19_HISTORY')
    return m


def safe_extract(path,dest):
    with zipfile.ZipFile(path) as z:
        valid_zip(z)
        for entry in z.infolist():
            target=dest.joinpath(*PurePosixPath(entry.filename).parts)
            if entry.is_dir():
                target.mkdir(parents=True,exist_ok=True)
                continue
            target.parent.mkdir(parents=True,exist_ok=True)
            with z.open(entry) as src,target.open('xb') as dst:
                shutil.copyfileobj(src,dst)


def old_evidence():
    with zipfile.ZipFile(ROOT.parent/QA) as z:
        valid_zip(z)
        return z.read('EVIDENCE(20261128-093610).zip')


def evidence_audit():
    return audit(ROOT.parent/EVIDENCE,old_evidence())


def run_parent(mode):
    if mode in ('remote-audit','paired-diagnostic'):
        # Fail before any parent startup on a headless client.
        if not(os.isatty(0) and os.isatty(1)):
            raise ValueError('R21_REAL_OPERATOR_TTY_REQUIRED')
    with tempfile.TemporaryDirectory(prefix='r21_exact_r20_') as td:
        d=Path(td)
        safe_extract(ROOT/PARENT,d)
        safe_extract(ROOT.parent/QA,d)
        source=d/PARENT_DIR
        if not (source/'r20_driver.py').is_file():
            raise ValueError('R21_PARENT_MISSING')
        # stdin, stdout, stderr inherited: R20's own foreground PTY reads the
        # user's real keystrokes, never programmatically generated answers.
        # No shell, auto-YES, REMOTE environment overrides, privileged commands or
        # changes to the immutable R20/R19/R10/R9 runtime.
        cmd=[sys.executable,'-W','error::ResourceWarning',
             '-W','error::DeprecationWarning','r20_driver.py','--mode',mode]
        env=None
        if mode=='review':
            # Local-only QA isolation; never change remote lab environment.
            home=d/'review-isolated-home'
            home.mkdir(mode=0o700)
            env=os.environ.copy()
            env['HOME']=str(home)
            env['PYTHONDONTWRITEBYTECODE']='1'
        with subprocess.Popen(cmd,cwd=source,env=env) as child:
            try:
                code=child.wait(timeout=310 if mode=='review' else None)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:child.wait(timeout=3)
                except subprocess.TimeoutExpired:child.kill();child.wait()
                raise ValueError('R21_INHERITED_REVIEW_TIMEOUT')
            except KeyboardInterrupt:
                # Local interruption is NOT proof of remote quiescence. R20
                # retains independent PTY/process-group shutdown semantics.
                try:child.send_signal(signal.SIGINT)
                except ProcessLookupError:pass
                try:child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.terminate()
                    try:child.wait(timeout=3)
                    except subprocess.TimeoutExpired:child.kill();child.wait()
                print('[R21] POST_INTERRUPT_REMOTE_QUIESCENCE_UNVERIFIED',
                      file=sys.stderr,flush=True)
                return 130
            if mode=='paired-diagnostic':
                print('[R21] ORIGINAL_R10_OBSERVATION_ONLY; R21_NOT_PROMOTING_REMOTE_PASS',flush=True)
            return code


def main(argv=None):
    p=argparse.ArgumentParser(description='R21 read-only mandatory AJAX proof and original R20 laboratory gate')
    p.add_argument('--mode',choices=('integrity','audit','review','verify-trial','remote-audit','paired-diagnostic'),default='review')
    p.add_argument('--trial-json',type=Path)
    p.add_argument('--messages-json',type=Path)
    p.add_argument('--matrix-json',type=Path)
    p.add_argument('--arm',choices=('A','B'))
    p.add_argument('--replicate',type=int)
    a=p.parse_args(argv)
    integrity()
    print('[R21] IMMUTABLE_R20_R9_SOURCE_CRC_SHA256_PASS; ALL_MANUAL_CONSENTS_UNCHANGED',flush=True)
    if a.mode=='integrity':return 0
    report=evidence_audit()
    print('[R21_EVIDENCE] '+json.dumps(report,sort_keys=True),flush=True)
    if a.mode=='audit':return 0
    if a.mode=='verify-trial':
        if not (a.trial_json and a.messages_json and a.arm and a.replicate):
            raise ValueError('R21_EXPLICIT_OFFLINE_PROOF_REQUIRED')
        trial=json.loads(a.trial_json.read_text('utf-8'))
        proofs=json.loads(a.messages_json.read_text('utf-8'))
        result=validate_trial(trial,a.arm,a.replicate,proofs)
        if a.matrix_json:
            matrix=matrix_gate(json.loads(a.matrix_json.read_text('utf-8')))
            result['matrix']=matrix
            if matrix['admission']!='OBSERVATIONS_COMPLETE_NOT_PRODUCTION':
                raise ValueError('R21_24_CELL_GATE_INCOMPLETE')
        print('[R21_OFFLINE_CONTRACT_NOT_AUTHENTICATED_LAB_EVIDENCE] '+json.dumps(result,sort_keys=True),flush=True)
        return 0
    if a.mode=='review':
        print('[R21] READ_ONLY_CONTRACT_AJAX_MANDATORY, R9_ID_URL_PROOF, SECOND_PASSIVE, B_384_ZERO_DENIAL; NO_REMOTE',flush=True)
    else:
        print('[R21] EXACT_R20_REMOTE_DELEGATION, ORIGINAL_R8_ADMISSION, FRESH_REMOTE_AUDIT, HUMAN_TYPED_YES',flush=True)
    return run_parent(a.mode)

if __name__=='__main__':
    try:raise SystemExit(main())
    except KeyboardInterrupt:
        print('[R21] CTRL_C_EXIT130; REMOTE_QUIESCENCE_UNVERIFIED',file=sys.stderr,flush=True)
        raise SystemExit(130)
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,zipfile.BadZipFile) as exc:
        print('[R21] BLOCKED '+type(exc).__name__+': '+str(exc),file=sys.stderr,flush=True)
        raise SystemExit(4)
