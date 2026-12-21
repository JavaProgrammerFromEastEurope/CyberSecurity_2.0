#!/usr/bin/env python3
"""R19 immutable R18 façade; gated foreground PTY and historical read-only audit."""
from __future__ import annotations
import argparse,fcntl,hashlib,json,os,shutil,stat,subprocess,sys,tempfile,zipfile
from pathlib import Path,PurePosixPath
from r19_readiness import checked,investigate,sha_file
from r19_terminal import run_with_pty
ROOT=Path(__file__).resolve().parent
PARENT='r18_exact.zip'
PARENT_DIR='Stage70_V75_PID_Counter_Boundary_AJAX_R18_LT10MB'
QA='R18_QA_AND_EVIDENCE_IMMUTABLE.zip'
EVIDENCE='EVIDENCE(20261127-214736).zip'
TERMINAL='TERMINAL(20261127-214756).md'
AUDIT='QA/R18_EVIDENCE_214736_AUDIT_IMMUTABLE.json'
FILE_NAMES={'README_RU.md','Run_Stage70_V75_AJAX_R19.command','r19_driver.py',
            'r19_readiness.py','r19_terminal.py','tests/test_r19.py'}

def integrity():
    mpath=ROOT/'R19_SOURCE_SHA256.json'
    if mpath.is_symlink() or not mpath.is_file():raise ValueError('R19_SOURCE_MANIFEST_MISSING')
    m=json.loads(mpath.read_text('utf-8'))
    if (m.get('schema')!='stage70-r19-immutable-source-v1' or
        m.get('budgets')!=[256,384] or m.get('stage70')!='BLOCKED/NO-GO' or
        m.get('production')!='BLOCKED/NO-GO' or m.get('day04')!='NOT_RUN' or
        m.get('stage71')!='NOT_OPENED' or m.get('active_scan') is not False or
        m.get('manual_consent')!=['READONLY','APPLY','256','384','LAB','SNAPSHOT','YES'] or
        set(m.get('files',{}))!=FILE_NAMES):raise ValueError('R19_GATE_OR_MANIFEST_CHANGED')
    allpins={PARENT:m['exact_r18_sha256'],QA:m['exact_r18_qa_sha256'],
        EVIDENCE:m['evidence_sha256'],TERMINAL:m['terminal_sha256'],AUDIT:m['audit_sha256']}
    allpins.update(m['files'])
    for filename,digest in allpins.items():
        path=ROOT.parent/filename if filename in (QA,EVIDENCE,TERMINAL) or filename==AUDIT else ROOT/filename
        if path.is_symlink() or not path.is_file() or sha_file(path)!=digest:raise ValueError('R19_SHA256_MISMATCH:'+filename)
        if filename.endswith('.zip'):
            if path.stat().st_size>=10_000_000:raise ValueError('R19_LT10MB_EXCEEDED')
            with zipfile.ZipFile(path) as z:checked(z,max_entries=4000,max_total=180_000_000)
    with zipfile.ZipFile(ROOT/PARENT) as z:
        ns=set(z.namelist());key=PARENT_DIR+'/r18_driver.py'
        if key not in ns:raise ValueError('R19_PARENT_NOT_EXACT_R18')
        # Verification of the inherited internal R17 archive is performed by
        # the exact R18's own integrity() during delegated review.
    return m

def safe_extract(path,dest):
    with zipfile.ZipFile(path) as z:
        checked(z,max_entries=4000,max_total=180_000_000)
        for item in z.infolist():
            p=PurePosixPath(item.filename)
            target=dest.joinpath(*p.parts)
            if item.is_dir():target.mkdir(parents=True,exist_ok=True);continue
            target.parent.mkdir(parents=True,exist_ok=True)
            with z.open(item) as rd,target.open('xb') as wr:shutil.copyfileobj(rd,wr)

def readonly_review(mode):
    with tempfile.TemporaryDirectory(prefix='r19_immutable_r18_') as td:
        d=Path(td)
        safe_extract(ROOT/PARENT,d)
        safe_extract(ROOT.parent/QA,d)
        r18=d/PARENT_DIR
        if not (r18/'r18_driver.py').is_file():raise ValueError('R19_EXACT_R18_DRIVER_MISSING')
        args=['r18_driver.py','--mode',mode]
        if mode in ('remote-audit','paired-diagnostic'):
            # A locked local serialized session; no parallel R19 from same copy.
            lock=ROOT.parent/'.r19_local_admission.lock'
            fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                if mode=='paired-diagnostic':
                    print('[R19] MANDATORY_FRESH_REMOTE_QUIESCENCE_AUDIT; ENTER READONLY MANUALLY',flush=True)
                    before=run_with_pty(['r18_driver.py','--mode','remote-audit'],r18,'remote-audit')
                    print('[R19] PRE_ADMISSION '+json.dumps(before,sort_keys=True),flush=True)
                    if before['exit_code'] or before['interrupted'] or not before['remote_quiescence_marker']:
                        raise ValueError('R19_REMOTE_QUIESCENCE_REQUIRED_BEFORE_PAIRED')
                result=run_with_pty(args,r18,mode)
                print('[R19] RUN_STATUS '+json.dumps(result,sort_keys=True),flush=True)
                return result['exit_code']
            finally:
                os.close(fd)
        print('[R19] EXACT_R18_DELEGATED_'+mode.upper()+' INHERITED_GATE_UNCHANGED',flush=True)
        # Use inherited stdin/out/err, not subprocess pipes. Avoid PIPE-buffer
        # deadlocks, and always wait; no streaming stdout secrets saved.
        return subprocess.run([sys.executable,'-W','error::ResourceWarning',
            '-W','error::DeprecationWarning',*args],cwd=r18,check=False).returncode

def main(argv=None):
    ap=argparse.ArgumentParser(description='R19 immutable R18, TTY consent and read-only fault attribution')
    ap.add_argument('--mode',choices=('integrity','audit','review','remote-audit','paired-diagnostic'),default='review')
    mode=ap.parse_args(argv).mode
    integrity()
    print('[R19] Exact R18 + immutable QA/evidence/terminal, SHA-256 and ZIP CRC PASS',flush=True)
    if mode=='integrity':return 0
    facts=investigate(ROOT.parent/EVIDENCE,ROOT.parent/TERMINAL,ROOT.parent/AUDIT)
    print('[R19_FORENSICS] '+json.dumps(facts,sort_keys=True),flush=True)
    if mode=='audit':return 0
    if mode in ('remote-audit','paired-diagnostic'):
        print('[R19] REAL_TERMINAL_REQUIRED, NO AUTOMATED YES, exact R8 evidence gate preserved',flush=True)
    return readonly_review(mode)

if __name__=='__main__':
    try:raise SystemExit(main())
    except KeyboardInterrupt:
        print('[R19] INTERRUPTED remote quiescence UNVERIFIED',file=sys.stderr,flush=True)
        raise SystemExit(130)
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,zipfile.BadZipFile,BlockingIOError) as e:
        print('[R19] BLOCKED '+type(e).__name__+': '+str(e),file=sys.stderr,flush=True)
        raise SystemExit(4)
