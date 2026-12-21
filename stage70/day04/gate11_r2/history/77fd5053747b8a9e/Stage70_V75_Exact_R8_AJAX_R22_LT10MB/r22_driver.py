#!/usr/bin/env python3
"""R22 SHA-pinned R8 evidence forwarding into an *unchanged* R21 cumulative runner.

Read-only/integrity modes never access the lab. Remote uses an opt-in hook in
this run's private Python child to supply the original R8 input to the original
R9 audit; all later gates and seven human prompts remain authoritative.
"""
from __future__ import annotations
import argparse,contextlib,fcntl,hashlib,io,json,os,shutil,signal,subprocess,sys,tempfile,zipfile
from pathlib import Path,PurePosixPath
from r22_evidence import (sha,sha_file,checked,restore_original_r8,
                          original_r8_audit,PIN_R8,R8_FILENAME)

ROOT=Path(__file__).resolve().parent
PARENT='r21_exact.zip'
PARENT_DIR='Stage70_V75_Mandatory_AJAX_R21_LT10MB'
QA='R21_QA_AND_EVIDENCE_IMMUTABLE.zip'
AUDITOR='r8_evidence_audit_original.py'
TERMINALS=('TERMINAL_R21_20261128_101657.md','TERMINAL_R21_2.md')
R9_REFERENCES=('UPSTREAM_READONLY_R9/r9_launcher.py','UPSTREAM_READONLY_R9/r9_inner_patch.py','UPSTREAM_READONLY_R9/r9_runtime_patch.py')
PIN_R21='af6cfc335e0674d6783caaedc719fa2916d8f3d886f6d71d34cdbbab35726d15'
PIN_R21_QA='1e9d220ec0518dcac700a22197e4be3768ef1c985fd03d1303b45f38a3e33b35'
SOURCES=('README_RU.md','Run_Stage70_V75_AJAX_R22.command','r22_driver.py',
         'r22_evidence.py','r22_hook.py','r22_sitecustomize.py','tests/test_r22.py')
MANUAL=['READONLY','APPLY','256','384','LAB','SNAPSHOT','YES']

def integrity():
 p=ROOT/'R22_SOURCE_SHA256.json'
 if p.is_symlink() or not p.is_file():raise ValueError('R22_MANIFEST_ABSENT')
 m=json.loads(p.read_text('utf-8'))
 if (m.get('schema')!='stage70-r22-exact-r8-evidence-forwarding-v1' or
     m.get('original_r21')!='BYTE_EXACT_UNMODIFIED' or
     m.get('original_r8_audit')!='MANDATORY_UNCHANGED' or
     m.get('manual_consent')!=MANUAL or m.get('budgets')!=[256,384] or
     m.get('ajax')!='REQUIRED_FOR_SUCCESS_NOT_AFTER_FAIL_CLOSED' or
     m.get('active_scan') is not False or
     m.get('stage70')!='BLOCKED/NO-GO' or m.get('production')!='BLOCKED/NO-GO' or
     m.get('day04')!='NOT_RUN' or m.get('stage71')!='NOT_OPENED' or
     m.get('new_ubuntu_e2e')!='NOT_RUN' or
     set(m.get('files',{}))!=set(SOURCES) or
     m.get('r21_exact_sha256')!=PIN_R21 or m.get('r21_qa_sha256')!=PIN_R21_QA or
     m.get('r8_evidence_sha256')!=PIN_R8 or
     set(m.get('terminals',{}))!=set(TERMINALS) or
     set(m.get('r9_references',{}))!=set(R9_REFERENCES)):
  raise ValueError('R22_SECURITY_OR_MANIFEST_CHANGED')
 pins={PARENT:PIN_R21,QA:PIN_R21_QA,R8_FILENAME:PIN_R8,AUDITOR:m['r8_auditor_sha256']}
 pins.update(m['files']);pins.update(m['terminals']);pins.update(m['r9_references'])
 for name,digest in pins.items():
  path=ROOT/name if name in SOURCES or name==PARENT else ROOT.parent/name
  if path.is_symlink() or not path.is_file() or sha_file(path)!=digest:
   raise ValueError('R22_SHA256_OR_FILE_MISSING:'+name)
  if name.endswith('.zip'):
   if path.stat().st_size>=10_000_000:raise ValueError('R22_COMPONENT_SIZE_LIMIT')
   with zipfile.ZipFile(path) as z:checked(z)
 with zipfile.ZipFile(ROOT/PARENT) as z:
  if PARENT_DIR+'/r21_driver.py' not in z.namelist() or PARENT_DIR+'/r20_exact.zip' not in z.namelist():
   raise ValueError('R22_EXACT_R21_SOURCE_CHAIN_MISSING')
 restored,trace=restore_original_r8(ROOT.parent/QA)
 if sha(restored)!=PIN_R8 or restored!=(ROOT.parent/R8_FILENAME).read_bytes():
  raise ValueError('R22_R8_ARTIFACT_NOT_BYTE_EXACT_IN_QA')
 return m,trace

def audit():
 m,trace=integrity()
 with tempfile.TemporaryDirectory(prefix='r22_readonly_original_r8_') as td:
  orig=original_r8_audit((ROOT.parent/R8_FILENAME).read_bytes(),ROOT.parent/AUDITOR,Path(td))
 return {'schema':'stage70-r22-r8-exact-restoration-audit-v1',
         'r8_filename':R8_FILENAME,'r8_sha256':PIN_R8,'r8_original_audit':orig,
         'r8_historical_qa_levels':trace,
         'r10_original_callsite':'m.run_inner(mode) WITHOUT r8_evidence',
         'r22_remote_change':'IN_MEMORY_ARGUMENT_FORWARDING_ONLY_ORIGINAL_R8_AUDIT_PRESERVED',
         'human_prompts':MANUAL,'new_remote_quiescence':'UNVERIFIED',
         'new_ubuntu_e2e':'NOT_RUN','manual_yes':'NOT_AUTOMATED',
         'matrix':'BLOCKED_INCOMPLETE','causality':'NOT_PROVEN',
         'stage70':'BLOCKED/NO-GO','production':'BLOCKED/NO-GO',
         'day04':'NOT_RUN','stage71':'NOT_OPENED'}

def extract(path:Path,dest:Path):
 with zipfile.ZipFile(path) as z:
  checked(z)
  for info in z.infolist():
   target=dest.joinpath(*PurePosixPath(info.filename).parts)
   if info.is_dir():target.mkdir(parents=True,exist_ok=True);continue
   target.parent.mkdir(parents=True,exist_ok=True)
   with z.open(info) as inp,target.open('xb') as out:shutil.copyfileobj(inp,out)

@contextlib.contextmanager
def operator_lock(mode):
 """One stable, local, non-reentrant remote admission lock per extracted R22.

 This lock does NOT replace the inherited VM / R19 / R20 locks; it prevents
 concurrent R22 sessions from one release folder before any SSH operation.
 """
 if mode not in ('remote-audit','paired-diagnostic'):
  yield
  return
 path=ROOT/'.r22_remote_admission.lock'
 fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
 try:
  try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:raise ValueError('R22_CONCURRENT_REMOTE_ADMISSION_BLOCKED')
  yield
 finally:
  os.close(fd)

def _wait_reap(child):
 try:return child.wait(timeout=4)
 except subprocess.TimeoutExpired:
  child.terminate()
  try:return child.wait(timeout=4)
  except subprocess.TimeoutExpired:
   child.kill();return child.wait()

def verify_remote_startup_hook(env, r9_path):
 """Mandatory, no-network child Python startup proof before any remote action.

 A different system sitecustomize can mask a PYTHONPATH hook; in that case
 FAIL CLOSED rather than silently proceeding with an absent R8 argument.
 """
 r9_path=Path(r9_path)
 script=(
  "import hashlib,importlib.util,os,sys\n"
  "from pathlib import Path\n"
  "import r22_hook\n"
  "assert r22_hook._installed, 'R22_STARTUP_HOOK_NOT_INSTALLED'\n"
  "p=Path(sys.argv[1])\n"
  "assert p.name=='r9_launcher.py' and p.is_file()\n"
  "sys.path.insert(0,str(p.parent))\n"
  "spec=importlib.util.spec_from_file_location(r22_hook.NAME,p)\n"
  "assert spec is not None and spec.loader is not None\n"
  "m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)\n"
  "assert getattr(m.run_inner,'_r22_verified_forwarding',False)\n"
  "assert os.environ.get('R22_VERIFIED_R8_EVIDENCE')\n"
  "e=Path(os.environ['R22_VERIFIED_R8_EVIDENCE'])\n"
  "assert e.is_file() and hashlib.sha256(e.read_bytes()).hexdigest()==r22_hook.EXPECTED_R8\n"
  "print('R22_STARTUP_HOOK_AND_PINNED_R9_R8_PROBE_PASS')\n"
 )
 cmd=[sys.executable,'-W','error::ResourceWarning','-W',
      'error::DeprecationWarning','-c',script,str(r9_path)]
 result=subprocess.run(cmd,env=env,capture_output=True,text=True,timeout=20)
 if result.returncode or 'R22_STARTUP_HOOK_AND_PINNED_R9_R8_PROBE_PASS' not in result.stdout:
  raise ValueError('R22_REMOTE_STARTUP_HOOK_NOT_VERIFIED_NO_SSH')
 return True

def run_parent(mode,extra=()):
 if mode in ('remote-audit','paired-diagnostic'):
  if not (os.isatty(0) and os.isatty(1)):
   raise ValueError('R22_REAL_HUMAN_TTY_REQUIRED_NO_AUTOMATED_YES')
  for key in ('R22_VERIFIED_R8_EVIDENCE','R22_HOOK_ACTIVE'):
   if key in os.environ:raise ValueError('R22_ENVIRONMENT_PRESET_REFUSED:'+key)
 # No remote action until original R8 evidence has been fully audited.
 with operator_lock(mode):
  with tempfile.TemporaryDirectory(prefix='r22_exact_r21_') as td:
   d=Path(td)
   extract(ROOT/PARENT,d)
   extract(ROOT.parent/QA,d)
   source=d/PARENT_DIR
   if not (source/'r21_driver.py').is_file():raise ValueError('R22_IMMUTABLE_R21_NOT_RESTORED')
   env=os.environ.copy();env['PYTHONDONTWRITEBYTECODE']='1'
   if mode in ('remote-audit','paired-diagnostic'):
    evidence=d/R8_FILENAME
    raw_r8=(ROOT.parent/R8_FILENAME).read_bytes()
    if evidence.is_symlink():raise ValueError('R22_EXTRACTED_R8_SYMLINK_REFUSED_NO_SSH')
    if evidence.exists():
     # Robust against a future exact-QA extraction that already has R8.
     # Never overwrite: require pinned bytes and audit separately.
     if not evidence.is_file() or sha_file(evidence)!=PIN_R8:
      raise ValueError('R22_EXTRACTED_R8_MISMATCH_NO_SSH')
     scratch=d/'r22_private_original_r8_audit';scratch.mkdir(mode=0o700)
     original_r8_audit(raw_r8,ROOT.parent/AUDITOR,scratch)
    else:
     # Current immutable R21 QA lacks root R8; original R8 auditor creates it
     # with exclusive-create, full hash/CRC checks and immutable result gate.
     original_r8_audit(raw_r8,ROOT.parent/AUDITOR,d)
    if evidence.is_symlink() or not evidence.is_file() or sha_file(evidence)!=PIN_R8:
     raise ValueError('R22_FINAL_R8_PIN_FAILED_NO_SSH')
    hook=d/'r22_private_hook';hook.mkdir(mode=0o700)
    for from_name,to_name in (('r22_hook.py','r22_hook.py'),('r22_sitecustomize.py','sitecustomize.py')):
     shutil.copyfile(ROOT/from_name,hook/to_name)
    env['PYTHONPATH']=str(hook)
    env['R22_VERIFIED_R8_EVIDENCE']=str(evidence)
    verify_remote_startup_hook(env,ROOT.parent/'UPSTREAM_READONLY_R9/r9_launcher.py')
    print('[R22] EXACT_R8_SHA_AND_ORIGINAL_AUDITOR_PASS; IN_MEMORY_R9_FORWARDING; HUMAN_ONLY',flush=True)
    print('[R22] ALL_REMOTE_ACTIONS_GATED_BY_UNMODIFIED_R21_R20_R19_AND_ORIGINAL_R8',flush=True)
   elif mode=='review':
    home=d/'r22_review_isolated_home';home.mkdir(mode=0o700)
    env['HOME']=str(home)
   cmd=[sys.executable,'-W','error::ResourceWarning','-W','error::DeprecationWarning',
        'r21_driver.py','--mode',mode,*extra]
   with subprocess.Popen(cmd,cwd=source,env=env) as child:
    try:return child.wait(timeout=360 if mode=='review' else None)
    except subprocess.TimeoutExpired:
     _wait_reap(child);raise ValueError('R22_R21_REVIEW_TIMEOUT')
    except KeyboardInterrupt:
     try:child.send_signal(signal.SIGINT)
     except ProcessLookupError:pass
     _wait_reap(child)
     print('[R22] CTRL_C_EXIT130; REMOTE_QUIESCENCE_UNVERIFIED_REAUDIT_REQUIRED',file=sys.stderr,flush=True)
     return 130

def main(argv=None):
 p=argparse.ArgumentParser(description='R22 exact SHA-pinned R8 evidence recovery and unchanged cumulative remote admission')
 p.add_argument('--mode',choices=('integrity','audit','review','r8-preflight','remote-audit','paired-diagnostic','verify-trial'),default='review')
 p.add_argument('--trial-json');p.add_argument('--messages-json');p.add_argument('--arm',choices=('A','B'));p.add_argument('--replicate',type=int)
 a=p.parse_args(argv)
 m,trace=integrity();print('[R22] R21, R9–R20, all QA, R8 artifact, source SHA/CRC PASS',flush=True)
 if a.mode=='integrity':return 0
 r=audit();print('[R22_R8_EVIDENCE] '+json.dumps(r,sort_keys=True),flush=True)
 if a.mode in ('audit','r8-preflight'):return 0
 if a.mode=='review':
  print('[R22] LOCAL REVIEW: original R21; no SSH or scan',flush=True)
 if a.mode=='verify-trial':
  if not all((a.trial_json,a.messages_json,a.arm,a.replicate)):raise ValueError('R22_EXPLICIT_REAL_TRIAL_FILES_REQUIRED')
  return run_parent('verify-trial',('--trial-json',a.trial_json,'--messages-json',a.messages_json,'--arm',a.arm,'--replicate',str(a.replicate)))
 return run_parent(a.mode)

if __name__=='__main__':
 try:raise SystemExit(main())
 except KeyboardInterrupt:
  print('[R22] INTERRUPTED, REMOTE_QUIESCENCE_UNVERIFIED',file=sys.stderr,flush=True)
  raise SystemExit(130)
 except (ValueError,TypeError,KeyError,OSError,RuntimeError,zipfile.BadZipFile) as exc:
  print('[R22] BLOCKED '+type(exc).__name__+': '+str(exc),file=sys.stderr,flush=True)
  raise SystemExit(4)
