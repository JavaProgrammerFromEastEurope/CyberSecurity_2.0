#!/usr/bin/env python3
"""R31: exact R22 laboratory path; no R23-R28 runtime R9 pin overlays.

This wrapper does not edit legacy R9 (whose original admission is retained),
does not substitute a B-only lab success for the 24-cell gate, and never
simulates AJAX. All remote consent and actual work are in the exact R22.
"""
from __future__ import annotations
import argparse,contextlib,fcntl,hashlib,io,json,os,shutil,stat,subprocess,sys,tempfile,zipfile
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parent
PARENT=ROOT/'r22_exact.zip'
PARENT_DIR='Stage70_V75_Exact_R8_AJAX_R22_LT10MB'
QA=ROOT.parent/'R22_QA_EXACT.zip'
EVIDENCE=ROOT.parent/'EVIDENCE_20261128_151827_IMMUTABLE.zip'
PIN_R22='77fd5053747b8a9e083359178f62f5d820ad04f6239927df44aaa105f1796951'
PIN_QA='895b8305b268f9bf3daf98012524c885cd8ecd5eea32d847258b0deb23292719'
MANUAL=('READONLY','APPLY','256','384','LAB','SNAPSHOT','YES')
PHASES=('R8 evidence','original R8 auditor','human READONLY','remote quiescence',
        'human APPLY 256 384 LAB SNAPSHOT YES','ZAP API readiness 180 seconds',
        'Spider and first Passive','WebDriver Firefox Headless','AJAX Spider',
        'message ID to scoped URL','second Passive','cleanup and quiescence','24-cell matrix')

def sha(raw):return hashlib.sha256(raw).hexdigest()
def file_sha(path):
 h=hashlib.sha256()
 with path.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()

def safe_zip(z):
 if len(z.infolist())>6000 or len(set(z.namelist()))!=len(z.namelist()) or z.testzip() is not None:
  raise ValueError('ZIP_CRC_OR_DUPLICATE')
 for x in z.infolist():
  p=PurePosixPath(x.filename);mode=(x.external_attr>>16)&65535
  if p.is_absolute() or '..' in p.parts or '\\' in x.filename or stat.S_ISLNK(mode) or x.file_size>50_000_000:
   raise ValueError('ZIP_MEMBER_UNSAFE')

def integrity():
 m=json.loads((ROOT/'R31_SOURCE_SHA256.json').read_text('utf-8'))
 if (m.get('schema')!='stage70-r31-exact-r22-ajax-verified-provenance-v1' or
     m.get('r22_exact_sha256')!=PIN_R22 or m.get('r22_qa_sha256')!=PIN_QA or
     m.get('manual')!=list(MANUAL) or m.get('budgets')!=[256,384] or
     m.get('phases')!=list(PHASES) or m.get('day04')!='NOT_RUN' or
     m.get('stage70')!='BLOCKED/NO-GO' or m.get('active_scan') is not False):
  raise ValueError('R31_CONTRACT_CHANGED')
 for name,expected in m['files'].items():
  f=ROOT/name
  if f.is_symlink() or not f.is_file() or file_sha(f)!=expected:
   raise ValueError('R31_SOURCE_PIN_CHANGED:'+name)
 for name,expected in m['qa_files'].items():
  f=ROOT.parent/name
  if f.is_symlink() or not f.is_file() or file_sha(f)!=expected:
   raise ValueError('R31_QA_PIN_CHANGED:'+name)
 with zipfile.ZipFile(PARENT) as z:
  safe_zip(z)
  if PARENT_DIR+'/r22_driver.py' not in z.namelist():raise ValueError('R22_DRIVER_MISSING')
 with zipfile.ZipFile(QA) as z:safe_zip(z)
 return m

def extract(zippath,where):
 with zipfile.ZipFile(zippath) as z:
  safe_zip(z)
  for x in z.infolist():
   dest=where.joinpath(*PurePosixPath(x.filename).parts)
   if x.is_dir():dest.mkdir(parents=True,exist_ok=True);continue
   dest.parent.mkdir(parents=True,exist_ok=True)
   with z.open(x) as src,dest.open('xb') as out:shutil.copyfileobj(src,out)

@contextlib.contextmanager
def exclusive_operator(remote):
 if not remote:yield;return
 if not(sys.stdin.isatty() and sys.stdout.isatty()):raise ValueError('HUMAN_REAL_TTY_REQUIRED_NO_SSH')
 fd=os.open(str(ROOT/'.r31_remote.lock'),os.O_RDWR|os.O_CREAT|getattr(os,'O_NOFOLLOW',0),0o600)
 try:
  if os.fstat(fd).st_mode&0o077:raise ValueError('R31_OPERATOR_LOCK_PERMISSIONS')
  try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:raise ValueError('R31_OPERATOR_BUSY')
  yield
 finally:os.close(fd)

def delegate(mode):
 remote=mode in ('remote-audit','paired-diagnostic')
 if remote and any(k in os.environ for k in ('R22_VERIFIED_R8_EVIDENCE','R29_OPERATOR_CHILD','R30_OPERATOR_CHILD')):
  raise ValueError('R31_PRESET_SECURITY_ENV_REFUSED')
 integrity()
 with exclusive_operator(remote),tempfile.TemporaryDirectory(prefix='r31_exact_r22_') as td:
  td=Path(td)
  extract(PARENT,td);extract(QA,td)
  env=os.environ.copy();env['PYTHONDONTWRITEBYTECODE']='1'
  for k in ('PYTHONPATH','PYTHONHOME','PYTHONUSERBASE'):
   env.pop(k,None)
  # The exact R22 source already succeeded in the operator's B=384 AJAX runs.
  # It still enforces the original R8/R9 admission and human consent.
  run=td/PARENT_DIR/'r22_driver.py'
  cmd=[sys.executable,'-W','error::ResourceWarning','-W','error::DeprecationWarning',str(run),'--mode',mode]
  return subprocess.call(cmd,cwd=td/PARENT_DIR,env=env)

def analyze_evidence():
 integrity()
 report={'schema':'stage70-r31-historical-b384-source-selection-v1','sha256':file_sha(EVIDENCE),
         'verified_nested_sidecars':0,'successful_b384_ajax_trials':[],
         'raw_message_id_url_receipts':'NOT_VERIFIED','source_to_vm_byte_identity':'NOT_ESTABLISHED',
         '24_cell_matrix':'INCOMPLETE','day04':'NOT_RUN','production':'BLOCKED/NO-GO'}
 with zipfile.ZipFile(EVIDENCE) as z:
  safe_zip(z);names=set(z.namelist())
  for n in sorted(names):
   if not n.endswith('.zip') or n+'.sha256' not in names:continue
   raw=z.read(n);words=z.read(n+'.sha256').decode('utf-8','strict').strip().split()
   if len(words)<2 or words[0]!=sha(raw) or words[-1].lstrip('*')!=PurePosixPath(n).name:
    raise ValueError('R31_NESTED_SIDECAR_MISMATCH:'+n)
   with zipfile.ZipFile(io.BytesIO(raw)) as nested:safe_zip(nested)
   report['verified_nested_sidecars']+=1
  for series in sorted(n for n in names if n.endswith('/V75_AB_SUMMARY.json')):
   s=json.loads(z.read(series))
   if s.get('budget_a')!=256 or s.get('budget_b')!=384:continue
   prefix=series.rsplit('/',1)[0]+'/'
   for trial in s.get('trials',[]):
    if trial.get('arm')!='B' or trial.get('pid_budget')!=384 or trial.get('vm_exit_code')!=0:continue
    label='R'+str(trial.get('replicate'))+'_B'
    vmnames=[n for n in names if n.startswith(prefix+label+'/') and n.endswith('.zip')]
    if len(vmnames)!=1:raise ValueError('R31_B_PASS_EVIDENCE_ZIP_MISSING')
    with zipfile.ZipFile(io.BytesIO(z.read(vmnames[0]))) as vm:
     safe_zip(vm)
     sn=[x for x in vm.namelist() if x.endswith('ZAP_FOCUSED_STATUS.json')]
     if len(sn)!=1:raise ValueError('R31_B_STATUS_MISSING')
     status=json.loads(vm.read(sn[0]))
    if not (status.get('active_scan') is False and
       status.get('spider')=='PASS_100_PERCENT' and
       status.get('ajax_spider')=='PASS_COMPLETED_FIREFOX_HEADLESS' and
       status.get('passive')=='PASS_DRAINED_AFTER_SPIDER_AND_AJAX'):
     raise ValueError('R31_B_AJAX_PASS_STATUS_INCONSISTENT')
    report['successful_b384_ajax_trials'].append({'series':series,'trial':label,
        'vm_zip_sha256':sha(z.read(vmnames[0])),'spider':status['spider'],
        'ajax':status['ajax_spider'],'second_passive':status['passive']})
 return report

def main(argv=None):
 p=argparse.ArgumentParser(description='R31 exact R22 operator path (no R23–R28 SHA overlay)')
 p.add_argument('--mode',choices=('integrity','preflight','audit-evidence','remote-audit','paired-diagnostic','review'),default='preflight')
 a=p.parse_args(argv)
 if a.mode=='integrity':integrity();print('R31_R22_SOURCE_QA_SHA256_CRC_PASS');return 0
 if a.mode=='audit-evidence':print(json.dumps(analyze_evidence(),indent=2,ensure_ascii=False));return 0
 if a.mode=='preflight':
  integrity()
  rc=delegate('r8-preflight')
  if rc!=0:raise ValueError('R31_ORIGINAL_R22_R8_PREFLIGHT_FAILED:'+str(rc))
  print('R31_LOCAL_PREFLIGHT_PASS; B_384_HISTORICAL_ONLY; DAY04_NOT_RUN');return 0
 return delegate(a.mode)

if __name__=='__main__':
 try:raise SystemExit(main())
 except KeyboardInterrupt:
  print('R31_INTERRUPTED_REMOTE_QUIESCENCE_UNVERIFIED',file=sys.stderr);raise SystemExit(130)
 except (ValueError,TypeError,KeyError,OSError,RuntimeError,zipfile.BadZipFile) as exc:
  print('R31_BLOCKED '+type(exc).__name__+': '+str(exc),file=sys.stderr);raise SystemExit(4)
