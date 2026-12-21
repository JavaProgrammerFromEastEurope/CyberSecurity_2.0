#!/usr/bin/env python3
"""Clean artifact verification with no real operator TTY and no SSH."""
from __future__ import annotations
import hashlib,io,json,os,re,subprocess,sys,tempfile,zipfile
from pathlib import Path
ROOT=Path('/mnt/data')
BASE='Stage70_V75_Exact_R8_AJAX_R22_LT10MB'
QA='Stage70_V75_Exact_R8_AJAX_R22_QA_AND_EVIDENCE'
CHECK=BASE+'_SHA256_CHECKSUM'
DEST=Path('/mnt/data/r22_work/release/QA/R22_CLEAN_EXTRACTION')
DEST.mkdir(exist_ok=True,parents=True)

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def run_one(label,src,env):
 p=subprocess.run([sys.executable,'-W','error::ResourceWarning',
   '-W','error::DeprecationWarning','r22_driver.py','--mode',label],
   cwd=src,env=env,capture_output=True,timeout=390 if label=='review' else 60)
 (DEST/(label+'.stdout.txt')).write_bytes(p.stdout)
 (DEST/(label+'.stderr.txt')).write_bytes(p.stderr)
 (DEST/(label+'.exitcode')).write_text(str(p.returncode)+'\n')
 expected=0 if label in ('integrity','audit','r8-preflight','review') else 4
 assert p.returncode==expected,(label,p.returncode,p.stderr[-300:])
 if label in ('remote-audit','paired-diagnostic'):
  assert b'REAL_HUMAN_TTY_REQUIRED_NO_AUTOMATED_YES' in p.stderr
 return {'name':label,'exitcode':p.returncode,'stdout_sha256':sha(DEST/(label+'.stdout.txt')),
         'stderr_sha256':sha(DEST/(label+'.stderr.txt'))}

def main():
 with tempfile.TemporaryDirectory(prefix='r22_clean_source_') as td:
  tmp=Path(td)
  for name in (BASE,QA,CHECK):
   p=ROOT/(name+'.zip')
   with zipfile.ZipFile(p) as z:
    assert z.testzip() is None
    z.extractall(tmp)
  for name in (BASE,QA):
   sidecar=tmp/(name+'.zip.sha256')
   checksum,filename=sidecar.read_text().split()
   assert filename==name+'.zip' and sha(ROOT/filename)==checksum
  src=tmp/BASE
  env=os.environ.copy();env['PYTHONDONTWRITEBYTECODE']='1'
  env['PYTHONWARNINGS']='error::ResourceWarning,error::DeprecationWarning'
  home=tmp/'HOME';home.mkdir();env['HOME']=str(home)
  results=[]
  for mode in ('integrity','audit','r8-preflight','review','remote-audit','paired-diagnostic'):
   x=run_one(mode,src,env);results.append(x)
   print(mode,x['exitcode'],flush=True)
  manifest=tmp/'QA/R22_FILE_SHA256SUMS.txt'
  rows=manifest.read_text().splitlines();n=0
  for entry in rows:
   h,rel=entry.split('  ',1)
   assert sha(tmp/rel)==h,rel
   n+=1
  report={'schema':'stage70-r22-clean-extraction-v1','sha256sum_rows':n,
   'checked_archives':3,'checksums':'PASS','source_modes':results,
   'ubuntu_r22_e2e':'NOT_RUN','manual_yes':'NOT_AUTOMATED',
   'stage70':'BLOCKED/NO-GO','production':'BLOCKED/NO-GO'}
  (DEST/'RESULT.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
  return 0
if __name__=='__main__':raise SystemExit(main())
