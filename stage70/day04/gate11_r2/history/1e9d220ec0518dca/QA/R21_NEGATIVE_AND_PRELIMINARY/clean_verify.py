import os,subprocess,hashlib,zipfile,tempfile,json,time,re,stat,pathlib
from pathlib import Path
D=Path('/mnt/data');W=D/'r21_work';name='Stage70_V75_Mandatory_AJAX_R21_LT10MB';qa='Stage70_V75_Mandatory_AJAX_R21_QA_AND_EVIDENCE';czip=name+'_SHA256_CHECKSUM';root=W/'clean_verified_distribution';root.mkdir(parents=True,exist_ok=True)
for i in [name,qa,czip]:
 p=D/(i+'.zip')
 with zipfile.ZipFile(p) as z:
  assert z.testzip() is None
  for x in z.infolist():
   assert not x.filename.startswith('/') and '..' not in x.filename.split('/')
  z.extractall(root)
for file in root.glob('*.sha256'):
 lines=file.read_text().splitlines(); assert len(lines)==1
 hash_expected,fname=lines[0].split(None,1)
 actual=hashlib.sha256((D/fname).read_bytes()).hexdigest()
 assert hash_expected==actual,(fname,hash_expected,actual)
orig=root/name; qa_root=root/'QA'; entries=(qa_root/'R21_FILE_SHA256SUMS.txt').read_text().splitlines()
for ln in entries:
 h,rel=ln.split(None,1)
 assert hashlib.sha256((qa_root/rel).read_bytes()).hexdigest()==h,rel
print('QA_MANIFEST_SHA256_PASS',len(entries),flush=True)
report={'schema':'stage70-r21-independent-clean-extraction-v1','sha256_sidecars':'PASS','qa_ledger_entries_verified':len(entries),'modes':{},'no_remote_execution':'YES'}
for mode in ('integrity','audit','review','remote-audit','paired-diagnostic'):
 name2='R21_'+mode.replace('-','_')
 start=time.monotonic()
 with (root/(name2+'.stdout.txt')).open('wb') as so,(root/(name2+'.stderr.txt')).open('wb') as se:
  try:
   p=subprocess.run(['bash','Run_Stage70_V75_AJAX_R21.command','--mode',mode],cwd=orig,env={**os.environ,'PYTHONWARNINGS':'error::ResourceWarning,error::DeprecationWarning','PYTHONDONTWRITEBYTECODE':'1', 'HOME':str(root/'isolated_home')},stdin=subprocess.DEVNULL,stdout=so,stderr=se,timeout=390 if mode=='review' else 150)
   code=p.returncode
  except subprocess.TimeoutExpired:code=124
 out=(root/(name2+'.stdout.txt')).read_text(errors='replace');err=(root/(name2+'.stderr.txt')).read_text(errors='replace')
 expected=(0 if mode in ('integrity','audit','review') else 4)
 assert code==expected,(mode,code,err)
 if mode.startswith(('remote','paired')):
  assert 'REAL_OPERATOR_TTY_REQUIRED' in err,(mode,err)
 report['modes'][mode]={'exit_code':code,'expected_exit_code':expected,'duration_seconds':round(time.monotonic()-start,3),'stdout_sha256':hashlib.sha256(out.encode()).hexdigest(),'stderr_sha256':hashlib.sha256(err.encode()).hexdigest()}
 print('CLEAN',mode,code,'PASS',flush=True)
(root/'CLEAN_VERIFICATION.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print('CLEAN_RESULT_SUCCESS',flush=True)
