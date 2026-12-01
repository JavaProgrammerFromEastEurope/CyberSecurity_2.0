#!/usr/bin/env python3
import os,subprocess,re,json,hashlib,zipfile,shutil,sys
from pathlib import Path
ROOT=Path('/mnt/data/r21_work');C=ROOT/'clean_smoke';C.mkdir(exist_ok=True)
BASE='Stage70_V75_Mandatory_AJAX_R21_LT10MB';QA='Stage70_V75_Mandatory_AJAX_R21_QA_AND_EVIDENCE';OUT=Path('/mnt/data')
for base in [BASE,QA,BASE+'_SHA256_CHECKSUM']:
 with zipfile.ZipFile(OUT/(base+'.zip')) as z:
  assert z.testzip() is None
  z.extractall(C)
for name in [BASE,QA]:
 expected=(C/(name+'.zip.sha256')).read_text().split()[0]
 h=hashlib.sha256((OUT/(name+'.zip')).read_bytes()).hexdigest()
 assert h==expected,(name,expected,h)
(C/'CHECKSUM_VERIFICATION.json').write_text(json.dumps({'main_sha256':'PASS','qa_sha256':'PASS','zip_crc_all':'PASS'},indent=2)+'\n')
src=C/BASE;env=os.environ.copy();env['PYTHONDONTWRITEBYTECODE']='1';env['PYTHONWARNINGS']='error::ResourceWarning,error::DeprecationWarning';env['HOME']=str(C/'isolated_HOME');Path(env['HOME']).mkdir(exist_ok=True)
log=C/'logs';log.mkdir(exist_ok=True);summary={}
for mode,expected in [('integrity',0),('audit',0),('review',0),('remote-audit',4),('paired-diagnostic',4),('verify-trial',4)]:
 cmd=[sys.executable,'-W','error::ResourceWarning','-W','error::DeprecationWarning','r21_driver.py','--mode',mode]
 p=subprocess.run(cmd,cwd=src,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=420)
 (log/(mode+'.stdout.txt')).write_bytes(p.stdout);(log/(mode+'.stderr.txt')).write_bytes(p.stderr)
 (log/(mode+'.exitcode')).write_text(str(p.returncode)+'\n')
 if p.returncode!=expected:raise RuntimeError('SMOKE_'+mode+'_EXIT_'+str(p.returncode)+':'+p.stderr.decode()[-1500:])
 if mode in ('remote-audit','paired-diagnostic'):
  assert b'R21_REAL_OPERATOR_TTY_REQUIRED' in p.stderr
 if mode=='verify-trial':assert b'R21_EXPLICIT_OFFLINE_PROOF_REQUIRED' in p.stderr
 summary[mode]={'exit_code':p.returncode,'PASS':True,'stdout_sha256':hashlib.sha256(p.stdout).hexdigest(),'stderr_sha256':hashlib.sha256(p.stderr).hexdigest()}
p=subprocess.run([sys.executable,'-W','error::ResourceWarning','-W','error::DeprecationWarning','-m','unittest','discover','-s','tests','-p','test_r21.py'],cwd=src,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=100)
(log/'r21_unittest.stdout.txt').write_bytes(p.stdout);(log/'r21_unittest.stderr.txt').write_bytes(p.stderr)
(log/'r21_unittest.exitcode').write_text(str(p.returncode)+'\n')
m=re.search(rb'Ran (\d+) tests? in',p.stderr)
assert p.returncode==0 and m and int(m.group(1))==134,p.stderr[-500:]
summary['r21_unit_tests']={'exit_code':0,'actual_tests':134,'PASS':True}
final={'schema':'stage70-r21-clean-extraction-proof-v1','base':BASE,'qa':QA,'results':summary,'manual_yes':'NOT_TYPED','ubuntu_r21_e2e':'NOT_RUN','remote_quiescence':'UNVERIFIED','production':'BLOCKED/NO-GO'}
(log/'RESULT.json').write_text(json.dumps(final,indent=2,sort_keys=True)+'\n')
print('CLEAN_SMOKE_PASS',json.dumps(final))
