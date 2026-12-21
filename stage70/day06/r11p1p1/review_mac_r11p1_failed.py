import json,sys,zipfile
from pathlib import Path
from audit_r11p1 import audit,need,sha
PIN='27f15ed5ffb2d362ec1789f1faa5383406143685b5fbd89c72b88ae99ca45033'
SOURCE='fda52818b878219758bdc813a0db20c785a61dda1cf3867f81029ed724e2273f'
def review(p):
 r=audit(p,SOURCE);need(r['sha256']==PIN and r['size']==775018 and r['files']==672 and r['manifest']==671 and r['os']=='Darwin' and r['python']=='3.9.6','P11P1_MAC_PIN')
 need(r['test_pass']==r['test_expected']==r['test_executed']==735 and r['operations_total']==70 and r['operations_pass']==69 and r['outcome']=='LOCAL_FIXTURE_FAILED_OR_INCOMPLETE','P11P1_MAC_COUNTS')
 need({k:v for k,v in r['exits'].items() if v}=={'day06_r11p1_integration':1} and 'r11p1_retrospective' not in r['exits'],'P11P1_MAC_FAILURE')
 with zipfile.ZipFile(p) as z:
  need(b'orchestrator.Denied: P11_INTEGRATION_STATE' in z.read('day06_r11p1_integration.stderr') and z.read('day06_r11p1_integration.stdout')==b'','P11P1_MAC_ERROR')
  need('r11p1_r1_active.sqlite3' in z.namelist() and 'r11p1_r4_active.sqlite3' not in z.namelist() and 'r11p1_r5_active.sqlite3' not in z.namelist(),'P11P1_PARTIAL_EXPORT')
 r['classification']='RETAINED_DARWIN_R11P1_INTEGRATION_FAIL_NOT_ADMISSION';return r
if __name__=='__main__':print(json.dumps(review(Path(__file__).with_name('DAY06_R11P1_LOCAL_lsrmbqcf.zip')),sort_keys=True))
