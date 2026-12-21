import json,hashlib,re,shutil
from pathlib import Path
R=Path('/mnt/data/r21_work'); root=R/'release/QA/R21_STRICT_REGRESSION'
neg=R/'release/QA/R21_NEGATIVE_DEVELOPMENT'
neg.mkdir(parents=True,exist_ok=True)
shutil.copy2(R/'regressions_final_console.log',neg/'interrupted_repeat_orchestrator.console.log')
for index in (1,2,3):
 p=root/f'RUN{index}';f=p/'SUMMARY.json';v=json.loads(f.read_text())
 if index==1:shutil.copy2(f,neg/'RUN1_PRE_RECONCILIATION_SUMMARY.json')
 for st in v['steps']:
  label=st['step']; a=p/(label+'.stdout.txt'); b=p/(label+'.stderr.txt')
  st['stdout_sha256']=hashlib.sha256(a.read_bytes()).hexdigest()
  st['stderr_sha256']=hashlib.sha256(b.read_bytes()).hexdigest()
  st['exit_code']=int((p/(label+'.exitcode')).read_text().strip())
  st['duration_seconds']=float((p/(label+'.wall_seconds')).read_text().strip())
  out=a.read_text('utf-8',errors='replace')
  err=b.read_text('utf-8',errors='replace')
  m=re.search(r'Ran\s+(\d+)\s+tests?\s+in',err+'\n'+out)
  st['actual_tests']=int(m.group(1)) if m else None
  st['warning_seen']=bool(re.search(r'ResourceWarning:|DeprecationWarning:',err))
  st['timed_out']=st['exit_code']==124
  st['passed']=st['exit_code']==0 and not st['warning_seen'] and not st['timed_out'] and (st['expected_tests'] is None or st['actual_tests']==st['expected_tests'])
 v['actual_tests']=sum(st['actual_tests'] or 0 for st in v['steps'] if st['expected_tests'] is not None)
 v['passed']=v['actual_tests']==459 and all(st['passed'] for st in v['steps'])
 f.write_text(json.dumps(v,indent=2,sort_keys=True)+'\n')
 print('ROUND',index,'PASS',v['passed'],'TESTS',v['actual_tests'],'STEPS',len(v['steps']))
 assert v['passed']
rounds=[json.loads((root/f'RUN{i}/SUMMARY.json').read_text()) for i in (1,2,3)]
final={'schema':'stage70-r21-regression-summary-v1','rounds':rounds,'total_test_executions':sum(r['actual_tests'] for r in rounds),'all_pass':all(r['passed'] for r in rounds),'ubuntu_r21_e2e':'NOT_RUN','matrix':'BLOCKED_INCOMPLETE','stage70':'BLOCKED/NO-GO','production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED'}
(root/'SUMMARY.json').write_text(json.dumps(final,indent=2,sort_keys=True)+'\n')
print('FINAL',final['all_pass'],final['total_test_executions'])
