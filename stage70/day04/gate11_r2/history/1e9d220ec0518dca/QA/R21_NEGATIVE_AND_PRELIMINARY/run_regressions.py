#!/usr/bin/env python3
"""Three independent actual local runs, no VM/SSH or network actions."""
from __future__ import annotations
import json,os,re,signal,subprocess,sys,time,hashlib,zipfile,io
from pathlib import Path
R=Path('/mnt/data/r21_work')
REL=R/'release'
SRC=REL/'Stage70_V75_Mandatory_AJAX_R21_LT10MB'
OLD=Path('/mnt/data/r20_work')
LEG=OLD/'legacy_for_regression'
R20=OLD/'release/Stage70_V75_TTY_Quiescence_R20_LT10MB'
SUITES=[
 ('R12_INHERITED',LEG/'Stage70_V75_PID_AJAX_Temporal_Candidate_R12_LT10MB/tests','test_r12.py',34),
 ('R13_INHERITED',LEG/'Stage70_V75_Firefox_PID_Independent_R13_R9_CrossCheck_LT10MB/tests','test_r13.py',14),
 ('R13_R9_CROSSCHECK',LEG/'Stage70_V75_Firefox_PID_Independent_R13_R9_CrossCheck_LT10MB/tests','test_r13_r9_crosscheck.py',3),
 ('R14_INHERITED',LEG/'QA/R14_TESTS','test_r14.py',17),
 ('R15_INHERITED',LEG/'QA/R15_TESTS','test_r15.py',24),
 ('R16_INHERITED',LEG/'QA/R16_TESTS','test_r16.py',36),
 ('R17_INHERITED',LEG/'Stage70_V75_WebDriver_AJAX_PID_Failure_Attribution_R17_LT10MB/tests','test_r17.py',30),
 ('R18_INHERITED',LEG/'Stage70_V75_PID_Counter_Boundary_AJAX_R18_LT10MB/tests','test_r18.py',49),
 ('R19_INHERITED',LEG/'Stage70_V75_Interactive_TTY_ProcessGroup_ZAP_R19_LT10MB/tests','test_r19.py',52),
 ('R20_INHERITED',R20/'tests','test_r20.py',66),
 ('R21_NEW',SRC/'tests','test_r21.py',134),
]

def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def assert_r20_exact_matches_extract():
    with zipfile.ZipFile(SRC/'r20_exact.zip') as archive:
        for item in archive.namelist():
            if item.endswith('.zip') or item.endswith('.py') or item.endswith('.command'):
                p=OLD/'release'/item
                if p.is_file() and sha(p)!=hashlib.sha256(archive.read(item)).hexdigest():
                    raise RuntimeError('R20_WORK_COPY_DIFFERS_FROM_EXACT:'+item)
    return True

def run_one(label,cmd,cwd,dest,env,expected=None,timeout=240):
    dest.mkdir(parents=True,exist_ok=True)
    begin=time.monotonic()
    stdout_file=dest/(label+'.stdout.txt');stderr_file=dest/(label+'.stderr.txt')
    timed=False
    with stdout_file.open('wb') as stdout,stderr_file.open('wb') as stderr:
        try:
            with subprocess.Popen(cmd,cwd=cwd,env=env,stdout=stdout,stderr=stderr,start_new_session=True) as proc:
                try:code=proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    timed=True
                    os.killpg(proc.pid,signal.SIGTERM)
                    try:proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        os.killpg(proc.pid,signal.SIGKILL);proc.wait()
                    code=124
        except BaseException as ex:
            stderr.write(('ORCHESTRATOR_EXCEPTION '+repr(ex)+'\n').encode());code=125
    (dest/(label+'.exitcode')).write_text(str(code)+'\n')
    (dest/(label+'.wall_seconds')).write_text('%.3f\n'%(time.monotonic()-begin))
    output=stdout_file.read_text('utf-8',errors='replace')
    error=stderr_file.read_text('utf-8',errors='replace')
    match=re.search(r'Ran\s+(\d+)\s+tests?\s+in',error+'\n'+output)
    actual=int(match.group(1)) if match else None
    warning=bool(re.search(r'ResourceWarning:|DeprecationWarning:',error))
    passed=code==0 and not timed and not warning and (expected is None or actual==expected)
    return {'step':label,'expected_tests':expected,'actual_tests':actual,
      'exit_code':code,'timed_out':timed,'warning_seen':warning,
      'passed':passed,'stdout_sha256':sha(stdout_file),'stderr_sha256':sha(stderr_file),
      'duration_seconds':float((dest/(label+'.wall_seconds')).read_text())}

def run_all():
    assert_r20_exact_matches_extract()
    rounds=[]
    for iteration in (1,2,3):
        dest=REL/'QA'/'R21_STRICT_REGRESSION'/f'RUN{iteration}'
        home=R/'qa_homes'/f'RUN{iteration}'
        home.mkdir(parents=True,exist_ok=True)
        env=os.environ.copy();env['HOME']=str(home)
        env['PYTHONDONTWRITEBYTECODE']='1'
        env['PYTHONWARNINGS']='error::ResourceWarning,error::DeprecationWarning'
        rows=[]
        for label,directory,filename,expected in SUITES:
            cmd=[sys.executable,'-W','error::ResourceWarning','-W','error::DeprecationWarning',
                 '-m','unittest','discover','-s',str(directory),'-p',filename,'-v']
            result=run_one(label,cmd,LEG,dest,env,expected,timeout=260)
            rows.append(result)
            print('ROUND',iteration,label,result['exit_code'],result['actual_tests'],
                  'PASS' if result['passed'] else 'FAIL',flush=True)
        for mode in ('integrity','audit','review'):
            label='R21_'+mode.upper()
            cmd=[sys.executable,'-W','error::ResourceWarning','-W','error::DeprecationWarning',
                 'r21_driver.py','--mode',mode]
            result=run_one(label,cmd,SRC,dest,env,expected=None,timeout=360 if mode=='review' else 130)
            rows.append(result)
            print('ROUND',iteration,label,result['exit_code'],
                  'PASS' if result['passed'] else 'FAIL',flush=True)
        count=sum(x['actual_tests'] or 0 for x in rows if x['expected_tests'] is not None)
        report={'schema':'stage70-r21-independent-strict-round-v1','run':iteration,
            'expected_tests':459,'actual_tests':count,'passed':count==459 and all(x['passed'] for x in rows),
            'steps':rows,'ubuntu_r21_e2e':'NOT_RUN','manual_yes_real_mac':'NOT_VERIFIED',
            'post_interrupt_quiescence':'UNVERIFIED','production':'BLOCKED/NO-GO'}
        dest.mkdir(exist_ok=True,parents=True)
        (dest/'SUMMARY.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
        rounds.append(report)
        print('ROUND_SUMMARY',iteration,report['passed'],count,flush=True)
    final={'schema':'stage70-r21-regression-summary-v1','rounds':rounds,
         'total_test_executions':sum(r['actual_tests'] for r in rounds),
         'all_pass':all(r['passed'] for r in rounds),
         'ubuntu_r21_e2e':'NOT_RUN','matrix':'BLOCKED_INCOMPLETE',
         'stage70':'BLOCKED/NO-GO','production':'BLOCKED/NO-GO',
         'day04':'NOT_RUN','stage71':'NOT_OPENED'}
    (REL/'QA/R21_STRICT_REGRESSION/SUMMARY.json').write_text(json.dumps(final,indent=2,sort_keys=True)+'\n')
    print('FINAL',final['all_pass'],final['total_test_executions'],flush=True)
    return 0 if final['all_pass'] else 4

if __name__=='__main__':raise SystemExit(run_all())
