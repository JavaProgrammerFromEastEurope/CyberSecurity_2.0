from regression_lifecycle import execute
import os,sys,subprocess,pathlib,re,json,time,signal,hashlib
if len(sys.argv) not in (3,4) or (len(sys.argv)==4 and sys.argv[3]!="--ajax-fast"):
 raise SystemExit("Usage: run_local_regression.py WORK RUN_ID [--ajax-fast]")
W=pathlib.Path(sys.argv[1]).resolve(); R32=pathlib.Path(__file__).resolve().parent
EXPECTED={"R12":34,"R13":14,"R13_crosscheck":3,"R14":17,"R15":24,"R16":36,"R17":30,"R18":49,"R19":52,"R20":66,"R21":134,"R22":64,"R31":3,"R32":15,"R32_lifecycle":4}
S=[]
for n in range(12,23):
 d=W/f'unpack_r{n}_exact';root=next(d.glob('Stage70*LT10MB'))
 t=d/'QA'/f'R{n}_TESTS' if n in (14,15,16) else root/'tests'
 S.append((f'R{n}',t,f'test_r{n}.py',root))
 if n==13:S.append(('R13_crosscheck',t,'test_r13_r9_crosscheck.py',root))
r=next(W.glob('Stage70*LT10MB'));S.extend([('R31',r/'tests','test_r31.py',r),('R32',R32/'tests','test_r32.py',R32),('R32_lifecycle',R32/'tests','test_lifecycle.py',R32)])
if len(sys.argv)>3 and sys.argv[3]=="--ajax-fast":
 EXPECTED={k:v for k,v in EXPECTED.items() if k in ("R21","R22","R31","R32")}
 S=[x for x in S if x[0] in EXPECTED]
for iteration in [int(sys.argv[2])]:
 dest=W/'logs'/(f'AJAX_FAST_RUN{iteration}' if len(sys.argv)>3 else f'RUN{iteration}');dest.mkdir(parents=True,exist_ok=False)
 home=dest/'home';home.mkdir();env=os.environ.copy();env.update(HOME=str(home),PYTHONDONTWRITEBYTECODE='1',PYTHONWARNINGS='error::ResourceWarning,error::DeprecationWarning')
 for k in ('PYTHONPATH','PYTHONHOME','PYTHONUSERBASE'):env.pop(k,None)
 rows=[]
 for label,t,pattern,cwd in S:
  start=time.monotonic(); timed=False; interrupted=False; clean=False
  cmd=[sys.executable,'-B','-W','error::ResourceWarning','-W','error::DeprecationWarning','-m','unittest','discover','-s',str(t),'-p',pattern,'-v']
  out=dest/(label+'.stdout');err=dest/(label+'.stderr')
  with out.open('wb') as o,err.open('wb') as e:
   try:
    code,timed,interrupted,clean=execute(cmd,cwd,env,o,e,timeout=120)
   except Exception as x:e.write(repr(x).encode());code=125
  text=err.read_text(errors='replace')+'\n'+out.read_text(errors='replace');m=re.search(r'Ran\s+(\d+)\s+tests?\s+in',text);n=int(m.group(1)) if m else 0
  passed=clean and code==0 and n==EXPECTED[label] and not re.search(r'(ResourceWarning:|DeprecationWarning:|skipped=|expected failures=|unexpected successes=)',text)
  row=dict(suite=label,expected_tests=EXPECTED[label],tests=n,exit_code=code,passed=passed,timed_out=timed,interrupted=interrupted,local_group_gone=clean,seconds=round(time.monotonic()-start,3),stdout_sha256=hashlib.sha256(out.read_bytes()).hexdigest(),stderr_sha256=hashlib.sha256(err.read_bytes()).hexdigest());rows.append(row)
  (dest/(label+'.exitcode')).write_text(str(code)+'\n');(dest/'PROGRESS.json').write_text(json.dumps(rows,indent=2)+'\n');print(iteration,label,n,code,passed,flush=True)
  if interrupted:break
 (dest/'SUMMARY.json').write_text(json.dumps(rows,indent=2)+'\n');ok=len(rows)==len(EXPECTED) and sum(x['tests'] for x in rows)==sum(EXPECTED.values()) and all(x['passed'] for x in rows);print('SUMMARY',iteration,sum(x['tests'] for x in rows if x['passed']),ok,flush=True)
 raise SystemExit(130 if any(x['interrupted'] for x in rows) else 0 if ok else 4)
