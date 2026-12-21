import pathlib as p,zipfile,hashlib,shutil,re,json,base64,io
D=p.Path(__file__).parent;R=D/'release';W=D/'work';O=D.parent/'gate11_keyring'/'release';old='Stage70_DAY04_GATE11_PINNED_ARCHIVE_KEYRING_AND_CURRENT_ACQUISITION_RECOVERY_CANDIDATE';base='Stage70_DAY04_GATE11_ISOLATED_APT_SIMULATION_RECOVERY_CANDIDATE';sha=lambda b:hashlib.sha256(b).hexdigest();prevpin='952dff772ce2763d15ecd4eb3f674fbb69b7eaa10180e2d48f0aeca352ede115'
prev=(O/(old+'_SHA256_CHECKSUM.zip')).read_bytes();assert (len(prev),sha(prev))==(9098796,prevpin)
with zipfile.ZipFile(io.BytesIO(prev)) as z:
 assert z.testzip() is None;lines=z.read('GATE11_KEYRING_SHA256SUMS.txt').decode().splitlines();assert len(lines)==16 and set(z.namelist())=={x.split('  ',1)[1] for x in lines}|{'GATE11_KEYRING_SHA256SUMS.txt'};assert all(sha(z.read(l.split('  ',1)[1]))==l.split('  ',1)[0] for l in lines)
priorqa=(O/'LAUNCHER_AUDIT_RECEIPTS.json').read_bytes();qa=json.loads(priorqa);assert qa['full_regressions']==3 and qa['tests_per_regression']==957 and qa['controller_exitcode']==0
for n in ('final1','final2','final3'):
 r=qa['runs'][n];b=base64.b64decode(r['event_base64'],validate=True);assert r['exitcode']==0 and sha(b)==r['event_sha256']
 with zipfile.ZipFile(io.BytesIO(b)) as z:
  assert z.testzip() is None;m=next(x for x in z.namelist() if x.endswith('/SHA256SUMS.txt'));pre=m.rsplit('/',1)[0]+'/';lines=z.read(m).decode().splitlines();assert len(lines)==103 and set(z.namelist())=={pre+l.split('  ',1)[1] for l in lines}|{m};assert all(sha(z.read(pre+l.split('  ',1)[1]))==l.split('  ',1)[0] for l in lines)
  for x,count in [('unit',201),('download_unit',69),('freshness_unit',687)]:
   log=z.read(pre+x+'.stderr').decode();assert re.search(r'Ran '+str(count)+r' tests in .*\n\nOK\s*$',log) and len(re.findall(r'\.\.\. ok\s*$',log,re.M))==count
oldcmd=(O/'Run_DAY04_GATE11_KEYRING_RECOVERY.command').read_bytes();assert sha(oldcmd)==qa['release_files']['Run_DAY04_GATE11_KEYRING_RECOVERY.command']['sha256']
for k in ('SOURCE_LT10MB','QA_AND_EVIDENCE'):shutil.copyfile(O/(old+'_'+k+'.zip'),R/(base+'_'+k+'.zip'))
# Exact predecessor external: do not squeeze historical bytes out of cumulative archive.
files={'PREVIOUS_SEGMENT.json':json.dumps({'name':old+'_SHA256_CHECKSUM.zip','size':len(prev),'sha256':prevpin},indent=2).encode(),'previous_launcher.command':oldcmd,'previous_launcher_qa.json':priorqa,'README_RU.md':(D/'README_RU.md').read_bytes(),'build.py':(D/'build.py').read_bytes(),'local_reference.py':(D/'local_reference.py').read_bytes()}
for q in sorted(W.iterdir()):
 if q.is_file():files['work/'+q.name]=q.read_bytes()
for q in sorted((D/'qa').rglob('*')):
 if q.is_file():files['qa/'+q.relative_to(D/'qa').as_posix()]=q.read_bytes()
files['GATE11_ISOLATED_APT_SHA256SUMS.txt']=''.join(sha(b)+'  '+n+'\n' for n,b in sorted(files.items())).encode()
with zipfile.ZipFile(R/(base+'_SHA256_CHECKSUM.zip'),'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
 for n,b in sorted(files.items()):z.writestr(n,b)
pins={}
for k in ('SOURCE_LT10MB','QA_AND_EVIDENCE','SHA256_CHECKSUM'):
 q=R/(base+'_'+k+'.zip');b=q.read_bytes();assert len(b)<10000000,(k,len(b))
 with zipfile.ZipFile(q) as z:assert z.testzip() is None
 pins[k]=(len(b),sha(b));print(k,*pins[k])
s=oldcmd.decode();s=re.sub(r'^BASE = .*$',f'BASE = {base!r}',s,flags=re.M);s=re.sub(r'^PINS = .*$',f'PINS = {pins!r}',s,flags=re.M)
def replace(a,b):
 global s
 assert s.count(a)==1,(a,s.count(a));s=s.replace(a,b)
replace("prefix='DAY04_GATE11_KEYRING_RECOVERY_'","prefix='DAY04_GATE11_ISOLATED_APT_'")
replace(' gate11_keyring_files=files;',f" isolated_apt_files=files;r['gate11_isolated_apt_manifest_checks']=manifest(isolated_apt_files,'GATE11_ISOLATED_APT_SHA256SUMS.txt',{len(files)-1});prior_keyring,entry=resolve(a.archive_dir,(9098796,{prevpin!r}),{(old+'_SHA256_CHECKSUM.zip')!r});r['previous_keyring_segment']=entry;files=check_zip(prior_keyring);\n gate11_keyring_files=files;")
replace('  for n,b in parts.items():save(t/n,b)',"  for n in ('gate11_isolated_apt.py','test_gate11_isolated_apt.py','historical_plan.json','historical_projection.Packages'):parts[n]=isolated_apt_files['work/'+n]\n  for n,b in parts.items():save(t/n,b)")
replace('  if a.gate11_current_acquire:\n   rc=4',"  import gate11_isolated_apt as g11iso\n  r['gate11_isolated_apt_request']={'mode':'PRIVATE_SIGNED_INDEX_PROJECTION_SIMULATION_ONLY','new_mac_keyring_evidence':'NOT_PROVIDED','installation_authorized':False,'freshness':'NOT_ESTABLISHED','guest_simulation':'NOT_RUN'};save(out/'GATE11_ISOLATED_APT_REQUEST.json',(json.dumps(r['gate11_isolated_apt_request'],indent=2)+'\\n').encode());print('GATE11 ISOLATED APT: private signed index projection, no installation',flush=True)\n  if a.gate11_current_acquire:\n   rc=4")
replace('=g11key.run(acq_guest','=g11iso.run(acq_guest')
replace('"test_gate11_keyring"])','"test_gate11_keyring","test_gate11_isolated_apt"])')
replace('^Ran 687 tests in ','^Ran 712 tests in ')
replace("r['freshness_unit_pass']=687;print('GATE11 KEYRING REGRESSION: 687/687 PASS'","r['freshness_unit_pass']=712;print('GATE11 ISOLATED APT REGRESSION: 712/712 PASS'")
replace('DAY04_GATE11_KEYRING_RECOVERY_EXIT_CODE=','DAY04_GATE11_ISOLATED_APT_EXIT_CODE=')
q=R/'Run_DAY04_GATE11_ISOLATED_APT.command';compile(s.split("<<'PY'\n",1)[1].rsplit('\nPY',1)[0],str(q),'exec');q.write_text(s);q.chmod(0o755);print('launcher',q.stat().st_size,sha(q.read_bytes()),'manifest',len(files)-1)
