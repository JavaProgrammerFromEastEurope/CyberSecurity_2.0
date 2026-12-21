import pathlib as p,zipfile,hashlib,shutil,re,json,base64,io
D=p.Path(__file__).parent;R=D/'release';W=D/'work';O=D.parent/'gate11_isolated_apt'/'release';old='Stage70_DAY04_GATE11_ISOLATED_APT_SIMULATION_RECOVERY_CANDIDATE';base='Stage70_DAY04_GATE11_RETAINED_CURRENT_PACKAGE_RECONCILIATION_AND_OFFLINE_APT_RECOVERY_CANDIDATE';sha=lambda b:hashlib.sha256(b).hexdigest();prevpin='333ffdaf754cee16b38693f10736e94b2c70c1e559e4af5d52d06f21c2df9959'
prev=(O/(old+'_SHA256_CHECKSUM.zip')).read_bytes();assert (len(prev),sha(prev))==(724475,prevpin)
with zipfile.ZipFile(io.BytesIO(prev)) as z:
 assert z.testzip() is None;lines=z.read('GATE11_ISOLATED_APT_SHA256SUMS.txt').decode().splitlines();assert len(lines)==42 and set(z.namelist())=={x.split('  ',1)[1] for x in lines}|{'GATE11_ISOLATED_APT_SHA256SUMS.txt'};assert all(sha(z.read(l.split('  ',1)[1]))==l.split('  ',1)[0] for l in lines)
priorqa=(O/'LAUNCHER_AUDIT_RECEIPTS.json').read_bytes();qa=json.loads(priorqa);assert qa['full_regressions']==3 and qa['tests_per_regression']==982 and qa['controller_exitcode']==0
for n in ('final1','final2','final3'):
 r=qa['runs'][n];b=base64.b64decode(r['event_base64'],validate=True);assert r['exitcode']==0 and sha(b)==r['event_sha256']
 with zipfile.ZipFile(io.BytesIO(b)) as z:
  assert z.testzip() is None;m=next(x for x in z.namelist() if x.endswith('/SHA256SUMS.txt'));pre=m.rsplit('/',1)[0]+'/';lines=z.read(m).decode().splitlines();assert len(lines)==104 and set(z.namelist())=={pre+l.split('  ',1)[1] for l in lines}|{m};assert all(sha(z.read(pre+l.split('  ',1)[1]))==l.split('  ',1)[0] for l in lines)
  for x,count in [('unit',201),('download_unit',69),('freshness_unit',712)]:
   log=z.read(pre+x+'.stderr').decode();assert re.search(r'Ran '+str(count)+r' tests in .*\n\nOK\s*$',log) and len(re.findall(r'\.\.\. ok\s*$',log,re.M))==count
oldcmd=(O/'Run_DAY04_GATE11_ISOLATED_APT.command').read_bytes();assert sha(oldcmd)==qa['release_files']['Run_DAY04_GATE11_ISOLATED_APT.command']['sha256']
for k in ('SOURCE_LT10MB','QA_AND_EVIDENCE'):shutil.copyfile(O/(old+'_'+k+'.zip'),R/(base+'_'+k+'.zip'))
arc=(D.parent/'Archive(20261201-184227).zip').read_bytes();assert (len(arc),sha(arc))==(13228253,'4292dec4e9eb4d00f07537c933b63921f3d33fb5670fb88e80597b6624b9b26a')
segpins=[]
for i,b in enumerate((arc[:8000000],arc[8000000:]),1):
 name=f'GATE11_RETAINED_CURRENT_EVIDENCE_PART{i}.zip';q=R/name
 with zipfile.ZipFile(q,'w',zipfile.ZIP_STORED) as z:
  info=zipfile.ZipInfo('original.part');info.compress_type=zipfile.ZIP_STORED;z.writestr(info,b)
 data=q.read_bytes();assert len(data)<10000000;segpins.append((name,len(data),sha(data),len(b),sha(b)))
 print(name,len(data),sha(data))
files={'PREVIOUS_SEGMENT.json':json.dumps({'name':old+'_SHA256_CHECKSUM.zip','size':len(prev),'sha256':prevpin},indent=2).encode(),'previous_isolated_apt.zip':prev,'previous_launcher.command':oldcmd,'previous_launcher_qa.json':priorqa,'README_RU.md':(D/'README_RU.md').read_bytes(),'build.py':(D/'build.py').read_bytes(),'local_reference.py':(D/'local_reference.py').read_bytes(),'EVIDENCE_SEGMENTS.json':json.dumps(segpins,indent=2).encode()}
for q in sorted(W.iterdir()):
 if q.is_file():files['work/'+q.name]=q.read_bytes()
for q in sorted((D/'qa').rglob('*')):
 if q.is_file():files['qa/'+q.relative_to(D/'qa').as_posix()]=q.read_bytes()
files['GATE11_RETAINED_SHA256SUMS.txt']=''.join(sha(b)+'  '+n+'\n' for n,b in sorted(files.items())).encode()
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
replace("prefix='DAY04_GATE11_ISOLATED_APT_'","prefix='DAY04_GATE11_RETAINED_APT_'")
replace("ap.add_argument('--gate11-zstd-sha256');a=ap.parse_args()","ap.add_argument('--gate11-zstd-sha256');ap.add_argument('--gate11-retained-simulate',action='store_true');ap.add_argument('--gate11-retained-archive',type=P);a=ap.parse_args()")
replace('for grp in (gate11_vendor,gate11_trust,gate11_zstd):\n if any(grp) and (not a.gate11_current_acquire','for grp in (gate11_vendor,gate11_trust,gate11_zstd):\n if any(grp) and (not (a.gate11_current_acquire or (a.gate11_retained_simulate and grp is gate11_zstd))')
replace("if a.events_dir!=P.home()/'Documents/CyberSecurity_2.0/Events':", "if a.gate11_retained_archive is not None and not a.gate11_retained_archive.is_absolute():ap.error('Retained archive must be absolute')\nif a.gate11_retained_simulate and (not a.evidence_audit_only or any((a.gate11_current_acquire,a.gate11_provenance,a.gate11_preflight,a.offline_only,a.ubuntu_readonly,a.ubuntu_retained_review,a.boot_rebind,a.installed_baseline,a.current_index_acquire,a.external_trust_input_dir,a.closure_input_dir,a.raw_export,a.raw_verify,a.freshness_input_dir,a.mac_evidence,any(gate11_vendor),any(gate11_trust)))):ap.error('Retained simulation requires exclusive mode')\nif a.events_dir!=P.home()/'Documents/CyberSecurity_2.0/Events':")
replace(' isolated_apt_files=files;',f" retained_apt_files=files;r['gate11_retained_manifest_checks']=manifest(retained_apt_files,'GATE11_RETAINED_SHA256SUMS.txt',{len(files)-1});prior_isolated=retained_apt_files['previous_isolated_apt.zip'];\n if (len(prior_isolated),sha(prior_isolated))!=(724475,{prevpin!r}):raise ValueError('PREVIOUS_ISOLATED_APT_PIN')\n files=check_zip(prior_isolated);\n isolated_apt_files=files;")
replace('  for n,b in parts.items():save(t/n,b)',"  for n in ('gate11_retained.py','test_gate11_retained.py','current_projection.Packages','MAC_GATE11_ISOLATED_APT_AUDIT.json'):parts[n]=retained_apt_files['work/'+n]\n  for n,b in parts.items():save(t/n,b)")
replace('  if a.gate11_current_acquire:\n   rc=4',f'''  import gate11_retained as g11ret
  retained_path=a.gate11_retained_archive or a.events_dir/'Archive(20261201-184227).zip'
  if a.gate11_retained_archive is not None or retained_path.exists() or retained_path.is_symlink():
   retained_bytes=prov.safe_read(retained_path,g11ret.SIZE);r['retained_archive_source']='DIRECT_PIN'
  else:
   data_parts=[]
   for name,size,pin,part_size,part_pin in {segpins!r}:
    segment,ent=resolve(a.archive_dir,(size,pin),name);contents=check_zip(segment);piece=contents['original.part']
    if set(contents)!={{'original.part'}} or (len(piece),sha(piece))!=(part_size,part_pin):raise ValueError('RETAINED_SEGMENT_PIN')
    data_parts.append(piece)
   retained_bytes=g11ret.assemble(data_parts);r['retained_archive_source']='TWO_PINNED_SEGMENTS'
  _,mac_retained_audit,_=g11ret.input_archive(retained_bytes,parts['MAC_GATE11_ISOLATED_APT_AUDIT.json']);save(out/'MAC_GATE11_ISOLATED_APT_AUDIT.json',parts['MAC_GATE11_ISOLATED_APT_AUDIT.json']);r['gate11_retained_request']={{'classification':'PINNED_MAC_INPUT_REVIEW_ONLY','archive_sha256':g11ret.APIN,'manifest_checks':205,'historical_network_failures_retained':True,'freshness':'NOT_ESTABLISHED','installation_authorized':False,'guest_simulation':'NOT_RUN'}};save(out/'GATE11_RETAINED_REQUEST.json',(json.dumps(r['gate11_retained_request'],indent=2)+'\\n').encode());print('GATE11 RETAINED: four Mac receipts verified; 205 manifest checks; no package download',flush=True)
  if a.gate11_retained_simulate:
   rc=4
   if sys.platform!='darwin':raise ValueError('MAC_ONLY')
   with open('/dev/tty','r') as tty,open('/dev/tty','w') as prompt:
    def retained_consent(token):
     prompt.write('Fixed offline review or read-only SSH simulation; no installation. Type '+token+': ');prompt.flush()
     if tty.readline().strip()!=token:raise ValueError('CONSENT_REQUIRED')
    r['gate11_retained_review']=g11ret.run(retained_bytes,parts['MAC_GATE11_ISOLATED_APT_AUDIT.json'],a.raw_intake_archive,expected,guest,status,acq_guest,binary,parts['retained_dpkg.py'],out,retained_consent,zstd=gate11_zstd if all(gate11_zstd) else None);save(out/'GATE11_RETAINED_RESULT.json',(json.dumps(r['gate11_retained_review'],indent=2)+'\\n').encode())
  del retained_bytes
  if a.gate11_current_acquire:
   rc=4''')
replace('"test_gate11_isolated_apt"])','"test_gate11_isolated_apt","test_gate11_retained"])')
replace('^Ran 712 tests in ','^Ran 732 tests in ')
replace("r['freshness_unit_pass']=712;print('GATE11 ISOLATED APT REGRESSION: 712/712 PASS'","r['freshness_unit_pass']=732;print('GATE11 RETAINED APT REGRESSION: 732/732 PASS'")
replace('DAY04_GATE11_ISOLATED_APT_EXIT_CODE=','DAY04_GATE11_RETAINED_APT_EXIT_CODE=')
q=R/'Run_DAY04_GATE11_RETAINED_APT.command';compile(s.split("<<'PY'\n",1)[1].rsplit('\nPY',1)[0],str(q),'exec');q.write_text(s);q.chmod(0o755);print('launcher',q.stat().st_size,sha(q.read_bytes()),'manifest',len(files)-1)
