import pathlib as p,zipfile,hashlib,shutil,re,json,base64,io
D=p.Path(__file__).parent;R=D/'release';W=D/'work';O=D.parent/'gate11_retained'/'release';old='Stage70_DAY04_GATE11_RETAINED_CURRENT_PACKAGE_RECONCILIATION_AND_OFFLINE_APT_RECOVERY_CANDIDATE';base='Stage70_DAY04_GATE11_INDEPENDENT_FRESHNESS_AND_VERIFIED_INSTALLATION_ADMISSION_CANDIDATE';sha=lambda b:hashlib.sha256(b).hexdigest();prevpin='f82dd8007a820223e5bbd0d26fda0f8fd03deee1517c1ccce36d11e2f13d1b40'
prev=(O/(old+'_SHA256_CHECKSUM.zip')).read_bytes();assert (len(prev),sha(prev))==(1447573,prevpin)
def check(b,manifest,count):
 with zipfile.ZipFile(io.BytesIO(b)) as z:
  assert z.testzip() is None;lines=z.read(manifest).decode().splitlines();assert len(lines)==count and set(z.namelist())=={x.split('  ',1)[1] for x in lines}|{manifest};assert all(sha(z.read(l.split('  ',1)[1]))==l.split('  ',1)[0] for l in lines)
check(prev,'GATE11_RETAINED_SHA256SUMS.txt',23)
priorqa=(O/'LAUNCHER_AUDIT_RECEIPTS.json').read_bytes();qa=json.loads(priorqa);assert qa['full_regressions']==3 and qa['tests_per_regression']==1002 and qa['controller_exitcode']==0
for n in ('final1','final2','final3'):
 r=qa['runs'][n];b=base64.b64decode(r['event_base64'],validate=True);assert r['exitcode']==0 and sha(b)==r['event_sha256']
 with zipfile.ZipFile(io.BytesIO(b)) as z:
  assert z.testzip() is None;m=next(x for x in z.namelist() if x.endswith('/SHA256SUMS.txt'));pre=m.rsplit('/',1)[0]+'/';lines=z.read(m).decode().splitlines();assert len(lines)==106 and set(z.namelist())=={pre+l.split('  ',1)[1] for l in lines}|{m};assert all(sha(z.read(pre+l.split('  ',1)[1]))==l.split('  ',1)[0] for l in lines)
  for x,count in [('unit',201),('download_unit',69),('freshness_unit',732)]:
   log=z.read(pre+x+'.stderr').decode();assert re.search(r'Ran '+str(count)+r' tests in .*\n\nOK\s*$',log) and len(re.findall(r'\.\.\. ok\s*$',log,re.M))==count
oldcmd=(O/'Run_DAY04_GATE11_RETAINED_APT.command').read_bytes();assert sha(oldcmd)==qa['release_files']['Run_DAY04_GATE11_RETAINED_APT.command']['sha256']
for k in ('SOURCE_LT10MB','QA_AND_EVIDENCE'):shutil.copyfile(O/(old+'_'+k+'.zip'),R/(base+'_'+k+'.zip'))
files={'previous_retained_apt.zip':prev,'previous_launcher.command':oldcmd,'previous_launcher_qa.json':priorqa,'README_RU.md':(D/'README_RU.md').read_bytes(),'build.py':(D/'build.py').read_bytes(),'local_reference.py':(D/'local_reference.py').read_bytes(),'MAC_GATE11_RETAINED_APT_FAILURE_AUDIT.json':(O.parent/'MAC_GATE11_RETAINED_APT_AUDIT.json').read_bytes(),'DAY04_GATE11_RETAINED_APT__l8yeqtc.zip':(O.parent/'DAY04_GATE11_RETAINED_APT__l8yeqtc.zip').read_bytes()}
for label in ('preliminary','repeated'):
 for q in sorted((D/(label+'_release')).iterdir()):
  if q.is_file():files[label+'/'+q.name]=q.read_bytes()
for q in sorted(W.iterdir()):
 if q.is_file() and q.name not in ('retained_dpkg.py','current_projection.Packages'):files['work/'+q.name]=q.read_bytes()
for q in sorted((D/'qa').rglob('*')):
 if q.is_file():files['qa/'+q.relative_to(D/'qa').as_posix()]=q.read_bytes()
files['GATE11_ADMISSION_SHA256SUMS.txt']=''.join(sha(b)+'  '+n+'\n' for n,b in sorted(files.items())).encode()
with zipfile.ZipFile(R/(base+'_SHA256_CHECKSUM.zip'),'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
 for n,b in sorted(files.items()):z.writestr(n,b)
pins={}
for k in ('SOURCE_LT10MB','QA_AND_EVIDENCE','SHA256_CHECKSUM'):
 q=R/(base+'_'+k+'.zip');b=q.read_bytes();assert len(b)<10000000
 with zipfile.ZipFile(q) as z:assert z.testzip() is None
 pins[k]=(len(b),sha(b));print(k,*pins[k])
s=oldcmd.decode();s=re.sub(r'^BASE = .*$',f'BASE = {base!r}',s,flags=re.M);s=re.sub(r'^PINS = .*$',f'PINS = {pins!r}',s,flags=re.M)
def replace(a,b):
 global s
 assert s.count(a)==1,(a,s.count(a));s=s.replace(a,b)
replace("prefix='DAY04_GATE11_RETAINED_APT_'","prefix='DAY04_GATE11_ADMISSION_'")
replace("ap.add_argument('--gate11-retained-archive',type=P);a=ap.parse_args()","ap.add_argument('--gate11-retained-archive',type=P);ap.add_argument('--gate11-admission-review',action='store_true');ap.add_argument('--gate11-apparmor-deb',type=P);ap.add_argument('--gate11-apparmor-download',action='store_true');a=ap.parse_args()")
replace('a.gate11_current_acquire or (a.gate11_retained_simulate and grp is gate11_zstd)','a.gate11_current_acquire or a.gate11_admission_review or (a.gate11_retained_simulate and grp is gate11_zstd)')
replace("if a.events_dir!=P.home()/'Documents/CyberSecurity_2.0/Events':", """if (a.gate11_apparmor_deb or a.gate11_apparmor_download) and (not a.gate11_admission_review or (a.gate11_apparmor_deb and (not a.gate11_apparmor_deb.is_absolute() or a.gate11_apparmor_download))):ap.error('AppArmor requires exclusive admission review and absolute DEB or download-only')
if a.gate11_admission_review and (not a.evidence_audit_only or any((a.gate11_retained_simulate,a.gate11_current_acquire,a.gate11_provenance,a.gate11_preflight,a.offline_only,a.ubuntu_readonly,a.ubuntu_retained_review,a.boot_rebind,a.installed_baseline,a.current_index_acquire,a.external_trust_input_dir,a.closure_input_dir,a.raw_export,a.raw_verify,a.freshness_input_dir,a.mac_evidence))):ap.error('Admission review requires exclusive mode')
if a.events_dir!=P.home()/'Documents/CyberSecurity_2.0/Events':""")
replace(' retained_apt_files=files;',f" gate11_admission_files=files;r['gate11_admission_manifest_checks']=manifest(gate11_admission_files,'GATE11_ADMISSION_SHA256SUMS.txt',{len(files)-1});prior_retained=gate11_admission_files['previous_retained_apt.zip'];\n if (len(prior_retained),sha(prior_retained))!=(1447573,{prevpin!r}):raise ValueError('PREVIOUS_RETAINED_APT_PIN')\n files=check_zip(prior_retained);\n retained_apt_files=files;")
replace('  for n,b in parts.items():save(t/n,b)',"  for n in ('gate11_admission.py','test_gate11_admission.py','DAY04_GATE11_RETAINED_APT_jy6mnhg1.zip','MAC_GATE11_RETAINED_APT_SUCCESS_AUDIT.json','GATE11_INSTALLATION_ADMISSION_REQUEST.json','APPARMOR_SIGNED_INDEX_RECORD.json'):parts[n]=gate11_admission_files['work/'+n]\n  for n,b in parts.items():save(t/n,b)")
replace('  del retained_bytes\n', '''  import gate11_admission as g11adm
  pkg,r['gate11_success_intake']=g11adm.intake(parts[g11adm.RUN+'.zip'],parts['MAC_GATE11_RETAINED_APT_SUCCESS_AUDIT.json'],acq_guest,parts['retained_dpkg.py'],parts['current_projection.Packages']);save(out/'MAC_GATE11_RETAINED_APT_SUCCESS_AUDIT.json',parts['MAC_GATE11_RETAINED_APT_SUCCESS_AUDIT.json']);save(out/'GATE11_SUCCESS_INTAKE.json',(json.dumps(r['gate11_success_intake'],indent=2)+'\\n').encode());chain=g11adm.e.strict(g11adm.e.archive(retained_bytes)[g11ret.PRE+'CURRENT_REPOSITORY.json']);request=g11adm.request(pkg,acq_guest,chain);g11adm.need(request==g11adm.e.strict(parts['GATE11_INSTALLATION_ADMISSION_REQUEST.json']),'REQUEST_PIN');save(out/'GATE11_INSTALLATION_ADMISSION_REQUEST.json',parts['GATE11_INSTALLATION_ADMISSION_REQUEST.json']);save(out/'APPARMOR_SIGNED_INDEX_RECORD.json',parts['APPARMOR_SIGNED_INDEX_RECORD.json']);r['gate11_installation_disposition']=g11adm.disposition(request,{},'NOT_ESTABLISHED');print('GATE11 SUCCESS INTAKE: Ubuntu 12 Inst / 12 Conf; installation BLOCKED',flush=True)
  if a.gate11_admission_review:
   rc=4
   if sys.platform!='darwin':raise ValueError('MAC_ONLY')
   with open('/dev/tty','r') as tty,open('/dev/tty','w') as prompt:
    def admission_consent(token,timeout=None):
     import select
     prompt.write('Independent input review only; no installation. Type '+token+': ');prompt.flush()
     if timeout is not None and not select.select([tty],[],[],timeout)[0]:raise ValueError('FRESHNESS_CHALLENGE_TIMEOUT')
     if tty.readline().strip()!=token:raise ValueError('CONSENT_REQUIRED')
    r['gate11_installation_disposition']=g11adm.run(retained_bytes,parts['MAC_GATE11_ISOLATED_APT_AUDIT.json'],pkg,acq_guest,chain,expected,r['raw_intake']['historical_review'],binary,out,a.events_dir,admission_consent,trust=gate11_trust if all(gate11_trust) else None,vendor=gate11_vendor if all(gate11_vendor) else None,apparmor=a.gate11_apparmor_deb,apparmor_download=a.gate11_apparmor_download,zstd=gate11_zstd if all(gate11_zstd) else None)
  save(out/'GATE11_INSTALLATION_DISPOSITION.json',(json.dumps(r['gate11_installation_disposition'],indent=2)+'\\n').encode())
  del retained_bytes
''')
replace('"test_gate11_retained"])','"test_gate11_retained","test_gate11_admission"])')
replace('^Ran 732 tests in ','^Ran 752 tests in ')
replace("r['freshness_unit_pass']=732;print('GATE11 RETAINED APT REGRESSION: 732/732 PASS'","r['freshness_unit_pass']=752;print('GATE11 ADMISSION REGRESSION: 752/752 PASS'")
replace('DAY04_GATE11_RETAINED_APT_EXIT_CODE=','DAY04_GATE11_ADMISSION_EXIT_CODE=')
q=R/'Run_DAY04_GATE11_ADMISSION.command';compile(s.split("<<'PY'\n",1)[1].rsplit('\nPY',1)[0],str(q),'exec');q.write_text(s);q.chmod(0o755);print('launcher',q.stat().st_size,sha(q.read_bytes()),'manifest',len(files)-1)
