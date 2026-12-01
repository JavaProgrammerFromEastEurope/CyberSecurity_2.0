import pathlib as p,zipfile,hashlib,shutil,re,json,base64,io
D=p.Path(__file__).parent;R=D/'release';W=D/'work';A=D.parent/'gate11_admission';O=A/'release';old='Stage70_DAY04_GATE11_INDEPENDENT_FRESHNESS_AND_VERIFIED_INSTALLATION_ADMISSION_CANDIDATE';base='Stage70_DAY04_GATE11_VENDOR_SIGNED_PROVENANCE_AND_LOADED_POLICY_RECOVERY_CANDIDATE';sha=lambda b:hashlib.sha256(b).hexdigest();prevpin='e63c23bba75ec2da3094d129cd9c5b9bedbc0eca23c0bf41db642dec109b38ac'
prev=(O/(old+'_SHA256_CHECKSUM.zip')).read_bytes();assert (len(prev),sha(prev))==(7612287,prevpin)
def check(b,manifest,count):
 with zipfile.ZipFile(io.BytesIO(b)) as z:
  assert z.testzip() is None;lines=z.read(manifest).decode().splitlines();assert len(lines)==count and set(z.namelist())=={x.split('  ',1)[1] for x in lines}|{manifest};assert all(sha(z.read(l.split('  ',1)[1]))==l.split('  ',1)[0] for l in lines)
check(prev,'GATE11_ADMISSION_SHA256SUMS.txt',29)
priorqa=(O/'LAUNCHER_AUDIT_RECEIPTS.json').read_bytes();qa=json.loads(priorqa);assert qa['full_regressions']==3 and qa['tests_per_regression']==1022 and qa['controller_exitcode']==0
for n in ('final1','final2','final3'):
 r=qa['runs'][n];b=base64.b64decode(r['event_base64'],validate=True);assert r['exitcode']==0 and sha(b)==r['event_sha256']
 with zipfile.ZipFile(io.BytesIO(b)) as z:
  assert z.testzip() is None;m=next(x for x in z.namelist() if x.endswith('/SHA256SUMS.txt'));pre=m.rsplit('/',1)[0]+'/';lines=z.read(m).decode().splitlines();assert len(lines)==111 and set(z.namelist())=={pre+l.split('  ',1)[1] for l in lines}|{m};assert all(sha(z.read(pre+l.split('  ',1)[1]))==l.split('  ',1)[0] for l in lines)
  for x,count in [('unit',201),('download_unit',69),('freshness_unit',752)]:
   log=z.read(pre+x+'.stderr').decode();assert re.search(r'Ran '+str(count)+r' tests in .*\n\nOK\s*$',log) and len(re.findall(r'\.\.\. ok\s*$',log,re.M))==count
oldcmd=(O/'Run_DAY04_GATE11_ADMISSION.command').read_bytes();assert sha(oldcmd)==qa['release_files']['Run_DAY04_GATE11_ADMISSION.command']['sha256']
for k in ('SOURCE_LT10MB','QA_AND_EVIDENCE'):shutil.copyfile(O/(old+'_'+k+'.zip'),R/(base+'_'+k+'.zip'))
files={'previous_gate11_admission.zip':prev,'previous_launcher.command':oldcmd,'previous_launcher_qa.json':priorqa,'README_RU.md':(D/'README_RU.md').read_bytes(),'build.py':(D/'build.py').read_bytes()}
for n in ('gate11_vendor.py','test_gate11_vendor.py','APPARMOR_SUCCESS_OUTER.zip','DAY04_GATE11_ADMISSION_xlw3260h.zip','MAC_GATE11_APPARMOR_SUCCESS_AUDIT.json','apparmor_6.0.0~alpha1-0ubuntu4_arm64.deb'):files['work/'+n]=(W/n).read_bytes()
for n in ('DAY04_GATE11_ADMISSION_0pvhco_o.zip','MAC_GATE11_ADMISSION_AUDIT.json','MAC_GATE11_ADMISSION_HTTP403_AUDIT.json','apparmor_success_audit_initial.stderr','audit_mac_apparmor_success.py'):files['historical/'+n]=(A/n).read_bytes()
for n in ('MAC_MIRROR_TLS_TERMINAL_AUDIT.json','Run_DAY04_APPARMOR_MIRROR_RECOVERY.command','ftp.fau.de.stderr','mirror.linux.duke.edu.stderr','mirrors.edge.kernel.org.stderr'):files['historical/mirror/'+n]=(A/'mirror_recovery'/n).read_bytes()
for n in ('192015','192605','192947','193400'):files['historical/MAC_TERMINAL_'+n+'.md']=(D.parent/f'Вставленный Markdown(20261201-{n}).md').read_bytes()
for q in sorted((D/'qa').rglob('*')):
 if q.is_file():files['qa/'+q.relative_to(D/'qa').as_posix()]=q.read_bytes()
files['GATE11_VENDOR_SHA256SUMS.txt']=''.join(sha(b)+'  '+n+'\n' for n,b in sorted(files.items())).encode()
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
replace("prefix='DAY04_GATE11_ADMISSION_'","prefix='DAY04_GATE11_VENDOR_RECOVERY_'")
replace("ap.add_argument('--gate11-apparmor-download',action='store_true');a=ap.parse_args()","ap.add_argument('--gate11-apparmor-download',action='store_true');ap.add_argument('--gate11-vendor-download',action='store_true');ap.add_argument('--gate11-vendor-key-observe',action='store_true');ap.add_argument('--gate11-loaded-policy',action='store_true');a=ap.parse_args()")
replace("if a.events_dir!=P.home()/'Documents/CyberSecurity_2.0/Events':", """new_vendor_mode=a.gate11_vendor_download or a.gate11_vendor_key_observe or a.gate11_loaded_policy
if new_vendor_mode and (not a.gate11_admission_review or a.gate11_apparmor_deb or a.gate11_apparmor_download or any(gate11_trust) or (a.gate11_vendor_key_observe and a.gate11_vendor_download) or (a.gate11_vendor_download and not all(gate11_vendor)) or (any(gate11_vendor) and not a.gate11_vendor_download)):ap.error('Vendor recovery requires exclusive admission review and separate approved policy for download')
if a.events_dir!=P.home()/'Documents/CyberSecurity_2.0/Events':""")
replace(' gate11_admission_files=files;',f" gate11_vendor_recovery_files=files;r['gate11_vendor_manifest_checks']=manifest(gate11_vendor_recovery_files,'GATE11_VENDOR_SHA256SUMS.txt',{len(files)-1});prior_gate11_admission=gate11_vendor_recovery_files['previous_gate11_admission.zip'];\n if (len(prior_gate11_admission),sha(prior_gate11_admission))!=(7612287,{prevpin!r}):raise ValueError('PREVIOUS_GATE11_ADMISSION_PIN')\n files=check_zip(prior_gate11_admission);\n gate11_admission_files=files;")
replace('  for n,b in parts.items():save(t/n,b)',"  for n in ('gate11_vendor.py','test_gate11_vendor.py','APPARMOR_SUCCESS_OUTER.zip','DAY04_GATE11_ADMISSION_xlw3260h.zip','MAC_GATE11_APPARMOR_SUCCESS_AUDIT.json','apparmor_6.0.0~alpha1-0ubuntu4_arm64.deb'):parts[n]=gate11_vendor_recovery_files['work/'+n]\n  for n,b in parts.items():save(t/n,b)")
replace("r['gate11_installation_disposition']=g11adm.disposition(request,{},'NOT_ESTABLISHED');print('GATE11 SUCCESS INTAKE: Ubuntu 12 Inst / 12 Conf; installation BLOCKED',flush=True)","""r['gate11_installation_disposition']=g11adm.disposition(request,{},'NOT_ESTABLISHED');print('GATE11 SUCCESS INTAKE: Ubuntu 12 Inst / 12 Conf; installation BLOCKED',flush=True)
  import gate11_vendor as g11v
  app_match,r['gate11_apparmor_success_intake']=g11v.intake(parts['APPARMOR_SUCCESS_OUTER.zip'],parts['DAY04_GATE11_ADMISSION_xlw3260h.zip'],parts['MAC_GATE11_APPARMOR_SUCCESS_AUDIT.json'],parts['apparmor_6.0.0~alpha1-0ubuntu4_arm64.deb'],acq_guest,g11adm.e.strict(parts['APPARMOR_SIGNED_INDEX_RECORD.json']),gate11_zstd if all(gate11_zstd) else None);save(out/'APPARMOR_SUCCESS_INTAKE.json',(json.dumps(r['gate11_apparmor_success_intake'],indent=2)+'\\n').encode());state=g11v.ReviewState(request,app_match);r['gate11_installation_disposition']=state.disposition();print('GATE11 APPARMOR INTAKE: 125 manifest checks; 2 historical content matches; loaded confinement NOT_VERIFIED',flush=True)""")
start="    r['gate11_installation_disposition']=g11adm.run(retained_bytes,parts['MAC_GATE11_ISOLATED_APT_AUDIT.json'],pkg,acq_guest,chain,expected,r['raw_intake']['historical_review'],binary,out,a.events_dir,admission_consent,trust=gate11_trust if all(gate11_trust) else None,vendor=gate11_vendor if all(gate11_vendor) else None,apparmor=a.gate11_apparmor_deb,apparmor_download=a.gate11_apparmor_download,zstd=gate11_zstd if all(gate11_zstd) else None)"
replace(start,"""    def tracked_consent(token,timeout=None):state.consent(admission_consent,token,timeout)
    try:
     if new_vendor_mode:
      tracked_consent('LAB_GATE11_INSTALLATION_ADMISSION_REVIEW_ONLY')
      if a.gate11_loaded_policy:state.policy=g11v.loaded(acq_guest,parts['retained_dpkg.py'],out,tracked_consent)
      if a.gate11_vendor_key_observe:r['gate11_vendor_key_observation']=g11v.observe_key(out,tracked_consent)
      if a.gate11_vendor_download:state.reviews['containerd.io']=g11v.acquire(*gate11_vendor,binary,acq_guest,gate11_zstd if all(gate11_zstd) else None,out,a.events_dir,tracked_consent)
     else:
      result=g11adm.run(retained_bytes,parts['MAC_GATE11_ISOLATED_APT_AUDIT.json'],pkg,acq_guest,chain,expected,r['raw_intake']['historical_review'],binary,out,a.events_dir,tracked_consent,trust=gate11_trust if all(gate11_trust) else None,vendor=gate11_vendor if all(gate11_vendor) else None,apparmor=a.gate11_apparmor_deb,apparmor_download=a.gate11_apparmor_download,zstd=gate11_zstd if all(gate11_zstd) else None);state.reviews.update(result['provenance']);state.fresh=result['freshness']
    except (Exception,KeyboardInterrupt) as ex:
     state.error=type(ex).__name__+': '+str(ex);r['gate11_installation_disposition']=state.disposition();save(out/'GATE11_INSTALLATION_DISPOSITION.json',(json.dumps(r['gate11_installation_disposition'],indent=2)+'\\n').encode());raise
    r['gate11_installation_disposition']=state.disposition()""")
replace('"test_gate11_admission"])','"test_gate11_admission","test_gate11_vendor"])')
replace('^Ran 752 tests in ','^Ran 788 tests in ')
replace("r['freshness_unit_pass']=752;print('GATE11 ADMISSION REGRESSION: 752/752 PASS'","r['freshness_unit_pass']=788;print('GATE11 VENDOR RECOVERY REGRESSION: 788/788 PASS'")
replace('DAY04_GATE11_ADMISSION_EXIT_CODE=','DAY04_GATE11_VENDOR_RECOVERY_EXIT_CODE=')
q=R/'Run_DAY04_GATE11_VENDOR_RECOVERY.command';compile(s.split("<<'PY'\n",1)[1].rsplit('\nPY',1)[0],str(q),'exec');q.write_text(s);q.chmod(0o755);print('launcher',q.stat().st_size,sha(q.read_bytes()),'manifest',len(files)-1)
