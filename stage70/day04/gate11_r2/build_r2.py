import pathlib as p,zipfile,hashlib,shutil,re,json,os
D=p.Path(__file__).parent;R=D.parent/'release';W=D/'new';P=D.parent/'predecessor';O=D/'prev_external';R.mkdir(exist_ok=True)
old='Stage70_DAY04_GATE11_VENDOR_SIGNED_PROVENANCE_AND_LOADED_POLICY_RECOVERY_CANDIDATE';base=old+'_R2';sha=lambda b:hashlib.sha256(b).hexdigest();prevpin='1484d66ce7fa58587682ad77c9dacabcb1e79dd90a2b0217cad230364bbd1aa3'
oldcmd=(O/'Run_DAY04_GATE11_VENDOR_RECOVERY.command').read_bytes();assert sha(oldcmd)=='272a967af4c3246d3730990640817d3a935ce24a7f59dacfa6f2338c28d6ce4e'
oldzip=(P/(old+'_SHA256_CHECKSUM.zip')).read_bytes();assert sha(oldzip)==prevpin
with zipfile.ZipFile(P/(old+'_SHA256_CHECKSUM.zip')) as z:
 assert z.testzip() is None;oldfiles={n:z.read(n) for n in z.namelist()};m=oldfiles.pop('GATE11_VENDOR_SHA256SUMS.txt').decode().splitlines();assert len(m)==len(oldfiles)==31 and all(sha(oldfiles[l.split('  ',1)[1]])==l.split('  ',1)[0] for l in m)
for k in ('SOURCE_LT10MB','QA_AND_EVIDENCE'):shutil.copyfile(P/(old+'_'+k+'.zip'),R/(base+'_'+k+'.zip'))
files={'previous_gate11_vendor.zip':oldzip,'previous_vendor_launcher.command':oldcmd,'build_r2.py':(D/'build_r2.py').read_bytes()}
for n in ('gate11_event_recovery.py','test_gate11_event_recovery.py','guest_loaded_policy_observe.py','Archive(20261201-195714).zip','RETAINED_EVENT_AUDIT.json','README_RU.md','DEPENDENCIES.json','PUBLIC_REFERENCE.json'):
 files['work/'+n]=(W/n).read_bytes()
for q in sorted((D/'qa').glob('*')):
 if q.is_file():files['qa/'+q.name]=q.read_bytes()
files['GATE11_VENDOR_R2_SHA256SUMS.txt']=''.join(sha(b)+'  '+n+'\n' for n,b in sorted(files.items())).encode()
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
 assert s.count(a)==1,(a[:120],s.count(a));s=s.replace(a,b)
replace("prefix='DAY04_GATE11_VENDOR_RECOVERY_'","prefix='DAY04_GATE11_VENDOR_R2_'")
replace("modes.add_argument('--offline-only',action='store_true');","modes.add_argument('--offline-only',action='store_true');modes.add_argument('--recovery-local-units',action='store_true');modes.add_argument('--recovery-event-only',action='store_true');")
replace("ap.add_argument('--gate11-loaded-policy',action='store_true');a=ap.parse_args();","ap.add_argument('--gate11-loaded-policy',action='store_true');ap.add_argument('--gate11-vendor-offline-bundle',action='store_true');ap.add_argument('--privileged-request',type=P);ap.add_argument('--privileged-request-sha256');ap.add_argument('--privileged-receipt',type=P);ap.add_argument('--privileged-receipt-sha256');a=ap.parse_args();a.offline_only=a.offline_only or a.recovery_local_units;")
replace("new_vendor_mode=a.gate11_vendor_download or a.gate11_vendor_key_observe or a.gate11_loaded_policy\nif new_vendor_mode and (not a.gate11_admission_review or a.gate11_apparmor_deb or a.gate11_apparmor_download or any(gate11_trust) or (a.gate11_vendor_key_observe and a.gate11_vendor_download) or (a.gate11_vendor_download and not all(gate11_vendor)) or (any(gate11_vendor) and not a.gate11_vendor_download)):ap.error('Vendor recovery requires exclusive admission review and separate approved policy for download')", """new_vendor_mode=a.gate11_vendor_download or a.gate11_vendor_key_observe or a.gate11_loaded_policy or a.gate11_vendor_offline_bundle
vendor_content_mode=a.gate11_vendor_download or a.gate11_vendor_offline_bundle
if new_vendor_mode and (not a.gate11_admission_review or a.gate11_apparmor_deb or a.gate11_apparmor_download or any(gate11_trust) or (a.gate11_vendor_key_observe and vendor_content_mode) or (a.gate11_vendor_download and a.gate11_vendor_offline_bundle) or (vendor_content_mode and not all(gate11_vendor)) or (any(gate11_vendor) and not vendor_content_mode)):ap.error('Vendor recovery requires exclusive admission review and separate approved policy for content')
if a.gate11_vendor_offline_bundle and not all(gate11_zstd):ap.error('Offline signed content review requires pinned zstd')
privileged=(a.privileged_request,a.privileged_request_sha256,a.privileged_receipt,a.privileged_receipt_sha256)
if any(privileged) and (not a.recovery_event_only or not all(privileged) or not all(p.is_absolute() for p in (a.privileged_request,a.privileged_receipt)) or not all(re.fullmatch('[a-f0-9]{64}',p) for p in (a.privileged_request_sha256,a.privileged_receipt_sha256))):ap.error('Privileged receipt review requires event-only and two absolute pinned files')
if a.recovery_event_only or a.recovery_local_units:
 allowed={'--recovery-event-only','--recovery-local-units','--archive-dir','--out'}
 if a.recovery_event_only:allowed|={'--privileged-request','--privileged-request-sha256','--privileged-receipt','--privileged-receipt-sha256'}
 else:allowed|={'--raw-intake-archive','--intake-gpgv'}
 if any(x.startswith('-') and x.split('=',1)[0] not in allowed for x in sys.argv[1:]):ap.error('Recovery-only modes are exclusive; no live or mutation flags')""")
replace(' gate11_vendor_recovery_files=files;',f''' r2_files=files;r['r2_manifest_checks']=manifest(r2_files,'GATE11_VENDOR_R2_SHA256SUMS.txt',{len(files)-1});old_vendor=r2_files['previous_gate11_vendor.zip'];
 if (len(old_vendor),sha(old_vendor))!=(9720515,{prevpin!r}):raise ValueError('PREVIOUS_VENDOR_PIN')
 files=check_zip(old_vendor);manifest(files,'GATE11_VENDOR_SHA256SUMS.txt',31)
 with tempfile.TemporaryDirectory(prefix='day04_event_recovery_') as eventtmp:
  et=P(eventtmp)
  for n in ('gate11_event_recovery.py','guest_loaded_policy_observe.py'):save(et/n,r2_files['work/'+n])
  sys.path.insert(0,str(et));import gate11_event_recovery as event_recovery,shutil,secrets
  retained_event=r2_files['work/Archive(20261201-195714).zip'];r['event_recovery']=event_recovery.reconcile(retained_event)
  gpg=shutil.which('gpg') or next((q for q in ('/opt/homebrew/bin/gpg','/usr/local/bin/gpg','/usr/bin/gpg') if P(q).is_file()),None)
  if gpg:r['event_recovery']['gpg_inspection']=event_recovery.inspect_key(event_recovery.archive(retained_event)[event_recovery.PREFIX+'vendor-network-key.asc'],P(gpg).absolute())
  else:r['event_recovery']['gpg_inspection']={{'classification':'NOT_RUN_GPG_UNAVAILABLE','independent_approval':False}}
  save(out/'RETAINED_EVENT_RECOVERY.json',(json.dumps(r['event_recovery'],indent=2)+'\\n').encode());print('GATE11 R2 EVENT: 68/68 SHA256, 69 mirrored files; retained observation only',flush=True)
  request_bytes=(json.dumps(event_recovery.policy_request(retained_event,secrets.token_hex(32)),indent=2)+'\\n').encode();save(out/'PRIVILEGED_LOADED_POLICY_REQUEST.json',request_bytes);save(out/'guest_loaded_policy_observe.py',r2_files['work/guest_loaded_policy_observe.py']);print('PRIVILEGED_REQUEST_SHA256='+sha(request_bytes),flush=True)
  if all(privileged):
   def bounded_pinned(p,h):
    if any(x.is_symlink() for x in (p,*p.parents)) or not 0<p.stat().st_size<=262144:raise ValueError('PRIVILEGED_INPUT_PATH')
    b=read_regular(p,p.stat().st_size)
    if sha(b)!=h:raise ValueError('PRIVILEGED_INPUT_PIN')
    return b
   rb=bounded_pinned(a.privileged_request,a.privileged_request_sha256);pb=bounded_pinned(a.privileged_receipt,a.privileged_receipt_sha256);r['privileged_policy_review']=event_recovery.review_privileged(retained_event,rb,pb,a.privileged_request_sha256);save(out/'PRIVILEGED_LOADED_POLICY_REVIEW.json',(json.dumps(r['privileged_policy_review'],indent=2)+'\\n').encode())
  sys.path.remove(str(et))
  for module in ('gate11_event_recovery','guest_loaded_policy_observe'):sys.modules.pop(module,None)
 if a.recovery_event_only:
  r['recovery_event_only']=True;rc=4;raise SystemExit(4)
 gate11_vendor_recovery_files=files;''')
replace('  for n,b in parts.items():save(t/n,b)',"  for n in ('gate11_event_recovery.py','test_gate11_event_recovery.py','guest_loaded_policy_observe.py','Archive(20261201-195714).zip'):parts[n]=r2_files['work/'+n]\n  for n,b in parts.items():save(t/n,b)")
replace("      if a.gate11_vendor_download:state.reviews['containerd.io']=g11v.acquire(*gate11_vendor,binary,acq_guest,gate11_zstd if all(gate11_zstd) else None,out,a.events_dir,tracked_consent)","""      if a.gate11_vendor_download:state.reviews['containerd.io']=g11v.acquire(*gate11_vendor,binary,acq_guest,gate11_zstd if all(gate11_zstd) else None,out,a.events_dir,tracked_consent)
      if a.gate11_vendor_offline_bundle:
       import gate11_event_recovery as event_recovery
       r['offline_vendor_review']=event_recovery.offline_vendor(*gate11_vendor,binary,acq_guest,gate11_zstd,tracked_consent);save(out/'OFFLINE_VENDOR_SIGNED_CONTENT_REVIEW.json',(json.dumps(r['offline_vendor_review'],indent=2)+'\\n').encode());state.reviews['containerd.io']=r['offline_vendor_review']['provenance']""")
# Explicit local-only unit recovery branch; full inherited preflight is unchanged.
start=s.index('  raw_bytes,r[\'raw_resolution\']=anchor.resolve_original(');end=s.index('  sys.path.remove(str(t))\n  if a.offline_only:',start)
oldblock=s[start:end]
newblock="""  if a.recovery_local_units:
   r['local_recovery_units']='UNIT_ONLY_RAW_CHAIN_PREFLIGHT_NOT_EXECUTED';r['raw_chain_verified_this_run']=False
   try:
    rb,rr=anchor.resolve_original([a.events_dir,P.home()/'Documents/CyberSecurity_2.0',P.home()/'Downloads',a.archive_dir.absolute()],a.raw_intake_archive);a.raw_intake_archive=t.resolve()/'resolved-original.zip';save(a.raw_intake_archive,rb);del rb;r['unit_input_raw_resolution']=rr
   except Exception as ex:
    r['unit_input_raw_error']=type(ex).__name__+': '+str(ex);a.raw_intake_archive=t.resolve()/'REQUIRED_RAW_ORIGINAL_NOT_AVAILABLE.zip';print('LOCAL UNIT INPUT BLOCKED: '+r['unit_input_raw_error'],flush=True)
  else:
"""+''.join(' '+line if line.strip() else line for line in oldblock.splitlines(keepends=True))
s=s[:start]+newblock+s[end:]
replace('"test_gate11_vendor"])','"test_gate11_vendor","test_gate11_event_recovery"])')
replace("   if q.returncode!=0 or not re.search(rb'^Ran 788 tests in ',q.stderr,re.M) or not re.search(rb'^OK\\s*$',q.stderr,re.M) or b'Exception ignored' in q.stderr:raise ValueError('FRESHNESS_UNIT_FAIL')\n   r['freshness_unit_pass']=788;print('GATE11 VENDOR RECOVERY REGRESSION: 788/788 PASS',flush=True)","""   valid=q.returncode==0 and re.search(rb'^Ran 826 tests in ',q.stderr,re.M) and re.search(rb'^OK\\s*$',q.stderr,re.M) and b'Exception ignored' not in q.stderr
   if not valid:
    if not a.recovery_local_units:raise ValueError('FRESHNESS_UNIT_FAIL')
    r['local_unit_recovery_failure']=True;print('GATE11 R2 UNIT RECOVERY: FAILED_OR_BLOCKED; raw input errors retained',flush=True)
   else:r['freshness_unit_pass']=826;print('GATE11 R2 REGRESSION: 826/826 PASS',flush=True)""")
replace('except (Exception,KeyboardInterrupt) as e:\n if isinstance(e,subprocess.TimeoutExpired):'," if a.recovery_local_units:rc=4\nexcept (Exception,KeyboardInterrupt) as e:\n if isinstance(e,subprocess.TimeoutExpired):")
replace('DAY04_GATE11_VENDOR_RECOVERY_EXIT_CODE=','DAY04_GATE11_VENDOR_R2_EXIT_CODE=')
q=R/'Run_DAY04_GATE11_VENDOR_RECOVERY_R2.command';compile(s.split("<<'PY'\n",1)[1].rsplit('\nPY',1)[0],str(q),'exec');q.write_text(s);q.chmod(0o755);print('launcher',q.stat().st_size,sha(q.read_bytes()),'manifest',len(files)-1)
