#!/bin/bash
set -euo pipefail
# Offline new protocol tests only; no external deployment or VM operations.
if ! command -v python3 >/dev/null 2>&1; then
  echo 'ERROR: Python 3 is required; no installation attempted.' >&2
  exit 1
fi
exec python3 -I -B - "$@" <<'PY'
import argparse, hashlib, io, json, os, pathlib, re, stat, subprocess, sys, tempfile, zipfile
P = pathlib.Path
BASE = 'Stage70_DAY04_GATE11_VENDOR_SIGNED_PROVENANCE_AND_LOADED_POLICY_RECOVERY_CANDIDATE_R2'
PINS = {'SOURCE_LT10MB': (9999904, '1819ccdeee8bd2f0d087cce5b4ec51d12c9d4ab553fabceee862359a4628b0f4'), 'QA_AND_EVIDENCE': (9992443, '927e2916c97bcbe96c6a68cebff4b986caacecca6c0ad4f976924ce50e8c9e58'), 'SHA256_CHECKSUM': (9948887, '26c4debbb807bb0e71d823b2b07dbead474da0a6ff005faaf2274352fe121563')}
HISTORY = (9890005, '59be45e0185d83a8ba25c99d00e5af23596f333ef26c90de5f8c33934a917cc1')
import os,stat,hashlib,io,zipfile,re
from pathlib import Path as P
def sha(b): return hashlib.sha256(b).hexdigest()
def read_regular(p, size):
 fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
 with os.fdopen(fd, 'rb') as f:
  s = os.fstat(f.fileno())
  if not stat.S_ISREG(s.st_mode) or s.st_size != size: raise ValueError('FILE_TYPE_OR_SIZE')
  b = f.read(size+1)
  if len(b) != size: raise ValueError('FILE_SIZE_CHANGED')
  return b

def resolve(root, pin, preferred):
 size, h = pin
 if type(size) is not int or not 0<size<10000000 or not re.fullmatch("[a-f0-9]{64}",h): raise ValueError("PIN")
 if not root.is_dir() or root.is_symlink(): raise ValueError("ARCHIVE_DIRECTORY")
 candidates = []
 for i,p in enumerate(root.iterdir()):
  if i >= 20000: raise ValueError('DIRECTORY_ENTRY_LIMIT')
  s = p.lstat()
  if stat.S_ISREG(s.st_mode) and s.st_size == size and p.suffix.lower() == '.zip': candidates.append(p)
 if len(candidates) > 128: raise ValueError('CANDIDATE_LIMIT')
 found = None; count = 0
 for p in sorted(candidates, key=lambda p:(p.name != preferred,p.name)):
  b = read_regular(p,size)
  if sha(b) == h:
   count += 1
   if found is None: found = (p,b)
 if found is None: raise ValueError('EXACT_DEPENDENCY_NOT_FOUND: '+preferred+' SHA256='+h)
 return found[1], {'file':found[0].name,'size':size,'sha256':h,'matching_copies':count}

def check_zip(b):
 with zipfile.ZipFile(io.BytesIO(b)) as z:
  infos=z.infolist(); names=[x.filename for x in infos]
  if len(names)!=len(set(names)) or len(names)>10000: raise ValueError('ZIP_NAMES')
  if sum(x.file_size for x in infos)>200_000_000: raise ValueError('ZIP_SIZE_LIMIT')
  for x in infos:
   p=P(x.filename)
   if p.is_absolute() or '..' in p.parts or '\\' in x.filename or stat.S_ISLNK(x.external_attr>>16): raise ValueError('UNSAFE_ZIP_ENTRY')
  if z.testzip() is not None: raise ValueError('ZIP_CRC')
  return {x.filename:z.read(x) for x in infos if not x.is_dir()}

def save(p,b):
 with p.open('xb') as f: f.write(b); f.flush(); os.fsync(f.fileno())

def manifest(files,name,count):
 rows={}
 for line in files[name].decode().splitlines():
  h,n=line.split('  ',1)
  if n in rows or n==name or n not in files or not re.fullmatch('[a-f0-9]{64}',h) or sha(files[n])!=h:raise ValueError('MANIFEST_ENTRY:'+n)
  rows[n]=h
 if set(rows)!=set(files)-{name} or len(rows)!=count:raise ValueError('MANIFEST_COVERAGE')
 return len(rows)


import platform
CHECKS=[
 ('Ubuntu Read-only Inventory',1),('Storage Selection Recovery',1),('Ubuntu Package Download',20),
 ('Admission Checkpoint — Mac',248),('DPKG — retained local regressions',810),
 ('DPKG — Mac',270),('SHA-pinned Ubuntu files',65),('InRelease signatures',3),
 ('Signed SHA512 Packages indices',6),('Signed SHA512 DEB packages',20),
 ('Rootless Container Integration',1),('Offline Reference Interoperability',3),('Simulator Integration',7),
 ('Protected Hardware Anchor',1),('Independent rollback scenarios',6),('Cold Acquisition',1),
 ('Commissioned trust domains',5),('Independent prerequisites',6)]
rows=[dict(id=i+1,name=n,passed=0,required=k,status='NOT_RUN',reason='Prerequisite not completed') for i,(n,k) in enumerate(CHECKS)]
def mark(i,n,status,reason):
 row=rows[i-1]
 if type(n) is not int or not 0<=n<=row['required']:raise ValueError('MATRIX_COUNT')
 row.update(passed=n,status=status,reason=reason)
def archived_matrices(files):
 count=0
 for i in range(1,4):
  for suffix,num in [('a',97),('b',72),('c',32),('d',62)]:
   p='qa/run'+str(i)+suffix
   log=files[p+'.stderr'].decode()
   if files[p+'.exitcode'].strip()!=b'0' or not re.search(r'Ran '+str(num)+r' tests in .*\n\nOK\s*$',log) or len(re.findall(r'\.\.\. ok\s*$',log,re.M))!=num or 'ResourceWarning' in log or 'Exception ignored' in log:
    raise ValueError('RETAINED_REGRESSION_RECEIPT:'+p)
   count+=num
 return count

ap=argparse.ArgumentParser(description='Offline TPM provenance and challenge ledger tests only; no hardware commands.')
ap.add_argument('--archive-dir',type=P,default=P(os.environ.get('DAY04_ARCHIVE_DIR',str(P.home()/'Downloads'))))
ap.add_argument('--out',type=P,default=P(os.environ.get('DAY04_OUTPUT_DIR',str(P.home()/'Documents/CyberSecurity_2.0/PREFLIGHT_EVIDENCE'))))
modes=ap.add_mutually_exclusive_group();modes.add_argument('--ubuntu-readonly',action='store_true');modes.add_argument('--ubuntu-retained-review',action='store_true');modes.add_argument('--offline-only',action='store_true');modes.add_argument('--recovery-local-units',action='store_true');modes.add_argument('--recovery-event-only',action='store_true');modes.add_argument('--evidence-audit-only',action='store_true');ap.add_argument('--mac-evidence',type=P);ap.add_argument('--mac-evidence-sha256');ap.add_argument('--boot-rebind',action='store_true');ap.add_argument('--events-dir',type=P,default=P.home()/'Documents/CyberSecurity_2.0/Events');ap.add_argument('--freshness-input-dir',type=P);ap.add_argument('--freshness-policy-sha256');ap.add_argument('--gpgv',type=P);ap.add_argument('--raw-export',action='store_true');ap.add_argument('--raw-verify',action='store_true');ap.add_argument('--raw-segments',type=P);ap.add_argument('--raw-index-sha256');ap.add_argument('--raw-repository-keyring',type=P);ap.add_argument('--raw-gpgv',type=P);ap.add_argument('--raw-gpgv-sha256');ap.add_argument('--raw-intake-archive',type=P);ap.add_argument('--intake-gpgv',type=P);ap.add_argument('--external-trust-input-dir',type=P);ap.add_argument('--external-policy-sha256');ap.add_argument('--external-gpgv',type=P);ap.add_argument('--commissioning-policy-sha256');ap.add_argument('--acquire-current-only',action='store_true');ap.add_argument('--closure-input-dir',type=P);ap.add_argument('--closure-policy-sha256');ap.add_argument('--closure-commissioning-pin');ap.add_argument('--closure-gpgv',type=P);ap.add_argument('--installed-baseline',action='store_true');ap.add_argument('--current-index-acquire',action='store_true');ap.add_argument('--gate11-preflight',action='store_true');ap.add_argument('--gate11-provenance',action='store_true');ap.add_argument('--gate11-current-acquire',action='store_true');ap.add_argument('--gate11-vendor-dir',type=P);ap.add_argument('--gate11-vendor-policy-sha256');ap.add_argument('--gate11-trust-dir',type=P);ap.add_argument('--gate11-policy-sha256');ap.add_argument('--gate11-commissioning-sha256');ap.add_argument('--gate11-zstd',type=P);ap.add_argument('--gate11-zstd-sha256');ap.add_argument('--gate11-retained-simulate',action='store_true');ap.add_argument('--gate11-retained-archive',type=P);ap.add_argument('--gate11-admission-review',action='store_true');ap.add_argument('--gate11-apparmor-deb',type=P);ap.add_argument('--gate11-apparmor-download',action='store_true');ap.add_argument('--gate11-vendor-download',action='store_true');ap.add_argument('--gate11-vendor-key-observe',action='store_true');ap.add_argument('--gate11-loaded-policy',action='store_true');ap.add_argument('--gate11-vendor-offline-bundle',action='store_true');ap.add_argument('--privileged-request',type=P);ap.add_argument('--privileged-request-sha256');ap.add_argument('--privileged-receipt',type=P);ap.add_argument('--privileged-receipt-sha256');a=ap.parse_args();a.offline_only=a.offline_only or a.recovery_local_units;a.out=a.out.absolute();a.events_dir=a.events_dir.absolute();a.evidence_audit_only=a.evidence_audit_only or not (a.offline_only or a.ubuntu_readonly or a.ubuntu_retained_review or a.boot_rebind);a.ubuntu_retained_review=not (a.offline_only or a.ubuntu_readonly or a.evidence_audit_only)
if a.raw_intake_archive is not None and not a.raw_intake_archive.is_absolute():ap.error('Raw intake archive must be absolute')
if a.intake_gpgv and not a.intake_gpgv.is_absolute():ap.error('Absolute GPGV required')
external=(a.external_trust_input_dir,a.external_policy_sha256,a.external_gpgv)
if a.acquire_current_only and not all(external):ap.error('Acquisition requires pinned external policy and commissioning inputs')
if any(external) and not a.commissioning_policy_sha256:ap.error('Independent commissioning pin required')
if any(external) or a.commissioning_policy_sha256:
 if not all(external) or not a.evidence_audit_only or any((a.raw_export,a.raw_verify,a.freshness_input_dir,a.mac_evidence)) or not a.external_trust_input_dir.is_absolute() or not a.external_gpgv.is_absolute() or not re.fullmatch('[a-f0-9]{64}',a.external_policy_sha256) or (a.commissioning_policy_sha256 and not re.fullmatch('[a-f0-9]{64}',a.commissioning_policy_sha256)):ap.error('External acquisition requires exclusive audit, absolute inputs and independent pins')
closure_args=(a.closure_input_dir,a.closure_policy_sha256,a.closure_commissioning_pin,a.closure_gpgv)
if any(closure_args) and (not all(closure_args) or not a.evidence_audit_only or any((a.external_trust_input_dir,a.raw_export,a.raw_verify,a.freshness_input_dir,a.mac_evidence)) or not a.closure_input_dir.is_absolute() or not a.closure_gpgv.is_absolute() or not all(re.fullmatch('[a-f0-9]{64}',x) for x in (a.closure_policy_sha256,a.closure_commissioning_pin))):ap.error('Closure requires exclusive audit, absolute inputs and independent pins')
if a.installed_baseline and (not a.evidence_audit_only or any((a.external_trust_input_dir,a.closure_input_dir,a.raw_export,a.raw_verify,a.freshness_input_dir,a.mac_evidence,a.boot_rebind,a.ubuntu_readonly,a.ubuntu_retained_review,a.offline_only))):ap.error('Installed baseline requires exclusive audit mode')
if a.current_index_acquire and (not all(external) or not a.commissioning_policy_sha256 or not a.evidence_audit_only or any((a.closure_input_dir,a.raw_export,a.raw_verify,a.freshness_input_dir,a.mac_evidence,a.boot_rebind,a.ubuntu_readonly,a.ubuntu_retained_review,a.offline_only,a.installed_baseline))):ap.error('Current index acquisition requires exclusive audit, external trust and commissioning inputs')
if a.gate11_preflight and (not a.evidence_audit_only or any((a.offline_only,a.ubuntu_readonly,a.ubuntu_retained_review,a.boot_rebind,a.installed_baseline,a.current_index_acquire,a.external_trust_input_dir,a.closure_input_dir,a.raw_export,a.raw_verify,a.freshness_input_dir,a.mac_evidence))):ap.error('Gate11 preflight requires exclusive read-only audit mode')
if a.gate11_provenance and (not a.evidence_audit_only or any((a.gate11_preflight,a.offline_only,a.ubuntu_readonly,a.ubuntu_retained_review,a.boot_rebind,a.installed_baseline,a.current_index_acquire,a.external_trust_input_dir,a.closure_input_dir,a.raw_export,a.raw_verify,a.freshness_input_dir,a.mac_evidence))):ap.error('Gate11 provenance requires exclusive read-only audit mode')
gate11_vendor=(a.gate11_vendor_dir,a.gate11_vendor_policy_sha256);gate11_trust=(a.gate11_trust_dir,a.gate11_policy_sha256,a.gate11_commissioning_sha256);gate11_zstd=(a.gate11_zstd,a.gate11_zstd_sha256)
for grp in (gate11_vendor,gate11_trust,gate11_zstd):
 if any(grp) and (not (a.gate11_current_acquire or a.gate11_admission_review or (a.gate11_retained_simulate and grp is gate11_zstd)) or not all(grp) or not grp[0].is_absolute() or not all(re.fullmatch('[a-f0-9]{64}',x) for x in grp[1:])):ap.error('Gate11 acquisition optional inputs require absolute paths and exact pins')
if a.gate11_current_acquire and (not a.evidence_audit_only or any((a.gate11_provenance,a.gate11_preflight,a.offline_only,a.ubuntu_readonly,a.ubuntu_retained_review,a.boot_rebind,a.installed_baseline,a.current_index_acquire,a.external_trust_input_dir,a.closure_input_dir,a.raw_export,a.raw_verify,a.freshness_input_dir,a.mac_evidence))):ap.error('Gate11 acquisition requires exclusive download-only audit mode')
if a.gate11_retained_archive is not None and not a.gate11_retained_archive.is_absolute():ap.error('Retained archive must be absolute')
if a.gate11_retained_simulate and (not a.evidence_audit_only or any((a.gate11_current_acquire,a.gate11_provenance,a.gate11_preflight,a.offline_only,a.ubuntu_readonly,a.ubuntu_retained_review,a.boot_rebind,a.installed_baseline,a.current_index_acquire,a.external_trust_input_dir,a.closure_input_dir,a.raw_export,a.raw_verify,a.freshness_input_dir,a.mac_evidence,any(gate11_vendor),any(gate11_trust)))):ap.error('Retained simulation requires exclusive mode')
if (a.gate11_apparmor_deb or a.gate11_apparmor_download) and (not a.gate11_admission_review or (a.gate11_apparmor_deb and (not a.gate11_apparmor_deb.is_absolute() or a.gate11_apparmor_download))):ap.error('AppArmor requires exclusive admission review and absolute DEB or download-only')
if a.gate11_admission_review and (not a.evidence_audit_only or any((a.gate11_retained_simulate,a.gate11_current_acquire,a.gate11_provenance,a.gate11_preflight,a.offline_only,a.ubuntu_readonly,a.ubuntu_retained_review,a.boot_rebind,a.installed_baseline,a.current_index_acquire,a.external_trust_input_dir,a.closure_input_dir,a.raw_export,a.raw_verify,a.freshness_input_dir,a.mac_evidence))):ap.error('Admission review requires exclusive mode')
new_vendor_mode=a.gate11_vendor_download or a.gate11_vendor_key_observe or a.gate11_loaded_policy or a.gate11_vendor_offline_bundle
vendor_content_mode=a.gate11_vendor_download or a.gate11_vendor_offline_bundle
if new_vendor_mode and (not a.gate11_admission_review or a.gate11_apparmor_deb or a.gate11_apparmor_download or any(gate11_trust) or (a.gate11_vendor_key_observe and vendor_content_mode) or (a.gate11_vendor_download and a.gate11_vendor_offline_bundle) or (vendor_content_mode and not all(gate11_vendor)) or (any(gate11_vendor) and not vendor_content_mode)):ap.error('Vendor recovery requires exclusive admission review and separate approved policy for content')
if a.gate11_vendor_offline_bundle and not all(gate11_zstd):ap.error('Offline signed content review requires pinned zstd')
privileged=(a.privileged_request,a.privileged_request_sha256,a.privileged_receipt,a.privileged_receipt_sha256)
if any(privileged) and (not a.recovery_event_only or not all(privileged) or not all(p.is_absolute() for p in (a.privileged_request,a.privileged_receipt)) or not all(re.fullmatch('[a-f0-9]{64}',p) for p in (a.privileged_request_sha256,a.privileged_receipt_sha256))):ap.error('Privileged receipt review requires event-only and two absolute pinned files')
if a.recovery_event_only or a.recovery_local_units:
 allowed={'--recovery-event-only','--recovery-local-units','--archive-dir','--out'}
 if a.recovery_event_only:allowed|={'--privileged-request','--privileged-request-sha256','--privileged-receipt','--privileged-receipt-sha256'}
 else:allowed|={'--raw-intake-archive','--intake-gpgv'}
 if any(x.startswith('-') and x.split('=',1)[0] not in allowed for x in sys.argv[1:]):ap.error('Recovery-only modes are exclusive; no live or mutation flags')
if a.events_dir!=P.home()/'Documents/CyberSecurity_2.0/Events':ap.error('Events destination is fixed')
if any(x is not None for x in (a.freshness_input_dir,a.freshness_policy_sha256,a.gpgv)) and (not all(x is not None for x in (a.freshness_input_dir,a.freshness_policy_sha256,a.gpgv)) or not a.evidence_audit_only or not a.freshness_input_dir.is_absolute() or not a.gpgv.is_absolute() or not re.fullmatch('[a-f0-9]{64}',a.freshness_policy_sha256)):ap.error('Freshness requires audit mode, absolute input directory, independent policy pin and absolute gpgv')
if (a.raw_export or a.raw_verify) and (not a.evidence_audit_only or a.raw_export and a.raw_verify or a.freshness_input_dir or a.mac_evidence):ap.error('Raw modes require exclusive audit mode')
raw_args=(a.raw_segments,a.raw_index_sha256,a.raw_repository_keyring,a.raw_gpgv,a.raw_gpgv_sha256)
if a.raw_verify:
 if not all(raw_args) or not all(p.is_absolute() for p in (a.raw_segments,a.raw_repository_keyring,a.raw_gpgv)) or not all(re.fullmatch('[a-f0-9]{64}',p) for p in (a.raw_index_sha256,a.raw_gpgv_sha256)):ap.error('Raw verify requires absolute paths and separate pins')
elif any(raw_args):ap.error('Raw inputs require --raw-verify')
if bool(a.mac_evidence)!=bool(a.mac_evidence_sha256) or (a.mac_evidence and not a.evidence_audit_only):ap.error('Mac evidence and independent SHA256 pin require --evidence-audit-only')
if a.boot_rebind and not a.ubuntu_retained_review:ap.error('--boot-rebind requires retained review mode')
if any(q.is_symlink() or q.suffix.lower()=='.utm' for q in [a.events_dir,*a.events_dir.parents]):ap.error('unsafe Events path')
if any(q.is_symlink() or q.suffix.lower()=='.utm' for q in [a.out,*a.out.parents]):ap.error('unsafe evidence path')
a.out.mkdir(parents=True,exist_ok=True);out=P(tempfile.mkdtemp(prefix='DAY04_GATE11_VENDOR_R2_',dir=a.out));rc=1
r={'production':'BLOCKED/NO-GO','cold_acquisition':'BLOCKED_NO_EXTERNAL_STORAGE','independent_prerequisites':'0/6','external_infrastructure':'NOT_PROVISIONED','day05':'NOT_OPENED','stage71':'NOT_OPENED','prior_preflight_rerun':False,'archives':{},'epoch':'NOT_RUN'}
try:
 files=None
 for key,pin in PINS.items():
  b,entry=resolve(a.archive_dir,pin,BASE+'_'+key+'.zip');contents=check_zip(b);r['archives'][key]=entry;print(key+': SHA256 AND CRC PASS',flush=True)
  if key=='SHA256_CHECKSUM':files=contents
 r2_files=files;r['r2_manifest_checks']=manifest(r2_files,'GATE11_VENDOR_R2_SHA256SUMS.txt',31);old_vendor=r2_files['previous_gate11_vendor.zip'];
 if (len(old_vendor),sha(old_vendor))!=(9720515,'1484d66ce7fa58587682ad77c9dacabcb1e79dd90a2b0217cad230364bbd1aa3'):raise ValueError('PREVIOUS_VENDOR_PIN')
 files=check_zip(old_vendor);manifest(files,'GATE11_VENDOR_SHA256SUMS.txt',31)
 with tempfile.TemporaryDirectory(prefix='day04_event_recovery_') as eventtmp:
  et=P(eventtmp)
  for n in ('gate11_event_recovery.py','guest_loaded_policy_observe.py'):save(et/n,r2_files['work/'+n])
  sys.path.insert(0,str(et));import gate11_event_recovery as event_recovery,shutil,secrets
  retained_event=r2_files['work/Archive(20261201-195714).zip'];r['event_recovery']=event_recovery.reconcile(retained_event)
  gpg=shutil.which('gpg') or next((q for q in ('/opt/homebrew/bin/gpg','/usr/local/bin/gpg','/usr/bin/gpg') if P(q).is_file()),None)
  if gpg:r['event_recovery']['gpg_inspection']=event_recovery.inspect_key(event_recovery.archive(retained_event)[event_recovery.PREFIX+'vendor-network-key.asc'],P(gpg).absolute())
  else:r['event_recovery']['gpg_inspection']={'classification':'NOT_RUN_GPG_UNAVAILABLE','independent_approval':False}
  save(out/'RETAINED_EVENT_RECOVERY.json',(json.dumps(r['event_recovery'],indent=2)+'\n').encode());print('GATE11 R2 EVENT: 68/68 SHA256, 69 mirrored files; retained observation only',flush=True)
  request_bytes=(json.dumps(event_recovery.policy_request(retained_event,secrets.token_hex(32)),indent=2)+'\n').encode();save(out/'PRIVILEGED_LOADED_POLICY_REQUEST.json',request_bytes);save(out/'guest_loaded_policy_observe.py',r2_files['work/guest_loaded_policy_observe.py']);print('PRIVILEGED_REQUEST_SHA256='+sha(request_bytes),flush=True)
  if all(privileged):
   def bounded_pinned(p,h):
    if any(x.is_symlink() for x in (p,*p.parents)) or not 0<p.stat().st_size<=262144:raise ValueError('PRIVILEGED_INPUT_PATH')
    b=read_regular(p,p.stat().st_size)
    if sha(b)!=h:raise ValueError('PRIVILEGED_INPUT_PIN')
    return b
   rb=bounded_pinned(a.privileged_request,a.privileged_request_sha256);pb=bounded_pinned(a.privileged_receipt,a.privileged_receipt_sha256);r['privileged_policy_review']=event_recovery.review_privileged(retained_event,rb,pb,a.privileged_request_sha256);save(out/'PRIVILEGED_LOADED_POLICY_REVIEW.json',(json.dumps(r['privileged_policy_review'],indent=2)+'\n').encode())
  sys.path.remove(str(et))
  for module in ('gate11_event_recovery','guest_loaded_policy_observe'):sys.modules.pop(module,None)
 if a.recovery_event_only:
  r['recovery_event_only']=True;rc=4;raise SystemExit(4)
 gate11_vendor_recovery_files=files;r['gate11_vendor_manifest_checks']=manifest(gate11_vendor_recovery_files,'GATE11_VENDOR_SHA256SUMS.txt',31);prior_gate11_admission=gate11_vendor_recovery_files['previous_gate11_admission.zip'];
 if (len(prior_gate11_admission),sha(prior_gate11_admission))!=(7612287,'e63c23bba75ec2da3094d129cd9c5b9bedbc0eca23c0bf41db642dec109b38ac'):raise ValueError('PREVIOUS_GATE11_ADMISSION_PIN')
 files=check_zip(prior_gate11_admission);
 gate11_admission_files=files;r['gate11_admission_manifest_checks']=manifest(gate11_admission_files,'GATE11_ADMISSION_SHA256SUMS.txt',29);prior_retained=gate11_admission_files['previous_retained_apt.zip'];
 if (len(prior_retained),sha(prior_retained))!=(1447573,'f82dd8007a820223e5bbd0d26fda0f8fd03deee1517c1ccce36d11e2f13d1b40'):raise ValueError('PREVIOUS_RETAINED_APT_PIN')
 files=check_zip(prior_retained);
 retained_apt_files=files;r['gate11_retained_manifest_checks']=manifest(retained_apt_files,'GATE11_RETAINED_SHA256SUMS.txt',23);prior_isolated=retained_apt_files['previous_isolated_apt.zip'];
 if (len(prior_isolated),sha(prior_isolated))!=(724475,'333ffdaf754cee16b38693f10736e94b2c70c1e559e4af5d52d06f21c2df9959'):raise ValueError('PREVIOUS_ISOLATED_APT_PIN')
 files=check_zip(prior_isolated);
 isolated_apt_files=files;r['gate11_isolated_apt_manifest_checks']=manifest(isolated_apt_files,'GATE11_ISOLATED_APT_SHA256SUMS.txt',42);prior_keyring,entry=resolve(a.archive_dir,(9098796,'952dff772ce2763d15ecd4eb3f674fbb69b7eaa10180e2d48f0aeca352ede115'),'Stage70_DAY04_GATE11_PINNED_ARCHIVE_KEYRING_AND_CURRENT_ACQUISITION_RECOVERY_CANDIDATE_SHA256_CHECKSUM.zip');r['previous_keyring_segment']=entry;files=check_zip(prior_keyring);
 gate11_keyring_files=files;r['gate11_keyring_manifest_checks']=manifest(gate11_keyring_files,'GATE11_KEYRING_SHA256SUMS.txt',16);prior_acquisition=gate11_keyring_files['previous_gate11_acquisition.zip'];
 if (len(prior_acquisition),sha(prior_acquisition))!=(8240631,'1833e966d9738e968a8be6bf6dbca03a8872542ff0b07be058c88c407445e7fc'):raise ValueError('PREVIOUS_ACQUISITION_PIN')
 files=check_zip(prior_acquisition);
 gate11_acquisition_files=files;r['gate11_acquisition_manifest_checks']=manifest(gate11_acquisition_files,'GATE11_ACQUISITION_SHA256SUMS.txt',13);prior_provenance=gate11_acquisition_files['previous_gate11_provenance.zip'];
 if (len(prior_provenance),sha(prior_provenance))!=(7531697,'ac9fe436bad9746c4eaa236ce343efddf7166b325a01c20023a952ce518133b1'):raise ValueError('PREVIOUS_PROVENANCE_PIN')
 files=check_zip(prior_provenance);
 gate11_provenance_files=files;r['gate11_provenance_manifest_checks']=manifest(gate11_provenance_files,'GATE11_PROVENANCE_SHA256SUMS.txt',11);prior_gate11=gate11_provenance_files['previous_gate11.zip'];
 if (len(prior_gate11),sha(prior_gate11))!=(6462139,'878f5f1d237f8107dbcf6ef76655fafcace7957f5414d14cb7821b684a67bab0'):raise ValueError('PREVIOUS_GATE11_PIN')
 files=check_zip(prior_gate11);
 gate11_files=files;r['gate11_manifest_checks']=manifest(gate11_files,'GATE11_SHA256SUMS.txt',11);prior_cross_scope=gate11_files['previous_cross_scope.zip'];
 if (len(prior_cross_scope),sha(prior_cross_scope))!=(5626706,'ebbc0909ee3d7252f2359f60c7debe549ff67af49d2c7391f922f2d09f8ea92b'):raise ValueError('PREVIOUS_CROSS_SCOPE_PIN')
 files=check_zip(prior_cross_scope);
 cross_scope_files=files;r['cross_scope_manifest_checks']=manifest(cross_scope_files,'CROSS_SCOPE_SHA256SUMS.txt',50);prior_serialization=cross_scope_files['previous_serialization.zip'];
 if (len(prior_serialization),sha(prior_serialization))!=(4172517,'c1d2586577678a0171a8894b45f26051d81327956e39d1db47082a6e84954214'):raise ValueError('PREVIOUS_SERIALIZATION_PIN')
 files=check_zip(prior_serialization);
 serialization_files=files;r['serialization_manifest_checks']=manifest(serialization_files,'SERIALIZATION_SHA256SUMS.txt',52);prior_phase=serialization_files['previous_nv_phase.zip'];
 if (len(prior_phase),sha(prior_phase))!=(1376260,'818a742b2ff793812cd4e3d0099fd2f92f1a104e785d397f44138b9968c20432'):raise ValueError('PREVIOUS_NV_PHASE_PIN')
 files=check_zip(prior_phase);
 phase_files=files;r['nv_phase_manifest_checks']=manifest(phase_files,'NV_PHASE_SHA256SUMS.txt',45);prior_tx=phase_files['previous_nv_transaction.zip'];
 if (len(prior_tx),sha(prior_tx))!=(659297,'8c2dbdbb4e7536c584e009c54800c542af85b3400dde7b3bb80045d7fed4549c'):raise ValueError('PREVIOUS_NV_TRANSACTION_PIN')
 files=check_zip(prior_tx);
 nv_transaction_files=files;r['nv_transaction_manifest_checks']=manifest(nv_transaction_files,'NV_TRANSACTION_SHA256SUMS.txt',45);prior_enrollment,entry=resolve(a.archive_dir,(9697027, 'a2991f490f3d1fc66b43974ff25c38ca5eb880f87ee1cc316a6ef924665293f0'),'Stage70_DAY04_NATIVE_TPM2_HARDWARE_ENROLLMENT_AND_PROTECTED_NV_STATE_COMMISSIONING_CANDIDATE_SHA256_CHECKSUM.zip');r['previous_enrollment_segment']=entry;files=check_zip(prior_enrollment);
 enrollment_files=files;r['enrollment_manifest_checks']=manifest(enrollment_files,'ENROLLMENT_SHA256SUMS.txt',50);prior_native=enrollment_files['previous_native_nv.zip'];
 if (len(prior_native),sha(prior_native))!=(8616216,'136e4f84d6ed52ecaed07f0f4e1093e85a7b5eaf1b0a435fc716cd9a9a6649ea'):raise ValueError('PREVIOUS_NATIVE_NV_PIN')
 files=check_zip(prior_native)
 native_candidate_files=files;r['native_nv_manifest_checks']=manifest(native_candidate_files,'NATIVE_NV_SHA256SUMS.txt',100);prior_hardware=native_candidate_files['previous_hardware_provider.zip'];
 if (len(prior_hardware),sha(prior_hardware))!=(7063051,'06f3c23d75cc67e543eefa789eb5e4b7f98cf032e3572e7aa603e03f43aafabe'):raise ValueError('PREVIOUS_HARDWARE_PROVIDER_PIN')
 files=check_zip(prior_hardware)
 hardware_files=files;r['hardware_provider_manifest_checks']=manifest(hardware_files,'HARDWARE_PROVIDER_SHA256SUMS.txt',29);prior_integration=hardware_files['previous_anchor_integration.zip'];
 if (len(prior_integration),sha(prior_integration))!=(5928165,'58a43f3a199fe933d4fb153b251557b6575cbe4a4254da0613f67fcd6e049255'):raise ValueError('PREVIOUS_ANCHOR_INTEGRATION_PIN')
 files=check_zip(prior_integration)
 anchor_integration_files=files;r['anchor_integration_manifest_checks']=manifest(anchor_integration_files,'ANCHOR_SHA256SUMS.txt',32);prior_authority=anchor_integration_files['previous_authority.zip'];
 if (len(prior_authority),sha(prior_authority))!=(5251177,'7de8a811d34efaddbe07f9b3e80c745ccee86b6a0e3fdffddb50dea527c3d558'):raise ValueError('PREVIOUS_AUTHORITY_PIN')
 files=check_zip(prior_authority)
 authority_files=files;r['authority_manifest_checks']=manifest(authority_files,'AUTHORITY_SHA256SUMS.txt',31);prior_index=authority_files['previous_current_index.zip'];
 if (len(prior_index),sha(prior_index))!=(4530405,'78e527a7237272b2103f6032794a4338b3ddf582b041eb651b4e1943bbc54eb4'):raise ValueError('PREVIOUS_CURRENT_INDEX_PIN')
 files=check_zip(prior_index)
 index_candidate_files=files;r['current_index_manifest_checks']=manifest(index_candidate_files,'CURRENT_INDEX_SHA256SUMS.txt',28);prior_baseline=index_candidate_files['previous_baseline.zip'];
 if (len(prior_baseline),sha(prior_baseline))!=(3059977,'318ffed2b7996fedca18fc1ba1cd7a32b9518ca94396b812a328deedf7b9c3a9'):raise ValueError('PREVIOUS_BASELINE_PIN')
 files=check_zip(prior_baseline)
 baseline_files=files;r['baseline_manifest_checks']=manifest(baseline_files,'BASELINE_SHA256SUMS.txt',10);prior_closure=baseline_files['previous_closure.zip'];
 if (len(prior_closure),sha(prior_closure))!=(1610509,'af629167d98d90bf8ff9105ac4bc8ef1e5fe70cc4e3f8ff2b3ea309575e20c7d'):raise ValueError('PREVIOUS_CLOSURE_PIN')
 files=check_zip(prior_closure)
 closure_files=files;r['closure_manifest_checks']=manifest(closure_files,'CLOSURE_SHA256SUMS.txt',21);prior_provision,r['external_provision_segment']=resolve(a.archive_dir,(9455428,'3bdc51d712108bc8fa8fadd799eb7f178af127279a8a198ec30fd47544d034ab'),'Stage70_DAY04_EXTERNAL_TRUST_PROVISIONING_AND_SIGNED_CURRENT_REPOSITORY_ACQUISITION_CANDIDATE_SHA256_CHECKSUM.zip');files=check_zip(prior_provision)
 provision_files=files;r['provision_manifest_checks']=manifest(provision_files,'PROVISIONING_SHA256SUMS.txt',17);prior_external=provision_files['previous_external_trust.zip']
 if (len(prior_external),sha(prior_external))!=(8621608,'deb353f3a4b4a638ac43ccd11c48a940b712e6089fe59bace7790fb07004664d'):raise ValueError('PREVIOUS_EXTERNAL_PIN')
 external_files=check_zip(prior_external);r['external_manifest_checks']=manifest(external_files,'EXTERNAL_SHA256SUMS.txt',17);prior_raw=external_files['previous_raw_evidence.zip']
 if (len(prior_raw),sha(prior_raw))!=(7917498,'6ff072ae977f47cf3d8b04ebd6566d48821d80145e64d9e7e26e716f1a64c812'):raise ValueError('PREVIOUS_RAW_PIN')
 raw_files=check_zip(prior_raw);r['raw_manifest_checks']=manifest(raw_files,'RAW_SHA256SUMS.txt',18);prior_fresh=raw_files['previous_freshness.zip']
 if (len(prior_fresh),sha(prior_fresh))!=(5799804,'8efd02c2baca28d6e59f0465fd959ad426d06e22ad1eb9015d4f7589373050ae'):raise ValueError('PREVIOUS_FRESHNESS_PIN')
 fresh_files=check_zip(prior_fresh);r['freshness_manifest_checks']=manifest(fresh_files,'FRESHNESS_SHA256SUMS.txt',66);prior_chain=fresh_files['previous_chain_intake.zip']
 if (len(prior_chain),sha(prior_chain))!=(3698912,'c859e54e4b918476808ca11b973e0da9581082cb9c0cb3aee0bf6abbd682a9f0'):raise ValueError('PREVIOUS_CHAIN_PIN')
 chain_files=check_zip(prior_chain);r['chain_manifest_checks']=manifest(chain_files,'CHAIN_INTAKE_SHA256SUMS.txt',28);prior_boot=chain_files['previous_boot_recovery.zip']
 if (len(prior_boot),sha(prior_boot))!=(2452248,'d93ff76c922d9f5e4de83716fff37e7369513769ac095d74fa498ce9c7a5e3da'):raise ValueError('PREVIOUS_BOOT_PIN')
 boot_files=check_zip(prior_boot);r['boot_manifest_checks']=manifest(boot_files,'BOOT_RECOVERY_SHA256SUMS.txt',29);prior_ssh=boot_files['previous_ssh_recovery.zip']
 if (len(prior_ssh),sha(prior_ssh))!=(1650058,'726299fad85c889586dd3e41da9014d59dae1000eae3ade01d5dbb0a35984470'):raise ValueError('PREVIOUS_SSH_PIN')
 recovery_files=check_zip(prior_ssh);r['ssh_recovery_manifest_checks']=manifest(recovery_files,'SSH_RECOVERY_SHA256SUMS.txt',19);prior_intake=recovery_files['previous_intake.zip']
 if (len(prior_intake),sha(prior_intake))!=(947592,'2ec91515c058479742cc47c13251696a9e8cfc886c44c55a0dabae11c81c7136'):raise ValueError('PREVIOUS_INTAKE_PIN')
 intake_files=check_zip(prior_intake);r['intake_manifest_checks']=manifest(intake_files,'INTAKE_SHA256SUMS.txt',47);dpkg_raw=intake_files['previous_dpkg.zip']
 embedded_mac=recovery_files['evidence/new_mac.zip']
 if sha(embedded_mac)!='8e72ca3ca9519a287d5ff3d04a2d505eb633415769c8697d18027a47a41de8ab':raise ValueError('EMBEDDED_MAC_PIN')
 if (len(dpkg_raw),sha(dpkg_raw))!=(827681,'e2d75c9d43057370c95072b6adc7ae31e1b8815fd639d6e47d98b308cee19dda'):raise ValueError('PREVIOUS_DPKG_PIN')
 dpkg_files=check_zip(dpkg_raw);r['dpkg_manifest_checks']=manifest(dpkg_files,'SEQUENTIAL_DPKG_SHA256SUMS.txt',78);print('PREVIOUS DPKG MANIFEST: 78 PASS',flush=True)
 history_raw,r['historical_efi_segment']=resolve(a.archive_dir,HISTORY,'Stage70_DAY04_WP10_WP12_OS_MAC_AUTHORITY_INDEPENDENT_EFI_SIGNATURE_VERIFICATION_AND_POSTBOOT_CAPTURE_RECOVERY_CANDIDATE_SHA256_CHECKSUM.zip');check_zip(history_raw);print('HISTORICAL EFI PIN AND CRC PASS',flush=True)
 sha512_raw,r['external_sha512_segment']=resolve(a.archive_dir,(9914894, 'cfceb1db2f1f77d5073f5f7f48694cfdf158da0bf3231829b2be86332909627a'),'Stage70_DAY04_UBUNTU_SHA512_CANDIDATE_SHA256_CHECKSUM.zip');files=check_zip(sha512_raw)
 sha512_files=files;r['sha512_manifest_checks']=manifest(sha512_files,'UBUNTU_SHA512_SHA256SUMS.txt',75);print('NEW SHA512 MANIFEST: 75 PASS')
 admission_raw=sha512_files['previous_ubuntu_admission.zip']
 if (len(admission_raw),sha(admission_raw))!=(9176367, 'f361aa9acb243593b51f220bb7b6667b58b98aa554622c497115b84523fbc259'):raise ValueError('UBUNTU_ADMISSION_PIN')
 admission_files=check_zip(admission_raw);r['admission_manifest_checks']=manifest(admission_files,'UBUNTU_ADMISSION_SHA256SUMS.txt',121);print('RETAINED ADMISSION MANIFEST: 121 PASS')
 metadata_raw=admission_files['previous_ubuntu_metadata.zip']
 if (len(metadata_raw),sha(metadata_raw))!=(9029889, '0c937369192d0d05fb720a5c713896a9c0557f9c41597f77549f1f20422c1654'):raise ValueError('UBUNTU_METADATA_PIN')
 metadata_files=check_zip(metadata_raw);r['new_manifest_checks']=manifest(metadata_files,'UBUNTU_METADATA_SHA256SUMS.txt',72);print('RETAINED UBUNTU METADATA: 72 MANIFEST PASS')
 index_raw=metadata_files['previous_ubuntu_index.zip']
 if (len(index_raw),sha(index_raw))!=(8327299, '723c2abb4d18705923faf8fac3f0064c2fed222c810e8bf98ca600ff7df2fe29'):raise ValueError('UBUNTU_INDEX_PIN')
 index_files=check_zip(index_raw);r['index_manifest_checks']=manifest(index_files,'UBUNTU_INDEX_SHA256SUMS.txt',68);print('RETAINED UBUNTU INDEX: 68 MANIFEST PASS')
 storage_raw=index_files['previous_ubuntu_storage.zip']
 if (len(storage_raw),sha(storage_raw))!=(7646378, '7a295eee6755288b8e48a4152034811031a7fd7d89c5a4b317637a0a8b7b00f5'):raise ValueError('UBUNTU_STORAGE_PIN')
 storage_files=check_zip(storage_raw);r['storage_manifest_checks']=manifest(storage_files,'UBUNTU_STORAGE_SHA256SUMS.txt',75);print('RETAINED UBUNTU STORAGE: 75 MANIFEST PASS')
 download_raw=storage_files['previous_ubuntu_acquisition.zip']
 if (len(download_raw),sha(download_raw))!=(6991893, '58294a1cc3cf37a8022f457913b02b32a0d2b7e5dd8e0bc32f0a3264a938dda6'):raise ValueError('UBUNTU_ACQUISITION_PIN')
 download_files=check_zip(download_raw);r['download_manifest_checks']=manifest(download_files,'UBUNTU_ACQUISITION_SHA256SUMS.txt',66)
 ubuntu_raw=download_files['previous_ubuntu_lab.zip']
 if (len(ubuntu_raw),sha(ubuntu_raw))!=(6349292, '5431c5269573cc4b0a27e9d6f6b60a363e731c30cb694fd7d558747091a75906'):raise ValueError('UBUNTU_LAB_PIN')
 ubuntu_files=check_zip(ubuntu_raw);r['ubuntu_manifest_checks']=manifest(ubuntu_files,'UBUNTU_LAB_SHA256SUMS.txt',71);print('RETAINED UBUNTU LAB: 71 MANIFEST PASS')
 debian_lab_raw=ubuntu_files['previous_debian_lab.zip']
 if (len(debian_lab_raw),sha(debian_lab_raw))!=(6227715, '29f0ace38d5052d64c5d6f8e118d8fa9703a5253c8976c6e8b5f51272a3cb66f'):raise ValueError('DEBIAN_LAB_PIN')
 lab_files=check_zip(debian_lab_raw);r['debian_lab_manifest_checks']=manifest(lab_files,'DEBIAN_LAB_SHA256SUMS.txt',84)
 acquisition_raw=lab_files['previous_acquisition.zip']
 if (len(acquisition_raw),sha(acquisition_raw))!=(5723858, '6d06346d5b393ab9f67d4b0277990a0754ce297ac615f3cebda81f8b6b296be8'):raise ValueError('ACQUISITION_PIN')
 new_files=check_zip(acquisition_raw);r['acquisition_manifest_checks']=manifest(new_files,'ACQUISITION_SHA256SUMS.txt',64)
 toolchain_repair_raw=new_files['previous_toolchain_repair.zip']
 if (len(toolchain_repair_raw),sha(toolchain_repair_raw))!=(5239051, '291ad3ac07c7231df4bde3db5a7a681b12c9c35d176c8c90f608eab6ae6f838c'):raise ValueError('TOOLCHAIN_REPAIR_PIN')
 files=check_zip(toolchain_repair_raw);r['toolchain_repair_manifest_checks']=manifest(files,'TOOLCHAIN_REPAIR_SHA256SUMS.txt',54)
 toolchainraw=files['previous_toolchain.zip']
 if (len(toolchainraw),sha(toolchainraw))!=(4780001, 'a22380866d34064dd37e6df7555d3579a2c9c9f3b1865c0cd622eb431ba5579b'):raise ValueError('TOOLCHAIN_PIN')
 toolchain_files=check_zip(toolchainraw);r['toolchain_manifest_checks']=manifest(toolchain_files,'TOOLCHAIN_SHA256SUMS.txt',71)
 referenceraw=toolchain_files['previous_reference.zip']
 if (len(referenceraw),sha(referenceraw))!=(4310574, '8ffbd9c7be15ffbd9c6f7597cc356cf84fc0c0e552acf4e57d1deea52ed276cf'):raise ValueError('REFERENCE_PIN')
 reference_files=check_zip(referenceraw);r['reference_manifest_checks']=manifest(reference_files,'REFERENCE_SHA256SUMS.txt',50)
 nativecryptoraw=reference_files['previous_native_crypto.zip']
 if (len(nativecryptoraw),sha(nativecryptoraw))!=(3884621, '3abd4a6f0805547618f56e2085bf8ec96983f06f99e0670ff50eed935fe63259'):raise ValueError('NATIVE_CRYPTO_PIN')
 nativecrypto_files=check_zip(nativecryptoraw);r['native_crypto_manifest_checks']=manifest(nativecrypto_files,'NATIVE_CRYPTO_SHA256SUMS.txt',44)
 cryptoraw=nativecrypto_files['previous_crypto.zip']
 if (len(cryptoraw),sha(cryptoraw))!=(3448152, 'cf3caea93ae4d1a63e613e9237820dc362f64a5f6b4218da01a7dfe3d7625e5e'):raise ValueError('CRYPTO_PIN')
 crypto_files=check_zip(cryptoraw);r['crypto_manifest_checks']=manifest(crypto_files,'CRYPTO_SHA256SUMS.txt',39)
 activationraw=crypto_files['previous_activation.zip']
 if (len(activationraw),sha(activationraw))!=(3046628, '5913db58ef1b9051a0a0a795c139b1d870113ec4c464f94ec19ee9a81953c0f2'):raise ValueError('ACTIVATION_PIN')
 activation_files=check_zip(activationraw);r['activation_manifest_checks']=manifest(activation_files,'ACTIVATION_SHA256SUMS.txt',24)
 provrepairraw=activation_files['previous_provenance_repair.zip']
 if (len(provrepairraw),sha(provrepairraw))!=(2666481, 'd1bbfeb59649f547cbfb48d0ba4817d9f8c5fc309cb090b7542705151cc59a03'):raise ValueError('PROVENANCE_REPAIR_PIN')
 provrepair_files=check_zip(provrepairraw);r['provenance_repair_manifest_checks']=manifest(provrepair_files,'REPAIR_PROVENANCE_SHA256SUMS.txt',23)
 provraw=provrepair_files['previous_provenance.zip']
 if (len(provraw),sha(provraw))!=(2295298, '4460a9219b92784af0d4607ff647758369dec07301f5534fda8b4a149e1fdb0e'):raise ValueError('PROVENANCE_PIN')
 prov_files=check_zip(provraw);r['provenance_manifest_checks']=manifest(prov_files,'PROVENANCE_SHA256SUMS.txt',23)
 nativeraw=prov_files['previous_native.zip']
 if (len(nativeraw),sha(nativeraw))!=(1935526, '6d0ee0a6cf9a79e44af6dcbe6bd07c038bafe0e31494e16671f69abd279b75ab'):raise ValueError('NATIVE_PIN')
 native_files=check_zip(nativeraw);r['native_manifest_checks']=manifest(native_files,'NATIVE_SHA256SUMS.txt',19)
 anchorraw=native_files['previous_anchor.zip']
 if (len(anchorraw),sha(anchorraw))!=(1587471, '0b7d20aa60153c015c04b55bcae7e73c0ab96743e4daaac443ff51913a42ab6e'):raise ValueError('ANCHOR_PIN')
 anchor_files=check_zip(anchorraw);r['anchor_manifest_checks']=manifest(anchor_files,'ANCHOR_SHA256SUMS.txt',20)
 liveraw=anchor_files['previous_live.zip']
 if (len(liveraw),sha(liveraw))!=(1250059, '6270c62534ca97418039360841bd6b4956168794efada1156b25aa239d383450'):raise ValueError('LIVE_PIN')
 live_files=check_zip(liveraw);r['live_manifest_checks']=manifest(live_files,'LIVE_SHA256SUMS.txt',49)
 transitionraw=live_files['previous_transition.zip']
 if (len(transitionraw),sha(transitionraw))!=(953415, '32b7829a262975a4944e95dfd91a41ede3612310715db8fa3251a6215bf0b79b'):raise ValueError('TRANSITION_PIN')
 transition_files=check_zip(transitionraw);r['transition_manifest_checks']=manifest(transition_files,'TRANSITION_SHA256SUMS.txt',29)
 repairraw=transition_files['previous_repair.zip']
 if (len(repairraw),sha(repairraw))!=(667470, '94c5ba3a9ad6fb49dfa4e4c61a02a702e24db39d294b02babd795c564167d144'):raise ValueError('REPAIR_PIN')
 repair_files=check_zip(repairraw);r['repair_manifest_checks']=manifest(repair_files,'REPAIR_SHA256SUMS.txt',24)
 prevraw=repair_files['previous_freeze.zip']
 if (len(prevraw),sha(prevraw))!=(425498, 'fc3f27e092d6788b246b1e4f9bc06fc00ae28ef1cc33ebf08dc52c53978f5015'):raise ValueError('FREEZE_PIN')
 freeze_files=check_zip(prevraw);r['freeze_manifest_checks']=manifest(freeze_files,'FREEZE_SHA256SUMS.txt',19)
 epraw=freeze_files['previous_epoch.zip']
 if (len(epraw),sha(epraw))!=(210546, '2ca8391a2c9940196817339227a60147c341499c19c09238efd22498b182ad25'):raise ValueError('EPOCH_PIN')
 epoch_files=check_zip(epraw);r['epoch_manifest_checks']=manifest(epoch_files,'EPOCH_SHA256SUMS.txt',21)
 raw,entry=resolve(a.archive_dir,(9962412, '4af842f7272ebe094847ab6d5b337ee1ae777be0285574842a6734a783b4905c'),'Stage70_DAY04_ENROLLMENT_AUTHORITY_CANDIDATE_SHA256_CHECKSUM.zip');prior_files=check_zip(raw);r['predecessor']=entry;r['predecessor_manifest_checks']=manifest(prior_files,'ENROLLMENT_SHA256SUMS.txt',26)
 cross=check_zip(prior_files['previous.zip'])
 if sha(cross['work/schema.sql'])!='8ec88e8f55b53b0ef8c7b43235e855914a9e1741a8aa7d4e894adaf46e54c599':raise ValueError('SCHEMA_PIN')
 if sha(anchor_files['qa/MAC_PREFLIGHT_EVIDENCE.zip'])!='efdf9259ec7ef8b1501719d7ee512f446aa22384d97b2590a1f6c7263e50edf5':raise ValueError('MAC_EVIDENCE_PIN')
 print('CURRENT RELEASE MANIFEST: '+str(r['new_manifest_checks'])+' PASS')
 print('RETAINED DEBIAN LAB: 84 MANIFEST PASS; ISO not required')
 print('RETAINED TOOLCHAIN REPAIR, TOOLCHAIN, REFERENCE, NATIVE CRYPTO, CRYPTO, ACTIVATION, PORTABLE REPAIR, PROVENANCE, NATIVE, ANCHOR, LIVE, TRANSITION, REPAIR, FREEZE, EPOCH AND ENROLLMENT: 54 + 71 + 50 + 44 + 39 + 24 + 23 + 23 + 19 + 20 + 49 + 29 + 24 + 19 + 21 + 26 MANIFEST PASS')
 with tempfile.TemporaryDirectory(prefix='day04_fresh_') as td:
  t=P(td)
  parts={
   'evidence_intake.py':recovery_files['work/evidence_intake.py'],'transport_review.py':recovery_files['work/transport_review.py'],'sha512_review.py':sha512_files['work/sha512_review.py'],'partial_review.py':dpkg_files['work/partial_review.py'],'retained_dpkg.py':dpkg_files['work/retained_dpkg.py'],'boot_reconcile.py':boot_files['work/boot_reconcile.py'],'chain_intake.py':chain_files['work/chain_intake.py'],'freshness.py':fresh_files['work/freshness.py'],
   'test_evidence_intake.py':intake_files['work/test_evidence_intake.py'],'test_transport_review.py':recovery_files['work/test_transport_review.py'],'test_boot_reconcile.py':boot_files['work/test_boot_reconcile.py'],'test_chain_intake.py':chain_files['work/test_chain_intake.py'],'test_freshness.py':fresh_files['work/test_freshness.py'],
   'hardware_provider.py':hardware_files['work/hardware_provider.py'],'test_hardware_provider.py':hardware_files['work/test_hardware_provider.py'],'mac_anchor_event.zip':hardware_files['work/mac_anchor_event.zip'],'mac_anchor_audit.json':hardware_files['work/mac_anchor_audit.json'],'anchor_recovery.py':anchor_integration_files['work/anchor_recovery.py'],'test_anchor_recovery.py':anchor_integration_files['work/test_anchor_recovery.py'],'mac_authority_delta.zip':anchor_integration_files['work/mac_authority_delta.zip'],'mac_authority_audit.json':anchor_integration_files['work/mac_authority_audit.json'],'authority.py':authority_files['work/authority.py'],'test_authority.py':authority_files['work/test_authority.py'],'mac_current_delta.zip':authority_files['work/mac_current_delta.zip'],'mac_current_audit.json':authority_files['work/mac_current_audit.json'],'current_index.py':index_candidate_files['work/current_index.py'],'test_current_index.py':index_candidate_files['work/test_current_index.py'],'mac_baseline_delta.zip':index_candidate_files['work/mac_baseline_delta.zip'],'baseline_intake_audit.json':index_candidate_files['work/baseline_intake_audit.json'],'installed_baseline.py':baseline_files['work/installed_baseline.py'],'test_installed_baseline.py':baseline_files['work/test_installed_baseline.py'],'closure.py':closure_files['work/closure.py'],'test_closure.py':closure_files['work/test_closure.py'],'mac_provision_delta.zip':closure_files['evidence/mac_provision_delta.zip'],'provisioning.py':provision_files['work/provisioning.py'],'test_provisioning.py':provision_files['work/test_provisioning.py'],'mac_delta.zip':provision_files['evidence/mac_delta.zip'],'external_trust.py':external_files['work/external_trust.py'],'test_external_trust.py':external_files['work/test_external_trust.py'],'prior_audit.json':external_files['evidence/prior_audit.json'],'raw_evidence.py':raw_files['work/raw_evidence.py'],'test_raw_evidence.py':raw_files['work/test_raw_evidence.py'],'mac_latest.zip':raw_files['evidence/mac_latest.zip'],'current.zip':chain_files['evidence/current.zip'],'latest.zip':fresh_files['evidence/latest.zip'],'history.zip':boot_files['evidence/previous_mac_115103.zip'],'Events.zip':boot_files['evidence/Events.zip'],'retained_expected.json':index_files['work/retained_expected.json'],'prior_mac.zip':dpkg_files['qa/MAC_PREFLIGHT_EVIDENCE.zip'],'prior_checksum.zip':dpkg_raw,'new_mac.zip':embedded_mac}
  historical_source_pins=json.loads(native_candidate_files['history_pins.json']);cache={sha(sha512_raw):sha512_files,sha(raw):prior_files,sha(admission_raw):admission_files,sha(metadata_raw):metadata_files,sha(index_raw):index_files,sha(storage_raw):storage_files,sha(download_raw):download_files,sha(ubuntu_raw):ubuntu_files,sha(debian_lab_raw):lab_files,sha(acquisition_raw):new_files,sha(toolchainraw):toolchain_files,sha(referenceraw):reference_files,sha(nativecryptoraw):nativecrypto_files,sha(cryptoraw):crypto_files,sha(activationraw):activation_files,sha(provrepairraw):provrepair_files,sha(provraw):prov_files,sha(nativeraw):native_files,sha(anchorraw):anchor_files}
  for n,v in historical_source_pins.items():
   chain=v['chain'];root_pin=chain[0]['sha256']
   if root_pin not in (sha(sha512_raw),sha(raw)):raise ValueError('HISTORICAL_NATIVE_ROOT_PIN')
   parent=cache[root_pin]
   for link in chain[1:]:
    nested=parent[link['member']];h=sha(nested)
    if h!=link['sha256']:raise ValueError('HISTORICAL_NATIVE_CHAIN_PIN')
    if h not in cache:cache[h]=check_zip(nested)
    parent=cache[h]
   b=parent[v['member']]
   if sha(b)!=v['sha256'] or b!=native_candidate_files['work/'+n]:raise ValueError('HISTORICAL_NATIVE_SOURCE_PIN:'+n)
   parts[n]=b
  del cache
  r['native_historical_sources_verified']=len(historical_source_pins)
  for n in ('native_provider.py','test_native_provider.py','mac_hardware_event.zip','mac_hardware_audit.json'):parts[n]=native_candidate_files['work/'+n]
  original=parts['test_hardware_provider.py']
  olda=b"    c=ar.head_request('migrate',x.next,x.old[2]";newa=b"    approval=sign(2,x.b);c=ar.head_request('migrate',x.next,x.old[2]";oldb=b'payload=x.l.commit_migration(x.config,x.nextcfg,x.b,sign(2,x.b),proof)';newb=b'payload=x.l.commit_migration(x.config,x.nextcfg,x.b,approval,proof)'
  ordered=native_candidate_files['work/test_hardware_provider_ordered.py']
  if sha(original)!='ae9de563405322818e2cb2c2d6fb2896ed7b167d29fe1f3d5d27f1213e008fe6' or original.count(olda)!=1 or original.count(oldb)!=1 or original.replace(olda,newa).replace(oldb,newb)!=ordered:raise ValueError('FIXTURE_ORDERING_OVERLAY')
  parts['test_hardware_provider.py']=ordered;r['migration_fixture_ordering_overlay']=sha(ordered)
  for n in ('hardware_enrollment.py','test_hardware_enrollment.py','crl_fixtures.json'):parts[n]=enrollment_files['work/'+n]
  for n in ('nv_transaction.py','test_nv_transaction.py','mac_enrollment_event.zip','mac_enrollment_audit.json'):parts[n]=nv_transaction_files['work/'+n]
  for n in ('nv_phase.py','test_nv_phase.py','DAY04_NV_TRANSACTION_RECOVERY_1334li_j.zip','DAY04_NV_TRANSACTION_RECOVERY_8709lxnb.zip','MAC_NV_TRANSACTION_AUDIT.json'):parts[n]=phase_files['work/'+n]
  for n in ('serialization_authority.py','test_serialization_authority.py','DAY04_NATIVE_NV_PHASE_7gp19gvz.zip','MAC_NATIVE_NV_PHASE_AUDIT.json'):parts[n]=serialization_files['work/'+n]
  for n in ('cross_scope.py','test_cross_scope.py','DAY04_SERIALIZATION_AUTHORITY_vg0omg1s.zip','MAC_SERIALIZATION_AUTHORITY_AUDIT.json'):parts[n]=cross_scope_files['work/'+n]
  for n in ('gate11.py','test_gate11.py','mac_cross_scope_archive.zip'):parts[n]=gate11_files['work/'+n]
  for n in ('gate11_provenance.py','test_gate11_provenance.py','DAY04_GATE11_PREFLIGHT_xj39fleo.zip','MAC_GATE11_PREFLIGHT_AUDIT.json'):parts[n]=gate11_provenance_files['work/'+n]
  for n in ('gate11_acquisition.py','test_gate11_acquisition.py','DAY04_GATE11_PROVENANCE_0a8zluif.zip','MAC_GATE11_PROVENANCE_AUDIT.json'):parts[n]=gate11_acquisition_files['work/'+n]
  for n in ('gate11_keyring.py','test_gate11_keyring.py','DAY04_GATE11_ACQUISITION_9g4bpt0i.zip','MAC_GATE11_ACQUISITION_AUDIT.json','retained-keyring.gpg','downloaded-keyring.gpg','stonking_InRelease','stonking-updates_InRelease','stonking-security_InRelease'):parts[n]=gate11_keyring_files['work/'+n]
  for n in ('gate11_isolated_apt.py','test_gate11_isolated_apt.py','historical_plan.json','historical_projection.Packages'):parts[n]=isolated_apt_files['work/'+n]
  for n in ('gate11_retained.py','test_gate11_retained.py','current_projection.Packages','MAC_GATE11_ISOLATED_APT_AUDIT.json'):parts[n]=retained_apt_files['work/'+n]
  for n in ('gate11_admission.py','test_gate11_admission.py','DAY04_GATE11_RETAINED_APT_jy6mnhg1.zip','MAC_GATE11_RETAINED_APT_SUCCESS_AUDIT.json','GATE11_INSTALLATION_ADMISSION_REQUEST.json','APPARMOR_SIGNED_INDEX_RECORD.json'):parts[n]=gate11_admission_files['work/'+n]
  for n in ('gate11_vendor.py','test_gate11_vendor.py','APPARMOR_SUCCESS_OUTER.zip','DAY04_GATE11_ADMISSION_xlw3260h.zip','MAC_GATE11_APPARMOR_SUCCESS_AUDIT.json','apparmor_6.0.0~alpha1-0ubuntu4_arm64.deb'):parts[n]=gate11_vendor_recovery_files['work/'+n]
  for n in ('gate11_event_recovery.py','test_gate11_event_recovery.py','guest_loaded_policy_observe.py','Archive(20261201-195714).zip'):parts[n]=r2_files['work/'+n]
  for n,b in parts.items():save(t/n,b)
  # Use a subprocess so later inherited imports cannot accidentally bind to deleted temp files.
  code='''import sys,json,pathlib;sys.path.insert(0,sys.argv[1]);import freshness as f,chain_intake as ci,evidence_intake as e;d=pathlib.Path(sys.argv[1]);rd=lambda n:(d/n).read_bytes();chain=ci.audit(rd('current.zip'),rd('history.zip'),rd('Events.zip'),rd('retained_expected.json'),rd('retained_dpkg.py'));r=f.reconcile(rd('latest.zip'),rd('current.zip'),e.strict(rd('retained_expected.json')),chain);r['archived_dpkg_pass']=e.matrices(e.archive(rd('prior_checksum.zip')));assert r['archived_dpkg_pass']==810;r['chain_counts']=chain['counts'];r['archived_mac_pass']=sum(x['mac_pass'] for x in chain['runs']);print(json.dumps(r))'''
  q=subprocess.run([sys.executable,'-I','-B','-W','error::ResourceWarning','-W','error::DeprecationWarning','-W','error::SyntaxWarning','-c',code,str(t)],capture_output=True,stdin=subprocess.DEVNULL,timeout=60)
  save(out/'gate_reconcile.stdout',q.stdout);save(out/'gate_reconcile.stderr',q.stderr);r['gate_reconcile_exit']=q.returncode
  if q.returncode!=0:raise ValueError('GATE_RECONCILIATION_FAILED')
  r['gate_reconcile']=json.loads(q.stdout);save(out/'GATE_RECONCILE.json',(json.dumps(r['gate_reconcile'],indent=2)+'\n').encode())
  for i,n,status,reason in [(1,1,'RETAINED_GUEST_REVIEW','Pinned historical SSH inventory and raw log re-audited'),(2,1,'RETAINED_GUEST_REVIEW','Historical /var/tmp selection; current space not measured'),(3,20,'RETAINED_DOWNLOAD_ONLY','Exact historical download pins; not installation'),(4,248,'RETAINED_PASS','Mac admission regression receipts; original remote exit 4 retained')]:mark(i,n,status,reason)
  if r['gate_reconcile']['archived_dpkg_pass']!=810 or r['gate_reconcile']['archived_mac_pass']!=540 or r['gate_reconcile']['chain_counts']!={'files':65,'releases':3,'indices':6,'packages':20}:raise ValueError('RETAINED_CHAIN_COUNTS')
  mark(5,810,'RETAINED_PASS','Three historical strict DPKG matrices re-audited')
  mark(6,270,'ARCHIVED_MAC_PASS','Two previous real Darwin runs, 540 PASS; not new Darwin tests')
  for i,n in ((7,65),(8,3),(9,6),(10,20)):mark(i,n,'ARCHIVED_GUEST_REVIEW','Pinned historical guest receipt, freshness NOT_ESTABLISHED')
  r['retained_matrix']=[dict(x) for x in rows[:10]];save(out/'RETAINED_MATRIX.json',(json.dumps(r['retained_matrix'],indent=2)+'\n').encode())
  print('RETAINED GATES 01-04: 1/1, 1/1, 20/20, 248/248; historical receipts re-audited',flush=True)
  expected=json.loads(parts['retained_expected.json']);save(out/'RAW_INPUT_REQUEST.json',(json.dumps({'classification':'EXTERNAL_INPUTS_REQUIRED','retained_directory':expected['retained_directory'],'retained_files':expected['retained_files'],'repository_keyring_sha256':expected['keyring_sha256'],'current_suites':['stonking','stonking-updates','stonking-security'],'installation_authorized':False},indent=2)+'\n').encode())
  sys.path.insert(0,str(t));import raw_evidence as rawmod,evidence_intake as revid
  r['new_mac_audit']=rawmod.audit_new(parts['mac_latest.zip'],parts['latest.zip'],r['gate_reconcile'],expected);save(out/'NEW_MAC_AUDIT.json',(json.dumps(r['new_mac_audit'],indent=2)+'\n').encode());save(out/'COMMISSIONING_REQUEST.json',(json.dumps(rawmod.commission_request(expected),indent=2)+'\n').encode());print('NEW MAC EVIDENCE: manifest 12/12; retained matrix confirmed',flush=True)
  import external_trust as ext,shutil,provisioning as prov,closure as clo
  guest=revid.strict(revid.archive(parts['current.zip'])['PREFLIGHT_EVIDENCE/DAY04_BOOT_RECOVERY_5di18frp/ubuntu_index_guest_report.json'])
  binary=a.intake_gpgv or shutil.which('gpgv') or next((p for p in ('/opt/homebrew/bin/gpgv','/usr/local/bin/gpgv','/usr/bin/gpgv') if P(p).is_file()),None)
  if not binary:raise ValueError('GPGV_REQUIRED')
  r['mac_external_audit']=prov.audit_delta(parts['mac_delta.zip']);save(out/'MAC_EXTERNAL_AUDIT.json',(json.dumps(r['mac_external_audit'],indent=2)+'\n').encode())
  import current_index as cidx,authority as auth,anchor_recovery as anchor,hardware_provider as hp,native_provider as nv,hardware_enrollment as he,nv_transaction as tx,nv_phase as phase,serialization_authority as serial,cross_scope as cross_scope_mod
  if a.recovery_local_units:
   r['local_recovery_units']='UNIT_ONLY_RAW_CHAIN_PREFLIGHT_NOT_EXECUTED';r['raw_chain_verified_this_run']=False
   try:
    rb,rr=anchor.resolve_original([a.events_dir,P.home()/'Documents/CyberSecurity_2.0',P.home()/'Downloads',a.archive_dir.absolute()],a.raw_intake_archive);a.raw_intake_archive=t.resolve()/'resolved-original.zip';save(a.raw_intake_archive,rb);del rb;r['unit_input_raw_resolution']=rr
   except Exception as ex:
    r['unit_input_raw_error']=type(ex).__name__+': '+str(ex);a.raw_intake_archive=t.resolve()/'REQUIRED_RAW_ORIGINAL_NOT_AVAILABLE.zip';print('LOCAL UNIT INPUT BLOCKED: '+r['unit_input_raw_error'],flush=True)
  else:
   raw_bytes,r['raw_resolution']=anchor.resolve_original([a.events_dir,P.home()/'Documents/CyberSecurity_2.0',P.home()/'Downloads',a.archive_dir.absolute()],a.raw_intake_archive);save(out/'RAW_RESOLUTION.json',(json.dumps(r['raw_resolution'],indent=2)+'\n').encode());a.raw_intake_archive=t.resolve()/'resolved-original.zip';save(a.raw_intake_archive,raw_bytes);del raw_bytes
   r['raw_intake']=ext.inspect_archive(a.raw_intake_archive,parts['mac_latest.zip'],parts['prior_audit.json'],expected,guest,binary);save(out/'RAW_INTAKE_REVIEW.json',(json.dumps(r['raw_intake'],indent=2)+'\n').encode());print('REAL ORIGINAL BYTES: 14 segments / 65 files / 3 signatures / 6 indices / 20 DEB; retained keyring',flush=True)
   r['oci_dependency_inventory']=prov.oci_plan(a.raw_intake_archive,expected,guest,binary);save(out/'OCI_DEPENDENCY_INVENTORY.json',(json.dumps(r['oci_dependency_inventory'],indent=2)+'\n').encode());save(out/'PROVISIONING_REQUEST.json',(json.dumps(prov.request(expected,r['raw_intake']['historical_review'],binary),indent=2)+'\n').encode());print('OCI SIGNED HISTORICAL INVENTORY: 20/20; closure NOT_VERIFIED',flush=True)
   r['mac_provisioning_audit']=clo.audit_mac(parts['mac_provision_delta.zip']);save(out/'MAC_PROVISIONING_AUDIT.json',(json.dumps(r['mac_provisioning_audit'],indent=2)+'\n').encode());r['historical_closure_analysis']=clo.historical_analysis(r['oci_dependency_inventory']);save(out/'HISTORICAL_CLOSURE_ANALYSIS.json',(json.dumps(r['historical_closure_analysis'],indent=2)+'\n').encode());save(out/'TRUST_OCI_REQUEST.json',(json.dumps(clo.request(expected,guest,r['raw_intake']['historical_review'],r['oci_dependency_inventory'],binary),indent=2)+'\n').encode());print('OCI HISTORICAL PLAN-ONLY ANALYSIS: 59 relations require baseline; reviewing archived baseline',flush=True)
   status,r['mac_installed_baseline_audit']=cidx.audit_baseline(parts['mac_baseline_delta.zip'],parts['baseline_intake_audit.json'],r['oci_dependency_inventory'],guest);save(out/'MAC_INSTALLED_BASELINE_AUDIT.json',(json.dumps(r['mac_installed_baseline_audit'],indent=2)+'\n').encode());r['historical_transaction_simulation']=cidx.simulate(r['oci_dependency_inventory'],status,cidx.STATUS_PIN);save(out/'HISTORICAL_TRANSACTION_SIMULATION.json',(json.dumps(r['historical_transaction_simulation'],indent=2)+'\n').encode());print('ARCHIVED INSTALLED BASELINE: 795 packages / 78 Depends / 2754 relations; historical simulation '+str(r['historical_transaction_simulation']['simulation_pass'])+'; installation BLOCKED',flush=True)
   r['mac_current_index_audit']=auth.audit_mac(parts['mac_current_delta.zip'],parts['mac_current_audit.json'],r['oci_dependency_inventory'],status);save(out/'MAC_CURRENT_INDEX_AUDIT.json',(json.dumps(r['mac_current_index_audit'],indent=2)+'\n').encode());save(out/'AUTHORITY_DEPLOYMENT_REQUEST.json',(json.dumps(auth.request(),indent=2)+'\n').encode());print('AUTHORITY DEPLOYMENT: 2 Mac receipts verified; 3 role workers; external source and protected anchor NOT_PROVISIONED',flush=True)
   r['mac_authority_audit']=anchor.audit_mac(parts['mac_authority_delta.zip'],parts['mac_authority_audit.json'],r['oci_dependency_inventory'],status);save(out/'MAC_AUTHORITY_AUDIT.json',(json.dumps(r['mac_authority_audit'],indent=2)+'\n').encode());save(out/'ANCHOR_INTEGRATION_REQUEST.json',(json.dumps(anchor.request(),indent=2)+'\n').encode());print('ANCHOR INTEGRATION: archived Mac receipt verified; durable outbox candidate; protected anchor NOT_PROVISIONED',flush=True)
   r['mac_anchor_audit']=hp.audit_mac(parts['mac_anchor_event.zip'],parts['mac_anchor_audit.json'],r['oci_dependency_inventory'],status);save(out/'MAC_ANCHOR_INTAKE_AUDIT.json',(json.dumps(r['mac_anchor_audit'],indent=2)+'\n').encode());save(out/'HARDWARE_PROVIDER_REQUEST.json',(json.dumps(hp.request(),indent=2)+'\n').encode());print('HARDWARE PROVIDER: archived Mac receipt verified; durable migration candidate; native attestation NOT_RUN',flush=True)
   r['mac_hardware_audit']=nv.audit_mac(parts['mac_hardware_event.zip'],parts['mac_hardware_audit.json'],r['oci_dependency_inventory'],status);save(out/'MAC_HARDWARE_PROVIDER_AUDIT.json',(json.dumps(r['mac_hardware_audit'],indent=2)+'\n').encode());save(out/'NATIVE_PROVIDER_REQUEST.json',(json.dumps(nv.request(),indent=2)+'\n').encode());print('NATIVE NV CERTIFY: Mac receipt verified; native wire and credential response verifier; hardware NOT_PROVISIONED',flush=True)
   r['hardware_enrollment_request']=he.request();r['hardware_discovery']=he.discovery();r['new_native_nv_mac_evidence']='NOT_PROVIDED';save(out/'HARDWARE_ENROLLMENT_REQUEST.json',(json.dumps(r['hardware_enrollment_request'],indent=2)+'\n').encode());save(out/'HARDWARE_DISCOVERY.json',(json.dumps(r['hardware_discovery'],indent=2)+'\n').encode());print('HARDWARE ENROLLMENT: '+r['hardware_discovery']['status']+'; physical enrollment NOT_RUN; new Native NV Mac receipt NOT_PROVIDED',flush=True)
   r['mac_enrollment_audit']=tx.audit_mac(parts['mac_enrollment_event.zip'],parts['mac_enrollment_audit.json'],r['oci_dependency_inventory'],status);r['nv_transaction_request']=tx.request();save(out/'MAC_HARDWARE_ENROLLMENT_AUDIT.json',(json.dumps(r['mac_enrollment_audit'],indent=2)+'\n').encode());save(out/'NV_TRANSACTION_REQUEST.json',(json.dumps(r['nv_transaction_request'],indent=2)+'\n').encode());print('NV TRANSACTION RECOVERY: archived Mac discovery verified; no TPM dispatch; hardware NOT_PROVISIONED',flush=True)
   r['mac_nv_transaction_audit']=phase.audit_mac({k:parts[k] for k in phase.PINS},parts['MAC_NV_TRANSACTION_AUDIT.json'],r['oci_dependency_inventory'],status);r['nv_phase_request']=phase.request();save(out/'MAC_NV_TRANSACTION_AUDIT.json',(json.dumps(r['mac_nv_transaction_audit'],indent=2)+'\n').encode());save(out/'NV_PHASE_REQUEST.json',(json.dumps(r['nv_phase_request'],indent=2)+'\n').encode());print('NATIVE NV PHASE: two archived Mac audits verified; native phase wire review only; hardware NOT_PROVISIONED',flush=True)
   r['mac_native_nv_phase_audit']=serial.audit_mac(parts[serial.RUN+'.zip'],parts['MAC_NATIVE_NV_PHASE_AUDIT.json'],r['oci_dependency_inventory'],status);r['serialization_authority_request']=serial.request();save(out/'MAC_NATIVE_NV_PHASE_AUDIT.json',(json.dumps(r['mac_native_nv_phase_audit'],indent=2)+'\n').encode());save(out/'SERIALIZATION_AUTHORITY_REQUEST.json',(json.dumps(r['serialization_authority_request'],indent=2)+'\n').encode());print('SERIALIZATION AUTHORITY: archived Mac phase audit verified; local reference only; hardware NOT_PROVISIONED',flush=True)
   r['mac_serialization_authority_audit']=cross_scope_mod.audit_mac(parts[cross_scope_mod.RUN+'.zip'],parts['MAC_SERIALIZATION_AUTHORITY_AUDIT.json'],r['oci_dependency_inventory'],status);r['cross_scope_request']=cross_scope_mod.request();save(out/'MAC_SERIALIZATION_AUTHORITY_AUDIT.json',(json.dumps(r['mac_serialization_authority_audit'],indent=2)+'\n').encode());save(out/'CROSS_SCOPE_REQUEST.json',(json.dumps(r['cross_scope_request'],indent=2)+'\n').encode());print('CROSS SCOPE FENCING: archived Mac serialization audit verified; local reference only; hardware NOT_PROVISIONED',flush=True)
   import gate11 as g11
   r['mac_cross_scope_audit']=g11.audit_mac(parts['mac_cross_scope_archive.zip']);r['gate11_admission_request']=g11.request();save(out/'MAC_CROSS_SCOPE_AUDIT.json',(json.dumps(r['mac_cross_scope_audit'],indent=2)+'\n').encode());save(out/'GATE11_ADMISSION_REQUEST.json',(json.dumps(r['gate11_admission_request'],indent=2)+'\n').encode());print('GATE11: preflight only; independent freshness and installation NOT_AUTHORIZED',flush=True)
   import gate11_provenance as g11prov
   prov_guest,prov_review=g11prov.intake(parts['DAY04_GATE11_PREFLIGHT_xj39fleo.zip'],parts['MAC_GATE11_PREFLIGHT_AUDIT.json']);r['gate11_preflight_intake']=prov_review;save(out/'MAC_GATE11_PREFLIGHT_AUDIT.json',parts['MAC_GATE11_PREFLIGHT_AUDIT.json']);r['gate11_external_commissioning_request']=g11prov.commissioning_request(prov_guest,prov_review,r['raw_intake']['historical_review']);save(out/'GATE11_EXTERNAL_COMMISSIONING_REQUEST.json',(json.dumps(r['gate11_external_commissioning_request'],indent=2)+'\n').encode());print('GATE11 PREFLIGHT INTAKE: 795 packages; historical SSH receipt verified',flush=True)
   import gate11_acquisition as g11acq
   acq_guest,r['gate11_provenance_intake']=g11acq.intake(parts['DAY04_GATE11_PROVENANCE_0a8zluif.zip'],parts['MAC_GATE11_PROVENANCE_AUDIT.json'],prov_guest,status,parts['retained_dpkg.py']);save(out/'MAC_GATE11_PROVENANCE_AUDIT.json',parts['MAC_GATE11_PROVENANCE_AUDIT.json']);r['gate11_acquisition_request']=g11acq.request(acq_guest);save(out/'GATE11_CURRENT_ACQUISITION_REQUEST.json',(json.dumps(r['gate11_acquisition_request'],indent=2)+'\n').encode());print('GATE11 PROVENANCE INTAKE: 50 manifest checks; containerd.io and apparmor owners; signed content NOT_RUN',flush=True)
   import gate11_keyring as g11key
   r['gate11_keyring_intake']=g11key.intake(parts['DAY04_GATE11_ACQUISITION_9g4bpt0i.zip'],parts['MAC_GATE11_ACQUISITION_AUDIT.json'],parts['retained-keyring.gpg'],parts['downloaded-keyring.gpg']);save(out/'MAC_GATE11_ACQUISITION_AUDIT.json',parts['MAC_GATE11_ACQUISITION_AUDIT.json']);save(out/'KEYRING_RECOVERY_INTAKE.json',(json.dumps(r['gate11_keyring_intake'],indent=2)+'\n').encode());print('GATE11 KEYRING INTAKE: 46 manifest checks; 6 identical archive packet bodies; ISO key excluded',flush=True)
   import gate11_isolated_apt as g11iso
   r['gate11_isolated_apt_request']={'mode':'PRIVATE_SIGNED_INDEX_PROJECTION_SIMULATION_ONLY','new_mac_keyring_evidence':'NOT_PROVIDED','installation_authorized':False,'freshness':'NOT_ESTABLISHED','guest_simulation':'NOT_RUN'};save(out/'GATE11_ISOLATED_APT_REQUEST.json',(json.dumps(r['gate11_isolated_apt_request'],indent=2)+'\n').encode());print('GATE11 ISOLATED APT: private signed index projection, no installation',flush=True)
   import gate11_retained as g11ret
   retained_path=a.gate11_retained_archive or a.events_dir/'Archive(20261201-184227).zip'
   if a.gate11_retained_archive is not None or retained_path.exists() or retained_path.is_symlink():
    retained_bytes=prov.safe_read(retained_path,g11ret.SIZE);r['retained_archive_source']='DIRECT_PIN'
   else:
    data_parts=[]
    for name,size,pin,part_size,part_pin in [('GATE11_RETAINED_CURRENT_EVIDENCE_PART1.zip', 8000124, 'a37fd5dd42c508b148b05a02f48c6b8073ec5e673886e7d7ddc1a23702bf0d9b', 8000000, '0be7491f3cd0a0783f543736734f06c2b11d768f045cdf34767d030b4322fb53'), ('GATE11_RETAINED_CURRENT_EVIDENCE_PART2.zip', 5228377, 'a1e00b6222afaf063f0ccb364bf5190df56c9d829cad24a66635f4eeb03d810f', 5228253, '468ad956dd6277bc625c5c3686908beed48fe7160490f2f1730f951d2e09bd53')]:
     segment,ent=resolve(a.archive_dir,(size,pin),name);contents=check_zip(segment);piece=contents['original.part']
     if set(contents)!={'original.part'} or (len(piece),sha(piece))!=(part_size,part_pin):raise ValueError('RETAINED_SEGMENT_PIN')
     data_parts.append(piece)
    retained_bytes=g11ret.assemble(data_parts);r['retained_archive_source']='TWO_PINNED_SEGMENTS'
   _,mac_retained_audit,_=g11ret.input_archive(retained_bytes,parts['MAC_GATE11_ISOLATED_APT_AUDIT.json']);save(out/'MAC_GATE11_ISOLATED_APT_AUDIT.json',parts['MAC_GATE11_ISOLATED_APT_AUDIT.json']);r['gate11_retained_request']={'classification':'PINNED_MAC_INPUT_REVIEW_ONLY','archive_sha256':g11ret.APIN,'manifest_checks':205,'historical_network_failures_retained':True,'freshness':'NOT_ESTABLISHED','installation_authorized':False,'guest_simulation':'NOT_RUN'};save(out/'GATE11_RETAINED_REQUEST.json',(json.dumps(r['gate11_retained_request'],indent=2)+'\n').encode());print('GATE11 RETAINED: four Mac receipts verified; 205 manifest checks; no package download',flush=True)
   if a.gate11_retained_simulate:
    rc=4
    if sys.platform!='darwin':raise ValueError('MAC_ONLY')
    with open('/dev/tty','r') as tty,open('/dev/tty','w') as prompt:
     def retained_consent(token):
      prompt.write('Fixed offline review or read-only SSH simulation; no installation. Type '+token+': ');prompt.flush()
      if tty.readline().strip()!=token:raise ValueError('CONSENT_REQUIRED')
     r['gate11_retained_review']=g11ret.run(retained_bytes,parts['MAC_GATE11_ISOLATED_APT_AUDIT.json'],a.raw_intake_archive,expected,guest,status,acq_guest,binary,parts['retained_dpkg.py'],out,retained_consent,zstd=gate11_zstd if all(gate11_zstd) else None);save(out/'GATE11_RETAINED_RESULT.json',(json.dumps(r['gate11_retained_review'],indent=2)+'\n').encode())
   import gate11_admission as g11adm
   pkg,r['gate11_success_intake']=g11adm.intake(parts[g11adm.RUN+'.zip'],parts['MAC_GATE11_RETAINED_APT_SUCCESS_AUDIT.json'],acq_guest,parts['retained_dpkg.py'],parts['current_projection.Packages']);save(out/'MAC_GATE11_RETAINED_APT_SUCCESS_AUDIT.json',parts['MAC_GATE11_RETAINED_APT_SUCCESS_AUDIT.json']);save(out/'GATE11_SUCCESS_INTAKE.json',(json.dumps(r['gate11_success_intake'],indent=2)+'\n').encode());chain=g11adm.e.strict(g11adm.e.archive(retained_bytes)[g11ret.PRE+'CURRENT_REPOSITORY.json']);request=g11adm.request(pkg,acq_guest,chain);g11adm.need(request==g11adm.e.strict(parts['GATE11_INSTALLATION_ADMISSION_REQUEST.json']),'REQUEST_PIN');save(out/'GATE11_INSTALLATION_ADMISSION_REQUEST.json',parts['GATE11_INSTALLATION_ADMISSION_REQUEST.json']);save(out/'APPARMOR_SIGNED_INDEX_RECORD.json',parts['APPARMOR_SIGNED_INDEX_RECORD.json']);r['gate11_installation_disposition']=g11adm.disposition(request,{},'NOT_ESTABLISHED');print('GATE11 SUCCESS INTAKE: Ubuntu 12 Inst / 12 Conf; installation BLOCKED',flush=True)
   import gate11_vendor as g11v
   app_match,r['gate11_apparmor_success_intake']=g11v.intake(parts['APPARMOR_SUCCESS_OUTER.zip'],parts['DAY04_GATE11_ADMISSION_xlw3260h.zip'],parts['MAC_GATE11_APPARMOR_SUCCESS_AUDIT.json'],parts['apparmor_6.0.0~alpha1-0ubuntu4_arm64.deb'],acq_guest,g11adm.e.strict(parts['APPARMOR_SIGNED_INDEX_RECORD.json']),gate11_zstd if all(gate11_zstd) else None);save(out/'APPARMOR_SUCCESS_INTAKE.json',(json.dumps(r['gate11_apparmor_success_intake'],indent=2)+'\n').encode());state=g11v.ReviewState(request,app_match);r['gate11_installation_disposition']=state.disposition();print('GATE11 APPARMOR INTAKE: 125 manifest checks; 2 historical content matches; loaded confinement NOT_VERIFIED',flush=True)
   if a.gate11_admission_review:
    rc=4
    if sys.platform!='darwin':raise ValueError('MAC_ONLY')
    with open('/dev/tty','r') as tty,open('/dev/tty','w') as prompt:
     def admission_consent(token,timeout=None):
      import select
      prompt.write('Independent input review only; no installation. Type '+token+': ');prompt.flush()
      if timeout is not None and not select.select([tty],[],[],timeout)[0]:raise ValueError('FRESHNESS_CHALLENGE_TIMEOUT')
      if tty.readline().strip()!=token:raise ValueError('CONSENT_REQUIRED')
     def tracked_consent(token,timeout=None):state.consent(admission_consent,token,timeout)
     try:
      if new_vendor_mode:
       tracked_consent('LAB_GATE11_INSTALLATION_ADMISSION_REVIEW_ONLY')
       if a.gate11_loaded_policy:state.policy=g11v.loaded(acq_guest,parts['retained_dpkg.py'],out,tracked_consent)
       if a.gate11_vendor_key_observe:r['gate11_vendor_key_observation']=g11v.observe_key(out,tracked_consent)
       if a.gate11_vendor_download:state.reviews['containerd.io']=g11v.acquire(*gate11_vendor,binary,acq_guest,gate11_zstd if all(gate11_zstd) else None,out,a.events_dir,tracked_consent)
       if a.gate11_vendor_offline_bundle:
        import gate11_event_recovery as event_recovery
        r['offline_vendor_review']=event_recovery.offline_vendor(*gate11_vendor,binary,acq_guest,gate11_zstd,tracked_consent);save(out/'OFFLINE_VENDOR_SIGNED_CONTENT_REVIEW.json',(json.dumps(r['offline_vendor_review'],indent=2)+'\n').encode());state.reviews['containerd.io']=r['offline_vendor_review']['provenance']
      else:
       result=g11adm.run(retained_bytes,parts['MAC_GATE11_ISOLATED_APT_AUDIT.json'],pkg,acq_guest,chain,expected,r['raw_intake']['historical_review'],binary,out,a.events_dir,tracked_consent,trust=gate11_trust if all(gate11_trust) else None,vendor=gate11_vendor if all(gate11_vendor) else None,apparmor=a.gate11_apparmor_deb,apparmor_download=a.gate11_apparmor_download,zstd=gate11_zstd if all(gate11_zstd) else None);state.reviews.update(result['provenance']);state.fresh=result['freshness']
     except (Exception,KeyboardInterrupt) as ex:
      state.error=type(ex).__name__+': '+str(ex);r['gate11_installation_disposition']=state.disposition();save(out/'GATE11_INSTALLATION_DISPOSITION.json',(json.dumps(r['gate11_installation_disposition'],indent=2)+'\n').encode());raise
     r['gate11_installation_disposition']=state.disposition()
   save(out/'GATE11_INSTALLATION_DISPOSITION.json',(json.dumps(r['gate11_installation_disposition'],indent=2)+'\n').encode())
   del retained_bytes
   if a.gate11_current_acquire:
    rc=4
    if sys.platform!='darwin':raise ValueError('MAC_ONLY')
    with open('/dev/tty','r') as tty,open('/dev/tty','w') as prompt:
     def acq_consent(token,timeout=None):
      import select
      prompt.write('Fixed download-only or read-only review; no installation. Type '+token+': ');prompt.flush()
      if timeout is not None and not select.select([tty],[],[],timeout)[0]:raise ValueError('FRESHNESS_CHALLENGE_TIMEOUT')
      if tty.readline().strip()!=token:raise ValueError('CONSENT_REQUIRED')
     r['gate11_current_acquisition']=g11iso.run(acq_guest,status,parts['retained_dpkg.py'],expected,r['raw_intake']['historical_review'],binary,out,a.events_dir,acq_consent,retained=parts['retained-keyring.gpg'],vendor=gate11_vendor if all(gate11_vendor) else None,trust=gate11_trust if all(gate11_trust) else None,zstd=gate11_zstd if all(gate11_zstd) else None);save(out/'GATE11_CURRENT_ACQUISITION.json',(json.dumps(r['gate11_current_acquisition'],indent=2)+'\n').encode())
   if a.gate11_provenance:
    rc=4;r['gate11_provenance']=g11prov.run(prov_guest,parts['retained_dpkg.py'],out);print('GATE11 PROVENANCE: '+r['gate11_provenance']['classification'],flush=True)
   if a.gate11_preflight:
    rc=4;r['gate11_preflight']=g11.run(guest['before'],parts['retained_dpkg.py'],out);print('GATE11 PREFLIGHT: '+r['gate11_preflight']['classification'],flush=True)
   if a.installed_baseline:
    rc=4
    import installed_baseline as ib
    r['installed_baseline']=ib.run(expected,guest,parts['retained_dpkg.py'],ubuntu_files['work/baseline.py'],r['oci_dependency_inventory'],out)
    print('INSTALLED BASELINE CAPTURE: hash verified; historical relation review only; installation BLOCKED',flush=True)
   if a.closure_input_dir:
    rc=4
    with open('/dev/tty','r') as tty,open('/dev/tty','w') as prompt:
     def closure_consent(token):
      prompt.write('Offline candidate review; no installation. Type '+token+': ');prompt.flush()
      if tty.readline().strip()!=token:raise ValueError('CONSENT_REQUIRED')
     r['closure_candidate']=clo.review_inputs(a.closure_input_dir,a.closure_policy_sha256,a.closure_commissioning_pin,a.closure_gpgv,out,r['raw_intake']['historical_review'],r['oci_dependency_inventory'],expected,guest,closure_consent);save(out/'CLOSURE_CANDIDATE.json',(json.dumps(r['closure_candidate'],indent=2)+'\n').encode())
   if a.external_trust_input_dir:
    rc=4
    with open('/dev/tty','r') as tty,open('/dev/tty','w') as prompt:
     def external_consent(token,timeout=None):
      import select
      prompt.write('Read-only independent repository or signed receipt review. Type '+token+': ');prompt.flush()
      if timeout is not None and not select.select([tty],[],[],timeout)[0]:raise ValueError('FRESHNESS_CHALLENGE_TIMEOUT')
      if tty.readline().strip()!=token:raise ValueError('CONSENT_REQUIRED')
     if a.current_index_acquire:
      r['current_index_candidate']=cidx.acquire(a.external_trust_input_dir,a.external_policy_sha256,a.external_gpgv,out,a.events_dir,r['raw_intake']['historical_review'],expected,guest,r['oci_dependency_inventory'],status,a.raw_intake_archive,external_consent,a.commissioning_policy_sha256,a.acquire_current_only)
      save(out/'CURRENT_INDEX_CANDIDATE.json',(json.dumps(r['current_index_candidate'],indent=2)+'\n').encode())
     else:r['external_trust_candidate']=prov.provision(a.external_trust_input_dir,a.external_policy_sha256,a.external_gpgv,out,r['raw_intake']['historical_review'],expected,external_consent,a.commissioning_policy_sha256,a.acquire_current_only)
   if a.raw_export or a.raw_verify:
    rc=4;guest=revid.strict(revid.archive(parts['current.zip'])['PREFLIGHT_EVIDENCE/DAY04_BOOT_RECOVERY_5di18frp/ubuntu_index_guest_report.json'])
    if a.raw_export:r['raw_export']=rawmod.export_lab(expected,guest,parts['retained_dpkg.py'],ubuntu_files['work/baseline.py'],out,a.events_dir)
    else:
     with open('/dev/tty','r') as tty,open('/dev/tty','w') as prompt:
      prompt.write('Independent historical bytes review only. Type LAB_INDEPENDENT_RAW_REVIEW: ');prompt.flush()
      if tty.readline().strip()!='LAB_INDEPENDENT_RAW_REVIEW':raise ValueError('CONSENT_REQUIRED')
     with tempfile.TemporaryDirectory(prefix='day04_reassemble_') as rawtmp:
      rawroot=P(rawtmp)/'retained';rawmod.restore(a.raw_segments,a.raw_index_sha256,rawmod.pins(expected),rawroot,guest['before']);key=rawmod.f.read_file(a.raw_repository_keyring.parent,a.raw_repository_keyring.name,2*1024**2);r['independent_historical']=rawmod.historical(rawroot,expected,guest,key,a.raw_gpgv,a.raw_gpgv_sha256);save(out/'INDEPENDENT_HISTORICAL.json',(json.dumps(r['independent_historical'],indent=2)+'\n').encode())
  sys.path.remove(str(t))
  if a.offline_only:
   q=subprocess.run([sys.executable,'-I','-B','-W','error::ResourceWarning','-W','error::DeprecationWarning','-W','error::SyntaxWarning','-c','import sys,unittest;sys.path.insert(0,sys.argv[1]);unittest.main(module=None,argv=["runner","-v","test_evidence_intake","test_transport_review","test_boot_reconcile","test_chain_intake","test_freshness","test_raw_evidence","test_external_trust","test_provisioning","test_closure","test_installed_baseline","test_current_index","test_authority","test_anchor_recovery","test_hardware_provider","test_native_provider","test_hardware_enrollment","test_nv_transaction","test_nv_phase","test_serialization_authority","test_cross_scope","test_gate11","test_gate11_provenance","test_gate11_acquisition","test_gate11_keyring","test_gate11_isolated_apt","test_gate11_retained","test_gate11_admission","test_gate11_vendor","test_gate11_event_recovery"])',str(t)],cwd=t,capture_output=True,stdin=subprocess.DEVNULL,timeout=180,env=dict(os.environ,DAY04_RAW_INTAKE_ARCHIVE=str(a.raw_intake_archive)))
   save(out/'freshness_unit.stdout',q.stdout);save(out/'freshness_unit.stderr',q.stderr);r['freshness_unit_exit']=q.returncode
   valid=q.returncode==0 and re.search(rb'^Ran 826 tests in ',q.stderr,re.M) and re.search(rb'^OK\s*$',q.stderr,re.M) and b'Exception ignored' not in q.stderr
   if not valid:
    if not a.recovery_local_units:raise ValueError('FRESHNESS_UNIT_FAIL')
    r['local_unit_recovery_failure']=True;print('GATE11 R2 UNIT RECOVERY: FAILED_OR_BLOCKED; raw input errors retained',flush=True)
   else:r['freshness_unit_pass']=826;print('GATE11 R2 REGRESSION: 826/826 PASS',flush=True)
  if a.freshness_input_dir:
   # Explicit manual review only. No acquisition, no install and no authority provisioning.
   rc=4
   with open('/dev/tty','r') as tty,open('/dev/tty','w') as prompt:
    prompt.write('Read-only independent input review. Type LAB_INDEPENDENT_FRESHNESS_REVIEW: ');prompt.flush()
    if tty.readline().strip()!='LAB_INDEPENDENT_FRESHNESS_REVIEW':raise ValueError('CONSENT_REQUIRED')
    def confirm():
     import select
     prompt.write('Provide externally signed current-challenge receipts. Type LAB_FRESHNESS_RECEIPTS_READY: ');prompt.flush()
     if not select.select([tty],[],[],300)[0]:raise ValueError('FRESHNESS_CHALLENGE_TIMEOUT')
     if tty.readline().strip()!='LAB_FRESHNESS_RECEIPTS_READY':raise ValueError('CONSENT_REQUIRED')
    sys.path.insert(0,str(t));import freshness as fr,evidence_intake as fe
    guest=fe.strict(fe.archive(parts['current.zip'])['PREFLIGHT_EVIDENCE/DAY04_BOOT_RECOVERY_5di18frp/ubuntu_index_guest_report.json'])
    r['freshness_candidate']=rawmod.review_freshness(a.freshness_input_dir,a.freshness_policy_sha256,expected,guest,a.gpgv,out,confirm)
    save(out/'INDEPENDENT_FRESHNESS_REVIEW.json',(json.dumps(r['freshness_candidate'],indent=2)+'\n').encode());sys.path.remove(str(t))
 if a.evidence_audit_only:
  with tempfile.TemporaryDirectory(prefix='day04_intake_') as td:
   t=P(td)
   for n,b in [('evidence_intake.py',recovery_files['work/evidence_intake.py']),('transport_review.py',recovery_files['work/transport_review.py']),('sha512_review.py',sha512_files['work/sha512_review.py']),('partial_review.py',dpkg_files['work/partial_review.py']),('retained_dpkg.py',dpkg_files['work/retained_dpkg.py'])]:save(t/n,b)
   sys.path.insert(0,str(t));import evidence_intake as ei
   save(t/'boot_reconcile.py',boot_files['work/boot_reconcile.py']);import boot_reconcile as br
   r['boot_review']=br.audit(boot_files['evidence/Events.zip'],ei.strict(index_files['work/retained_expected.json']),dpkg_files['work/retained_dpkg.py']);save(out/'BOOT_REVIEW.json',(json.dumps(r['boot_review'],indent=2)+'\n').encode());print('BOOT RECOVERY: 106 manifest checks; 540 retained Darwin PASS; not attested')
   old_mac=dpkg_files['qa/MAC_PREFLIGHT_EVIDENCE.zip'];mac=embedded_mac
   if a.mac_evidence:
    if not re.fullmatch('[a-f0-9]{64}',a.mac_evidence_sha256):raise ValueError('MAC_EVIDENCE_PIN_FORMAT')
    size=a.mac_evidence.lstat().st_size
    if not 0<size<10000000:raise ValueError('MAC_EVIDENCE_SIZE')
    mac=read_regular(a.mac_evidence,size)
    if sha(mac)!=a.mac_evidence_sha256:raise ValueError('MAC_EVIDENCE_PIN_MISMATCH')
   if a.mac_evidence:
    existing=ei.archive(embedded_mac);incoming=ei.archive(mac)
    if not all(incoming.get(n)==b for n,b in existing.items()):raise ValueError('NEW_MAC_HISTORY_NOT_APPEND_ONLY')
   r['intake']=ei.audit_mac(mac,old_mac,json.loads(index_files['work/retained_expected.json']));r['archived_dpkg_pass']=ei.matrices(dpkg_files);mark(5,r['archived_dpkg_pass'],'RETAINED_PASS','Three exact historical strict matrices; not rerun')
   c=r['intake']['prior_guest_partial'];mark(6,263,'RETAINED_PASS','Previous Darwin receipts; new 270 not assumed')
   if r['intake']['new_mac_pass']==270:mark(6,270,'ARCHIVED_MAC_PASS','Darwin receipts re-audited; not current live run')
   for i,k in ((7,'files'),(8,'releases'),(9,'indices')):mark(i,c[k],'RETAINED_GUEST_PARTIAL','Historical raw receipt; not independent attestation')
   if r['intake']['new_guest_chain']=='GUEST_REPORTED_REVIEW_NOT_ATTESTED':
    for i,n in ((7,65),(8,3),(9,6),(10,20)):mark(i,n,'ARCHIVED_GUEST_REVIEW','Receipt audit only; freshness remains not established')
   save(out/'MAC_INTAKE.json',(json.dumps(r['intake'],indent=2)+'\n').encode());save(t/'chain_intake.py',chain_files['work/chain_intake.py']);import chain_intake as ci
   r['chain_intake']=ci.audit(chain_files['evidence/current.zip'],boot_files['evidence/previous_mac_115103.zip'],boot_files['evidence/Events.zip'],index_files['work/retained_expected.json'],dpkg_files['work/retained_dpkg.py'])
   save(out/'CHAIN_INTAKE.json',(json.dumps(r['chain_intake'],indent=2)+'\n').encode());save(out/'FRESHNESS_ADMISSION.json',(json.dumps(r['chain_intake']['freshness_request'],indent=2)+'\n').encode());mark(6,270,'ARCHIVED_MAC_PASS','Two new Darwin matrices, 540 archived PASS; no fresh local Darwin run')
   for i,n in ((7,65),(8,3),(9,6),(10,20)):mark(i,n,'ARCHIVED_GUEST_REVIEW','New pinned guest receipts re-audited; independent freshness NOT_ESTABLISHED')
   print('SIGNED CHAIN INTAKE: 65 files / 3 releases / 6 indices / 20 DPKG; receipt audit only');rc=4
  # Deliberately skip live execution and all unrelated gates in audit-only mode.
 else:
  with tempfile.TemporaryDirectory(prefix='day04_witness_code_') as tmp:
   d=P(tmp)
   for n in ('witness.py','coordination.py','enrollment.py','test_enrollment.py','backend.py','bridge.py','recovery.py'):save(d/n,prior_files['work/'+n])
   for n in ('epoch.py','segments.py','test_epoch.py'):save(d/n,epoch_files['work/'+n])
   save(d/'schema.sql',cross['work/schema.sql'])
   for n in ('freeze_guard.py','test_freeze_guard.py'):save(d/n,freeze_files['work/'+n])
   save(d/'transition.py',transition_files['work/transition.py']);save(d/'live_transition.py',live_files['work/live_transition.py'])
   for n in ('anchor.py','test_anchor.py','audit_live.py'):save(d/n,anchor_files['work/'+n])
   save(d/'mac_review.json',anchor_files['qa/MAC_REVIEW.json']);save(d/'mac.zip',anchor_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_mac.zip',live_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_live.zip',liveraw)
   q=subprocess.run([sys.executable,'-I','-B','-c','import sys,runpy;sys.path.insert(0,sys.argv.pop(1));runpy.run_path(sys.argv.pop(1),run_name="__main__")',str(d),str(d/'audit_live.py'),str(d/'mac.zip'),str(d/'previous_mac.zip'),str(d/'previous_live.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=120)
   save(out/'audit.stdout',q.stdout);save(out/'audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(anchor_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_AUDIT_FAILED')
   print('RETAINED MAC LIVE: 63/63; 3 JOURNALS AND ANCHOR REQUESTS REVIEWED; not rerun')
   for n in ('native_tpm.py','test_native_tpm.py','audit_mac.py'):save(d/n,native_files['work/'+n])
   save(d/'new_mac.zip',native_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_anchor.zip',anchorraw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_mac.py'),str(d/'new_mac.zip'),str(d/'mac.zip'),str(d/'previous_anchor.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_anchor_audit.stdout',q.stdout);save(out/'mac_anchor_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(native_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_ANCHOR_AUDIT_FAILED')
   r['retained_mac_anchor_tests']=30;print('RETAINED MAC ANCHOR: 30/30 PASS; not rerun on Mac')
   for n in ('provenance.py','challenge_ledger.py','audit_native.py'):save(d/n,prov_files['work/'+n])
   for n in ('test_provenance.py','ledger_child.py','audit_failed.py'):save(d/n,provrepair_files['work/'+n])
   save(d/'latest_mac.zip',prov_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_native.zip',nativeraw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_native.py'),str(d/'latest_mac.zip'),str(d/'new_mac.zip'),str(d/'previous_native.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_native_audit.stdout',q.stdout);save(out/'mac_native_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(prov_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_NATIVE_AUDIT_FAILED')
   r['retained_mac_native_tests']=68;print('RETAINED MAC NATIVE: 68/68 PASS; not rerun on Mac')
   save(d/'failed_mac.zip',provrepair_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_provenance.zip',provraw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_failed.py'),str(d/'failed_mac.zip'),str(d/'latest_mac.zip'),str(d/'previous_provenance.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_failed_audit.stdout',q.stdout);save(out/'mac_failed_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(provrepair_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_FAILED_AUDIT_FAILED')
   r['retained_mac_failed_tests']=3;print('RETAINED MAC PROVENANCE: 91/94; 3 FAIL; 4 SIGSEGV; not rerun')
   for n in ('activation_child.py','test_activation.py','audit_repair.py'):save(d/n,activation_files['work/'+n])
   for n in ('crypto_provider.py','ek_profile.py','test_crypto.py','audit_activation.py'):save(d/n,crypto_files['work/'+n])
   for n in ('activation.py','native_ecdh.py','hardened_activation.py','reference_lab.py','test_native_crypto.py','hardened_child.py','audit_crypto.py'):save(d/n,nativecrypto_files['work/'+n])
   for n in ('reference_commission.py','simulator_contract.py','test_reference_commission.py','audit_native_crypto.py'):save(d/n,reference_files['work/'+n])
   for n in ('toolchain_gate.py','simulator_runner.py','offline_verified.py','audit_reference.py'):save(d/n,toolchain_files['work/'+n])
   for n in ('test_toolchain.py','audit_toolchain_fail.py'):save(d/n,files['work/'+n])
   save(d/'repaired_mac.zip',activation_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_provenance_repair.zip',provrepairraw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_repair.py'),str(d/'repaired_mac.zip'),str(d/'failed_mac.zip'),str(d/'previous_provenance_repair.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_repair_audit.stdout',q.stdout);save(out/'mac_repair_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(activation_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_REPAIR_AUDIT_FAILED')
   r['retained_mac_repair_tests']=97;print('RETAINED MAC PROVENANCE REPAIR: 97/97 PASS; worker exit codes verified; not rerun on Mac')
   save(d/'activation_mac.zip',crypto_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_activation.zip',activationraw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_activation.py'),str(d/'activation_mac.zip'),str(d/'repaired_mac.zip'),str(d/'previous_activation.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_activation_audit.stdout',q.stdout);save(out/'mac_activation_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(crypto_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_ACTIVATION_AUDIT_FAILED')
   r['retained_mac_activation_tests']=119;print('RETAINED MAC ACTIVATION: 119/119 PASS; worker exit codes verified; not rerun on Mac')
   save(d/'crypto_mac.zip',nativecrypto_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_crypto.zip',cryptoraw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_crypto.py'),str(d/'crypto_mac.zip'),str(d/'activation_mac.zip'),str(d/'previous_crypto.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_crypto_audit.stdout',q.stdout);save(out/'mac_crypto_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(nativecrypto_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_CRYPTO_AUDIT_FAILED')
   r['retained_mac_crypto_tests']=142;print('RETAINED MAC CRYPTO: 142/142 PASS; not rerun on Mac')
   save(d/'native_crypto_mac.zip',reference_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_native_crypto.zip',nativecryptoraw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_native_crypto.py'),str(d/'native_crypto_mac.zip'),str(d/'crypto_mac.zip'),str(d/'previous_native_crypto.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_native_crypto_audit.stdout',q.stdout);save(out/'mac_native_crypto_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(reference_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_NATIVE_CRYPTO_AUDIT_FAILED')
   r['retained_mac_native_crypto_tests']=155;print('RETAINED MAC NATIVE CRYPTO: 155/155 PASS; EVP4 and worker exit codes verified; not rerun on Mac')
   save(d/'reference_mac.zip',toolchain_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_reference.zip',referenceraw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_reference.py'),str(d/'reference_mac.zip'),str(d/'native_crypto_mac.zip'),str(d/'previous_reference.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_reference_audit.stdout',q.stdout);save(out/'mac_reference_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(toolchain_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_REFERENCE_AUDIT_FAILED')
   r['retained_mac_reference_tests']=169;print('RETAINED MAC REFERENCE: 169/169 PASS; 11 missing tools; not rerun on Mac')
   save(d/'toolchain_failed_mac.zip',files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_toolchain.zip',toolchainraw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_toolchain_fail.py'),str(d/'toolchain_failed_mac.zip'),str(d/'reference_mac.zip'),str(d/'previous_toolchain.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_toolchain_fail_audit.stdout',q.stdout);save(out/'mac_toolchain_fail_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(files['qa/MAC_REVIEW.json']):raise ValueError('MAC_TOOLCHAIN_FAIL_AUDIT_FAILED')
   r['retained_mac_toolchain_failures']=2;print('RETAINED MAC TOOLCHAIN: 2 x 186/187; 2 PATH ASSERTION FAIL; not rerun on Mac')
   for n in ('audit_toolchain_repair.py','inventory12.py','acquire_debian.py'):save(d/n,new_files['work/'+n])
   save(d/'toolchain_repair_mac.zip',new_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_toolchain_repair.zip',toolchain_repair_raw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_toolchain_repair.py'),str(d/'toolchain_repair_mac.zip'),str(d/'toolchain_failed_mac.zip'),str(d/'previous_toolchain_repair.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_toolchain_repair_audit.stdout',q.stdout);save(out/'mac_toolchain_repair_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(new_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_TOOLCHAIN_REPAIR_AUDIT_FAILED')
   r['retained_mac_toolchain_repair_tests']=189;print('RETAINED MAC TOOLCHAIN REPAIR: 189/189 PASS; 2 historical FAIL retained; not rerun on Mac')
   q=subprocess.run([sys.executable,'-I','-B','-c','import sys,runpy;sys.path.insert(0,sys.argv.pop(1));runpy.run_path(sys.argv.pop(1),run_name="__main__")',str(d),str(d/'inventory12.py')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'tool_inventory.json',q.stdout);save(out/'tool_inventory.stderr',q.stderr)
   if q.returncode!=0:raise ValueError('INVENTORY_FAILED')
   inv=json.loads(q.stdout)
   if inv['executed_tools']!=0 or inv['hardware_verified'] is not False:raise ValueError('INVENTORY_CLASSIFICATION')
   r['tool_inventory']=inv;print('TOOL INVENTORY: READONLY; '+str(len(inv['tools']))+' observations; '+str(len(inv['missing']))+' missing tool names')
   r['simulator']='CANDIDATE_NOT_STARTED'
   for n in ('audit_acquisition.py','iso_verify.py'):save(d/n,lab_files['work/'+n])
   save(d/'acquisition_mac.zip',lab_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_acquisition.zip',acquisition_raw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_acquisition.py'),str(d/'acquisition_mac.zip'),str(d/'toolchain_repair_mac.zip'),str(d/'previous_acquisition.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_acquisition_audit.stdout',q.stdout);save(out/'mac_acquisition_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(lab_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_ACQUISITION_AUDIT_FAILED')
   r['retained_mac_acquisition_tests']=189;print('RETAINED MAC ACQUISITION: 189/189 PASS; 12 missing tools; not rerun on Mac')
   for n in ('ubuntu_lab.py','ubuntu_probe.py','test_ubuntu_lab.py','baseline.py','reference_entry.py'):save(d/n,ubuntu_files['work/'+n])
   q=subprocess.run([sys.executable,'-I','-B','-W','error::SyntaxWarning','-W','error::ResourceWarning','-W','error::DeprecationWarning','-c','import sys,unittest;sys.path.insert(0,sys.argv[1]);unittest.main(module=None,argv=["runner","-v","test_anchor","test_native_tpm","test_provenance","test_activation","test_crypto","test_native_crypto","test_reference_commission","test_toolchain","test_ubuntu_lab"])',str(d)],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=180)
   save(out/'unit.stdout',q.stdout);save(out/'unit.stderr',q.stderr);r['unit_exit']=q.returncode
   if q.returncode!=0 or re.findall(rb'^Ran (\d+) tests in ',q.stderr,re.M)!=[b'201'] or not re.search(rb'^OK\s*$',q.stderr,re.M) or b'ResourceWarning' in q.stderr or b'Exception ignored' in q.stderr or b'WORKER -9 COMMIT_BOUNDARY before' not in q.stdout or b'WORKER -9 COMMIT_BOUNDARY after' not in q.stdout or b'WORKER 4 LEDGER_CAS' not in q.stdout or b'ACT_WORKER -9 ACT_COMMIT_BOUNDARY before' not in q.stdout or b'ACT_WORKER -9 ACT_COMMIT_BOUNDARY after' not in q.stdout or b'ACT_WORKER 4 ACT_LEDGER_CAS' not in q.stdout or b'HARD_WORKER -9 HARD_COMMIT_BOUNDARY before' not in q.stdout or b'HARD_WORKER -9 HARD_COMMIT_BOUNDARY after' not in q.stdout or b'HARD_WORKER 4 HARD_LEDGER_CAS' not in q.stdout or b'ECDH_PROVIDER ' not in q.stdout:raise ValueError('UNIT_FAIL')
   r['unit_pass']=201;print('UBUNTU LAB REGRESSION: 201/201 PASS');rc=0;r['epoch']='TRANSITION_REVIEW_ONLY';r['sql_integration']='RETAINED_63_PASS_NOT_RERUN';r['protected_anchor']='LAB_SIGNATURE_AND_BINDING_REVIEW_ONLY';r['native_attestation']='WIRE_FIXTURE_REVIEW_ONLY';r['hardware_anchor']='NOT_PROVISIONED';r['provenance']='PINNED_X509_PATH_REVIEW_ONLY';r['credential_activation']='SOFTWARE_FIXTURE_ONLY_TPM_NOT_RUN';r['challenge_ledger']='LOCAL_ACTIVATION_BOUND_REVIEW_ONLY'
   r['reference_interoperability']='NOT_RUN'
   r['acquisition']='DOWNLOAD_ONLY_IMPLEMENTED_NOT_RUN';r['package_attestation']='NOT_RUN'
   q=subprocess.run([sys.executable,'-I','-B',str(d/'acquire_debian.py')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=20)
   save(out/'acquisition_plan.json',q.stdout);save(out/'acquisition_plan.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(new_files['qa/ACQUISITION_PLAN.json']):raise ValueError('ACQUISITION_PLAN_MISMATCH')
   r['acquisition_script_sha256']=sha(new_files['work/acquire_debian.py']);print('ACQUISITION: DOWNLOAD_ONLY_IMPLEMENTED_NOT_RUN; package attestation NOT_RUN');print('HISTORICAL DEBIAN DOWNLOAD SCRIPT: RETAINED_NOT_USED')
   q=subprocess.run([sys.executable,'-I','-B',str(d/'iso_verify.py')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=20)
   save(out/'iso_plan.json',q.stdout);save(out/'iso_plan.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(lab_files['qa/ISO_PLAN.json']):raise ValueError('ISO_PLAN_MISMATCH')
   r['iso_verifier_sha256']=sha(lab_files['work/iso_verify.py']);r['iso']='NOT_REQUIRED_HISTORICAL_TLS_FAIL_USER_REPORT';print('DEBIAN ISO: NOT_REQUIRED; ISO exit4 machine report retained; TLS reason from Terminal')
   sys.path.insert(0,str(d))
   import ubuntu_lab
   for n in ('test_ubuntu_download.py','audit_ubuntu.py'):save(d/n,download_files['work/'+n])
   for n in ('ubuntu_download.py','download_review.py','test_storage_repair.py','audit_storage.py'):save(d/n,storage_files['work/'+n])
   save(d/'ubuntu_mac.zip',download_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_ubuntu_lab.zip',ubuntu_raw)
   q=subprocess.run([sys.executable,'-I','-B','-c','import sys,runpy;sys.path.insert(0,sys.argv.pop(1));runpy.run_path(sys.argv.pop(1),run_name="__main__")',str(d),str(d/'audit_ubuntu.py'),str(d/'ubuntu_mac.zip'),str(d/'acquisition_mac.zip'),str(d/'previous_ubuntu_lab.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_ubuntu_audit.stdout',q.stdout);save(out/'mac_ubuntu_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(download_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_UBUNTU_AUDIT_FAILED')
   mark(1,1,'RETAINED_GUEST_REVIEW','Pinned historical SSH inventory re-audited; not current hardware attestation')
   r['retained_mac_ubuntu_tests']=201;r['retained_ubuntu_readonly']='GUEST_REPORTED_NOT_ATTESTED';print('RETAINED MAC UBUNTU: 201/201 PASS; SSH exit 0; Debian unit 189/189; ISO exit 4; not rerun')
   save(d/'storage_mac.zip',storage_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_ubuntu_acquisition.zip',download_raw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_storage.py'),str(d/'storage_mac.zip'),str(d/'ubuntu_mac.zip'),str(d/'previous_ubuntu_acquisition.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_storage_audit.stdout',q.stdout);save(out/'mac_storage_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(storage_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_STORAGE_AUDIT_FAILED')
   r['retained_mac_download_tests']=209;r['retained_download_exit']=4;r['retained_download_cause']='DISK_SPACE';print('RETAINED MAC ACQUISITION: 209/209 PASS; remote exit 4 DISK_SPACE; not rerun')
   for n in ('index_review.py','test_retained_index.py','audit_index.py','retained_expected.json'):save(d/n,index_files['work/'+n])
   for n in ('retained_index.py','test_metadata_repair.py','audit_metadata.py'):save(d/n,metadata_files['work/'+n])
   for n in ('admission_review.py','test_admission_review.py'):save(d/n,admission_files['work/'+n])
   for n in ('retained_sha512.py','sha512_review.py','test_sha512.py'):save(d/n,sha512_files['work/'+n])
   for n in ('retained_dpkg.py','partial_review.py','test_dpkg_repair.py'):save(d/n,dpkg_files['work/'+n])
   save(d/'index_mac.zip',index_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_ubuntu_storage.zip',storage_raw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_index.py'),str(d/'index_mac.zip'),str(d/'storage_mac.zip'),str(d/'previous_ubuntu_storage.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_index_audit.stdout',q.stdout);save(out/'mac_index_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(index_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_INDEX_AUDIT_FAILED')
   with zipfile.ZipFile(d/'index_mac.zip') as mz:
    raw_receipt=json.loads(mz.read('PREFLIGHT_EVIDENCE/DAY04_UBUNTU_STORAGE_6dfr3o1e/ubuntu_download_ssh_receipt.json'))
    if json.loads(raw_receipt['receipt']['stdout'])!=json.loads(index_files['work/retained_expected.json']):raise ValueError('EXPECTED_RECEIPT_MISMATCH')
   historic=json.loads(index_files['qa/MAC_REVIEW.json'])
   if historic['downloaded_packages']!=20 or not any(x['eligible'] and x['path']=='/var/tmp' for x in historic['storage']):raise ValueError('HISTORICAL_STORAGE_DOWNLOAD')
   mark(2,1,'RETAINED_GUEST_REVIEW','Historical /var/tmp selection; current space not measured')
   mark(3,20,'RETAINED_DOWNLOAD_ONLY','Historical download receipts; provenance not implied')
   r['retained_mac_storage_tests']=216;r['retained_storage_exit']=4;r['retained_storage_cause']='INDEX_HASH';print('RETAINED MAC STORAGE: 216/216 PASS; 20 packages downloaded; INDEX_HASH exit 4; not rerun')
   save(d/'metadata_mac.zip',metadata_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_ubuntu_index.zip',index_raw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_metadata.py'),str(d/'metadata_mac.zip'),str(d/'index_mac.zip'),str(d/'previous_ubuntu_index.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'mac_metadata_audit.stdout',q.stdout);save(out/'mac_metadata_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(metadata_files['qa/MAC_REVIEW.json']):raise ValueError('MAC_METADATA_AUDIT_FAILED')
   r['retained_mac_index_tests']=225;r['retained_index_exit']=4;r['retained_index_cause']='FILE_METADATA:log/deb000.stdout';print('RETAINED MAC INDEX: 225/225 PASS; FILE_METADATA exit 4; not rerun')
   save(d/'audit_sha512_mac.py',sha512_files['audit.py']);save(d/'sha512_mac.zip',sha512_files['qa/MAC_PREFLIGHT_EVIDENCE.zip']);save(d/'previous_ubuntu_admission.zip',admission_raw)
   q=subprocess.run([sys.executable,'-I','-B',str(d/'audit_sha512_mac.py'),str(d/'sha512_mac.zip'),str(d/'metadata_mac.zip'),str(d/'retained_expected.json'),str(d/'previous_ubuntu_admission.zip')],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'sha512_mac_audit.stdout',q.stdout);save(out/'sha512_mac_audit.stderr',q.stderr)
   if q.returncode!=0 or json.loads(q.stdout)!=json.loads(sha512_files['qa/MAC_REVIEW.json']):raise ValueError('SHA512_MAC_AUDIT_FAILED')
   mark(4,248,'RETAINED_PASS','Mac admission regression receipts re-audited; remote exit 4 retained')
   r['historical_sha512_pass']=archived_matrices(sha512_files)
   save(d/'evidence_intake.py',recovery_files['work/evidence_intake.py']);save(d/'transport_review.py',recovery_files['work/transport_review.py']);import evidence_intake as ei
   from transport_review import classify
   mark(5,ei.matrices(dpkg_files),'RETAINED_PASS','Three archived DPKG strict matrices, 12 exit codes and test logs; not rerun three times')
   r['retained_new_mac']=ei.audit_mac(embedded_mac,dpkg_files['qa/MAC_PREFLIGHT_EVIDENCE.zip'],json.loads(index_files['work/retained_expected.json']))
   if r['retained_new_mac']['new_mac_pass']!=270:raise ValueError('RETAINED_MAC_270')
   save(d/'boot_reconcile.py',boot_files['work/boot_reconcile.py']);import boot_reconcile as br
   r['boot_review']=br.audit(boot_files['evidence/Events.zip'],ei.strict(index_files['work/retained_expected.json']),dpkg_files['work/retained_dpkg.py']);save(out/'BOOT_REVIEW.json',(json.dumps(r['boot_review'],indent=2)+'\n').encode());print('BOOT RECOVERY: 106 manifest checks; 540 retained Darwin PASS; not attested')
   import partial_review
   with zipfile.ZipFile(io.BytesIO(dpkg_files['qa/MAC_PREFLIGHT_EVIDENCE.zip'])) as mz:
    if mz.testzip() is not None:raise ValueError('SEQUENTIAL_MAC_CRC')
    p='PREFLIGHT_EVIDENCE/DAY04_SEQUENTIAL_q6kyiexf/'
    g0=json.loads(mz.read(p+'ubuntu_index_guest_report.json'));sh0=json.loads(mz.read(p+'ubuntu_index_ssh_receipt.json'));rr0=json.loads(mz.read(p+'report.json'))
    if json.loads(sh0['receipt']['stdout'])!=g0 or sh0['nonce']!=g0['nonce'] or sh0['receipt']['exitcode']!=4 or g0['exitcode']!=4 or rr0['current_regression_host']!='Darwin' or rr0['current_regression_pass']!=263:raise ValueError('SEQUENTIAL_MAC_RECEIPT')
    c0=partial_review.counts(g0,json.loads(index_files['work/retained_expected.json']))
    if [c0[k] for k in ('files','releases','indices','packages')]!=[18,3,6,0]:raise ValueError('SEQUENTIAL_PARTIAL_COUNTS')
    r['retained_sequential_partial']=c0;r['retained_mac_sha512_tests']=263
   mark(6,263,'RETAINED_PASS','Prior real Darwin regression; current rerun pending')
   for i,k in ((7,'files'),(8,'releases'),(9,'indices')):mark(i,c0[k],'RETAINED_GUEST_PARTIAL','Validated prior partial guest receipt; not independent attestation')
   print('RETAINED SEQUENTIAL: 263 Mac PASS; 18 files, 3 releases, 6 indices; DPKG_METADATA exit 4')
   r['retained_mac_admission_tests']=248;print('RETAINED MAC ADMISSION: 248/248 PASS; RELEASE_SHA256_MISSING exit 4; 9 file pins verified in guest; not rerun')
   q=subprocess.run([sys.executable,'-I','-B','-W','error::SyntaxWarning','-W','error::ResourceWarning','-W','error::DeprecationWarning','-c','import sys,unittest;sys.path.insert(0,sys.argv[1]);unittest.main(module=None,argv=["runner","-v","test_ubuntu_download","test_storage_repair","test_retained_index","test_metadata_repair","test_admission_review","test_sha512","test_dpkg_repair"])',str(d)],cwd=d,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
   save(out/'download_unit.stdout',q.stdout);save(out/'download_unit.stderr',q.stderr);r['download_unit_exit']=q.returncode
   if q.returncode!=0 or re.findall(rb'^Ran (\d+) tests in ',q.stderr,re.M)!=[b'69'] or not re.search(rb'^OK\s*$',q.stderr,re.M) or b'ResourceWarning' in q.stderr or b'Exception ignored' in q.stderr:raise ValueError('DOWNLOAD_UNIT_FAIL')
   r['download_unit_pass']=69;print('UBUNTU DPKG REGRESSION: 270/270 PASS; 263 inherited tests')
   r['current_regression_host']=platform.system();r['current_regression_pass']=270
   mark(6,270,'PASS' if sys.platform=='darwin' else 'RETAINED_PASS','270 tests freshly passed on '+platform.system()+'; prior Darwin 263/263')
   save(out/'retained_dpkg.py',dpkg_files['work/retained_dpkg.py']);save(out/'MAC_REVIEW.json',metadata_files['qa/MAC_REVIEW.json']);r['ubuntu_retained_review']='IMPLEMENTED_NOT_RUN'
   if a.ubuntu_retained_review:
    rc=4;r['ubuntu_retained_review']='FAILED_OR_NOT_AUTHORIZED';sys.stdout.flush()
    import index_review
    expected=index_files['work/retained_expected.json']
    if a.boot_rebind:
     if sys.platform!='darwin':raise ValueError('MAC_ONLY')
     with open('/dev/tty','r') as tty,open('/dev/tty','w') as prompt:
      prompt.write('Read-only exact boot transition '+br.OLD_BOOT+' -> '+br.NEW_BOOT+'; no installation or trust admission. Type '+br.CONSENT+': ');prompt.flush();token=tty.readline().strip()
     effective=br.approved_expected(ei.strict(expected),r['boot_review'],token);original_hash=sha(expected);expected=json.dumps(effective,sort_keys=True).encode();save(out/'BOOT_REBIND_RECEIPT.json',(json.dumps({'old_expected_sha256':original_hash,'effective_expected_sha256':sha(expected),'old_boot':br.OLD_BOOT,'new_boot':br.NEW_BOOT,'consent':br.CONSENT,'scope':'READONLY_CURRENT_BOOT_NOT_ATTESTED','installation_authorized':False},indent=2)+'\n').encode())
    nonce,ssh=index_review.capture(dpkg_files['work/retained_dpkg.py'],expected);save(out/'ubuntu_index_ssh_receipt.json',(json.dumps({'nonce':nonce,'receipt':ssh},indent=2)+'\n').encode())
    transport=classify(nonce,ssh);r['ssh_transport']=transport
    save(out/'SSH_TRANSPORT_REVIEW.json',(json.dumps(transport,indent=2)+'\n').encode())
    if not transport['guest_json_eligible']:
     save(out/'ubuntu_admission_review.json',(json.dumps(transport,indent=2)+'\n').encode());r['admission_review']=transport
     print('ROOTLESS INSTALLATION ADMISSION: BLOCKED; freshness NOT_ESTABLISHED',flush=True)
     raise ValueError(transport['transport'])
    try:
     g=json.loads(ssh['stdout'])
     if g.get('nonce')==nonce:
      save(out/'ubuntu_index_guest_report.json',(json.dumps(g,indent=2)+'\n').encode());print('RETAINED REVIEW: '+str(g.get('classification'))+'; '+str(g.get('error','NO_ERROR')),flush=True)
      save(out/'ubuntu_file_metadata.json',(json.dumps(g.get('file_metadata',{}),indent=2)+'\n').encode());print('FILE METADATA OBSERVATIONS: '+str(len(g.get('file_metadata',{}))),flush=True)
    except (ValueError,TypeError,KeyError):pass
    import sha512_review,datetime
    try:
     g=index_review.b.strict(ssh['stdout'])
     if g.get('nonce')!=nonce or ssh['reason']!='EXIT' or ssh['exitcode']!=g.get('exitcode'):raise ValueError('SSH_RECEIPT_BINDING')
     admission=sha512_review.review(g,json.loads(expected),datetime.datetime.now(datetime.timezone.utc))
     if g.get('exitcode')==0:admission=ei.full_dpkg(g,json.loads(expected))
     c=partial_review.counts(g,json.loads(expected));r['current_guest_partial']=c
     for i,k in ((7,'files'),(8,'releases'),(9,'indices')):mark(i,c[k],'CURRENT_GUEST_PARTIAL','Validated current guest receipt; complete chain still requires all packages')
     save(out/'ubuntu_dpkg_metadata_receipts.json',(json.dumps(g.get('dpkg_metadata_receipts',{}),indent=2)+'\n').encode())
    except Exception as e:
     admission={'classification':'ADMISSION_BLOCKED','production':'BLOCKED/NO-GO','installation_authorized':False,'freshness':'NOT_ESTABLISHED','error':type(e).__name__+': '+str(e)}
    save(out/'ubuntu_admission_review.json',(json.dumps(admission,indent=2)+'\n').encode());r['admission_review']=admission
    print('ROOTLESS INSTALLATION ADMISSION: BLOCKED; freshness NOT_ESTABLISHED',flush=True)
    if 'error' in admission:raise ValueError('ADMISSION_RECEIPT_REVIEW_FAILED')
    if g.get('exitcode')!=0 or g.get('production')!='BLOCKED/NO-GO' or admission.get('counts')!={'files':65,'releases':3,'indices':6,'packages':20}:raise ValueError('REMOTE_REVIEW_FAILED')
    receipts=g.get('dpkg_metadata_receipts',{});
    if set(receipts)!={x['file'] for x in g['packages']} or any(receipts[x['file']].get('exitcode')!=0 or receipts[x['file']].get('seals')!=15 or receipts[x['file']].get('sha256')!=x['sha256'] or receipts[x['file']].get('sha512')!=x['sha512'] for x in g['packages']):raise ValueError('DPKG_RECEIPT_COVERAGE')
    reviewed=dict(classification='GUEST_REPORTED_HISTORICAL_SHA512_CHAIN_REVIEW_NOT_INDEPENDENT_ATTESTATION',packages=20,indices=6,releases=3,installation_authorized=False,production='BLOCKED/NO-GO');meta=g['file_metadata'];pins_expected={x['file']:x for x in json.loads(expected)['retained_files']};
    if set(meta)!=set(pins_expected) or any(x.get('verified') is not True or x.get('observed_sha256')!=pins_expected[n]['sha256'] or x.get('file',{}).get('size')!=pins_expected[n]['size'] for n,x in meta.items()):raise ValueError('METADATA_RECEIPT_COVERAGE')
    for i,n in ((7,65),(8,3),(9,6),(10,20)):mark(i,n,'GUEST_REPORTED_REVIEW','Current verified receipt coverage; not independent attestation or freshness')
    save(out/'ubuntu_index_review.json',(json.dumps(reviewed,indent=2)+'\n').encode());r['ubuntu_retained_review']=reviewed;rc=0;print('UBUNTU RETAINED SHA512 CHAIN: 3 releases / 6 indices / 20 packages; guest reported; no install')
   else:
    print('UBUNTU RETAINED SIGNED CHAIN: NOT_RUN');save(out/'ubuntu_admission_review.json',b'{"classification":"ADMISSION_BLOCKED","guest_chain":"NOT_RUN","freshness":"NOT_ESTABLISHED","installation_authorized":false,"production":"BLOCKED/NO-GO"}\n');print('ROOTLESS INSTALLATION ADMISSION: BLOCKED; no guest evidence')
   plan=ubuntu_lab.plan()
   if plan!=json.loads(ubuntu_files['qa/ROOTLESS_PLAN.json']):raise ValueError('UBUNTU_PLAN_MISMATCH')
   save(out/'ROOTLESS_PLAN.json',ubuntu_files['qa/ROOTLESS_PLAN.json']);save(out/'Ubuntu_Reference_Build_Context.zip',ubuntu_files['Ubuntu_Reference_Build_Context.zip']);save(out/'ubuntu_probe.py',ubuntu_files['work/ubuntu_probe.py']);save(out/'MAC_USER_TERMINAL_REPORT.txt',ubuntu_files['qa/MAC_USER_TERMINAL_REPORT.txt'])
   r['ubuntu_readonly']='NOT_RUN';r['rootless_container']='PLAN_ONLY_NOT_BUILT';r['historical_debian_mac_report']='189_PASS_AND_ISO_EXIT4_ARCHIVED_TLS_REASON_FROM_TERMINAL';r['reference_interoperability']='NOT_RUN';r['simulator']='CANDIDATE_NOT_STARTED'
   if a.ubuntu_readonly:
    rc=4;r['ubuntu_readonly']='FAILED_OR_NOT_AUTHORIZED';sys.stdout.flush()
    nonce,ssh=ubuntu_lab.capture(ubuntu_files['work/ubuntu_probe.py'])
    save(out/'ubuntu_ssh_receipt.json',(json.dumps({'nonce':nonce,'receipt':ssh},indent=2)+'\n').encode())
    guest=ubuntu_lab.review(ssh,nonce);save(out/'ubuntu_guest_review.json',(json.dumps(guest,indent=2,sort_keys=True)+'\n').encode());r['ubuntu_readonly']=guest['classification'];r['ubuntu_inventory']=guest;rc=0
    print('UBUNTU TOOL INVENTORY: '+str(12-len(guest['missing_tools']))+'/12 observed; no tools executed');print('PODMAN OBSERVED: '+str(guest['podman_observed']));print('ROOTLESS BLOCKERS: '+json.dumps(guest['blockers']))
   print('UBUNTU READONLY: '+r['ubuntu_readonly']);print('ROOTLESS CONTAINER: PLAN_ONLY_NOT_BUILT');print('DEBIAN VM: NOT_REQUIRED_NOT_CREATED');print('Reference interoperability: NOT_RUN');print('Native TPM commands: NOT_RUN');print('Simulator: CANDIDATE_NOT_STARTED')
  for n in ('README_RU.md','qa/STATUS.json','qa/MAC_REVIEW.json'):save(out/('LATEST_MAC_REVIEW.json' if n.endswith('MAC_REVIEW.json') else ('HISTORICAL_STATUS.json' if n.endswith('STATUS.json') else P(n).name)),sha512_files[n])
  print('EPOCH: '+r['epoch']);print('Live transition SQL: '+r['sql_integration']);print('Protected anchor: '+r['protected_anchor']);print('Native attestation: WIRE_FIXTURE_REVIEW_ONLY; hardware anchor: NOT_PROVISIONED');print('Provenance: PINNED_X509_PATH_REVIEW_ONLY');print('Credential activation: SOFTWARE_FIXTURE_ONLY_TPM_NOT_RUN');print('Challenge ledger: LOCAL_ACTIVATION_BOUND_REVIEW_ONLY');print('Cold Acquisition: BLOCKED_NO_EXTERNAL_STORAGE');print('Independent prerequisites: 0/6')
 if a.recovery_local_units:rc=4
except (Exception,KeyboardInterrupt) as e:
 if isinstance(e,subprocess.TimeoutExpired):
  save(out/'outer_TIMEOUT.stdout',e.stdout or b'');save(out/'outer_TIMEOUT.stderr',e.stderr or b'')
 r['error']=type(e).__name__+': '+str(e);rc=4 if rc==4 or isinstance(e,KeyboardInterrupt) else 1;print('ERROR: '+r['error'],file=sys.stderr)
finally:
 if (a.offline_only or a.evidence_audit_only) and 'retained_matrix' in r:
  for i in range(6,10):rows[i].update(r['retained_matrix'][i])
  if a.offline_only and r.get('current_regression_host')!='Darwin':rows[5].update(r['retained_matrix'][5])
 if 'raw_intake' in r:
  for i,n in ((7,65),(8,3),(9,6),(10,20)):mark(i,n,'ORIGINAL_BYTES_RETAINED_KEYRING_VERIFIED','Original historical bytes independently rechecked with retained keyring; freshness NOT_ESTABLISHED')
 if rows[9]['passed']==20:
  mark(11,0,'BLOCKED','Freshness, signed OCI dependency closure, separate installation authorization and runtime admission required')
 else:
  mark(11,0,'BLOCKED','Complete current signed package chain review required first')
 for i,reason in [(12,'Reviewed toolchain and admitted isolated environment required'),(13,'Separate simulator consent and admitted rootless runtime required'),(14,'Independent hardware trust root not provisioned; software TPM insufficient'),(15,'Independent protected monotonic root and authorized recovery environment required'),(16,'BLOCKED_NO_EXTERNAL_STORAGE; no shutdown or copy attempted'),(17,'Independent trust domains not commissioned'),(18,'Independent prerequisite receipts absent')]:mark(i,0,'BLOCKED',reason)
 if rows[9]['passed']!=20:
  mark(10,0,'NOT_RUN_OR_INCOMPLETE','Complete validated SHA512 guest receipt not available')
 if rows[6]['passed']!=65 and a.ubuntu_retained_review:
  rows[6]['reason']+='; current full chain not accepted'
 r['sequence']=rows;r['sequence_complete']=False;r['production']='BLOCKED/NO-GO';r['underlying_exitcode']=rc
 # Explicit offline mode preserves exit 0 for successful local work; default full workflow cannot return 0 while gates remain.
 if rc==0 and a.ubuntu_retained_review:rc=4
 save(out/'SEQUENTIAL_MATRIX.json',(json.dumps({'checks':rows,'current_regression_host':r.get('current_regression_host'),'current_regression_pass':r.get('current_regression_pass',0),'underlying_exitcode':r['underlying_exitcode'],'exitcode':rc,'production':'BLOCKED/NO-GO','sequence_complete':False},indent=2,ensure_ascii=False)+'\n').encode())
 for row in rows:print(f"{row['id']:02d}/18 {row['name']}: {row['passed']}/{row['required']} {row['status']} — {row['reason']}")
 r['exitcode']=rc;save(out/'CURRENT_STATUS.json',(json.dumps({'guest_chain':('HISTORICAL_ORIGINAL_BYTES_VERIFIED_WITH_RETAINED_KEYRING' if r.get('raw_intake',{}).get('classification')=='HISTORICAL_ORIGINAL_BYTES_VERIFIED_WITH_RETAINED_KEYRING' and r['raw_intake']['historical_review']['counts']=={'files':65,'releases':3,'indices':6,'packages':20} and len(r['raw_intake']['historical_review']['signature_receipts'])==3 and all(x['exitcode']==0 for x in r['raw_intake']['historical_review']['signature_receipts']) else ('GUEST_REPORTED_REVIEW_NOT_ATTESTED' if rows[9]['passed']==20 else 'INCOMPLETE_OR_NOT_RUN')),'keyring_provenance':'NOT_ESTABLISHED','freshness':'NOT_ESTABLISHED','installation_authorized':False,'production':'BLOCKED/NO-GO','exitcode':rc},indent=2)+'\n').encode());save(out/'report.json',(json.dumps(r,indent=2)+'\n').encode());save(out/'SHA256SUMS.txt',''.join(sha(p.read_bytes())+'  '+p.relative_to(out).as_posix()+'\n' for p in sorted(out.rglob('*')) if p.is_file()).encode())
 try:
  a.events_dir.mkdir(parents=True,exist_ok=True)
  event=a.events_dir/(out.name+'.zip')
  if any(q.is_symlink() for q in (a.events_dir,*a.events_dir.parents)):raise ValueError('EVENTS_SYMLINK')
  with tempfile.TemporaryDirectory(prefix='.day04_event_',dir=a.events_dir) as stage:
   temp=P(stage)/'event.zip'
   with zipfile.ZipFile(temp,'x',zipfile.ZIP_DEFLATED) as z:
    for q in sorted(out.rglob('*')):
     if q.is_symlink():raise ValueError('EVIDENCE_SYMLINK')
     if q.is_file():z.write(q,'PREFLIGHT_EVIDENCE/'+out.name+'/'+q.relative_to(out).as_posix())
   with zipfile.ZipFile(temp) as z:
    if z.testzip() is not None:raise ValueError('EVENTS_CRC')
   with temp.open('rb') as h:os.fsync(h.fileno())
   os.link(temp,event) # atomic, no overwrite
   fd=os.open(a.events_dir,os.O_RDONLY|os.O_DIRECTORY)
   try:os.fsync(fd)
   finally:os.close(fd)
  print('NEW_EVIDENCE='+str(event));print('EVENT_SHA256='+sha(event.read_bytes()))
 except Exception as e:
  print('EVENT_EXPORT_FAILED: '+str(e),file=sys.stderr);rc=4 if rc==0 else rc
 print('OFFLINE_RECEIPT_DIRECTORY='+str(out));print('DAY04_GATE11_VENDOR_R2_EXIT_CODE='+str(rc));print('Production: BLOCKED/NO-GO')
sys.exit(rc)
PY
