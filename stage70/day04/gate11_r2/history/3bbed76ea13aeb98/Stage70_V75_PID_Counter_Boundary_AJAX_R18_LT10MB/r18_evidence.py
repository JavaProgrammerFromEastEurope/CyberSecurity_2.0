"""R18 exact-evidence read-only validator, never invokes Docker or ZAP."""
from __future__ import annotations
import hashlib,io,json,re,zipfile,stat
from pathlib import Path,PurePosixPath
from r18_phase import report
from r16_phase_final import classify as historical_classify
EVIDENCE_SHA='95e3853684b912a416c6f74c69d4233c3d2a3c922e56db271a10a70afb67187d'
STAMP='20261127T210032Z'
ROLES=('NO_CLIENT','ONE_CLIENT','THREE_CLIENTS','WEBDRIVER')

def sha_bytes(b):return hashlib.sha256(b).hexdigest()
def sha_file(p):
 h=hashlib.sha256()
 with Path(p).open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()

def checked(z):
 members=z.infolist();names=set()
 if len(members)>4096:raise ValueError('R18_TOO_MANY_ZIP_ENTRIES')
 total=0
 for item in members:
  n=item.filename;parts=PurePosixPath(n)
  mode=(item.external_attr>>16)&65535
  if (not n or n in names or parts.is_absolute() or '..' in parts.parts or '\\' in n or
      stat.S_ISLNK(mode) or item.file_size>50_000_000):raise ValueError('R18_UNSAFE_ZIP')
  total+=item.file_size
  if total>180_000_000:raise ValueError('R18_UNBOUNDED_ZIP')
  names.add(n)
 if z.testzip() is not None:raise ValueError('R18_ZIP_CRC')
 return names

def manifest_checks(z,names):
 count=0
 for manifest in (x for x in names if x.endswith('SHA256SUMS.txt')):
  base=manifest.rsplit('/',1)[0] if '/' in manifest else ''
  for line in z.read(manifest).decode('utf-8-sig').splitlines():
   if not line.strip():continue
   m=re.fullmatch(r'([A-Fa-f0-9]{64})\s+\*?([^\r\n]+)',line)
   if not m:raise ValueError('R18_BAD_MANIFEST')
   path=base+'/'+m.group(2).strip() if base else m.group(2).strip()
   p=PurePosixPath(path)
   if p.is_absolute() or '..' in p.parts or path not in names or sha_bytes(z.read(path)).lower()!=m.group(1).lower():
    raise ValueError('R18_MISMATCH_OR_MISSING_MANIFEST_FILE')
   count+=1
 return count

def matrix(summary):
 if (summary.get('budget_a'),summary.get('budget_b'))!=(256,384):raise ValueError('R18_WRONG_BUDGET')
 cells=summary.get('cells')
 if not isinstance(cells,list) or len(cells)>24:raise ValueError('R18_INVALID_MATRIX')
 seen=set();counts={'PASS':0,'FAIL':0,'UNKNOWN':0,'NOT_RUN':24}
 for c in cells:
  if not isinstance(c,dict):raise ValueError('R18_MATRIX_OBJECT')
  key=(c.get('replicate'),c.get('arm'),c.get('role'))
  if (type(key[0]) is not int or key[0] not in (1,2,3) or key[1] not in ('A','B') or
      key[2] not in ROLES or key in seen or c.get('outcome') not in ('PASS','FAIL','UNKNOWN') or
      c.get('budget_verified') is not True):raise ValueError('R18_MATRIX_ENTRY_UNVERIFIED')
  seen.add(key);counts['NOT_RUN']-=1;counts[c['outcome']]+=1
 return {'counts':counts,'required':24,'classified':counts['PASS']+counts['FAIL'],
         'gate':'BLOCKED_INCOMPLETE'}

def inspect_evidence(path,deep=True):
 path=Path(path)
 if sha_file(path)!=EVIDENCE_SHA:raise ValueError('R18_EVIDENCE_SHA_MISMATCH')
 with zipfile.ZipFile(path) as z:
  names=checked(z)
  if len(names)!=1518:raise ValueError('R18_ZIP_ENTRY_COUNT_CHANGED')
  prefix='EVIDENCE/ZAP_FOCUSED_MAC_V75_PID_AB_'+STAMP+'/'
  summary=json.loads(z.read(prefix+'V75_AB_SUMMARY.json'))
  if summary.get('status')!='BLOCKED' or any(summary.get(x)!=v for x,v in
      [('production','BLOCKED/NO-GO'),('day04','NOT_RUN'),('stage71','NOT_OPENED')]):
   raise ValueError('R18_V75_GATE_CHANGED')
  trials=summary.get('trials')
  if (not isinstance(trials,list) or len(trials)!=1 or trials[0].get('arm')!='A' or
      trials[0].get('replicate')!=1 or trials[0].get('pid_budget')!=256 or
      trials[0].get('vm_exit_code')!=4):raise ValueError('R18_TRIAL_CHANGED')
  ledger=matrix(summary)
  paths=[n for n in names if n.startswith(prefix+'R1_A/') and n.endswith('.zip')]
  if len(paths)!=1:raise ValueError('R18_TRIAL_ZIP_AMBIGUOUS')
  with zipfile.ZipFile(io.BytesIO(z.read(paths[0]))) as vm:
   snames=checked(vm)
   statuses=[n for n in snames if n.endswith('ZAP_FOCUSED_STATUS.json')]
   if len(statuses)!=1:raise ValueError('R18_VM_STATUS_ABSENT')
   status=json.loads(vm.read(statuses[0]))
  checks=status.get('checks')
  if not isinstance(checks,dict):raise ValueError('R18_CHECKS_MISSING')
  sec=checks.get('v75_container_pid_numeric',{})
  if any((status.get('overall')!='BLOCKED/NO-GO',status.get('active_scan') is not False,
         status.get('production')!='BLOCKED/NO-GO',status.get('day04')!='NOT_RUN',
         status.get('stage71')!='NOT_OPENED',checks.get('cleanup')!='PASS',
         checks.get('v75_compose_quiescence')!='PASS',
         (sec.get('seccomp'),sec.get('no_new_privs'),sec.get('pids_max'))!=(2,1,256))):
   raise ValueError('R18_SAFETY_CHANGED')
  if checks.get('r15_pid_browser_phase_boundary',{}).get('status')!='UNVERIFIED':raise ValueError('R18_R15_MODIFIED')
  if historical_classify(checks).get('status')!='UNVERIFIED':raise ValueError('R18_R16_EXPECTED_UNVERIFIED_CHANGED')
  r=report(checks)
  anomaly=r.get('boundary_anomalies',[])
  if (r['status']!='UNVERIFIED_COUNTER_BOUNDARY_ANOMALY' or
      r['r16_result']!='UNVERIFIED' or r['pid_limit']!=256 or
      r['raw_total_denials']!=30 or r['raw_preflight_denials']!=1 or
      r['raw_ajax_interval_denials']!=29 or r['unassigned_boundary_denials']!=0 or
      len(anomaly)!=1 or anomaly[0]['pids_current']!=259 or anomaly[0]['pids_max']!=256 or
      anomaly[0]['phase']!='AJAX_RUNNING' or anomaly[0]['monotonic_ms']!=42118 or
      r['samples']!=55 or r.get('webdriver_fixture')!='PASS_DIAGNOSTIC_ONLY' or
      r.get('ajax_api')!='SCAN_STARTED_RUNNING_NOT_URL_PROOF' or
      r['ajax_url_evidence']!='ZERO_RESULTS_NOT_VERIFIED' or
      r['docker_exec_bridge']!='NO_EXIT_OBSERVED' or
      r['causality']!='NOT_PROVEN' or r['production']!='BLOCKED/NO-GO'):
   raise ValueError('R18_NEW_EVIDENCE_EXPECTATION_MISMATCH')
  if (ledger['counts']!={'PASS':1,'FAIL':0,'UNKNOWN':3,'NOT_RUN':20} or
      checks['r14_docker_exec_bridge'].get('event_count')!=0 or
      checks['ajax_diagnostic']['ajax_number_of_results']!=0):
   raise ValueError('R18_NO_URL_OR_MATRIX_CHANGED')
  evidence={'schema':'stage70-r18-finalized-recon-v1','sha256':EVIDENCE_SHA,
      'archive_entries':1518,'trial':{'arm':'A','budget':256,'exit_code':4},
      'original_r15':'UNVERIFIED','original_r16':'UNVERIFIED',
      'r18':r,'matrix':ledger,'ajax_navigation':'NOT_PROVEN',
      'ajax_verified_urls':0,'second_passive':'NOT_RUN',
      'historical_B_384_LAB_PASS':2,'new_B_384':'NOT_RUN',
      'production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED'}
  if deep:
   nouter=manifest_checks(z,names)
   pair=0;ninner=0;zips=0
   for name in sorted(x for x in names if x.endswith('.zip')):
    data=z.read(name);side=name+'.sha256'
    if side not in names:raise ValueError('R18_EMBEDDED_SIDECAR_ABSENT')
    text=z.read(side).decode('utf-8-sig').strip()
    m=re.fullmatch(r'([0-9a-f]{64})\s+\*?([^\r\n]+)',text)
    if not m or m.group(1)!=sha_bytes(data) or m.group(2).strip()!=name.rsplit('/',1)[-1]:raise ValueError('R18_EMBEDDED_SIDECAR_INVALID')
    pair+=1
    with zipfile.ZipFile(io.BytesIO(data)) as inner:
     ns=checked(inner);ninner+=manifest_checks(inner,ns);zips+=1
   if (nouter,ninner,pair,zips)!=(1231,1396,95,95):raise ValueError('R18_INTEGRITY_COUNTS_CHANGED')
   evidence['integrity']={'nested_zip_crc':zips,'nested_zip_sha256':pair,
                          'outer_sha256_entries':nouter,'inner_sha256_entries':ninner,
                          'zip_crc':'PASS'}
  return evidence
