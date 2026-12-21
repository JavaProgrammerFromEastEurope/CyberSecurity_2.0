"""Fail-closed R17 forensic analysis. Read-only and non-authorizing."""
from __future__ import annotations
import hashlib,io,json,re,zipfile
from pathlib import Path
from r16_phase_final import classify
from r16_evidence import checked,manifests
PIN='6cfd0503b78352f283263beb8a0578132875ce24dbe1d028f2bb531e540e0d7f'
RUNS=(('20261127T203234Z','FIREFOX_WEBDRIVER_SESSION_FAILED',102,0),
      ('20261127T204053Z','DOCKER_EXEC_API_BRIDGE_FAILED_EXIT_128',90,2))
ROLES=('NO_CLIENT','ONE_CLIENT','THREE_CLIENTS','WEBDRIVER')

def sha(b):return hashlib.sha256(b).hexdigest()
def get(z,n):return json.loads(z.read(n))
def matrix(summary):
 if (summary.get('budget_a'),summary.get('budget_b'))!=(256,384):raise ValueError('R17_BUDGET_CHANGED')
 cells=summary.get('cells')
 if not isinstance(cells,list) or len(cells)>24:raise ValueError('R17_MATRIX_INVALID')
 seen={}
 for c in cells:
  if not isinstance(c,dict):raise ValueError('R17_CELL_NOT_OBJECT')
  k=(c.get('replicate'),c.get('arm'),c.get('role'))
  if (type(k[0]) is not int or k[0] not in (1,2,3) or k[1] not in ('A','B') or
      k[2] not in ROLES or k in seen or c.get('outcome') not in ('PASS','FAIL','UNKNOWN') or
      c.get('budget_verified') is not True):raise ValueError('R17_MATRIX_UNTRUSTED_CELL')
  seen[k]=c['outcome']
 full=[{'replicate':r,'arm':a,'role':role,'outcome':seen.get((r,a,role),'NOT_RUN')}
       for r in (1,2,3) for a in ('A','B') for role in ROLES]
 cnt={x:sum(v['outcome']==x for v in full) for x in ('PASS','FAIL','UNKNOWN','NOT_RUN')}
 return {'total':24,'counts':cnt,'cells':full,'gate':'BLOCKED_INCOMPLETE'}

def classify_run(outer,stamp,expected,denials,bridge_count):
 prefix='EVIDENCE/ZAP_FOCUSED_MAC_V75_PID_AB_'+stamp+'/'
 summary=get(outer,prefix+'V75_AB_SUMMARY.json')
 t=summary.get('trials')
 if (not isinstance(t,list) or len(t)!=1 or t[0].get('arm')!='A' or
     t[0].get('pid_budget')!=256 or t[0].get('replicate')!=1 or
     t[0].get('vm_exit_code')!=4 or t[0].get('vm_error_category')!=expected or
     summary.get('status')!='BLOCKED' or summary.get('production')!='BLOCKED/NO-GO' or
     summary.get('day04')!='NOT_RUN' or summary.get('stage71')!='NOT_OPENED'):
  raise ValueError('R17_TRIAL_GATE_OR_ERROR_CHANGED')
 ledger=matrix(summary)
 matches=[n for n in outer.namelist() if n.startswith(prefix+'R1_A/') and n.endswith('.zip')]
 if len(matches)!=1:raise ValueError('R17_VM_EVIDENCE_CARDINALITY')
 with zipfile.ZipFile(io.BytesIO(outer.read(matches[0]))) as inner:
  checked(inner)
  statuses=[n for n in inner.namelist() if n.endswith('ZAP_FOCUSED_STATUS.json')]
  if len(statuses)!=1:raise ValueError('R17_VM_STATUS_CARDINALITY')
  status=get(inner,statuses[0])
 c=status.get('checks')
 if not isinstance(c,dict):raise ValueError('R17_VM_CHECKS_MISSING')
 sec=c.get('v75_container_pid_numeric',{})
 if (status.get('active_scan') is not False or status.get('overall')!='BLOCKED/NO-GO' or
     status.get('production')!='BLOCKED/NO-GO' or status.get('day04')!='NOT_RUN' or
     status.get('stage71')!='NOT_OPENED' or c.get('cleanup')!='PASS' or
     c.get('v75_compose_quiescence')!='PASS' or
     (sec.get('seccomp'),sec.get('no_new_privs'),sec.get('pids_max'))!=(2,1,256)):
  raise ValueError('R17_VM_SAFETY_OR_CLEANUP')
 if c.get('r15_pid_browser_phase_boundary',{}).get('status')!='UNVERIFIED':
  raise ValueError('R17_R15_ORIGINAL_DIAGNOSTIC_MODIFIED')
 phase=classify(c)
 if (phase.get('status')=='UNVERIFIED' or phase.get('total_denials')!=denials or
     phase.get('causality')!='NOT_PROVEN' or phase.get('pid_limit')!=256):
  raise ValueError('R17_R16_PHASE_RECOMPUTE_FAILED')
 bridge=c.get('r14_docker_exec_bridge',{})
 if bridge.get('event_count')!=bridge_count or bridge.get('pid_causality')!='NOT_PROVEN':
  raise ValueError('R17_BRIDGE_COUNT_OR_CLAIM')
 events=[]
 for e in bridge.get('events',[]):
  p=e.get('last_existing_pid_sample',{})
  if (e.get('returncode')!=128 or e.get('stderr_reason_enum')!='OTHER_UNVERIFIED' or
      e.get('attribution')!='TEMPORAL_ONLY_NOT_CAUSAL_PROOF' or
      type(p.get('pids_events_max')) is not int or p.get('pids_max')!=256):
   raise ValueError('R17_BRIDGE_UNATTRIBUTED_OR_CORRUPT')
  events.append({'operation':e.get('operation'),'phase':e.get('phase'),
                 'returncode':128,'stderr_reason_enum':'OTHER_UNVERIFIED',
                 'pid_current_near_event':p.get('pids_current'),
                 'pid_denials_cumulative_near_event':p.get('pids_events_max'),
                 'relation':'TEMPORAL_ONLY_NOT_CAUSAL_PROOF'})
 if len(events)!=bridge_count:raise ValueError('R17_BRIDGE_EVENTS_MISSING')
 if stamp.endswith('203234Z'):
  if (phase['status']!='PREFLIGHT_ONLY_STOP_BEFORE_AJAX' or
      phase['preflight_denials']!=102 or phase['ajax_interval_denials']!='NOT_RUN' or
      ledger['counts']!={'PASS':0,'FAIL':4,'UNKNOWN':0,'NOT_RUN':20}):
   raise ValueError('R17_PREFLIGHT_EXPECTATION')
 else:
  if (phase['status']!='FINALIZED_PHASE_WINDOWS_NOT_CAUSAL_PROOF' or
      phase['preflight_denials']!=0 or phase['ajax_interval_denials']!=90 or
      [e['operation'] for e in events]!=['ajaxSpider.view.numberOfResults','ajaxSpider.action.stop'] or
      ledger['counts']!={'PASS':1,'FAIL':0,'UNKNOWN':3,'NOT_RUN':20}):
   raise ValueError('R17_AJAX_EXPECTATION')
 return {'group':stamp,'trial':'R1_A','pid_budget':256,'vm_error':expected,
         'original_r15':'UNVERIFIED','r16_post_finalized':phase,'docker_exit_128':events,
         'matrix':ledger,'validated_ajax_urls':'NOT_VERIFIED','second_passive':'NOT_RUN',
         'causality':'NOT_PROVEN','production':'BLOCKED/NO-GO'}

def inspect_evidence(path,deep=True):
 path=Path(path)
 if sha(path.read_bytes())!=PIN:raise ValueError('R17_EVIDENCE_SHA_MISMATCH')
 with zipfile.ZipFile(path) as z:
  n=checked(z)
  report={'schema':'stage70-r17-forensic-audit-v1','sha256':PIN,'outer_entries':n,
          'runs':[classify_run(z,*x) for x in RUNS],
          'r15_historical_B_384_LAB_PASS':2,'new_B_384_trials':0,
          'causality':'NOT_PROVEN','production':'BLOCKED/NO-GO','stage70':'BLOCKED/NO-GO',
          'day04':'NOT_RUN','stage71':'NOT_OPENED','new_ubuntu_r17_e2e':'NOT_RUN'}
  if deep:
   proof={'outer_sha256_entries':manifests(z),'inner_zips':0,'inner_sha256':0,'inner_sha256_entries':0}
   names=set(z.namelist())
   for name in sorted(x for x in names if x.endswith('.zip')):
    data=z.read(name)
    side=name+'.sha256'
    if side not in names:raise ValueError('R17_ZIP_SIDECAR_MISSING')
    m=re.fullmatch(r'([a-f0-9]{64})\s+\*?([^\r\n]+)\s*',z.read(side).decode('ascii','strict'))
    if not m or m.group(1)!=sha(data) or m.group(2).strip()!=name.rsplit('/',1)[-1]:raise ValueError('R17_ZIP_SIDECAR_INVALID')
    proof['inner_sha256']+=1
    with zipfile.ZipFile(io.BytesIO(data)) as inner:
     checked(inner);proof['inner_zips']+=1;proof['inner_sha256_entries']+=manifests(inner)
   if (n,proof['outer_sha256_entries'],proof['inner_zips'],proof['inner_sha256'],proof['inner_sha256_entries'])!=(1429,1157,90,90,1315):
    raise ValueError('R17_INTEGRITY_COUNTER_MISMATCH')
   report['integrity']=proof
  return report
