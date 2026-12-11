"""Independent read-only raw PID counter reconciliation. Never a PASS or cause proof.

The original R16 classifier is preserved verbatim and invoked separately.
A cgroup v2 read of pids.current / pids.max / pids.peak / pids.events.max
is not an atomic multi-file snapshot. Do not invent a kernel explanation for
current > max; retain the sample and classify its reliability as UNVERIFIED.
"""
from __future__ import annotations

PHASES=('WEBDRIVER_PREFLIGHT','AJAX_START','AJAX_RUNNING','AJAX_RESULTS','AJAX_STOP','FINISH')

def integer(v):
 return type(v) is int and v >= 0

def report(checks):
 result={'schema':'stage70-r18-pid-counter-boundary-v1',
   'status':'UNVERIFIED','phase_counters':'UNVERIFIED',
   'pid_boundary_consistency':'UNVERIFIED',
   'r16_result':'UNVERIFIED',
   'raw_preflight_denials':'UNVERIFIED','raw_ajax_interval_denials':'UNVERIFIED',
   'ajax_browser_navigation':'NOT_PROVEN',
   'ajax_url_evidence':'NOT_VERIFIED','second_passive':'NOT_RUN',
   'docker_exec_bridge':'UNVERIFIED','causality':'NOT_PROVEN',
   'original_r15':'UNVERIFIED','production':'BLOCKED/NO-GO',
   'admission':'BLOCKED/NO-GO',
   'scope':'UNCHANGED_INTERNAL_LAB','active_scan':False}
 if not isinstance(checks,dict):return result
 from r16_phase_final import classify
 old=classify(checks)
 result['r16_result']=old['status']
 r15=checks.get('r15_pid_browser_phase_boundary')
 if not isinstance(r15,dict) or r15.get('status')!='UNVERIFIED':return result
 bridge=checks.get('r14_docker_exec_bridge')
 if isinstance(bridge,dict) and integer(bridge.get('event_count')) and bridge.get('pid_causality')=='NOT_PROVEN':
  result['docker_exec_bridge']='NO_EXIT_OBSERVED' if bridge['event_count']==0 else 'EXIT_OBSERVED_NOT_ATTRIBUTED'
 ajax=checks.get('ajax_diagnostic')
 browser=checks.get('r13_firefox_process_observation')
 if isinstance(browser,dict) and isinstance(browser.get('samples'),list) and len(browser['samples'])<=320:
  observed=any(isinstance(s,dict) and s.get('phase')=='AJAX_RUNNING' and
               integer(s.get('firefox_count')) and integer(s.get('geckodriver_count')) and
               s['firefox_count']>0 and s['geckodriver_count']>0 for s in browser['samples'])
  result['browser_process_presence']='YES_PROCESS_ONLY' if observed else 'NO_JOINT_SAMPLE'
 if isinstance(ajax,dict):
  probe=ajax.get('real_webdriver_session_probe')
  if isinstance(probe,dict) and probe.get('webdriver_session_created') is True and probe.get('fixture_navigation_confirmed') is True:
   result['webdriver_fixture']='PASS_DIAGNOSTIC_ONLY'
  if ajax.get('scan_started_api')=='PASS' and ajax.get('ajax_observed_running') is True:
   result['ajax_api']='SCAN_STARTED_RUNNING_NOT_URL_PROOF'
  if integer(ajax.get('ajax_number_of_results')) and ajax['ajax_number_of_results']==0:
   result['ajax_url_evidence']='ZERO_RESULTS_NOT_VERIFIED'
 pid=checks.get('r11_pid_ajax_phase')
 if not isinstance(pid,dict) or not isinstance(pid.get('samples'),list):return result
 samples=pid['samples']
 if not 2<=len(samples)<=320:return result
 if not all(integer(pid.get(k)) for k in ('start_denials','end_denials','delta_denials')):return result
 if pid['end_denials']-pid['start_denials']!=pid['delta_denials']:return result
 if not isinstance(pid.get('status'),str) or 'NOT_CAUSAL_PROOF' not in pid['status']:return result
 last_ms=last_events=-1; anomalies=[]; budget=None
 for i,s in enumerate(samples):
  if (not isinstance(s,dict) or s.get('phase') not in PHASES or
      any(not integer(s.get(k)) for k in ('monotonic_ms','pids_current','pids_peak','pids_max','pids_events_max'))):
   return result
  if budget is None:budget=s['pids_max']
  if (budget not in (256,384) or s['pids_max']!=budget or s['monotonic_ms']<last_ms or
      s['pids_events_max']<last_events or s['pids_peak']<s['pids_current']):
   return result
  if s['pids_current']>budget:
   anomalies.append({'index':i,'phase':s['phase'],'monotonic_ms':s['monotonic_ms'],
      'pids_current':s['pids_current'],'pids_max':budget,'pids_peak':s['pids_peak'],
      'pids_events_max':s['pids_events_max']})
  last_ms=s['monotonic_ms'];last_events=s['pids_events_max']
 if samples[0]['pids_events_max']<pid['start_denials'] or samples[-1]['pids_events_max']!=pid['end_denials']:
  return result
 result.update(pid_limit=budget,samples=len(samples),boundary_anomalies=anomalies,
    raw_total_denials=pid['delta_denials'],
    pids_peak_observed=max(s['pids_peak'] for s in samples),
    pid_boundary_consistency='ANOMALOUS_NON_ATOMIC_SAMPLE_UNVERIFIED' if anomalies else 'NO_OVER_LIMIT_SAMPLE_OBSERVED',
    source_counter_semantics='READ_ONLY_POINT_IN_TIME_NOT_ATOMIC')
 pre=[(i,s) for i,s in enumerate(samples) if s['phase']=='WEBDRIVER_PREFLIGHT']
 start=[(i,s) for i,s in enumerate(samples) if s['phase']=='AJAX_START']
 if not pre:return result
 if not start:
  if any(s['phase'] in ('AJAX_RUNNING','AJAX_RESULTS','AJAX_STOP') for s in samples):return result
  result['raw_preflight_denials']=pid['delta_denials']
  result['raw_ajax_interval_denials']='NOT_RUN'
  result['status']='UNVERIFIED_EARLY_STOP_NO_AJAX'
  return result
 first_i,start_s=start[0];last_pre_i=pre[-1][0]
 if last_pre_i>=first_i:return result
 active=[(i,s) for i,s in enumerate(samples) if i>first_i and s['phase'] in
         ('AJAX_RUNNING','AJAX_RESULTS','AJAX_STOP','FINISH')]
 if not active:return result
 pre_delta=pre[-1][1]['pids_events_max']-pre[0][1]['pids_events_max']
 ajax_delta=active[-1][1]['pids_events_max']-start_s['pids_events_max']
 gap=pid['delta_denials']-pre_delta-ajax_delta
 if min(pre_delta,ajax_delta,gap)<0:return result
 result.update(raw_preflight_denials=pre_delta,raw_ajax_interval_denials=ajax_delta,
     unassigned_boundary_denials=gap,
     phase_counters='RAW_MONOTONIC_DIFFERENCES_ONLY_NOT_ACCEPTED_R16_GATE',
     status='UNVERIFIED_COUNTER_BOUNDARY_ANOMALY' if anomalies else 'RECONSTRUCTED_ONLY_NOT_CAUSAL')
 return result
