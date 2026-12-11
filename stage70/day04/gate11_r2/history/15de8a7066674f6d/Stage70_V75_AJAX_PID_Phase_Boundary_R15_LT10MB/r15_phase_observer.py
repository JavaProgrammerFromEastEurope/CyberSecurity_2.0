"""R15 bounded, read-only PID/browser/bridge temporal boundary classifier.

Input: EXISTING status.checks dict. Output: allowlisted diagnostics only.
This code cannot change a production gate and does not prove causation.
"""

_ALLOWED_PHASES = ('WEBDRIVER_PREFLIGHT','AJAX_START','AJAX_RUNNING',
                   'AJAX_RESULTS','AJAX_STOP','FINISH')


def _valid_metric(sample, field):
    value = sample.get(field) if isinstance(sample, dict) else None
    return type(value) is int and value >= 0


def _valid_series(series):
    if not isinstance(series, list) or not 1 <= len(series) <= 320:
        return False
    last_time = -1
    last_event = -1
    limit = None
    for s in series:
        if not isinstance(s, dict) or s.get('phase') not in _ALLOWED_PHASES:
            return False
        if not all(_valid_metric(s,k) for k in ('monotonic_ms','pids_current',
                                               'pids_max','pids_peak','pids_events_max')):
            return False
        if not (s['monotonic_ms'] >= last_time and s['pids_events_max'] >= last_event):
            return False
        if limit is None:
            limit = s['pids_max']
        if limit != s['pids_max'] or limit not in (256,384):
            return False
        if s['pids_current'] > s['pids_max'] or s['pids_peak'] < s['pids_current']:
            return False
        last_time = s['monotonic_ms']
        last_event = s['pids_events_max']
    return True


def r15_phase_boundary_report(checks):
    base = {
        'schema':'stage70-r15-pid-browser-phase-boundary-v1',
        'status':'UNVERIFIED',
        'pid_window':'UNVERIFIED',
        'preflight_denials':'UNVERIFIED',
        'ajax_interval_denials':'UNVERIFIED',
        'browser_process_observed':'UNVERIFIED',
        'ajax_result_count':'UNVERIFIED',
        'docker_bridge':'UNVERIFIED',
        'ajax_url_validation':'UNVERIFIED',
        'second_passive':'NOT_VERIFIED',
        'causality':'NOT_PROVEN',
        'original_gate':'UNCHANGED_FAIL_CLOSED',
        'production':'BLOCKED/NO-GO'
    }
    if not isinstance(checks,dict):
        return base
    pid=checks.get('r11_pid_ajax_phase')
    browser=checks.get('r13_firefox_process_observation')
    bridge=checks.get('r14_docker_exec_bridge')
    ajax=checks.get('ajax_diagnostic')
    if isinstance(bridge,dict) and type(bridge.get('event_count')) is int and 0<=bridge['event_count']<=16:
        base['docker_bridge'] = ('NO_EXIT_OBSERVED' if bridge['event_count']==0
                                 else 'EXIT_OBSERVED_CAUSE_UNVERIFIED')
    if isinstance(browser,dict) and isinstance(browser.get('samples'),list):
        proc=browser['samples']
        if len(proc)<=320:
            observed=False
            clean=True
            for s in proc:
                if not isinstance(s,dict):clean=False;break
                if s.get('phase')=='AJAX_RUNNING':
                    if not _valid_metric(s,'firefox_count') or not _valid_metric(s,'geckodriver_count'):
                        clean=False;break
                    if s['firefox_count']>0 and s['geckodriver_count']>0:
                        observed=True
            if clean:
                base['browser_process_observed']='YES_PROCESS_ONLY' if observed else 'NO_JOINT_SAMPLE'
    if isinstance(ajax,dict) and _valid_metric(ajax,'ajax_number_of_results'):
        base['ajax_result_count']=ajax['ajax_number_of_results']
    if not isinstance(pid,dict) or not _valid_series(pid.get('samples')):
        return base
    series=pid['samples']
    pref=[s for s in series if s['phase']=='WEBDRIVER_PREFLIGHT']
    start=[s for s in series if s['phase']=='AJAX_START']
    active=[s for s in series if s['phase'] in ('AJAX_RUNNING','AJAX_RESULTS','AJAX_STOP','FINISH')]
    if not pref or not start or not active:
        return base
    if not (series.index(pref[-1]) < series.index(start[0]) < series.index(active[-1])):
        return base
    pf=pref[-1]['pids_events_max'] - pref[0]['pids_events_max']
    aj=active[-1]['pids_events_max'] - start[0]['pids_events_max']
    if pf<0 or aj<0 or _valid_metric(pid,'start_denials') and pid['start_denials']>pref[0]['pids_events_max']:
        return base
    base.update({
        'status':'POINT_IN_TIME_WINDOWS_NOT_CAUSAL_PROOF',
        'pid_window':series[0]['pids_max'],
        'preflight_denials':pf,
        'ajax_interval_denials':aj,
        'total_observed_denials':series[-1]['pids_events_max']-series[0]['pids_events_max'],
        'sample_count':len(series),
        'first_sample_ms':series[0]['monotonic_ms'],
        'last_sample_ms':series[-1]['monotonic_ms'],
        'phase_resolution':'SAMPLED_WINDOWS_NOT_EXACT_EVENT_TIMESTAMPS',
        'firefox_liveness':'PROCESS_PRESENCE_NOT_PROTOCOL_HEALTH'
    })
    return base
