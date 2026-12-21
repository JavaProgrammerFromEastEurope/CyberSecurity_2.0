"""R12: strict *temporal candidate*, never causal proof or production admission.

Injected into a SHA-pinned temporary copy of mac_pid_ab_runner.py. Uses only
previously verified read-only Ubuntu evidence and preserves R10/B security gates.
"""
def r12_temporal_candidate(status, replicate, error):
    if (type(status) is not dict or type(replicate) is not int or replicate not in (1, 2, 3)
            or error != 'Blocked: AJAX_NO_RESULT_URLS_BROWSER_LAUNCH_UNPROVEN'
            or status.get('error') != error or status.get('overall') != 'BLOCKED/NO-GO'
            or status.get('spider') != 'PASS_100_PERCENT'
            or status.get('passive') != 'PASS_DRAINED_AFTER_SPIDER'
            or status.get('ajax_spider') != 'NOT_RUN'
            or status.get('target') != 'http://day03-target:8080/'
            or status.get('active_scan') is not False
            or status.get('production') != 'BLOCKED/NO-GO'
            or status.get('day04') != 'NOT_RUN' or status.get('stage71') != 'NOT_OPENED'):
        return None
    c = status.get('checks')
    if type(c) is not dict or any(c.get(k) != v for k,v in (
            ('cleanup','PASS'), ('v75_compose_quiescence','PASS'),
            ('git_pinned','PASS'), ('docker_images','PASS'),
            ('internal_docker_network','PASS'),
            ('zap_fixture_context','PASS_EXACT_INTERNAL_TARGET_REGEX'))):
        return None
    ab,t,aj,phase,docker = (c.get(k) for k in
        ('v75_ab','v75_container_pid_numeric_after','ajax_diagnostic',
         'r11_pid_ajax_phase','docker_after_cleanup'))
    if any(type(x) is not dict for x in (ab,t,aj,phase,docker)):
        return None
    if (ab != {'arm':'A','pid_budget':256,'replicate':replicate,'status':'BUDGET_ENFORCED'}
            or t.get('pids_max') != 256 or type(t.get('pids_denied')) is not int
            or type(t.get('pids_denied_local')) is not int
            or t['pids_denied'] <= 0 or t['pids_denied'] != t['pids_denied_local']
            or type(t.get('pids_peak')) is not int or t['pids_peak'] < 256
            or t.get('seccomp') != 2 or t.get('no_new_privs') != 1
            or t.get('oom_kill') != 0 or t.get('oom') != 0
            or len(docker) < 2 or any(type(v) is not dict or v.get('present') is not False
                                      for v in docker.values())
            or aj.get('browser_selected') != 'firefox-headless'
            or type(aj.get('ajax_number_of_results')) is not int
            or aj['ajax_number_of_results'] != 0 or aj.get('ajax_observed_running') is not True
            or aj.get('ajax_status_history') != ['running','stopped']):
        return None
    w = aj.get('real_webdriver_session_probe')
    if type(w) is not dict or (w.get('webdriver_session_created') is not True or
           w.get('fixture_navigation_confirmed') is not True):
        return None
    if (phase.get('schema') != 'stage70-r11-host-readonly-pid-phase-v1'
            or phase.get('status') != 'POINT_IN_TIME_SAMPLES_NOT_CAUSAL_PROOF'
            or phase.get('error_category') is not None
            or phase.get('collection') != 'CGROUP_V2_HOST_READONLY_NO_CONTAINER_EXEC'):
        return None
    samples = phase.get('samples')
    if (type(samples) is not list or not 8 <= len(samples) <= 320
            or phase.get('sample_count') != len(samples)):
        return None
    allowed = ('WEBDRIVER_PREFLIGHT','AJAX_START','AJAX_RUNNING',
               'AJAX_RESULTS','AJAX_STOP','FINISH')
    phases = []; prior_t = -1; prior_denials = -1; peak = 0
    during = {'WEBDRIVER_PREFLIGHT':0,'AJAX_RUNNING':0}
    saturation = False
    for s in samples:
        if type(s) is not dict or set(s) != {
              'monotonic_ms','phase','pids_current','pids_events_max','pids_max','pids_peak'}:
            return None
        if s['phase'] not in allowed:
            return None
        # All numbers are strongly typed: booleans are not integer telemetry.
        if any(type(s[k]) is not int for k in
               ('monotonic_ms','pids_current','pids_events_max','pids_max','pids_peak')):
            return None
        ts,denials,limit,current,p = (s[k] for k in
                ('monotonic_ms','pids_events_max','pids_max','pids_current','pids_peak'))
        if (not prior_t < ts <= 1_000_000 or current < 0 or limit != 256
                or denials < max(0,prior_denials) or p < 0
                or (phases and allowed.index(s['phase']) < allowed.index(phases[-1]))):
            return None
        if phases and denials > prior_denials and s['phase'] in during:
            during[s['phase']] += denials - prior_denials
            if s['phase'] == 'AJAX_RUNNING' and current >= 256:
                saturation = True
        phases.append(s['phase']);prior_t=ts;prior_denials=denials;peak=max(peak,p)
    if (set(phases) != set(allowed) or phases[0] != 'WEBDRIVER_PREFLIGHT'
            or phases[-1] != 'FINISH'
            or samples[0]['pids_events_max'] != phase.get('start_denials')
            or samples[-1]['pids_events_max'] != phase.get('end_denials')
            or prior_denials - samples[0]['pids_events_max'] != phase.get('delta_denials')
            or prior_denials != t['pids_denied_local']
            or not saturation or during['AJAX_RUNNING'] <= 0):
        return None
    return {'classification':'PID_AJAX_TEMPORAL_ASSOCIATION_CANDIDATE_NOT_CAUSAL',
            'webdriver_preflight_denial_increments':during['WEBDRIVER_PREFLIGHT'],
            'ajax_running_denial_increments':during['AJAX_RUNNING'],
            'sampling_count':len(samples),
            'max_sampled_peak':peak,
            'causal_proof':False,
            'production':'BLOCKED/NO-GO'}
