"""Independent read-only R14 evidence verifier and strictly bounded attribution.

The absence of bridge stderr in R13 means no assertion of Docker root cause.
"""
from __future__ import annotations
import hashlib,io,json,re,zipfile
from pathlib import Path,PurePosixPath
PIN='b8decf807ed5fa956f2e9bd0a79328e84d1d897771309d88de8222a0b591236c'
LATEST_AB='EVIDENCE/ZAP_FOCUSED_MAC_V75_PID_AB_20261127T183120Z/'
LATEST_RUN='stage70_zap_focused_v75pid_20261127T181715Z_79ea4075'

def sha(raw):return hashlib.sha256(raw).hexdigest()

def zipcheck(z,limit=3500):
    info=z.infolist()
    if len(info)>limit or len({i.filename for i in info})!=len(info) or z.testzip() is not None:
        raise ValueError('R14_ZIP_CRC_DUPLICATE_OR_LIMIT')
    for i in info:
        p=PurePosixPath(i.filename)
        if p.is_absolute() or '..' in p.parts or '\\' in i.filename or i.file_size>50_000_000:
            raise ValueError('R14_UNSAFE_ZIP_MEMBER')
    return len(info)

def inspect_evidence(path,expected=PIN):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or sha(path.read_bytes())!=expected:
        raise ValueError('R14_LATEST_EVIDENCE_SHA256_MISMATCH')
    with zipfile.ZipFile(path) as outer:
        n=zipcheck(outer)
        ab=json.loads(outer.read(LATEST_AB+'V75_AB_SUMMARY.json'))
        matches=[name for name in outer.namelist() if name.startswith(LATEST_AB+'R1_A/')
                 and name.endswith(LATEST_RUN+'.zip')]
        if len(matches)!=1:raise ValueError('R14_AMBIGUOUS_VM_TRIAL')
        inner_bytes=outer.read(matches[0])
        with zipfile.ZipFile(io.BytesIO(inner_bytes)) as nested:
            zipcheck(nested)
            status=json.loads(nested.read(LATEST_RUN+'/ZAP_FOCUSED_STATUS.json'))
        sidecar=matches[0]+'.sha256'
        if sidecar not in outer.namelist():raise ValueError('R14_VM_SIDECAR_MISSING')
        check=outer.read(sidecar).decode('ascii','strict').strip()
        match=re.fullmatch(r'([a-f0-9]{64})\s+\*?([^\n]+)',check)
        if not match or match[1]!=sha(inner_bytes) or match[2]!=LATEST_RUN+'.zip':
            raise ValueError('R14_VM_SIDECAR_HASH_MISMATCH')
    trials=ab.get('trials')
    if (ab.get('status')!='BLOCKED' or not isinstance(trials,list) or len(trials)!=1 or
        trials[0].get('arm')!='A' or trials[0].get('pid_budget')!=256 or
        trials[0].get('vm_error_category')!='DOCKER_EXEC_API_BRIDGE_FAILED_EXIT_128' or
        status.get('overall')!='BLOCKED/NO-GO' or
        'DOCKER_EXEC_API_BRIDGE_FAILED_EXIT_128' not in str(status.get('error'))):
        raise ValueError('R14_EXPECTED_FAILCLOSED_EVIDENCE_NOT_FOUND')
    if status.get('production')!='BLOCKED/NO-GO' or status.get('day04')!='NOT_RUN' or status.get('stage71')!='NOT_OPENED':
        raise ValueError('R14_PRODUCTION_GATE_CHANGED')
    c=status['checks']
    phase=c.get('r11_pid_ajax_phase')
    browser=c.get('r13_firefox_process_observation')
    pid_after=c.get('v75_container_pid_numeric_after')
    if not isinstance(phase,dict) or not isinstance(browser,dict) or not isinstance(pid_after,dict):
        raise ValueError('R14_MONITOR_EVIDENCE_NOT_FOUND')
    if phase.get('status')!='POINT_IN_TIME_SAMPLES_NOT_CAUSAL_PROOF' or browser.get('status')!='OBSERVATIONS_NOT_CAUSAL_PROOF':
        raise ValueError('R14_MONITOR_NOT_VERIFIED')
    samples=phase.get('samples',[])
    events=[s.get('pids_events_max') for s in samples]
    if (not samples or any(type(v) is not int or v<0 for v in events) or
        any(b<a for a,b in zip(events,events[1:]))):
        raise ValueError('R14_PID_SAMPLES_DISCONTINUOUS')
    proc=browser.get('samples',[])
    if type(pid_after.get('pids_denied')) is not int:raise ValueError('R14_CONTAINER_PID_DENIAL_UNKNOWN')
    api=status.get('api_trace',[])
    bridge=[v for v in api if isinstance(v,dict) and v.get('error')=='DOCKER_EXEC_BRIDGE_FAILURE']
    if not bridge:raise ValueError('R14_API_BRIDGE_LEDGER_NOT_FOUND')
    ajax=c.get('ajax_diagnostic',{})
    webdriver=ajax.get('real_webdriver_session_probe',{}) if isinstance(ajax,dict) else {}
    ajax_starts=[v for v in api if isinstance(v,dict) and v.get('operation')=='ajaxSpider.action.scan' and v.get('result')=='PASS']
    return {'schema':'stage70-r14-independent-evidence-attribution-v1',
            'source_sha256':expected,'outer_zip_entries':n,
            'trial':{'arm':'A','budget':256,'status':'BLOCKED','vm_exit_code':trials[0].get('vm_exit_code'),
                     'failure':'DOCKER_EXEC_API_BRIDGE_FAILED_EXIT_128'},
            'webdriver':{'fixture_navigation':webdriver.get('fixture_navigation_confirmed'),
                         'session':webdriver.get('webdriver_session_created')},
            'ajax':{'scan_started':bool(ajax_starts),'verified_url_count':'NOT_VERIFIED',
                    'second_passive':'NOT_RUN'},
            'bridge':{'failing_operations':[v.get('operation','UNVERIFIED') for v in bridge],
                      'exit_code':128,'stderr_reason_enum':'NOT_CAPTURED_IN_R13',
                      'cause':'UNVERIFIED'},
            'pid':{'limit':256,'sampling_count':len(samples),
                   'delta_denials_during_monitor':events[-1]-events[0],
                   'container_denials_after':pid_after['pids_denied'],
                   'last_phase':samples[-1].get('phase'),
                   'attribution':'TEMPORAL_CORRELATION_NOT_CAUSAL_PROOF'},
            'firefox':{'samples':len(proc),
                        'ajax_browser_process_observed':any(s.get('phase')=='AJAX_RUNNING' and
                            s.get('geckodriver_count',0)>0 for s in proc),
                        'cause':'UNVERIFIED'},
            'controls':{'historical_B_384':'INDEPENDENT_OLDER_RUN_ONLY','new_B_384':'NOT_RUN',
                        '24_cell_matrix':'INCOMPLETE'},
            'stage70':'BLOCKED/NO-GO','production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED'}
