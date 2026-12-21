#!/usr/bin/env python3
"""Read-only, SHA-pinned, URL-free report for Stage70 V75 R7 Ubuntu evidence.

No network/SSH/Docker, no payload or URL copying. Failure is fail closed.
"""
from __future__ import annotations
import hashlib,io,json,re,zipfile
from pathlib import Path,PurePosixPath

PIN_EVIDENCE='914bf0d866ce907a22a13c78d496e526fcb8cb30b4e704d82fee955b8e639687'
PIN_R7='89e29083cead49160979e6338217f711eda232a412d293c6c278652763bc7712'
MAC='EVIDENCE/ZAP_FOCUSED_MAC_V75_PID_AB_20261127T145324Z/'
AUT='EVIDENCE/STAGE70_V75_PID_AUTORUN_20261127T145246_947596Z/'
VMI='R1_A/stage70_zap_focused_v75pid_20261127T142048Z_48de1014.zip'

def sha(raw):return hashlib.sha256(raw).hexdigest()

def load_status(data):
    z=zipfile.ZipFile(io.BytesIO(data))
    if z.testzip() is not None:raise ValueError('NESTED_ZIP_CRC')
    names=[s for s in z.namelist() if s.endswith('/ZAP_FOCUSED_STATUS.json')]
    if len(names)!=1:raise ValueError('NESTED_VM_STATUS_FILESET')
    return json.loads(z.read(names[0]))

def audit(p:Path):
    p=Path(p)
    if p.is_symlink() or not p.is_file():raise ValueError('R8_EVIDENCE_MISSING')
    raw=p.read_bytes()
    if sha(raw)!=PIN_EVIDENCE:raise ValueError('R8_INPUT_EVIDENCE_HASH_MISMATCH')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.namelist()
        if z.testzip() is not None or len(names)!=len(set(names)):
            raise ValueError('R8_OUTER_ZIP_CRC_OR_DUPLICATES')
        def read(name):
            if name not in names:raise ValueError('R8_REQUIRED_EVIDENCE_MISSING:'+name)
            return z.read(name)
        checked=0; nested=0
        for name in names:
            if name.endswith('.zip.sha256'):
                base=name[:-7]
                line=read(name).decode('utf-8','strict').strip().split()
                if (len(line)!=2 or line[1]!=PurePosixPath(base).name or
                    re.fullmatch('[a-f0-9]{64}',line[0]) is None or
                    sha(read(base))!=line[0]):
                    raise ValueError('R8_SIDECAR_HASH_MISMATCH')
                checked+=1
            if name.endswith('.zip'):
                with zipfile.ZipFile(io.BytesIO(read(name))) as sub:
                    if sub.testzip() is not None:raise ValueError('R8_NESTED_ZIP_CRC')
                    nested+=1
        summary=json.loads(read(MAC+'V75_AB_SUMMARY.json'))
        mac_status=json.loads(read(AUT+'AUTORUN_STATUS.json'))
        vm=load_status(read(MAC+VMI))
        checks=vm['checks']; wd=checks['ajax_diagnostic']['real_webdriver_session_probe']
        before=checks['v75_container_pid_numeric']; after=checks['v75_container_pid_numeric_after']
        if not (summary['budget_a']==256 and summary['budget_b']==384 and
            summary['status']=='BLOCKED' and summary['reason']=='VM_TRIAL_FAILED_STOP_R1_A' and
            len(summary['trials'])==1 and summary['trials'][0]['vm_exit_code']==4 and
            summary['trials'][0]['vm_error_category']=='FIREFOX_WEBDRIVER_FIXTURE_NAVIGATION_FAILED' and
            len(summary['cells'])==4 and mac_status['status']=='BLOCKED' and
            mac_status['runner_exit_code']==4 and vm['overall']=='BLOCKED/NO-GO' and
            vm['error']=='Blocked: FIREFOX_WEBDRIVER_FIXTURE_NAVIGATION_FAILED'):
            raise ValueError('R8_STATUS_FAILCLOSED_MISMATCH')
        if not (wd['webdriver_session_created'] is True and
            wd['current_window_before_navigation']=='PASS' and
            wd['window_handles_before_navigation']=='ONE' and
            wd['window_handles_after_navigation_error']=='ZERO' and
            wd['navigation_http_status']=='404' and
            wd['navigation_w3c_error']=='NO_SUCH_WINDOW' and
            wd['fixture_navigation_confirmed'] is False):
            raise ValueError('R8_WEBDRIVER_SIGNAL_MISMATCH')
        if not (before['pids_max']==256 and after['pids_max']==256 and
            after['pids_peak']==256 and after['pids_denied_local']>before['pids_denied_local'] and
            after['oom_kill']==0 and after['no_new_privs']==1 and after['seccomp']==2 and
            checks['internal_fixture_http_routes']['direct']['http_200'] is True and
            checks['internal_fixture_http_routes']['through_zap']['http_200'] is True and
            checks['cleanup']=='PASS' and checks['v75_compose_quiescence']=='PASS' and
            vm['active_scan'] is False and vm['ajax_spider']=='NOT_RUN'):
            raise ValueError('R8_RESOURCE_AND_SAFETY_SIGNAL_MISMATCH')
        # B=384 was NOT run by this new R7 trial: no fabricated B observation.
        if any('/R1_B/' in n or '/R2_' in n or '/R3_' in n for n in names if n.startswith(MAC)):
            raise ValueError('R8_UNEXPECTED_TRIALS_IN_LATEST_EVIDENCE')
    return {'schema':'stage70-r8-pid-window-causality-v1',
        'original_evidence_sha256':PIN_EVIDENCE,
        'original_r7_sha256':PIN_R7,
        'zip_crc':'PASS', 'nested_zip_crc_count':nested,
        'zip_sha256_sidecars_verified':checked,
        'trial':'R1_A', 'budget':256,'result':'BLOCKED_EXIT_4',
        'remaining_five_trials':'NOT_RUN_BY_R7_FAIL_CLOSED',
        'webdriver_session':'CREATED', 'window_handles_before':'ONE',
        'window_handles_after':'ZERO','navigation':'NO_SUCH_WINDOW_HTTP_404',
        'fixture_http_direct_and_zap':'HTTP_200',
        'pid_max':256, 'pid_peak':256,
        'local_denials_delta':after['pids_denied_local']-before['pids_denied_local'],
        'oom_kill':0,'seccomp':2,'no_new_privs':1,
        'spider':'100_PERCENT', 'first_passive':'DRAINED',
        'ajax':'NOT_RUN','second_passive':'NOT_RUN',
        'cleanup':'PASS','compose_quiescence':'PASS',
        'causality':'PID_SATURATION_OBSERVED_WINDOW_LOST_LINK_NOT_PROVEN',
        'required_next_evidence':'ONE_B_384_DIAGNOSTIC_NOT_AB_ACCEPTANCE',
        'production':'BLOCKED/NO-GO','stage71':'NOT_OPENED','day04':'NOT_RUN'}
