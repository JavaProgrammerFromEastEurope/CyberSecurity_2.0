"""R10: evidence-gated paired PID experiment, diagnostic-only and fail-closed.

This code is appended inside a SHA-verified COPY of R9's VM runtime patch;
it is never applied to the canonical R9 archive or to production.
"""
import hashlib as _r10_hashlib
import json as _r10_json
from pathlib import Path as _R10Path

_R10_PIN_MAC='1eed3637173f4dddab9d63c41662cd2766151d1f6e13bb3d13680ab276a93199'

def _r10_sha(v):return _r10_hashlib.sha256(v).hexdigest()

def _r10_swap(raw,old,new,tag):
    s=raw.decode('utf-8','strict')
    if s.count(old)!=1:raise ValueError('R10_PATCH_ANCHOR_'+tag)
    t=s.replace(old,new,1).encode('utf-8');compile(t,tag+'.py','exec');return t

def _r10_paired_mac(raw):
    if _r10_sha(raw)!=_R10_PIN_MAC:raise ValueError('R10_PINNED_R8_MAC_MISMATCH')
    a=_r10_swap(raw,
        "    r8_mode=os.environ.get('CYBERSEC_R8_B_CONTROL')\n",
        "    r10_mode=os.environ.get('CYBERSEC_R10_PAIRED_DIAG')\n"
        "    gate(r10_mode in (None,'PAIRED_256_384'),'R10_PAIRED_ENV_INVALID')\n"
        "    if r10_mode:\n"
        "        gate(os.environ.get('CYBERSEC_R8_B_CONTROL') is None,'R10_R8_MODE_CONFLICT')\n"
        "        gate(args.budget_a==256 and args.budget_b==384,'R10_PAIRED_BUDGET_MISMATCH')\n"
        "    r8_mode=os.environ.get('CYBERSEC_R8_B_CONTROL')\n",'pair_mode')
    old="                gate(code==0 and raw_error is None,'VM_TRIAL_FAILED_STOP_'+label)\n"
    new='''                if r10_mode and arm=='A' and code==4:
                    # Only the evidenced PID exhaustion/fixture window-loss category
                    # may be retained as a negative observation. Any other error
                    # (including failure to retrieve evidence) stops the series.
                    c=status.get('checks',{})
                    t=c.get('v75_container_pid_numeric_after',{})
                    ab=c.get('v75_ab',{})
                    docker=c.get('docker_after_cleanup',{})
                    confirmed=(raw_error=='Blocked: FIREFOX_WEBDRIVER_FIXTURE_NAVIGATION_FAILED'
                      and type(t) is dict and t.get('pids_max')==256
                      and type(t.get('pids_peak')) is int and t['pids_peak']>=256
                      and type(t.get('pids_denied')) is int and t['pids_denied']>0
                      and t.get('seccomp')==2 and t.get('no_new_privs')==1
                      and t.get('oom_kill')==0
                      and type(ab) is dict and ab.get('status')=='BUDGET_ENFORCED'
                      and ab.get('arm')=='A' and ab.get('pid_budget')==256
                      and ab.get('replicate')==rep
                      and type(docker) is dict and len(docker)>=2
                      and all(type(d) is dict and d.get('present') is False
                              for d in docker.values()))
                    gate(confirmed,'R10_NEGATIVE_PID_PROOF_UNVERIFIED_STOP_'+label)
                    summary['trials'][-1]['observed_expected_pid_exhaustion']=True
                else:
                    gate(code==0 and raw_error is None,'VM_TRIAL_FAILED_STOP_'+label)
                    if r10_mode:
                        c=status.get('checks',{})
                        t=c.get('v75_container_pid_numeric_after',{})
                        ab=c.get('v75_ab',{})
                        gate(type(t) is dict and t.get('pids_max')==budget and
                             t.get('seccomp')==2 and t.get('no_new_privs')==1 and
                             ab.get('status')=='BUDGET_ENFORCED' and ab.get('arm')==arm and
                             ab.get('pid_budget')==budget and ab.get('replicate')==rep,
                             'R10_BUDGET_VERIFICATION_UNEXPECTED')
                        # Every successful VM trial must prove all scan gates.
                        gate(status.get('overall')=='ZAP_FOCUSED_LAB_PASS_NOT_PRODUCTION' and
                             status.get('ajax_spider')=='PASS_COMPLETED_FIREFOX_HEADLESS' and
                             status.get('passive')=='PASS_DRAINED_AFTER_SPIDER_AND_AJAX' and
                             type(c.get('ajax_in_scope_result_count')) is int and
                             c['ajax_in_scope_result_count']>0,
                             'R10_POSITIVE_LAB_PROOF_UNVERIFIED_STOP_'+label)
                        # B positive control additionally forbids any PID denials.
                        if arm=='B':
                            gate(type(t.get('pids_denied')) is int and t['pids_denied']==0,
                                 'R10_B_POSITIVE_CONTROL_UNVERIFIED_STOP_'+label)
'''
    a=_r10_swap(a,old,new,'paired_negative_and_b_positive')
    a=_r10_swap(a,
       "                summary['cells']+=cells_for_result(rep,arm,status)\n",
       "                if r10_mode:\n"
       "                    c=status.get('checks',{})\n"
       "                    gate(status.get('target')=='http://day03-target:8080/' and\n"
       "                         status.get('active_scan') is False and\n"
       "                         status.get('production')=='BLOCKED/NO-GO' and\n"
       "                         status.get('day04')=='NOT_RUN' and\n"
       "                         status.get('stage71')=='NOT_OPENED' and\n"
       "                         type(c) is dict and\n"
       "                         c.get('git_pinned')=='PASS' and\n"
       "                         c.get('docker_images')=='PASS' and\n"
       "                         c.get('internal_docker_network')=='PASS' and\n"
       "                         c.get('zap_fixture_context')=='PASS_EXACT_INTERNAL_TARGET_REGEX',\n"
       "                         'R10_TRIAL_SCOPE_SECURITY_UNVERIFIED_STOP_'+label)\n"
       "                summary['cells']+=cells_for_result(rep,arm,status)\n",'r10_scope_gate')
    anchor="        if r8_single_b:\n            # Even a successful B test must not be a production or A/B PASS.\n"
    replacement="""        if r10_mode:
            gate(len(summary['trials'])==6 and len(summary['cells'])==24,
                 'R10_PAIRED_TRIALS_INCOMPLETE')
            summary['r10_observations_only']=True
            summary['r10_cells_with_unknown']=sum(1 for c in summary['cells']
                       if c.get('outcome')=='UNKNOWN' or
                          c.get('pid_denial')=='UNKNOWN' or
                          not c.get('sandbox_verified'))
            summary['r10_expected_negative_a']=sum(1 for t in summary['trials']
                    if t.get('observed_expected_pid_exhaustion') is True)
            # Never grant acceptance, even if all six scans succeeded.
            raise BudgetBlocked('R10_PAIRED_DIAGNOSTIC_COMPLETE_NOT_ACCEPTED')
"""+anchor
    a=_r10_swap(a,anchor,replacement,'paired_diagnostic_exit')
    return a

def apply_r10_runtime(project,record=None):
    project=_R10Path(project)
    p=project/'mac_pid_ab_runner.py';manifest=project/'SOURCE_SHA256.json'
    d=_r10_json.loads(manifest.read_text('utf-8'))
    old=p.read_bytes()
    if d.get('files',{}).get(p.name)!=_R10_PIN_MAC or _r10_sha(old)!=_R10_PIN_MAC:
        raise ValueError('R10_PREVIOUS_RUNTIME_SHA_MISMATCH')
    new=_r10_paired_mac(old);p.write_bytes(new)
    d['files'][p.name]=_r10_sha(new)
    ledger=project/'SHA256SUMS.txt';lines=ledger.read_text('ascii').splitlines()
    names=[line.split('  ',1)[1] for line in lines if line.count('  ')==1]
    if len(names)!=len(lines) or len(names)!=len(set(names)) or set(names)|{'SHA256SUMS.txt'}!=set(d['files']):
        raise ValueError('R10_LEDGER_FILESET_MISMATCH')
    for name in names:
        f=project/name
        if '..' in _R10Path(name).parts or f.is_symlink() or not f.is_file():
            raise ValueError('R10_LEDGER_UNSAFE_MEMBER')
    ledger.write_text(''.join(_r10_sha((project/name).read_bytes())+'  '+name+'\n' for name in names),'ascii')
    d['files']['SHA256SUMS.txt']=_r10_sha(ledger.read_bytes())
    manifest.write_text(_r10_json.dumps(d,indent=2,sort_keys=True)+'\n','utf-8')
    for name,digest in d['files'].items():
        if _r10_sha((project/name).read_bytes())!=digest:
            raise ValueError('R10_FINAL_SOURCE_DIGEST_MISMATCH')
    proof={'schema':'stage70-r10-3-replicate-paired-causality-diagnostic-v1',
           'previous_mac_sha256':_R10_PIN_MAC,'patched_mac_sha256':_r10_sha(new),
           'manifest_sha256':_r10_sha(manifest.read_bytes()),
           'fixed_budgets':[256,384], 'trials_expected':6,
           'A_resource_denial_only_if_proven':True,
           'B_full_lab_pass_and_zero_pid_denials_required':True,
           'all_unexpected_failures':'BLOCKED_STOP','unknown_cells':'NOT_ACCEPTED',
           'aggregate_exit_code':'ALWAYS_4','original_r9':'IMMUTABLE',
           'production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED'}
    if record:(record/'R10_PAIRED_CAUSALITY_POLICY.json').write_text(
        _r10_json.dumps(proof,indent=2,sort_keys=True)+'\n','utf-8')
    return proof
