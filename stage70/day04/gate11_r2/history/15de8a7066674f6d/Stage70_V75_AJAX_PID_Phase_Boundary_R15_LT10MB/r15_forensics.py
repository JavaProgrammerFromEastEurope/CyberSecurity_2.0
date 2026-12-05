"""Independent, read-only exact R14 Ubuntu evidence auditor. No remote calls."""
from __future__ import annotations
import hashlib,io,json,re,stat,zipfile
from pathlib import Path,PurePosixPath
from r15_phase_observer import r15_phase_boundary_report

PIN='4d8045e9c06820021a025e44e2da5992120c549f2e50aad4b7a0593afef0c3b6'
AB='EVIDENCE/ZAP_FOCUSED_MAC_V75_PID_AB_20261127T192917Z/'
RUN='stage70_zap_focused_v75pid_20261127T190252Z_ef33e342'

def sha(raw):return hashlib.sha256(raw).hexdigest()

def checked(z,max_entries=4000,max_member=50_000_000):
    info=z.infolist()
    if len(info)>max_entries or len({i.filename for i in info})!=len(info):
        raise ValueError('R15_DUPLICATE_OR_TOO_MANY_MEMBERS')
    for i in info:
        p=PurePosixPath(i.filename)
        mode=(i.external_attr>>16)&65535
        if p.is_absolute() or '..' in p.parts or '\\' in i.filename or i.file_size>max_member or stat.S_ISLNK(mode):
            raise ValueError('R15_UNSAFE_ZIP_MEMBER')
    if z.testzip() is not None:raise ValueError('R15_ZIP_CRC_FAILURE')
    return len(info)

def verify_hash_entries(z):
    names=set(z.namelist());n=0
    for name in sorted(names):
        if not name.endswith('SHA256SUMS.txt'):continue
        prefix=name.rsplit('/',1)[0]+'/'
        for line in z.read(name).decode('ascii','strict').splitlines():
            m=re.fullmatch(r'([a-f0-9]{64})\s+\*?([^\r\n]+)',line)
            if not m:raise ValueError('R15_BAD_SHA256SUMS_FORMAT')
            rel=m.group(2).strip()
            if rel.startswith('/') or '..' in PurePosixPath(rel).parts or '\\' in rel:
                raise ValueError('R15_UNSAFE_MANIFEST_REFERENCE')
            path=prefix+rel
            if path not in names or sha(z.read(path))!=m.group(1):
                raise ValueError('R15_SHA256SUMS_MISMATCH:'+path)
            n+=1
    return n

def inspect_evidence(path,expected=PIN,deep=True):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or sha(path.read_bytes())!=expected:
        raise ValueError('R15_EVIDENCE_OR_SHA256_MISMATCH')
    with zipfile.ZipFile(path) as outer:
        total=checked(outer)
        summary=json.loads(outer.read(AB+'V75_AB_SUMMARY.json'))
        matches=[n for n in outer.namelist() if n.startswith(AB+'R1_A/') and n.endswith('/'+RUN+'.zip')]
        if len(matches)!=1:raise ValueError('R15_RUN_NOT_UNIQUE')
        raw=outer.read(matches[0])
        sidecar=matches[0]+'.sha256'
        if sidecar not in outer.namelist():raise ValueError('R15_SIDECAR_MISSING')
        m=re.fullmatch(r'([a-f0-9]{64})\s+\*?([^\r\n]+)\s*',outer.read(sidecar).decode('ascii','strict'))
        if not m or m.group(1)!=sha(raw) or m.group(2).strip()!=RUN+'.zip':
            raise ValueError('R15_SIDECAR_MISMATCH')
        with zipfile.ZipFile(io.BytesIO(raw)) as inner:
            checked(inner)
            status=json.loads(inner.read(RUN+'/ZAP_FOCUSED_STATUS.json'))
        if (summary.get('status')!='BLOCKED' or len(summary.get('trials',[]))!=1 or
            summary.get('budget_a')!=256 or summary.get('budget_b')!=384 or
            summary['trials'][0].get('arm')!='A' or
            summary['trials'][0].get('pid_budget')!=256 or
            summary['trials'][0].get('vm_exit_code')!=4 or
            summary.get('production')!='BLOCKED/NO-GO'):
            raise ValueError('R15_EXPECTED_FAILCLOSED_A_TRIAL_MISSING')
        if status.get('overall')!='BLOCKED/NO-GO' or any(status.get(k)!=v for k,v in
            [('day04','NOT_RUN'),('stage71','NOT_OPENED'),('production','BLOCKED/NO-GO')]):
            raise ValueError('R15_STAGE_GATE_MISMATCH')
        checks=status.get('checks')
        analysis=r15_phase_boundary_report(checks)
        if not (analysis['status']=='POINT_IN_TIME_WINDOWS_NOT_CAUSAL_PROOF' and
                analysis['pid_window']==256 and
                analysis['preflight_denials']==4 and
                analysis['ajax_interval_denials']==68 and
                analysis['total_observed_denials']==72 and
                analysis['browser_process_observed']=='YES_PROCESS_ONLY' and
                analysis['ajax_result_count']==0 and
                analysis['docker_bridge']=='NO_EXIT_OBSERVED'):
            raise ValueError('R15_EXPECTED_PHASE_BOUNDARY_MISMATCH')
        web=checks.get('ajax_diagnostic',{}).get('real_webdriver_session_probe',{})
        if (web.get('webdriver_session_created') is not True or
            web.get('fixture_navigation_confirmed') is not True or
            checks['r14_docker_exec_bridge'].get('event_count')!=0):
            raise ValueError('R15_WEBDRIVER_OR_DOCKER_ATTRIBUTION_MISMATCH')
        api=status.get('api_trace',[])
        ajax_calls=[v for v in api if isinstance(v,dict) and v.get('operation','').startswith('ajaxSpider.')]
        if not ajax_calls or any(v.get('result')!='PASS' for v in ajax_calls):
            raise ValueError('R15_AJAX_TRANSPORT_UNEXPECTED')
        nested_crc=0;sidecar_pass=0;nested_manifests=0;parent_manifests=0
        if deep:
            parent_manifests=verify_hash_entries(outer)
            names=set(outer.namelist())
            for n in sorted(names):
                if not n.endswith('.zip'):continue
                blob=outer.read(n); check=n+'.sha256'
                if check not in names:raise ValueError('R15_NESTED_ZIP_NO_SIDECAR')
                hm=re.search(r'[a-f0-9]{64}',outer.read(check).decode('ascii','strict'))
                if not hm or hm.group()!=sha(blob):raise ValueError('R15_NESTED_SHA256_FAIL')
                sidecar_pass+=1
                with zipfile.ZipFile(io.BytesIO(blob)) as nested:
                    checked(nested)
                    nested_crc+=1
                    nested_manifests+=verify_hash_entries(nested)
        return {
            'schema':'stage70-r15-local-evidence-attribution-v1',
            'evidence_sha256':expected,
            'evidence_entries':total,
            'external_sha256sum_entries_verified':parent_manifests,
            'nested_zip_crc_verified':nested_crc,
            'nested_zip_sidecar_sha256_verified':sidecar_pass,
            'nested_sha256sum_entries_verified':nested_manifests,
            'latest_run':RUN,
            'latest_arm':'A','latest_budget':256,
            'latest_result':'BLOCKED','B_384_new_control':'NOT_RUN',
            'web_driver_navigation':'PASS',
            'ajax_start_api':'PASS','ajax_url_count':0,
            'ajax_validated_urls':'NOT_VERIFIED','second_passive':'NOT_RUN',
            'docker_bridge_exit128':'NOT_OBSERVED_IN_THIS_RUN',
            'phase_boundary':analysis,
            'cause_of_zero_urls':'NOT_PROVEN',
            'stage70':'BLOCKED/NO-GO','day04':'NOT_RUN',
            'stage71':'NOT_OPENED','production':'BLOCKED/NO-GO'
        }
