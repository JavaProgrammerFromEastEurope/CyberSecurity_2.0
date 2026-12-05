#!/usr/bin/env python3
import io,hashlib,json,sys,zipfile
from pathlib import Path
R=Path('/mnt/data/r21_work');SRC=R/'release/Stage70_V75_Mandatory_AJAX_R21_LT10MB'
sys.path.insert(0,str(SRC))
import r21_ajax_contract as contract
p=Path('/mnt/data/r20_work/legacy_for_regression/EVIDENCE(20261127-200004).zip')
sha=lambda x:hashlib.sha256(x).hexdigest()
assert sha(p.read_bytes())=='87c2bfd977ff0c273cc3f804c1324ac9a45dd181ea1e41af9cb330da2031099a'
series='EVIDENCE/ZAP_FOCUSED_MAC_V75_PID_AB_20261127T195417Z'
results=[]
with zipfile.ZipFile(p) as z:
    for key in ('R1_B','R2_B'):
        name=next(n for n in z.namelist() if n.startswith(series+'/'+key+'/') and n.endswith('.zip'))
        blob=z.read(name)
        with zipfile.ZipFile(io.BytesIO(blob)) as inner:
            statusname=next(n for n in inner.namelist() if n.endswith('ZAP_FOCUSED_STATUS.json'))
            raw=inner.read(statusname);status=json.loads(raw)
        cc=status['checks']; ajax=cc['ajax_diagnostic'];v=ajax['real_webdriver_session_probe']
        assert status['ajax_spider']=='PASS_COMPLETED_FIREFOX_HEADLESS'
        assert status['passive']=='PASS_DRAINED_AFTER_SPIDER_AND_AJAX'
        assert cc['ajax_in_scope_result_count']==3
        assert cc['v75_container_pid_numeric_after']['pids_denied']==0
        assert cc['v75_container_pid_numeric_after']['pids_max']==384
        assert v['webdriver_session_created'] is True and v['fixture_navigation_confirmed'] is True
        assert ajax['r9_ajax_message_id_lookup']['resolved']==3
        try:
            contract.validate_trial(status,'B',1 if key=='R1_B' else 2)
        except ValueError as ex:
            rejection=str(ex)
        else:raise AssertionError('INDEPENDENT_PROOF_FALSIFIED')
        assert rejection=='R21_INDEPENDENT_URL_MESSAGE_PROOFS_MISSING',rejection
        results.append({'run':key,'budget':384,'original_lab_pass':True,'ajax':'PASS_COMPLETED_FIREFOX_HEADLESS','message_ids_resolved':3,'in_scope_count':3,'second_passive':'PASS','pid_denials':0,'sandbox':{'seccomp':2,'no_new_privs':1},'sha256_original_status':sha(raw),'independent_r21_offline_check':'BLOCKED_UNVERIFIED_RAW_MESSAGE_RECORDS','r21_reason':rejection,'cause_pid_ajax':'NOT_PROVEN','production':'BLOCKED/NO-GO'})
out={'schema':'stage70-r21-independent-historical-b384-source-verification-v1','source_evidence_sha256':sha(p.read_bytes()),'results':results,'ubuntu_r21_new_e2e':'NOT_RUN','matrix':'BLOCKED_INCOMPLETE'}
target=R/'release/QA/R21_HISTORICAL_B384_AUDIT.json';target.parent.mkdir(exist_ok=True,parents=True);target.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
print(json.dumps(out,indent=2))
