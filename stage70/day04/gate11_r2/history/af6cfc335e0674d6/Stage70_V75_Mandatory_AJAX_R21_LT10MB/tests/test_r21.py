"""R21 negative/positive local proof contract, *synthetic* fixtures only."""
import copy
import hashlib
import importlib
import io
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import r21_ajax_contract as c
import r21_evidence as e
import r21_driver as d


def synthetic(arm='B',replicate=1,count=3):
    # Synthetic local contract fixture; NOT an observation from Ubuntu.
    paths=['/','/favicon.ico','/about.html']
    messages=[{'result_id':str(i+1),'message':{'id':str(i+1),
              'requestHeader':'GET http://day03-target:8080'+path+' HTTP/1.1\r\nHost: day03-target:8080\r\n'}}
              for i,path in enumerate(paths[:count])]
    operations=['core.view.version','spider.action.scan','spider.view.status',
                'pscan.view.recordsToScan','ajaxSpider.action.scan',
                'ajaxSpider.view.status','ajaxSpider.view.results'] + (
               ['core.view.message']*count+['pscan.view.recordsToScan'])
    status={
      'schema':'stage70-zap-focused-v75pid-v1',
      'overall':'ZAP_FOCUSED_LAB_PASS_NOT_PRODUCTION','target':c.TARGET,
      'day04':'NOT_RUN','stage71':'NOT_OPENED','production':'BLOCKED/NO-GO',
      'active_scan':False,'spider':'PASS_100_PERCENT',
      'ajax_spider':'PASS_COMPLETED_FIREFOX_HEADLESS',
      'passive':'PASS_DRAINED_AFTER_SPIDER_AND_AJAX',
      'api_trace':[{'operation':op,'result':'PASS'} for op in operations],
      'checks':{
       'api_ready':'PASS','git_pinned':'PASS','docker_images':'PASS',
       'internal_docker_network':'PASS',
       'zap_fixture_context':'PASS_EXACT_INTERNAL_TARGET_REGEX',
       'cleanup':'PASS','ajax_browser':'firefox-headless',
       'ajax_in_scope_result_count':count,'ajax_number_of_results':count,
       'ajax_observed_running':True,
       'v75_ab':{'status':'BUDGET_ENFORCED','arm':arm,
                 'pid_budget':c.ARMS[arm],'replicate':replicate},
       'v75_container_pid_numeric_after':{'pids_max':c.ARMS[arm],'seccomp':2,
                 'no_new_privs':1,'pids_denied':0},
       'ajax_diagnostic':{
         'browser_selected':'firefox-headless','scan_started_api':'PASS',
         'ajax_observed_running':True,'ajax_number_of_results':count,
         'ajax_status_history':['running','stopped'],
         'real_webdriver_session_probe':{'webdriver_session_created':True,
            'fixture_navigation_confirmed':True,'failure_category':'NONE'},
         'r9_ajax_message_id_lookup':{'method':'ZAP_CORE_VIEW_MESSAGE_READONLY',
                   'attempts':count,'resolved':count},
       }
      }
    }
    return status,messages


def mutate_status(path,value):
    s,m=synthetic()
    root=s
    for k in path[:-1]:root=root[k]
    root[path[-1]]=value
    return s,m


class TestProvenance(unittest.TestCase):
    def test_01_real_pin(self):self.assertEqual(e.sha_file(ROOT/'r20_exact.zip'),'79bb9b85d520808fca36858e85a7bae21798b03f82313cb2306ce878e1404711')
    def test_02_r20_history(self):
        with zipfile.ZipFile(ROOT/'r20_exact.zip') as z:
            self.assertIn(d.PARENT_DIR+'/r19_exact.zip',z.namelist());self.assertIsNone(z.testzip())
    def test_03_r20_qa_history(self):
        with zipfile.ZipFile(ROOT.parent/d.QA) as z:self.assertIn('R19_QA_AND_EVIDENCE_IMMUTABLE.zip',z.namelist())
    def test_04_r21_integrity(self):self.assertEqual(d.integrity()['budgets'],[256,384])
    def test_05_new_evidence(self):self.assertEqual(e.sha_file(ROOT.parent/d.EVIDENCE),e.SHA_NEW)
    def test_06_old_evidence(self):self.assertEqual(e.sha_bytes(d.old_evidence()),e.SHA_PREV)
    def test_07_latest_audit(self):self.assertEqual(d.evidence_audit()['outer_entries'],320)
    def test_08_nested_checks(self):self.assertEqual(d.evidence_audit()['nested_zip_crc_sha256_pass'],15)
    def test_09_outer_manifest(self):self.assertEqual(d.evidence_audit()['outer_manifest_sha256_verified'],264)
    def test_10_inner_manifest(self):self.assertEqual(d.evidence_audit()['nested_manifest_sha256_verified'],272)
    def test_11_history_immutable(self):self.assertEqual(d.evidence_audit()['prior_regular_files_byte_exact'],227)
    def test_12_new_review_count(self):self.assertEqual(len(d.evidence_audit()['new_review_runs']),3)
    def test_13_no_ubuntu(self):self.assertEqual(d.evidence_audit()['new_ubuntu_ab'],'NOT_RUN')
    def test_14_no_quiescence(self):self.assertEqual(d.evidence_audit()['new_remote_quiescence'],'UNVERIFIED')
    def test_15_no_yes_attestation(self):self.assertEqual(d.evidence_audit()['manual_yes_real_mac'],'NOT_VERIFIED')
    def test_16_r10_source_digest(self):
        self.assertEqual(e.sha_file(ROOT.parent/d.REFERENCES[0]),'32e7889c857ad67315a9990e912f6836a12da9a1f19a8a9e90d4c1c0a74e8291')
    def test_17_r9_source_digest(self):
        self.assertEqual(e.sha_file(ROOT.parent/d.REFERENCES[1]),'0f6a4c533de8ce827666175b583d3271c84677241cf622c10dd4899384292072')
    def test_18_r10_positive_gate(self):
        s=(ROOT.parent/d.REFERENCES[0]).read_text()
        for required in ('PASS_COMPLETED_FIREFOX_HEADLESS','PASS_DRAINED_AFTER_SPIDER_AND_AJAX',
                         "c['ajax_in_scope_result_count']>0", "t['pids_denied']==0"):
            self.assertIn(required,s)
    def test_19_r9_read_only_message(self):self.assertIn("('core','view','message')",(ROOT.parent/d.REFERENCES[1]).read_text())
    def test_20_manual_tokens(self):self.assertEqual(c.MANUAL,('READONLY','APPLY','256','384','LAB','SNAPSHOT','YES'))
    def test_21_no_auto_yes(self):
        source=(ROOT/'r21_driver.py').read_text()
        self.assertNotIn('communicate(input=',source);self.assertNotIn('sendline(',source)
    def test_22_no_active_scan(self):self.assertIs(d.integrity()['active_scan'],False)
    def test_23_no_remote_tty(self):
        import contextlib
        with tempfile.TemporaryFile() as x:
            # This runner is deliberately not allowed to perform a lab action here.
            with mock.patch.object(d.os,'isatty',return_value=False):
                with self.assertRaisesRegex(ValueError,'REAL_OPERATOR_TTY_REQUIRED'):
                    d.run_parent('paired-diagnostic')
    def test_24_no_remote_audit_tty(self):
        with mock.patch.object(d.os,'isatty',return_value=False):
            with self.assertRaisesRegex(ValueError,'REAL_OPERATOR_TTY_REQUIRED'):
                d.run_parent('remote-audit')
    def test_25_audit_does_not_promote(self):self.assertEqual(d.evidence_audit()['production'],'BLOCKED/NO-GO')
    def test_26_no_stage_open(self):self.assertEqual(d.evidence_audit()['stage71'],'NOT_OPENED')
    def test_27_readiness_unchanged(self):self.assertIn('r20_driver.py',(ROOT/'r21_driver.py').read_text())
    def test_28_verify_trial_missing_values(self):
        with self.assertRaisesRegex(ValueError,'EXPLICIT_OFFLINE_PROOF_REQUIRED'):
            d.main(['--mode','verify-trial'])
    def test_29_not_with_fake_zap(self):self.assertNotIn('urllib.request',(ROOT/'r21_driver.py').read_text())
    def test_30_no_ssh(self):self.assertNotIn('ssh ',(ROOT/'r21_driver.py').read_text())


class TestPositive(unittest.TestCase):
    def test_31_true_B_synthetic(self):
        s,p=synthetic();v=c.validate_trial(s,'B',1,p)
        self.assertEqual(v['admission'],'OFFLINE_CONTRACT_SATISFIED_NOT_LAB_ADMISSION')
    def test_32_true_A_synthetic(self):
        s,p=synthetic('A');self.assertEqual(c.validate_trial(s,'A',1,p)['arm'],'A')
    def test_33_A_denials_allowed_local_fixture(self):
        s,p=synthetic('A');s['checks']['v75_container_pid_numeric_after']['pids_denied']=2
        self.assertEqual(c.validate_trial(s,'A',1,p)['arm'],'A')
    def test_34_B_denials_refused(self):
        s,p=synthetic();s['checks']['v75_container_pid_numeric_after']['pids_denied']=1
        with self.assertRaisesRegex(ValueError,'B_POSITIVE_PID_DENIAL'):c.validate_trial(s,'B',1,p)
    def test_35_three_verified_messages(self):s,p=synthetic();self.assertEqual(c.validate_trial(s,'B',1,p)['message_ids_verified'],3)
    def test_36_single_in_scope_result(self):
        s,p=synthetic(count=1)
        self.assertEqual(c.validate_trial(s,'B',1,p)['message_ids_verified'],1)
    def test_37_approved_methods(self):
        for method in ('GET','HEAD','POST'):
            self.assertEqual(c.resolve_message({'result_id':1,'message':{'id':1,'requestHeader':method+' http://day03-target:8080/a HTTP/1.1'}})[0],'1')
    def test_38_unicode_not_allowed(self):
        with self.assertRaises(ValueError):c.resolve_message({'result_id':1,'message':{'id':1,'requestHeader':'GET http://example.com/ HTTP/1.1'}})
    def test_39_legacy_pass_without_raw_url_rejected(self):
        s,p=synthetic()
        with self.assertRaisesRegex(ValueError,'INDEPENDENT_URL_MESSAGE_PROOFS_MISSING'):c.validate_trial(s,'B',1)
    def test_40_output_no_http_url(self):
        s,p=synthetic()
        self.assertNotIn('http:',json.dumps(c.validate_trial(s,'B',1,p)))


class TestPhaseOrdering(unittest.TestCase):
    def test_131_first_passive_missing(self):
        s,proofs=synthetic()
        s['api_trace']=[entry for entry in s['api_trace'] if entry['operation']!='pscan.view.recordsToScan']
        with self.assertRaises(ValueError):c.validate_trial(s,'B',1,proofs)
    def test_132_first_passive_after_ajax(self):
        s,proofs=synthetic()
        trace=s['api_trace']
        entries=[entry for entry in trace if entry['operation']=='pscan.view.recordsToScan']
        trace[:]=[entry for entry in trace if entry['operation']!='pscan.view.recordsToScan']
        trace.insert(-3,entries[0]);trace.append(entries[1])
        with self.assertRaisesRegex(ValueError,'PHASE_ORDER_UNVERIFIED'):c.validate_trial(s,'B',1,proofs)
    def test_133_results_before_ajax(self):
        s,proofs=synthetic()
        trace=s['api_trace']
        a=next(i for i,x in enumerate(trace) if x['operation']=='ajaxSpider.action.scan')
        b=next(i for i,x in enumerate(trace) if x['operation']=='ajaxSpider.view.results')
        trace[a],trace[b]=trace[b],trace[a]
        with self.assertRaisesRegex(ValueError,'PHASE_ORDER_UNVERIFIED'):c.validate_trial(s,'B',1,proofs)
    def test_134_first_passive_then_second_after_messages(self):
        s,proofs=synthetic()
        self.assertEqual(c.validate_trial(s,'B',1,proofs)['second_passive'],'PASS')


class TestMatrix(unittest.TestCase):
    def test_41_empty_matrix(self):self.assertEqual(c.matrix_gate([])['missing'],24)
    def test_42_historical_four_ambiguous(self):
        cells=[{'replicate':1,'arm':'A','role':role,'budget_verified':True,'sandbox_verified':False,
                'pid_denial':'UNKNOWN','outcome':'UNKNOWN','quiescence':'UNKNOWN'} for role in c.ROLES]
        v=c.matrix_gate(cells);self.assertEqual((v['present'],v['missing'],v['unknown']),(4,20,4))
    def test_43_one_cell(self):
        v=c.matrix_gate([{'replicate':1,'arm':'A','role':'WEBDRIVER'}]);self.assertEqual(v['missing'],23)
    def test_44_duplicates_rejected(self):
        c1={'replicate':1,'arm':'A','role':'WEBDRIVER'}
        with self.assertRaisesRegex(ValueError,'DUPLICATE_CELL'):c.matrix_gate([c1,c1])
    def test_45_unknown_role_rejected(self):
        with self.assertRaisesRegex(ValueError,'KEY_INVALID'):c.matrix_gate([{'replicate':1,'arm':'A','role':'UNKNOWN'}])
    def test_46_invalid_budget_rejected(self):
        with self.assertRaisesRegex(ValueError,'KEY_INVALID'):c.matrix_gate([{'replicate':1,'arm':'C','role':'WEBDRIVER'}])
    def test_47_no_bool_rep(self):
        with self.assertRaisesRegex(ValueError,'KEY_INVALID'):c.matrix_gate([{'replicate':True,'arm':'A','role':'WEBDRIVER'}])
    def test_48_full_synthetic_complete_only(self):
        a=[{'replicate':r,'arm':arm,'role':role,'budget_verified':True,'sandbox_verified':True,
            'pid_denial':'ZERO','outcome':'PASS','quiescence':'DRAINED'}
           for r in (1,2,3) for arm in c.ARMS for role in c.ROLES]
        v=c.matrix_gate(a)
        self.assertEqual(v['admission'],'OBSERVATIONS_COMPLETE_NOT_PRODUCTION')
        self.assertEqual(v['production'],'BLOCKED/NO-GO')
    def test_49_not_24_production(self):
        self.assertEqual(c.matrix_gate([])['production'],'BLOCKED/NO-GO')


class TestUntrustedMessages(unittest.TestCase):
    pass

# Many diverse adversarial message IDs / request lines tested independently.
BAD_URLS = [
 'https://day03-target:8080/', 'http://example.org/', 'http://day03-target:80/',
 'http://day03-target/', 'http://user:pass@day03-target:8080/',
 'http://day03-target:8080/#frag', 'http://day03-target.evil:8080/',
 'http://day03-target:8080.evil/', 'http://127.0.0.1:8080/',
 'http://day03-target:8081/', 'http://DAY03-TARGET:8080/',
 'http://day03-target:8080\\evil/', 'http://day03-target.:8080/',
 'http://day03-target:0008080/', 'http://[::1]:8080/',
 'http://day03-target:8080:99/', 'http://day03-target:8080/hello world',
 'file:///etc/passwd','javascript:alert(1)','http://day03-target:8080/\tbad',
]

def make_url_case(url):
    def test(self):
        with self.assertRaises(ValueError):
            c.resolve_message({'result_id':1,'message':{'id':1,
                'requestHeader':'GET '+url+' HTTP/1.1'}})
    return test

for i,url in enumerate(BAD_URLS,start=50):
    setattr(TestUntrustedMessages,'test_%02d_bad_url'%i,make_url_case(url))

BAD_IDS=[0,-1,'0','+1','001','1e2','../2','9999999999',True,False,None,1.0,{},[], '']

def make_id_case(value):
    def test(self):
        with self.assertRaises(ValueError):
            c.resolve_message({'result_id':value,'message':{'id':value,
                'requestHeader':'GET http://day03-target:8080/ HTTP/1.1'}})
    return test

for i,value in enumerate(BAD_IDS,start=70):
    setattr(TestUntrustedMessages,'test_%02d_bad_id'%i,make_id_case(value))

# Extra semantic rejections, each independent negative test.
FIELD_MUTATIONS = [
 (('overall',),'BLOCKED'), (('active_scan',),True),
 (('target',),'http://external/'), (('spider',),'NOT_RUN'),
 (('ajax_spider',),'NOT_RUN'), (('passive',),'NOT_RUN'),
 (('checks','api_ready'),'FAIL'), (('checks','cleanup'),'NOT_RUN'),
 (('checks','git_pinned'),'FAIL'), (('checks','docker_images'),'FAIL'),
 (('checks','internal_docker_network'),'FAIL'),
 (('checks','zap_fixture_context'),'UNKNOWN'),
 (('checks','ajax_in_scope_result_count'),0),
 (('checks','ajax_number_of_results'),0),
 (('checks','ajax_observed_running'),False),
 (('checks','ajax_browser'),'chrome'),
 (('checks','v75_ab','pid_budget'),256),
 (('checks','v75_container_pid_numeric_after','pids_max'),256),
 (('checks','v75_container_pid_numeric_after','seccomp'),0),
 (('checks','v75_container_pid_numeric_after','no_new_privs'),0),
 (('checks','ajax_diagnostic','ajax_status_history'),['running']),
 (('checks','ajax_diagnostic','scan_started_api'),'FAIL'),
 (('checks','ajax_diagnostic','real_webdriver_session_probe','webdriver_session_created'),False),
 (('checks','ajax_diagnostic','real_webdriver_session_probe','fixture_navigation_confirmed'),False),
 (('checks','ajax_diagnostic','r9_ajax_message_id_lookup','resolved'),0),
 (('checks','ajax_diagnostic','r9_ajax_message_id_lookup','method'),'FAKE'),
 (('production',),'READY'),(('day04',),'RUN'),(('stage71',),'OPENED'),
]


def make_field_case(path,value):
    def test(self):
        s,p=mutate_status(path,value)
        with self.assertRaises(ValueError):c.validate_trial(s,'B',1,p)
    return test

for i,(path,value) in enumerate(FIELD_MUTATIONS,start=85):
    setattr(TestUntrustedMessages,'test_%03d_mutated_trial'%i,make_field_case(path,value))

class TestAdditionalAttacks(unittest.TestCase):
    def test_114_no_messages(self):
        s,p=synthetic()
        with self.assertRaises(ValueError):c.validate_trial(s,'B',1,[])
    def test_115_duplicate_message_id(self):
        s,p=synthetic();p[1]=copy.deepcopy(p[0]);
        with self.assertRaises(ValueError):c.validate_trial(s,'B',1,p)
    def test_116_message_id_mismatch(self):
        s,p=synthetic();p[0]['message']['id']='100';
        with self.assertRaises(ValueError):c.validate_trial(s,'B',1,p)
    def test_117_missing_request_header(self):
        s,p=synthetic();p[0]['message'].pop('requestHeader')
        with self.assertRaises(ValueError):c.validate_trial(s,'B',1,p)
    def test_118_message_dict_not_list(self):
        s,p=synthetic();
        with self.assertRaises(ValueError):c.validate_trial(s,'B',1,{})
    def test_119_duplicate_url_with_distinct_ids(self):
        s,p=synthetic();p[1]['message']['requestHeader']=p[0]['message']['requestHeader']
        with self.assertRaises(ValueError):c.validate_trial(s,'B',1,p)
    def test_120_missing_trace_second_passive(self):
        s,p=synthetic();s['api_trace'].pop()
        with self.assertRaises(ValueError):c.validate_trial(s,'B',1,p)
    def test_121_missing_message_trace(self):
        s,p=synthetic();s['api_trace']=[x for x in s['api_trace'] if x['operation']!='core.view.message']
        with self.assertRaises(ValueError):c.validate_trial(s,'B',1,p)
    def test_122_only_scan_start(self):
        s,p=synthetic();s['api_trace']=[x for x in s['api_trace'] if x['operation']!='ajaxSpider.view.results']
        with self.assertRaises(ValueError):c.validate_trial(s,'B',1,p)
    def test_123_reversed_status(self):
        s,p=synthetic();s['checks']['ajax_diagnostic']['ajax_status_history']=['stopped','running']
        with self.assertRaises(ValueError):c.validate_trial(s,'B',1,p)
    def test_124_wrong_rep(self):
        s,p=synthetic();
        with self.assertRaises(ValueError):c.validate_trial(s,'B',2,p)
    def test_125_wrong_arm(self):
        s,p=synthetic();
        with self.assertRaises(ValueError):c.validate_trial(s,'A',1,p)
    def test_126_wrong_R8_gate_not_overridden(self):
        self.assertIn('R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE', (ROOT/'README_RU.md').read_text())
    def test_127_no_local_overwrite_from_extract(self):
        self.assertIn("target.open('xb')",(ROOT/'r21_driver.py').read_text())
    def test_128_active_no_env(self):
        self.assertNotIn('CYBERSEC_SKIP',(ROOT/'r21_driver.py').read_text())
    def test_129_no_claim_of_real_e2e(self):
        self.assertEqual(d.integrity()['new_ubuntu_r21_e2e'],'NOT_RUN')
    def test_130_count(self):
        self.assertEqual(len(c.ROLES)*len(c.ARMS)*3,24)

if __name__ == '__main__':unittest.main()
