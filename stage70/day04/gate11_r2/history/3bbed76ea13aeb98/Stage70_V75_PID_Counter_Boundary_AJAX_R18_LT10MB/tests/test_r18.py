"""R18 exact historical evidence and strict negative contracts; no live ZAP or Docker."""
from __future__ import annotations
import copy,io,json,sys,tempfile,unittest,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import r18_driver,r18_evidence,r18_phase,r16_phase_final

class R18Contracts(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.m=r18_driver.integrity()
  cls.audit=r18_evidence.inspect_evidence(ROOT.parent/r18_driver.EVIDENCE,deep=True)
  with zipfile.ZipFile(ROOT.parent/r18_driver.EVIDENCE) as z:
   prefix='EVIDENCE/ZAP_FOCUSED_MAC_V75_PID_AB_'+r18_evidence.STAMP+'/'
   cls.summary=json.loads(z.read(prefix+'V75_AB_SUMMARY.json'))
   n=next(n for n in z.namelist() if n.startswith(prefix+'R1_A/') and n.endswith('.zip'))
   with zipfile.ZipFile(io.BytesIO(z.read(n))) as vm:
    sn=next(x for x in vm.namelist() if x.endswith('ZAP_FOCUSED_STATUS.json'))
    cls.status=json.loads(vm.read(sn))
   cls.checks=cls.status['checks']
   cls.raw=cls.checks['r11_pid_ajax_phase']
   cls.rebuilt=r18_phase.report(cls.checks)
 def test_manifest_schema(self):self.assertEqual(self.m['schema'],'stage70-r18-immutable-source-v1')
 def test_exact_parent_sha(self):self.assertEqual(r18_evidence.sha_file(ROOT/'r17_exact.zip'),'b2b61d9e64ca6487bf8a9a8c9e93d2a8fd9c470d2849de94af587a74bd83523f')
 def test_exact_r17_qa_sha(self):self.assertEqual(r18_evidence.sha_file(ROOT.parent/r18_driver.QA),'e512ce9f9dd6fe72cc417d18514747962f1b1ee40a11a561b527f9adb5dddfca')
 def test_evidence_sha(self):self.assertEqual(self.audit['sha256'],r18_evidence.EVIDENCE_SHA)
 def test_1518_entries(self):self.assertEqual(self.audit['archive_entries'],1518)
 def test_95_nested_zip_crc(self):self.assertEqual(self.audit['integrity']['nested_zip_crc'],95)
 def test_95_sidecars(self):self.assertEqual(self.audit['integrity']['nested_zip_sha256'],95)
 def test_1231_external_manifest(self):self.assertEqual(self.audit['integrity']['outer_sha256_entries'],1231)
 def test_1396_inner_manifest(self):self.assertEqual(self.audit['integrity']['inner_sha256_entries'],1396)
 def test_r16_exact_classifier_source(self):self.assertEqual(self.m['files']['r16_phase_final.py'],r18_evidence.sha_file(ROOT/'r16_phase_final.py'))
 def test_original_r15_unverified(self):self.assertEqual(self.checks['r15_pid_browser_phase_boundary']['status'],'UNVERIFIED')
 def test_original_r16_unverified(self):self.assertEqual(r16_phase_final.classify(self.checks)['status'],'UNVERIFIED')
 def test_r18_anomaly_state_unverified(self):self.assertEqual(self.rebuilt['status'],'UNVERIFIED_COUNTER_BOUNDARY_ANOMALY')
 def test_raw_1_preflight(self):self.assertEqual(self.rebuilt['raw_preflight_denials'],1)
 def test_raw_29_ajax(self):self.assertEqual(self.rebuilt['raw_ajax_interval_denials'],29)
 def test_raw_30_total(self):self.assertEqual(self.rebuilt['raw_total_denials'],30)
 def test_boundary_gap_zero(self):self.assertEqual(self.rebuilt['unassigned_boundary_denials'],0)
 def test_one_boundary_anomaly(self):self.assertEqual(len(self.rebuilt['boundary_anomalies']),1)
 def test_boundary_current_259(self):self.assertEqual(self.rebuilt['boundary_anomalies'][0]['pids_current'],259)
 def test_boundary_max_256(self):self.assertEqual(self.rebuilt['boundary_anomalies'][0]['pids_max'],256)
 def test_boundary_phase_ajax(self):self.assertEqual(self.rebuilt['boundary_anomalies'][0]['phase'],'AJAX_RUNNING')
 def test_boundary_ms(self):self.assertEqual(self.rebuilt['boundary_anomalies'][0]['monotonic_ms'],42118)
 def test_no_r16_reclassification(self):self.assertEqual(self.rebuilt['r16_result'],'UNVERIFIED')
 def test_55_samples(self):self.assertEqual(self.rebuilt['samples'],55)
 def test_262_peak(self):self.assertEqual(self.rebuilt['pids_peak_observed'],262)
 def test_webdriver_fixture_not_ajax(self):self.assertEqual(self.rebuilt['webdriver_fixture'],'PASS_DIAGNOSTIC_ONLY')
 def test_browser_process_only(self):self.assertEqual(self.rebuilt['browser_process_presence'],'YES_PROCESS_ONLY')
 def test_ajax_api_not_navigation(self):self.assertEqual(self.rebuilt['ajax_api'],'SCAN_STARTED_RUNNING_NOT_URL_PROOF')
 def test_zero_url_not_accepted(self):self.assertEqual(self.rebuilt['ajax_url_evidence'],'ZERO_RESULTS_NOT_VERIFIED')
 def test_docker_exec_zero(self):self.assertEqual(self.rebuilt['docker_exec_bridge'],'NO_EXIT_OBSERVED')
 def test_second_passive_not_run(self):self.assertEqual(self.audit['second_passive'],'NOT_RUN')
 def test_no_new_B(self):self.assertEqual(self.audit['new_B_384'],'NOT_RUN')
 def test_incomplete_matrix(self):self.assertEqual(self.audit['matrix']['counts'],{'PASS':1,'FAIL':0,'UNKNOWN':3,'NOT_RUN':20})
 def test_stage70_no_go(self):self.assertEqual(self.rebuilt['production'],'BLOCKED/NO-GO')
 def test_causality_not_proven(self):self.assertEqual(self.rebuilt['causality'],'NOT_PROVEN')
 def test_invalid_budget_rejected(self):
  data=copy.deepcopy(self.checks);data['r11_pid_ajax_phase']['samples'][0]['pids_max']=384
  self.assertEqual('UNVERIFIED',r18_phase.report(data)['status'])
 def test_counter_rollback_rejected(self):
  data=copy.deepcopy(self.checks);data['r11_pid_ajax_phase']['samples'][-1]['pids_events_max']=0
  self.assertEqual('UNVERIFIED',r18_phase.report(data)['status'])
 def test_boolean_counter_rejected(self):
  data=copy.deepcopy(self.checks);data['r11_pid_ajax_phase']['samples'][1]['pids_current']=True
  self.assertEqual('UNVERIFIED',r18_phase.report(data)['status'])
 def test_negative_current_rejected(self):
  data=copy.deepcopy(self.checks);data['r11_pid_ajax_phase']['samples'][1]['pids_current']=-1
  self.assertEqual('UNVERIFIED',r18_phase.report(data)['status'])
 def test_wrong_event_delta_rejected(self):
  data=copy.deepcopy(self.checks);data['r11_pid_ajax_phase']['delta_denials']=29
  self.assertEqual('UNVERIFIED',r18_phase.report(data)['status'])
 def test_peak_smaller_than_current_rejected(self):
  data=copy.deepcopy(self.checks);data['r11_pid_ajax_phase']['samples'][3]['pids_peak']=0
  self.assertEqual('UNVERIFIED',r18_phase.report(data)['status'])
 def test_missing_phase_rejected(self):
  data=copy.deepcopy(self.checks);data['r11_pid_ajax_phase']['samples'][0]['phase']='FICTITIOUS'
  self.assertEqual('UNVERIFIED',r18_phase.report(data)['status'])
 def test_duplicate_matrix_rejected(self):
  data=copy.deepcopy(self.summary);data['cells'].append(copy.deepcopy(data['cells'][0]))
  with self.assertRaises(ValueError):r18_evidence.matrix(data)
 def test_extra_matrix_role_rejected(self):
  data=copy.deepcopy(self.summary);data['cells'][0]['role']='OTHER'
  with self.assertRaises(ValueError):r18_evidence.matrix(data)
 def test_matrix_wrong_budget_rejected(self):
  data=copy.deepcopy(self.summary);data['budget_a']=384
  with self.assertRaises(ValueError):r18_evidence.matrix(data)
 def test_matrix_bool_replicate_rejected(self):
  data=copy.deepcopy(self.summary);data['cells'][0]['replicate']=True
  with self.assertRaises(ValueError):r18_evidence.matrix(data)
 def test_invalid_evidence_sha_fails_closed(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'bad.zip';p.write_bytes(b'bad')
   with self.assertRaises(ValueError):r18_evidence.inspect_evidence(p,deep=False)
 def test_no_automatic_manual_confirmation(self):
  runner=(ROOT/'Run_Stage70_V75_AJAX_R18.command').read_text()
  self.assertTrue(all(bad not in runner for bad in ('yes |','printf YES','echo YES','--assume-yes')))
 def test_immutability_and_gate(self):
  self.assertEqual(self.audit['production'],'BLOCKED/NO-GO')
  self.assertEqual(self.audit['day04'],'NOT_RUN')
  self.assertEqual(self.audit['stage71'],'NOT_OPENED')

if __name__=='__main__':unittest.main()
