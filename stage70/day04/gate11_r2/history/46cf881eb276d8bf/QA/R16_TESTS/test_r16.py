import copy,io,json,sys,tempfile,unittest,zipfile
from pathlib import Path
BASE=Path(__file__).resolve().parents[2]
ROOT=BASE/'Stage70_V75_AJAX_Phase_Finalization_R16_LT10MB'
sys.path.insert(0,str(ROOT))
import r16_driver,r16_evidence,r16_phase_final

class R16Contracts(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.result=r16_evidence.inspect_evidence(BASE/r16_driver.EVIDENCE,deep=True)
  with zipfile.ZipFile(BASE/r16_driver.EVIDENCE) as z:
   cls.summary=json.loads(z.read(r16_evidence.SERIES+'V75_AB_SUMMARY.json'))
   cls.checks={arm:r16_evidence.load_status(z,arm)[0]['checks'] for arm in r16_evidence.RUNS}
 def test_01_exact_parent_integrity(self):
  self.assertEqual(r16_driver.integrity()['exact_r15_sha256'],'15de8a7066674f6d667494de5afef670cb3cd99fe7839e4ef8cb34cbb4506c53')
 def test_02_evidence_pin(self):self.assertEqual(self.result['evidence_sha256'],r16_evidence.PIN)
 def test_03_external_zip_crc(self):self.assertEqual(self.result['integrity']['crc_outer_entries'],1278)
 def test_04_nested_zip_and_sha(self):self.assertEqual((self.result['integrity']['inner_zip_crc'],self.result['integrity']['inner_sha256']),(81,81))
 def test_05_sha_sums(self):self.assertEqual((self.result['integrity']['external_sha256sums'],self.result['integrity']['nested_sha256sums']),(1032,1176))
 def test_06_matrix_size(self):self.assertEqual(len(self.result['matrix']['cells']),24)
 def test_07_matrix_incomplete(self):self.assertEqual((self.result['matrix']['classified'],self.result['matrix']['unknown'],self.result['matrix']['missing']),(7,9,8))
 def test_08_no_fake_replicate3(self):
  m=self.result['matrix'];self.assertTrue(all(x['outcome']=='NOT_RUN' for x in m['cells'] if x['replicate']==3))
 def test_09_r1_a_no_ajax_phase(self):
  t=self.result['trials'][0];self.assertEqual(t['r16_post_finalized']['status'],'PREFLIGHT_ONLY_STOP_BEFORE_AJAX');self.assertEqual(t['r16_post_finalized']['ajax_interval_denials'],'NOT_RUN')
 def test_10_r1_a_denials(self):self.assertEqual(self.result['trials'][0]['r16_post_finalized']['preflight_denials'],75)
 def test_11_r1_b_success(self):self.assertTrue(self.result['trials'][1]['second_passive_verified']);self.assertEqual(self.result['trials'][1]['ajax_url_count'],3)
 def test_12_r2_b_success(self):self.assertTrue(self.result['trials'][2]['url_resolution_verified']);self.assertEqual(self.result['trials'][2]['ajax_url_count'],3)
 def test_13_r2_a_split(self):
  p=self.result['trials'][3]['r16_post_finalized'];self.assertEqual((p['preflight_denials'],p['ajax_interval_denials'],p['total_denials']),(2,2,4))
 def test_14_r15_unverified_preserved(self):self.assertTrue(all(t['original_r15']=='UNVERIFIED' for t in self.result['trials']))
 def test_15_no_causal_claim(self):self.assertEqual(self.result['causal_claim'],'NOT_PROVEN')
 def test_16_no_go(self):self.assertEqual((self.result['stage70'],self.result['day04'],self.result['stage71']),('BLOCKED/NO-GO','NOT_RUN','NOT_OPENED'))
 def test_17_denials_B_zero(self):self.assertEqual([self.result['trials'][i]['r16_post_finalized']['total_denials'] for i in [1,2]],[0,0])
 def test_18_browser_presence_only(self):self.assertEqual(self.result['trials'][1]['r16_post_finalized']['browser_process_observed'],'YES_PROCESS_ONLY')
 def test_19_docker_exit_absent(self):self.assertTrue(all(x['r16_post_finalized']['docker_bridge']=='NO_EXIT_OBSERVED' for x in self.result['trials']))
 def test_20_duplicate_cell_refused(self):
  s=copy.deepcopy(self.summary);s['cells'].append(copy.deepcopy(s['cells'][0]))
  with self.assertRaisesRegex(ValueError,'DUPLICATE'):r16_evidence.matrix(s)
 def test_21_missing_not_filled(self):
  s=copy.deepcopy(self.summary);s['cells']=s['cells'][:-1]
  self.assertEqual(r16_evidence.matrix(s)['missing'],9)
 def test_22_unknown_not_inferred(self):
  out=r16_evidence.matrix(self.summary)
  self.assertEqual(sum(x['outcome']=='UNKNOWN' for x in out['cells']),9)
 def test_23_foreign_role_refused(self):
  s=copy.deepcopy(self.summary);s['cells'][0]['role']='EXTERNAL_CLIENT'
  with self.assertRaisesRegex(ValueError,'OUT_OF_SCOPE'):r16_evidence.matrix(s)
 def test_24_tampered_budget_refused(self):
  s=copy.deepcopy(self.summary);s['budget_b']=512
  with self.assertRaisesRegex(ValueError,'BUDGET_CHANGED'):r16_evidence.matrix(s)
 def test_25_non_monotonic_samples_unverified(self):
  c=copy.deepcopy(self.checks['R2_A']);c['r11_pid_ajax_phase']['samples'][2]['monotonic_ms']=0
  self.assertEqual(r16_phase_final.classify(c)['status'],'UNVERIFIED')
 def test_26_corrupt_denials_unverified(self):
  c=copy.deepcopy(self.checks['R2_A']);c['r11_pid_ajax_phase']['end_denials']=999
  self.assertEqual(r16_phase_final.classify(c)['status'],'UNVERIFIED')
 def test_27_spoofed_software_budget_unverified(self):
  c=copy.deepcopy(self.checks['R1_B']);c['r11_pid_ajax_phase']['samples'][4]['pids_max']=256
  self.assertEqual(r16_phase_final.classify(c)['status'],'UNVERIFIED')
 def test_28_invalid_container_pid_unverified(self):
  c=copy.deepcopy(self.checks['R1_B']);c['r11_pid_ajax_phase']['samples'][0]['pids_current']=999
  self.assertEqual(r16_phase_final.classify(c)['status'],'UNVERIFIED')
 def test_29_non_dict_unverified(self):self.assertEqual(r16_phase_final.classify(None)['status'],'UNVERIFIED')
 def test_30_r15_source_unmodified(self):
  with zipfile.ZipFile(ROOT/'r15_exact.zip') as z:self.assertIn('Stage70_V75_AJAX_PID_Phase_Boundary_R15_LT10MB/r15_driver.py',z.namelist())
 def test_31_original_r15_pass_not_production(self):self.assertTrue(all(t['r16_post_finalized']['production']=='BLOCKED/NO-GO' for t in self.result['trials']))
 def test_32_strict_scope(self):
  self.assertTrue(all(t['no_active_scan'] for t in self.result['trials']))
 def test_33_missing_archive_refused(self):
  with tempfile.TemporaryDirectory() as d:
   with self.assertRaisesRegex(ValueError,'SHA256_MISMATCH'):r16_evidence.inspect_evidence(Path(d)/'missing.zip',deep=False)
 def test_34_no_unapproved_extra_role(self):
  s=copy.deepcopy(self.summary);s['cells'][0]['replicate']=4
  with self.assertRaises(ValueError):r16_evidence.matrix(s)
 def test_35_unverifiable_late_sample_doesnt_override(self):
  c=copy.deepcopy(self.checks['R2_B']);c['r11_pid_ajax_phase']['samples'][-1]['pids_events_max']=3
  self.assertEqual(r16_phase_final.classify(c)['status'],'UNVERIFIED')
 def test_36_matched_trials_order(self):self.assertEqual([x['trial'] for x in self.result['trials']],list(r16_evidence.RUNS))

if __name__=='__main__':unittest.main(verbosity=2)
