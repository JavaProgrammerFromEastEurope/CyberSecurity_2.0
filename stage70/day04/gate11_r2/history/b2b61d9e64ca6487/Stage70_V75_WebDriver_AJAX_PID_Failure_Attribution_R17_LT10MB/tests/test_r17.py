"""R17 strict read-only source contracts, without Docker/Firefox/ZAP access."""
import copy,io,json,sys,unittest,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import r17_driver,r17_evidence,r16_phase_final

class R17Contracts(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.audit=r17_evidence.inspect_evidence(ROOT.parent/r17_driver.EVIDENCE,deep=True)
  with zipfile.ZipFile(ROOT.parent/r17_driver.EVIDENCE) as z:
   cls.summaries=[r17_evidence.get(z,'EVIDENCE/ZAP_FOCUSED_MAC_V75_PID_AB_'+r[0]+'/V75_AB_SUMMARY.json') for r in r17_evidence.RUNS]
 def test_source_pins(self):self.assertEqual(r17_driver.integrity()['schema'],'stage70-r17-immutable-source-v1')
 def test_parent_sha(self):self.assertEqual(r17_driver.sha(ROOT/'r16_exact.zip'),'e9720525419f23a19907df061b84b35dac55dcebb10d62eaa7bca510a2c496a3')
 def test_original_evidence_sha(self):self.assertEqual(self.audit['sha256'],r17_evidence.PIN)
 def test_zip_crc(self):self.assertEqual(self.audit['outer_entries'],1429)
 def test_nested_zip_crc_sha(self):self.assertEqual((self.audit['integrity']['inner_zips'],self.audit['integrity']['inner_sha256']),(90,90))
 def test_sha256_sums(self):self.assertEqual((self.audit['integrity']['outer_sha256_entries'],self.audit['integrity']['inner_sha256_entries']),(1157,1315))
 def test_two_runs_only(self):self.assertEqual(len(self.audit['runs']),2)
 def test_first_error_category(self):self.assertEqual(self.audit['runs'][0]['vm_error'],'FIREFOX_WEBDRIVER_SESSION_FAILED')
 def test_second_error_category(self):self.assertEqual(self.audit['runs'][1]['vm_error'],'DOCKER_EXEC_API_BRIDGE_FAILED_EXIT_128')
 def test_102_preflight(self):self.assertEqual(self.audit['runs'][0]['r16_post_finalized']['preflight_denials'],102)
 def test_early_stop_does_not_claim_0_ajax(self):self.assertEqual(self.audit['runs'][0]['r16_post_finalized']['ajax_interval_denials'],'NOT_RUN')
 def test_90_ajax(self):self.assertEqual(self.audit['runs'][1]['r16_post_finalized']['ajax_interval_denials'],90)
 def test_0_preflight_in_second(self):self.assertEqual(self.audit['runs'][1]['r16_post_finalized']['preflight_denials'],0)
 def test_two_docker_errors(self):self.assertEqual(len(self.audit['runs'][1]['docker_exit_128']),2)
 def test_docker_categories_unverified(self):self.assertEqual({e['stderr_reason_enum'] for e in self.audit['runs'][1]['docker_exit_128']},{'OTHER_UNVERIFIED'})
 def test_unproven_causality(self):self.assertTrue(all(r['causality']=='NOT_PROVEN' for r in self.audit['runs']))
 def test_matrix_missing_preserved(self):self.assertTrue(all(r['matrix']['counts']['NOT_RUN']==20 for r in self.audit['runs']))
 def test_no_new_b(self):self.assertEqual(self.audit['new_B_384_trials'],0)
 def test_original_r15_unverified_preserved(self):self.assertTrue(all(r['original_r15']=='UNVERIFIED' for r in self.audit['runs']))
 def test_r16_classifier_dependency_is_same_source(self):
  self.assertEqual(r17_driver.sha(ROOT/'r16_phase_final.py'),r17_driver.integrity()['files']['r16_phase_final.py'])
 def test_duplicate_matrix_rejected(self):
  m=copy.deepcopy(self.summaries[0]);m['cells'].append(copy.deepcopy(m['cells'][0]))
  with self.assertRaises(ValueError):r17_evidence.matrix(m)
 def test_missing_budget_rejected(self):
  m=copy.deepcopy(self.summaries[0]);m['budget_b']=512
  with self.assertRaises(ValueError):r17_evidence.matrix(m)
 def test_unknown_role_rejected(self):
  m=copy.deepcopy(self.summaries[0]);m['cells'][0]['role']='ADMIN'
  with self.assertRaises(ValueError):r17_evidence.matrix(m)
 def test_bool_replicate_rejected(self):
  m=copy.deepcopy(self.summaries[0]);m['cells'][0]['replicate']=True
  with self.assertRaises(ValueError):r17_evidence.matrix(m)
 def test_r16_missing_samples_is_unverified(self):self.assertEqual(r16_phase_final.classify({})['status'],'UNVERIFIED')
 def test_bad_evidence_sha_fails_closed(self):
  import tempfile
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'evidence.zip';p.write_bytes(b'bad')
   with self.assertRaises(ValueError):r17_evidence.inspect_evidence(p,deep=False)
 def test_no_pass_for_missing_urls(self):self.assertTrue(all(r['validated_ajax_urls']=='NOT_VERIFIED' for r in self.audit['runs']))
 def test_no_second_passive_pass(self):self.assertTrue(all(r['second_passive']=='NOT_RUN' for r in self.audit['runs']))
 def test_operator_confirmations_not_automated(self):
  script=(ROOT/'Run_Stage70_V75_AJAX_R17.command').read_text()
  for bad in ('printf YES','echo YES','yes |','--assume-yes'):
   self.assertNotIn(bad,script)
 def test_unchanged_gate(self):self.assertEqual(self.audit['production'],'BLOCKED/NO-GO');self.assertEqual(self.audit['stage71'],'NOT_OPENED')
if __name__=='__main__':unittest.main()
