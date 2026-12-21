import copy,io,json,os,sys,unittest,zipfile,tempfile,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import r12_driver as d
import r12_phase_candidate as gate

class R12Test(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.summary,cls.s,cls.sides,cls.nested=d._status_from_evidence(ROOT.parent/d.CURRENT_NAME)
  cls.error=cls.s['error']
 def candidate(self,s=None,rep=1,err=None):
  return gate.r12_temporal_candidate(self.s if s is None else s,rep,self.error if err is None else err)
 def mutate(self,callback):
  s=copy.deepcopy(self.s);callback(s);return s
 def test_01_parent_sha(self):self.assertEqual(d.sha(d.integrity()),d.PARENT_SHA)
 def test_02_evidence_real(self):self.assertEqual(d.digest(ROOT.parent/d.CURRENT_NAME),d.CURRENT_SHA)
 def test_03_sidecars_and_crc(self):self.assertEqual((self.sides,self.nested),(53,53))
 def test_04_r10_still_blocked(self):
  self.assertEqual(self.summary['status'],'BLOCKED');self.assertEqual(len(self.summary['trials']),1)
  self.assertEqual(self.summary['reason'],'R10_NEGATIVE_PID_PROOF_UNVERIFIED_STOP_R1_A')
 def test_05_exact_temporal_candidate(self):
  a=self.candidate();self.assertIsNotNone(a)
  self.assertEqual((a['webdriver_preflight_denial_increments'],a['ajax_running_denial_increments']),(6,3))
  self.assertIs(a['causal_proof'],False)
 def test_06_bad_sha_blocked(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'bad.zip';p.write_bytes(b'fake')
   with self.assertRaisesRegex(ValueError,'SHA256_MISMATCH'):d.audit(p)
 def test_07_b_trial_not_a_candidate(self):
  self.assertIsNone(self.candidate(rep=2))
 def test_08_wrong_error(self):self.assertIsNone(self.candidate(err='Blocked: SOMETHING_ELSE'))
 def test_09_wrong_target(self):self.assertIsNone(self.candidate(self.mutate(lambda s:s.update(target='http://external/'))))
 def test_10_active_scan_rejected(self):self.assertIsNone(self.candidate(self.mutate(lambda s:s.update(active_scan=True))))
 def test_11_prod_status_rejected(self):self.assertIsNone(self.candidate(self.mutate(lambda s:s.update(production='GO'))))
 def test_12_day04_rejected(self):self.assertIsNone(self.candidate(self.mutate(lambda s:s.update(day04='OPENED'))))
 def test_13_wrong_seccomp(self):self.assertIsNone(self.candidate(self.mutate(lambda s:s['checks']['v75_container_pid_numeric_after'].update(seccomp=0))))
 def test_14_wrong_nnp(self):self.assertIsNone(self.candidate(self.mutate(lambda s:s['checks']['v75_container_pid_numeric_after'].update(no_new_privs=0))))
 def test_15_boolean_denial_rejected(self):self.assertIsNone(self.candidate(self.mutate(lambda s:s['checks']['v75_container_pid_numeric_after'].update(pids_denied=True))))
 def test_16_oom_rejected(self):self.assertIsNone(self.candidate(self.mutate(lambda s:s['checks']['v75_container_pid_numeric_after'].update(oom_kill=1))))
 def test_17_missing_cleanup(self):self.assertIsNone(self.candidate(self.mutate(lambda s:s['checks'].update(cleanup='UNKNOWN'))))
 def test_18_orphan_docker(self):
  def set_(s):s['checks']['docker_after_cleanup']['cybersec-day03-zap']['present']=True
  self.assertIsNone(self.candidate(self.mutate(set_)))
 def test_19_missing_webdriver(self):
  self.assertIsNone(self.candidate(self.mutate(lambda s:s['checks']['ajax_diagnostic']['real_webdriver_session_probe'].update(fixture_navigation_confirmed=False))))
 def test_20_ajax_urls_cannot_be_faked(self):
  self.assertIsNone(self.candidate(self.mutate(lambda s:s['checks']['ajax_diagnostic'].update(ajax_number_of_results=1))))
 def test_21_missing_ajaxtime_denials(self):
  def set_(s):
   m=s['checks']['r11_pid_ajax_phase']
   for sm in m['samples']:
    if sm['phase'] in ('AJAX_RUNNING','AJAX_RESULTS','AJAX_STOP','FINISH'):
     sm['pids_events_max']=6
   m['end_denials']=6;m['delta_denials']=6
  self.assertIsNone(self.candidate(self.mutate(set_)))
 def test_22_nonmonotonic_denials(self):
  def set_(s):s['checks']['r11_pid_ajax_phase']['samples'][40]['pids_events_max']=0
  self.assertIsNone(self.candidate(self.mutate(set_)))
 def test_23_false_cgroup(self):
  self.assertIsNone(self.candidate(self.mutate(lambda s:s['checks']['r11_pid_ajax_phase']['samples'][0].update(pids_max=384))))
 def test_24_boolean_cgroup_metric(self):
  self.assertIsNone(self.candidate(self.mutate(lambda s:s['checks']['r11_pid_ajax_phase']['samples'][0].update(pids_current=True))))
 def test_25_missing_phase(self):
  def set_(s):
   m=s['checks']['r11_pid_ajax_phase'];m['samples']=[x for x in m['samples'] if x['phase']!='AJAX_RESULTS'];m['sample_count']=len(m['samples'])
  self.assertIsNone(self.candidate(self.mutate(set_)))
 def test_26_reordered_phases(self):
  def set_(s):s['checks']['r11_pid_ajax_phase']['samples'][-1]['phase']='WEBDRIVER_PREFLIGHT'
  self.assertIsNone(self.candidate(self.mutate(set_)))
 def test_27_monitor_unverified(self):
  self.assertIsNone(self.candidate(self.mutate(lambda s:s['checks']['r11_pid_ajax_phase'].update(status='UNVERIFIED'))))
 def test_28_wrong_replicate(self):
  self.assertIsNone(self.candidate(self.mutate(lambda s:s['checks']['v75_ab'].update(replicate=2))))
 def test_29_missing_pid_denial(self):
  self.assertIsNone(self.candidate(self.mutate(lambda s:s['checks']['v75_container_pid_numeric_after'].update(pids_denied_local=0))))
 def test_30_candidate_not_prod_gate(self):
  self.assertEqual(d.audit(ROOT.parent/d.CURRENT_NAME)['24_cell_gate'],'INCOMPLETE')
  self.assertEqual(d.audit(ROOT.parent/d.CURRENT_NAME)['production'],'BLOCKED/NO-GO')
 def test_31_r10_gate_preserved(self):
  t=(ROOT/'r12_runtime_patch.py').read_text('utf-8')
  self.assertIn("gate(confirmed,'R10_NEGATIVE_PID_PROOF_UNVERIFIED_STOP_'+label)",t)
  self.assertIn('if not confirmed and os.environ.get(',t)
  self.assertNotIn('seccomp=unconfined',t)
  self.assertNotIn('NoNewPrivs=0',t)
 def test_32_driver_safe_modes(self):
  t=(ROOT/'r12_driver.py').read_text('utf-8')
  self.assertIn("if sys.platform!='darwin'",t)
  self.assertIn('R12_HISTORICAL_EVIDENCE_REQUIRED_BEFORE_SSH',t)
 def test_33_full_inherited_review(self):
  # Proves the overlay is actually integrated into the 7-level pinned chain.
  r=subprocess.run([sys.executable,'-B',str(ROOT/'r12_driver.py'),'--mode','review'],cwd=ROOT,capture_output=True,text=True,timeout=100)
  self.assertEqual(r.returncode,0,r.stderr[-2500:])
  self.assertIn('R11] R10 original',r.stdout)
  self.assertIn('V75PID_ZAP_FOCUSED_SOURCE_SHA256_PASS',r.stdout)
 def test_34_local_remote_refusal_missing_evidence(self):
  with tempfile.TemporaryDirectory() as td:
   with self.assertRaisesRegex(ValueError,'R12_HISTORICAL_EVIDENCE_REQUIRED_BEFORE_SSH'):
    # Temporarily adjust only path binding in an isolated module scope.
    raw=d.integrity()
    old=d.ROOT
    try:d.ROOT=Path(td);d.run_inner(raw, 'remote-audit')
    finally:d.ROOT=old

if __name__=='__main__':unittest.main(verbosity=2)
