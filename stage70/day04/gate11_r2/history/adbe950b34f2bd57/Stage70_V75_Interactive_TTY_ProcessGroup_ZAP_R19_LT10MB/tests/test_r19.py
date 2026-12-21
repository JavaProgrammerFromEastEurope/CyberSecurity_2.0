"""Strict R19 local-only tests; no Docker, VM, Active Scan, or operator consent."""
from __future__ import annotations
import hashlib,io,os,signal,subprocess,sys,tempfile,unittest,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import r19_readiness as rd
import r19_terminal as tm
import r19_driver as driver

class TestPinnedLineage(unittest.TestCase):
 def test_01_integrity_exact(self):
  m=driver.integrity();self.assertEqual(m['budgets'],[256,384])
 def test_02_hist_evidence(self):
  d=rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)
  self.assertEqual(d['r1_a']['pid_denials_observed'],0)
  self.assertEqual(d['r1_a']['attempts'],18)
  self.assertEqual(d['r1_a']['elapsed_seconds'],180)
  self.assertEqual(d['last_interrupt_exit'],130)
 def test_03_parent_pinned(self):
  m=driver.integrity();self.assertEqual(rd.sha_file(ROOT/driver.PARENT),m['exact_r18_sha256'])
 def test_04_qa_pinned(self):
  m=driver.integrity();self.assertEqual(rd.sha_file(ROOT.parent/driver.QA),m['exact_r18_qa_sha256'])
 def test_05_evidence_pinned(self):
  self.assertEqual(rd.sha_file(ROOT.parent/driver.EVIDENCE),rd.EVIDENCE_SHA)
 def test_06_terminal_pinned(self):
  m=driver.integrity();self.assertEqual(rd.sha_file(ROOT.parent/driver.TERMINAL),m['terminal_sha256'])
 def test_07_prod_is_blocked(self):
  self.assertEqual(driver.integrity()['production'],'BLOCKED/NO-GO')
 def test_08_day04_not_run(self):
  self.assertEqual(driver.integrity()['day04'],'NOT_RUN')
 def test_09_stage71_not_open(self):
  self.assertEqual(driver.integrity()['stage71'],'NOT_OPENED')
 def test_10_no_active_scan(self):
  self.assertFalse(driver.integrity()['active_scan'])
 def test_11_budgets_pinned(self):
  self.assertEqual(driver.integrity()['budgets'],[256,384])
 def test_12_missing_bad_evidence_sha_refused(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'wrong.zip';p.write_bytes(b'wrong')
   with self.assertRaisesRegex(ValueError,'EVIDENCE_SHA'):rd.investigate(p,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)
 def test_13_parent_zip_crc(self):
  with zipfile.ZipFile(ROOT/driver.PARENT) as z:self.assertIsNone(z.testzip())
 def test_14_qa_zip_crc(self):
  with zipfile.ZipFile(ROOT.parent/driver.QA) as z:self.assertIsNone(z.testzip())
 def test_15_audit_pinned(self):
  m=driver.integrity();self.assertEqual(rd.sha_file(ROOT.parent/driver.AUDIT),m['audit_sha256'])

class TestFailureCategories(unittest.TestCase):
 def test_16_25_no_machine_generated_yes(self):
  txt=(ROOT/'r19_terminal.py').read_text('utf8')
  for bad in ("os.write(master,b'YES",'communicate(input=', 'Popen(input=', 'sendline("YES'):
   self.assertNotIn(bad,txt)
 def test_17_error_not_pid_proof(self):
  r=rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)
  self.assertEqual(r['api_cause'],'UNVERIFIED_NOT_PID_PROOF')
 def test_18_r9_missing_evidence_block(self):
  r=rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)
  self.assertIn('R8_PINNED_EVIDENCE_REQUIRED',r['r9_gate'])
 def test_19_last_quiescence_unverified(self):
  r=rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)
  self.assertEqual(r['last_remote_quiescence'],'UNVERIFIED_AFTER_INTERRUPT')
 def test_20_interruption_not_vm_cleanup_pass(self):
  r=rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)
  self.assertNotEqual(r['last_remote_quiescence'],'PASS')
 def test_21_matrix_still_blocked(self):
  r=rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)
  self.assertEqual(r['matrix'],'BLOCKED_INCOMPLETE')
 def test_22_mac_liveness_unknown(self):
  r=rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)
  self.assertEqual(r['mac_child_liveness'],'UNVERIFIED_NOW')
 def test_23_no_remote_e2e_in_tests(self):
  self.assertNotIn('paired-diagnostic',driver.FILE_NAMES)
 def test_24_missing_tty_block(self):
  with tempfile.TemporaryFile() as f:
   with self.assertRaisesRegex(ValueError,'REAL_OPERATOR_TTY_REQUIRED'):
    tm.check_tty(f.fileno(),f.fileno())
 def test_25_nonpositive_group_refused(self):
  for x in (0,-1,1):
   with self.assertRaises(ValueError):tm.reap_group(x)
 def test_26_refuse_bad_mode_even_before_interactive(self):
  with self.assertRaises(SystemExit):driver.main(['--mode','unsupported'])
 def test_27_readiness_not_run_spider(self):
  r=rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)
  self.assertEqual(r['r1_a']['spider'],'NOT_RUN')
 def test_28_readiness_not_run_ajax(self):
  r=rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)
  self.assertEqual(r['r1_a']['ajax'],'NOT_RUN')
 def test_29_readiness_cleanup_only_completed(self):
  r=rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)
  self.assertEqual(r['r1_a']['cleanup'],'PASS')
  self.assertEqual(r['last_remote_quiescence'],'UNVERIFIED_AFTER_INTERRUPT')
 def test_30_negative_archive_traversal(self):
  with io.BytesIO() as raw:
   with zipfile.ZipFile(raw,'w') as z:z.writestr('../bad','evil')
   with zipfile.ZipFile(io.BytesIO(raw.getvalue())) as z:
    with self.assertRaises(ValueError):rd.checked(z)

class TestMarkerAndSession(unittest.TestCase):
 def test_31_true_marker(self):self.assertTrue(tm.observed(tm.MARKER))
 def test_32_false_marker(self):self.assertFalse(tm.observed(b'NO_QUIESCENCE'))
 def test_33_exact_marker_boundary(self):self.assertFalse(tm.observed(tm.MARKER[:-1]))
 def test_34_bounded_window(self):self.assertEqual(len(tm.marker_window(b'a'*1000,b'b'*1000)),384)
 def test_35_marker_in_tail(self):self.assertTrue(tm.observed(tm.marker_window(b'X'*1000,tm.MARKER)))
 def test_36_cross_chunk_marker(self):
  a=tm.marker_window(b'',tm.MARKER[:20]);b=tm.marker_window(a,tm.MARKER[20:]);self.assertTrue(tm.observed(b))
 def test_37_not_proof_from_partial_string(self):
  self.assertFalse(tm.observed(tm.marker_window(b'',b'REMOTE_POINT_IN_TIME')))
 def test_38_interrupt_code_literal_not_admitted(self):
  self.assertFalse(tm.observed(b'EXIT code=130; BLOCKED'))
 def test_39_no_archived_marker_admission(self):
  self.assertFalse(tm.observed(b'R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE'))
 def test_40_pty_is_own_mode_only(self):
  with tempfile.TemporaryFile() as f:
   with self.assertRaisesRegex(ValueError,'REAL_OPERATOR_TTY_REQUIRED'):
    tm.run_with_pty(['-c','print(0)'],'/', 'review',source_tty_fd=f.fileno(),output_fd=f.fileno())
 def test_41_process_group_termination(self):
  # Synthetic local sleeper only; no SSH, no remote work, no operator prompts.
  proc=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'],start_new_session=True,
                        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  try:
   result=tm.reap_group(proc.pid,grace=.2,max_wait=.2)
   self.assertTrue('SIGTERM' in result['signals'] or result['group'].startswith('ABSENT'))
  finally:
   try:proc.wait(timeout=3)
   except subprocess.TimeoutExpired:
    os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=3)
 def test_42_pty_no_shell_invocation(self):
  text=(ROOT/'r19_terminal.py').read_text()
  self.assertNotIn('shell=True',text)
 def test_43_bounded_reap_killpg(self):
  self.assertIn('os.killpg', (ROOT/'r19_terminal.py').read_text())
 def test_44_stdin_never_logged(self):
  txt=(ROOT/'r19_terminal.py').read_text()
  self.assertNotIn('write_text(data',txt)
 def test_45_r18_immutable_copy(self):
  with zipfile.ZipFile(ROOT/'r18_exact.zip') as z:
   self.assertTrue(any(x.endswith('/r18_driver.py') for x in z.namelist()))
 def test_46_short_source_sha(self):self.assertEqual(len(rd.sha_file(ROOT/'r19_driver.py')),64)
 def test_47_readonly_marker_positive_only(self):
  self.assertNotEqual(tm.MARKER,tm.MISSING_R8)
 def test_48_evidence_parent_crc(self):
  with zipfile.ZipFile(ROOT.parent/driver.EVIDENCE) as z:self.assertEqual(len(rd.checked(z)),185)
 def test_49_original_vm_do_not_claim_success(self):
  r=rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)
  self.assertEqual(r['production'],'BLOCKED/NO-GO')
 def test_50_no_automatic_yes(self):
  self.assertFalse(rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)['terminal_indicators'].get('operator_yes_was_sent',False))
 def test_51_readiness_recovery_requires_new_audit(self):
  p=rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)['readiness_recovery']
  self.assertEqual(p['state'],'BLOCKED_FRESH_POST_INTERRUPT_REMOTE_QUIESCENCE_REQUIRED')
  self.assertFalse(p['retry_authorized'])
  self.assertFalse(p['automatic_operator_yes'])
 def test_52_no_unilateral_timeout_or_restart(self):
  p=rd.investigate(ROOT.parent/driver.EVIDENCE,ROOT.parent/driver.TERMINAL,ROOT.parent/driver.AUDIT)['readiness_recovery']
  self.assertFalse(p['readiness_timeout_extension'])
  self.assertFalse(p['automatic_restart'])
  self.assertEqual(p['original_readiness_timeout_seconds'],180)
  self.assertEqual(p['observed_pid_denials'],0)

if __name__=='__main__':unittest.main()
