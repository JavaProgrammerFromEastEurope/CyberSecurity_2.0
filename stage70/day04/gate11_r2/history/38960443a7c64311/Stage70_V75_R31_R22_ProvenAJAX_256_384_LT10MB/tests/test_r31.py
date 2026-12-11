import contextlib,io,os,subprocess,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import r31_driver as m
class TargetedR31(unittest.TestCase):
 def test_exact_r22_qa_source_not_modified(self):
  x=m.integrity();self.assertEqual(x['r22_exact_sha256'],m.PIN_R22)
 def test_two_real_b384_ajax_pass_and_no_false_day04(self):
  r=m.analyze_evidence()
  self.assertGreaterEqual(r['verified_nested_sidecars'],20)
  self.assertEqual(len(r['successful_b384_ajax_trials']),2)
  self.assertEqual(r['day04'],'NOT_RUN')
  self.assertEqual(r['24_cell_matrix'],'INCOMPLETE')
 def test_remote_requires_real_operator_tty(self):
  cp=subprocess.run([sys.executable,'-B',str(ROOT/'r31_driver.py'),'--mode','remote-audit'],capture_output=True,text=True,stdin=subprocess.DEVNULL,timeout=10)
  self.assertEqual(cp.returncode,4)
  self.assertIn('HUMAN_REAL_TTY_REQUIRED_NO_SSH',cp.stderr)
if __name__=='__main__':unittest.main()
