import json,pathlib,subprocess,sys,unittest
import watchdog as w
ROOT=pathlib.Path(__file__).resolve().parents[1]
class Tests(unittest.TestCase):
 def run_case(self,mode):
  p=subprocess.run([sys.executable,'-B','-W','error::ResourceWarning','-W','error::DeprecationWarning',str(ROOT/'watchdog.py'),'local',mode],capture_output=True,timeout=15)
  self.assertEqual(p.returncode,0,p.stderr.decode());self.assertEqual(p.stderr,b'');d=json.loads(p.stdout);self.assertTrue(d['group_gone']);self.assertEqual(d['lab_admission'],'BLOCKED');self.assertEqual(d['pid_os_enforcement'],'NOT_VERIFIED');return d
 def test_good(self):
  d=self.run_case('good');self.assertTrue(d['fixture']['marker_received']);self.assertTrue(d['fixture']['listener_closed']);self.assertEqual(d['fixture']['ledger'],['COMPLETE',1,1])
 def test_no_auth(self):
  d=self.run_case('unauthorized');self.assertFalse(d['fixture']['marker_received']);self.assertEqual(d['fixture']['ledger'],['FAILED',1,1])
 def test_bad_path(self):
  d=self.run_case('wrong_path');self.assertFalse(d['fixture']['marker_received']);self.assertEqual(d['fixture']['meter']['reason'],'SCOPE')
 def test_term(self):
  d=self.run_case('term');self.assertEqual(d['signals'],['SIGTERM']);self.assertEqual(d['exit_code'],-15);self.assertTrue(d['descendant_gone']);self.assertEqual(d['replay'],'REJECTED')
 def test_kill(self):
  d=self.run_case('kill');self.assertEqual(d['signals'],['SIGTERM','SIGKILL']);self.assertEqual(d['exit_code'],-9);self.assertTrue(d['descendant_gone']);self.assertEqual(d['ledger'],['FAILED',1,1])
 def test_os_policy(self):
  d={'pids_max':'384','pids_current':2,'pids_peak':10,'pids_events':{'max':0},'interfaces':['lo'],'ipv4_routes':[],'no_new_privs':'1'};w.verify_os(d)
  for k,v in [('pids_max','max'),('pids_max','256'),('pids_peak',385),('pids_events',{'max':1}),('interfaces',['lo','eth0']),('ipv4_routes',['route']),('no_new_privs','0')]:
   with self.subTest(k=k,v=v),self.assertRaises(ValueError):w.verify_os(dict(d,**{k:v}))
 def test_gate(self):
  p=subprocess.run([sys.executable,str(ROOT/'watchdog.py'),'active-scan'],capture_output=True,timeout=3);self.assertEqual(p.returncode,4);self.assertIn(b'BLOCKED',p.stdout)
 def test_wrong_environment(self):
  try:w.verify_os(w.read_cgroup())
  except (ValueError,OSError):
   p=subprocess.run([sys.executable,str(ROOT/'watchdog.py'),'isolated'],capture_output=True,timeout=5);self.assertEqual(p.returncode,4);self.assertIn(b'BLOCKED',p.stderr)
  else:self.assertEqual(w.read_cgroup()['pids_max'],'384')
