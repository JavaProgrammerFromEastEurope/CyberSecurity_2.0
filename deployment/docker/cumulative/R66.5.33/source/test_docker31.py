import pathlib, subprocess, unittest
class DockerScript(unittest.TestCase):
 def test_syntax(self):
  subprocess.run(['bash','-n','docker31.sh'],check=True)
 def test_unknown_mode(self):
  self.assertNotEqual(subprocess.run(['bash','docker31.sh','invalid'],capture_output=True).returncode,0)
 def test_constraints(self):
  s=pathlib.Path('docker31.sh').read_text()
  for flag in ('--pull=never','--network=none','--read-only','--cap-drop=ALL','--user=10001:10001','--security-opt=no-new-privileges'):
   self.assertIn(flag,s)
