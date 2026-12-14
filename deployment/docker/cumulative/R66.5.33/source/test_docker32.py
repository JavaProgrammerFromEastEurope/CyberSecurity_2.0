import pathlib, subprocess, unittest
class Bootstrap(unittest.TestCase):
    def test_syntax(self):
        subprocess.run(['bash','-n','docker32.sh'],check=True)
    def test_unknown(self):
        self.assertNotEqual(subprocess.run(['bash','docker32.sh','invalid'],capture_output=True).returncode,0)
    def test_repository_contract(self):
        s=pathlib.Path('docker32.sh').read_text()
        for token in ('signed-by=', '9DC858229FC7DD38854AE2D88D81803C0EBFCD88','https://download.docker.com/linux/ubuntu','[ "$consent" = INSTALL ]'):
            self.assertIn(token,s)
