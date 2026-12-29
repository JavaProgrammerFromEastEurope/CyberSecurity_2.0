import pathlib,tempfile,unittest,zipfile,json
from unittest.mock import patch
from types import SimpleNamespace
from extended33 import main
class Extended(unittest.TestCase):
    def test_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            out=pathlib.Path(d)/'e.zip'
            with patch('extended33.subprocess.run',return_value=SimpleNamespace(returncode=0,stdout=b'ok',stderr=b'')) as p:
                self.assertEqual(main(d,d,out,'fixture'),0)
                self.assertEqual(p.call_count,3)
            with zipfile.ZipFile(out) as z:
                self.assertEqual(len(z.namelist()),8)
                self.assertEqual(json.loads(z.read('report.json'))['production'],'BLOCKED/NO-GO')
    def test_failure(self):
        with tempfile.TemporaryDirectory() as d:
            with patch('extended33.subprocess.run',side_effect=OSError('fixture')):
                self.assertEqual(main(d,d,pathlib.Path(d)/'e.zip','fixture'),1)
