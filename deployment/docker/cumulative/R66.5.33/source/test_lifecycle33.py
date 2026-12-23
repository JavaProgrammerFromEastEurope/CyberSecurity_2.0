import json, pathlib, tempfile, unittest, zipfile
from lifecycle33 import run
class Lifecycle(unittest.TestCase):
    def test_check(self):
        with tempfile.TemporaryDirectory() as d:
            out=pathlib.Path(d)/'e.zip'
            self.assertEqual(run(pathlib.Path(__file__).parent,out,'check'),0)
            with zipfile.ZipFile(out) as z:
                self.assertEqual(json.loads(z.read('report.json'))['production'],'BLOCKED/NO-GO')
    def test_missing(self):
        with tempfile.TemporaryDirectory() as d:
            out=pathlib.Path(d)/'e.zip'
            self.assertEqual(run(d,out,'check'),1)
    def test_denial(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(run(pathlib.Path(__file__).parent,pathlib.Path(d)/'e.zip','install'),1)
