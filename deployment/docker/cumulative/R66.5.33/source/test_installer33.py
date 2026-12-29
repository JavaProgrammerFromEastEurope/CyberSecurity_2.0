import json, pathlib, shutil, tempfile, unittest, zipfile
from installer33 import qualify, evidence, PINS
class Installer(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        for name in PINS: shutil.copyfile(pathlib.Path(__file__).with_name(name),self.root/name)
    def test_valid(self): self.assertEqual(qualify(self.root)['production'],'BLOCKED/NO-GO')
    def test_drift(self):
        (self.root/'compose.json').write_text('{}')
        with self.assertRaises(ValueError): qualify(self.root)
    def test_symlink(self):
        p=self.root/'doctor.py'; p.unlink(); p.symlink_to(pathlib.Path(__file__).with_name('doctor.py'))
        with self.assertRaises(ValueError): qualify(self.root)
    def test_evidence(self):
        out=self.root/'e.zip'; self.assertEqual(evidence(self.root,out),0)
        with zipfile.ZipFile(out) as z: self.assertEqual(json.loads(z.read('report.json'))['runtime'],'NOT_RUN')
    def test_failure_evidence(self):
        (self.root/'doctor.py').unlink(); out=self.root/'e.zip'; self.assertEqual(evidence(self.root,out),1)
        with zipfile.ZipFile(out) as z: self.assertEqual(json.loads(z.read('report.json'))['static_configuration'],'FAIL')
