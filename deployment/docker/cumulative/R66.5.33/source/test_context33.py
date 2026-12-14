import pathlib,tempfile,unittest,os
from staging33 import stage
from context33 import validate
ROOT=pathlib.Path(__file__).parent
class ContextTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.p=pathlib.Path(self.tmp.name)/'context'; stage(ROOT,self.p)
    def test_valid(self): self.assertEqual(validate(self.p)['build'],'NOT_RUN')
    def test_extra(self):
        (self.p/'extra').touch()
        with self.assertRaises(ValueError): validate(self.p)
    def test_missing(self):
        (self.p/'doctor.py').unlink()
        with self.assertRaises(ValueError): validate(self.p)
    def test_tamper(self):
        p=self.p/'doctor.py'; p.chmod(0o600); p.write_text('changed'); p.chmod(0o400)
        with self.assertRaises(ValueError): validate(self.p)
    def test_symlink(self):
        p=self.p/'doctor.py'; p.unlink(); p.symlink_to(ROOT/'doctor.py')
        with self.assertRaises(OSError): validate(self.p)
    def test_hardlink(self):
        os.link(self.p/'doctor.py',pathlib.Path(self.tmp.name)/'alias')
        with self.assertRaises(ValueError): validate(self.p)
    def test_mode(self):
        self.p.chmod(0o755)
        with self.assertRaises(ValueError): validate(self.p)
    def test_fifo(self):
        p=self.p/'doctor.py'; p.unlink(); os.mkfifo(p,0o400)
        with self.assertRaises(ValueError): validate(self.p)
