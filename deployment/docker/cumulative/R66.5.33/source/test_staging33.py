import pathlib, tempfile, unittest, shutil
from staging33 import stage
from installer33 import PINS
ROOT=pathlib.Path(__file__).parent
class StagingTests(unittest.TestCase):
    def test_exact_context(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'context'; self.assertEqual(stage(ROOT,p)['staging'],'PASS'); self.assertEqual(set(x.name for x in p.iterdir()),set(PINS))
            self.assertEqual(p.stat().st_mode & 0o777,0o700)
    def test_existing_denied(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(FileExistsError): stage(ROOT,d)
    def test_tamper_denied(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); src=p/'src'; src.mkdir()
            for n in PINS: shutil.copyfile(ROOT/n,src/n)
            (src/'doctor.py').write_text('tamper')
            with self.assertRaises(ValueError): stage(src,p/'out')
            self.assertFalse((p/'out').exists())
    def test_symlink_denied(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); src=p/'src'; src.mkdir()
            for n in PINS: shutil.copyfile(ROOT/n,src/n)
            (src/'doctor.py').unlink(); (src/'doctor.py').symlink_to(ROOT/'doctor.py')
            with self.assertRaises(ValueError): stage(src,p/'out')
