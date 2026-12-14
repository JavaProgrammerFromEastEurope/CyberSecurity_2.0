import hashlib,io,pathlib,tarfile,tempfile,unittest
from staging33 import stage
from snapshot33 import snapshot,write_snapshot,PINS
class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name); self.p=self.root/'context'; stage(pathlib.Path(__file__).parent,self.p)
    def test_deterministic(self): self.assertEqual(snapshot(self.p),snapshot(self.p))
    def test_members(self):
        with tarfile.open(fileobj=io.BytesIO(snapshot(self.p))) as t:
            self.assertEqual(set(t.getnames()),set(PINS))
            for m in t:
                self.assertTrue(m.isfile())
                with t.extractfile(m) as f: self.assertEqual(hashlib.sha256(f.read()).hexdigest(),PINS[m.name])
    def test_tamper(self):
        p=self.p/'doctor.py'; p.chmod(0o600); p.write_text('changed'); p.chmod(0o400)
        with self.assertRaises(ValueError): snapshot(self.p)
    def test_no_overwrite(self):
        p=self.root/'snapshot.tar'; p.write_bytes(b'old')
        with self.assertRaises(FileExistsError): write_snapshot(self.p,p)
        self.assertEqual(p.read_bytes(),b'old')
    def test_independent_bytes(self):
        raw=snapshot(self.p); (self.p/'doctor.py').unlink()
        with tarfile.open(fileobj=io.BytesIO(raw)) as t:
            with t.extractfile('doctor.py') as f: self.assertEqual(hashlib.sha256(f.read()).hexdigest(),PINS['doctor.py'])
