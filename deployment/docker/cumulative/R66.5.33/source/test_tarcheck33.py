import unittest,tempfile,pathlib,os
from tarcheck33 import verify
class TestTar(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.p=pathlib.Path(self.tmp.name)/'context.tar'
        self.raw=(pathlib.Path(__file__).parent/'accepted_context.tar').read_bytes(); self.p.write_bytes(self.raw)
    def test_valid(self): self.assertEqual(verify(self.p)['snapshot_integrity'],'PASS')
    def test_tamper(self):
        self.p.write_bytes(b'X'+self.raw[1:]); self.assertRaises(ValueError,verify,self.p)
    def test_truncate(self):
        self.p.write_bytes(self.raw[:-1]); self.assertRaises(ValueError,verify,self.p)
    def test_symlink(self):
        q=self.p.with_name('link'); q.symlink_to(self.p); self.assertRaises(OSError,verify,q)
    def test_hardlink(self):
        os.link(self.p,self.p.with_name('link')); self.assertRaises(ValueError,verify,self.p)
    def test_fifo(self):
        q=self.p.with_name('fifo'); os.mkfifo(q); self.assertRaises(ValueError,verify,q)
