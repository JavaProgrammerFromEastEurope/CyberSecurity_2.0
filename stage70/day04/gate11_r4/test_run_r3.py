import io
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile
import raw_recovery as raw
import run_r3 as r

class Controller(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve()
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z:z.writestr('fixture',b'fixture')
        self.data=b.getvalue();self.pin=raw.Pin(len(self.data),raw.sha(self.data))
    def test_exact_resolution_not_filename(self):
        (self.root/'renamed.zip').write_bytes(self.data)
        self.assertEqual(r.find_exact(self.root,self.pin,'original.zip'),self.data)
    def test_wrong_digest(self):
        (self.root/'original.zip').write_bytes(b'x'*len(self.data))
        with self.assertRaisesRegex(ValueError,'EXACT_DEPENDENCY_NOT_FOUND'):r.find_exact(self.root,self.pin)
    def test_symlink_not_accepted(self):
        q=self.root/'target';q.write_bytes(self.data);(self.root/'alias.zip').symlink_to(q)
        with self.assertRaises(ValueError):r.find_exact(self.root,self.pin)
    def test_capture_nonzero(self):
        result=r.run_capture([sys.executable,'-c','import sys;print("out");print("err",file=sys.stderr);sys.exit(4)'],self.root,'test',5)
        self.assertEqual(result,{'classification':'EXIT','exitcode':4});self.assertEqual((self.root/'test.stdout').read_bytes(),b'out\n');self.assertEqual((self.root/'test.stderr').read_bytes(),b'err\n')
    def test_timeout(self):
        result=r.run_capture([sys.executable,'-c','import time;time.sleep(5)'],self.root,'test',.05)
        self.assertEqual(result,{'classification':'TIMEOUT','exitcode':124});self.assertEqual((self.root/'test.exitcode').read_text(),'124\n')

if __name__=='__main__':unittest.main()
