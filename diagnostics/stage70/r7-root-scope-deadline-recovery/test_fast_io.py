import io,os,zipfile,tempfile,unittest,hashlib,stat,sys,ast
from pathlib import Path
from unittest.mock import patch
import fast_io as f
D=Path(__file__).parent
class IOTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name)
 def archive(self,contents=None):
  p=self.p/'a.zip'
  with zipfile.ZipFile(p,'w',zipfile.ZIP_STORED) as z:
   for n,b in (contents or {'x':b'hello'}).items():z.writestr(n,b)
  return p
 def pins(self,p):return {p.name:{'bytes':p.stat().st_size,'sha256':f.digest_file(p)}}
 def test_exact(self):
  p=self.archive();self.assertEqual(f.exact(self.p,p.name,self.pins(p)),p.read_bytes())
 def test_bad_sha(self):
  p=self.archive();pins=self.pins(p);pins[p.name]['sha256']='0'*64
  with self.assertRaises(ValueError):f.exact(self.p,p.name,pins)
 def test_bad_size(self):
  p=self.archive();pins=self.pins(p);pins[p.name]['bytes']+=1
  with self.assertRaises(ValueError):f.exact(self.p,p.name,pins)
 def test_symlink(self):
  p=self.archive();q=self.p/'b.zip';q.symlink_to(p)
  with self.assertRaises(OSError):f.exact(self.p,q.name,self.pins(q))
 def test_fifo(self):
  q=self.p/'fifo.zip';os.mkfifo(q)
  with self.assertRaises(ValueError):f.exact(self.p,q.name,{q.name:{'bytes':1,'sha256':'0'*64}})
 def test_crc_even_when_sha_matches(self):
  p=self.archive();p.write_bytes(p.read_bytes().replace(b'hello',b'jello',1))
  with self.assertRaises(ValueError):f.exact(self.p,p.name,self.pins(p))
 def test_duplicate(self):
  p=self.archive()
  import warnings
  with warnings.catch_warnings():
   warnings.simplefilter('ignore',UserWarning)
   with zipfile.ZipFile(p,'a') as z:z.writestr('x',b'other')
  with self.assertRaisesRegex(ValueError,'ZIP_DUPLICATE'):f.exact(self.p,p.name,self.pins(p))
 def test_path(self):
  with self.assertRaisesRegex(ValueError,'PIN_FORMAT'):f.exact(self.p,'../a.zip',{'../a.zip':{'bytes':1,'sha256':'0'*64}})
 def test_drift(self):
  p=self.archive();pins=self.pins(p);real=Path.lstat
  def fake(q):
   s=real(q)
   if q==p:
    from types import SimpleNamespace
    return SimpleNamespace(st_dev=s.st_dev,st_ino=s.st_ino+1,st_size=s.st_size,st_mtime_ns=s.st_mtime_ns,st_ctime_ns=s.st_ctime_ns)
   return s
  with patch.object(Path,'lstat',fake):
   with self.assertRaises(ValueError):f.exact(self.p,p.name,pins)
 def export(self,alter_manifest=False):
  q=self.p/'source';q.write_bytes(b'hello');h={'x':f.sha(b'hello')};m=(h['x']+'  x\n').encode();p=self.archive({'x':b'hello','FINAL_EXPORT_SHA256SUMS.txt':b'wrong' if alter_manifest else m});return p,{'x':q},h,m
 def test_export(self):f.verify_export(*self.export())
 def test_export_manifest(self):
  with self.assertRaisesRegex(ValueError,'EXPORT_MANIFEST_READBACK'):f.verify_export(*self.export(True))
 def test_export_crc(self):
  p,r,h,m=self.export();p.write_bytes(p.read_bytes().replace(b'hello',b'jello',1))
  with self.assertRaises(zipfile.BadZipFile):f.verify_export(p,r,h,m)
 def test_export_source_drift(self):
  p,r,h,m=self.export();r['x'].write_bytes(b'other')
  with self.assertRaisesRegex(ValueError,'EXPORT_READBACK'):f.verify_export(p,r,h,m)
 def test_export_missing(self):
  p,r,h,m=self.export();h['y']='0'*64
  with self.assertRaisesRegex(ValueError,'EXPORT_CRC'):f.verify_export(p,r,h,m)
if __name__=='__main__':unittest.main(verbosity=2)
