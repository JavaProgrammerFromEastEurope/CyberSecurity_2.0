import unittest,sqlite3,os,shutil,multiprocessing,concurrent.futures,subprocess,sys,zipfile,hashlib
from pathlib import Path
from contextlib import closing
import test_receipts
from receipts import consume
from chain import inspect,reconcile,ZERO
from replay import message

def worker(pair): return consume(*pair)
class Chain(test_receipts.Tests):
 def pin(self):
  with closing(sqlite3.connect(self.path)) as c:return inspect(c)
 def args(self,n):
  i=bytes([n])*32
  return {**self.a,'identifier':i,'signature':self.k.sign(message(i,self.a['rollback_args']['checkpoint_pin'],self.a['registry_pin']))}
 def two(self):self.runit();consume(self.path,self.args(2));return self.pin()
 def mutate(self,sql):
  with closing(sqlite3.connect(self.path)) as c:c.execute(sql);c.commit()
 def test_chain(self):
  p=self.two();self.assertEqual(reconcile(self.path,p)['count'],2)
 def test_gap(self):
  p=self.two();self.mutate('DELETE FROM receipt_chain WHERE seq=1')
  with self.assertRaises(ValueError):reconcile(self.path,p)
 def test_order(self):
  p=self.two();self.mutate('UPDATE receipt_chain SET seq=3 WHERE seq=1')
  with self.assertRaises(ValueError):reconcile(self.path,p)
 def test_fork(self):
  p=self.two();self.mutate("UPDATE receipt_chain SET previous='bad' WHERE seq=2")
  with self.assertRaises(ValueError):reconcile(self.path,p)
 def test_rollback(self):
  self.runit();backup=self.path+'.bak';shutil.copyfile(self.path,backup);consume(self.path,self.args(2));p=self.pin();shutil.copyfile(backup,self.path)
  with self.assertRaisesRegex(ValueError,'pinned head mismatch'):reconcile(self.path,p)
 def test_unlinked(self):
  p=self.two();self.mutate('DELETE FROM receipt_chain WHERE seq=2')
  with self.assertRaises(ValueError):reconcile(self.path,p)
 def test_processes(self):
  with concurrent.futures.ProcessPoolExecutor(max_workers=8,mp_context=multiprocessing.get_context('spawn')) as pool:
   r=list(pool.map(worker,[(self.path,self.args(n)) for n in list(range(1,9))*2]))
  self.assertEqual(len(r),16);self.assertEqual(self.pin()[0],8);self.assertEqual(r[:8],r[8:])
 def test_crash_before(self):super().test_crash_before();self.assertEqual(self.pin()[0],1)
 def test_crash_after(self):super().test_crash_after();self.assertEqual(self.pin()[0],1)
 def test_empty_pin(self):
  self.runit()
  with self.assertRaises(ValueError):reconcile(self.path,(0,ZERO))
 def test_packer_home(self):
  home=Path(self.tmp.name);base=home/'Documents'/'Cyber Security 2.0';base.mkdir(parents=True)
  for name,member in [('FQ09_chain_qualification.zip','SHA256SUMS.txt'),('FQ09_Chain_test_Evidence.zip','source_manifest.txt')]:
   p=base/name
   with zipfile.ZipFile(p,'w') as z:z.writestr(member,'fixture')
   (base/(name+'.sha256')).write_text(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+name+'\n')
  r=subprocess.run([sys.executable,str(Path(__file__).with_name('Pack_FQ09_Evidence.py')),'Chain'],env={**os.environ,'HOME':str(home)},capture_output=True,text=True,timeout=15)
  self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(len(list(base.glob('*UPLOAD*.zip'))),1)
if __name__=='__main__':unittest.main(verbosity=2)
