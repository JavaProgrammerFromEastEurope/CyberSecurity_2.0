import unittest
import fixture_registry as f
from lifecycle import verify
class Tests(unittest.TestCase):
 def setUp(self):
  fixture=f.Tests(); fixture.setUp(); self.args=fixture.args; self.registry=fixture.raw; self.row=dict(id=fixture.row['id'],start=10,end=20,status='ACTIVE')
 def check(self,at=10,rows=None,**kw):
  p=f.encode(dict(schema='FQ09-LIFECYCLE/1',registry_sha256=f.h(self.registry),keys=[self.row] if rows is None else rows)); return verify(p,f.h(p),self.registry,f.h(self.registry),at=at,**{**self.args,**kw})
 def test_valid(self): self.assertEqual(self.check()['lifecycle'],'ACTIVE')
 def test_denial(self): self.assertEqual(self.check()['production'],'BLOCKED/NO-GO')
 def test_time_trust(self): self.assertEqual(self.check()['time_trust'],'NOT_ESTABLISHED')
 def test_independent(self): self.assertEqual(self.check()['independent_trust'],'NOT_ESTABLISHED')
 def test_before(self):
  with self.assertRaises(ValueError): self.check(9)
 def test_end(self):
  with self.assertRaises(ValueError): self.check(20)
 def test_last(self): self.assertEqual(self.check(19)['lifecycle'],'ACTIVE')
 def test_revoked(self):
  with self.assertRaises(ValueError): self.check(rows=[{**self.row,'status':'REVOKED'}])
 def test_unknown_status(self):
  with self.assertRaises(ValueError): self.check(rows=[{**self.row,'status':'UNKNOWN'}])
 def test_bool_time(self):
  with self.assertRaises(ValueError): self.check(True)
 def test_missing(self):
  with self.assertRaises(ValueError): self.check(rows=[])
 def test_duplicate(self):
  with self.assertRaises(ValueError): self.check(rows=[self.row,self.row])
 def test_signature(self):
  with self.assertRaises(ValueError): self.check(signature=bytes(64))
 def test_source(self):
  with self.assertRaises(ValueError): self.check(source=b'other')
 def test_readonly(self):
  before=(self.registry,self.row.copy(),self.args.copy()); self.check(); self.assertEqual(before,(self.registry,self.row,self.args))
if __name__=='__main__': unittest.main(verbosity=2)
