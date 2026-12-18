import unittest
import fixture_registry as f
from authorization import verify
class Tests(unittest.TestCase):
 def setUp(self):
  x=f.Tests(); x.setUp(); self.args=x.args; self.registry=x.raw; self.row=dict(id=x.row['id'],signer='test-signer',scope='LOCAL_SYNTHETIC'); self.life=f.encode(dict(schema='FQ09-LIFECYCLE/1',registry_sha256=f.h(x.raw),keys=[dict(id=x.row['id'],start=10,end=20,status='ACTIVE')]))
 def check(self,rows=None,signer='test-signer',at=10,pin=None,raw=None,**kw):
  p=raw if raw is not None else f.encode(dict(schema='FQ09-AUTHORIZATION/1',registry_sha256=f.h(self.registry),lifecycle_sha256=f.h(self.life),signers=[self.row] if rows is None else rows)); return verify(p,f.h(p) if pin is None else pin,self.registry,f.h(self.registry),self.life,f.h(self.life),at=at,signer=signer,**{**self.args,**kw})
 def test_valid(self): self.assertEqual(self.check()['authorization'],'SYNTHETIC_ALLOWLIST')
 def test_denial(self): self.assertEqual(self.check()['production'],'BLOCKED/NO-GO')
 def test_identity(self): self.assertEqual(self.check()['identity_trust'],'NOT_ESTABLISHED')
 def test_independent(self): self.assertEqual(self.check()['independent_trust'],'NOT_ESTABLISHED')
 def test_wrong_signer(self):
  with self.assertRaises(ValueError): self.check(signer='other')
 def test_scope(self):
  with self.assertRaises(ValueError): self.check(rows=[{**self.row,'scope':'PRODUCTION'}])
 def test_duplicate(self):
  with self.assertRaises(ValueError): self.check(rows=[self.row,self.row])
 def test_missing(self):
  with self.assertRaises(ValueError): self.check(rows=[])
 def test_pin(self):
  with self.assertRaises(ValueError): self.check(pin='0'*64)
 def test_expired(self):
  with self.assertRaises(ValueError): self.check(at=20)
 def test_signature(self):
  with self.assertRaises(ValueError): self.check(signature=bytes(64))
 def test_source(self):
  with self.assertRaises(ValueError): self.check(source=b'other')
 def test_unknown_key(self):
  with self.assertRaises(ValueError): self.check(public_key=bytes(32))
 def test_readonly(self):
  before=(self.row.copy(),self.args.copy(),self.life,self.registry); self.check(); self.assertEqual(before,(self.row,self.args,self.life,self.registry))
 def test_duplicate_json(self):
  with self.assertRaises(ValueError): self.check(raw=b'{"schema":1,"schema":2}')
if __name__=='__main__': unittest.main(verbosity=2)
