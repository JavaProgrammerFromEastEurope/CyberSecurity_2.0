import unittest
from dataclasses import replace
import test_domain
from verifier import Context,review
import fixture_registry as f
class Tests(unittest.TestCase):
 def setUp(self):
  x=test_domain.Tests();x.setUp();self.x=x
  self.c=Context('alpha','test-signer',10,f.h(x.raw),f.h(x.a),f.h(x.r),f.h(x.l),x.args['expected'])
  self.s=dict(policy=x.raw,domain_signature=x.sig,authorization=x.a,registry=x.r,lifecycle=x.l,**{k:v for k,v in x.args.items() if k!='expected'})
 def reject(self,**kw):
  with self.assertRaises(ValueError): review(self.c,{**self.s,**kw})
 def test_valid(self): self.assertEqual(review(self.c,self.s)['result'],'PASS')
 def test_denial(self): self.assertEqual(review(self.c,self.s)['production'],'BLOCKED/NO-GO')
 def test_trust(self): self.assertEqual(review(self.c,self.s)['independent_trust'],'NOT_ESTABLISHED')
 def test_claim(self): self.reject(result=b'PASS')
 def test_pin_override(self): self.reject(pin=b'fake')
 def test_source(self): self.reject(source=b'changed')
 def test_artifact(self): self.reject(artifact=b'changed')
 def test_signature(self): self.reject(signature=bytes(64))
 def test_domain_signature(self): self.reject(domain_signature=bytes(64))
 def test_registry(self): self.reject(registry=b'{}')
 def test_missing(self):
  with self.assertRaises(ValueError): review(self.c,{k:v for k,v in self.s.items() if k!='manifest'})
 def test_domain(self):
  with self.assertRaises(ValueError): review(replace(self.c,domain='beta'),self.s)
 def test_time(self):
  with self.assertRaises(ValueError): review(replace(self.c,at=20),self.s)
 def test_type(self): self.reject(source=bytearray(b'x'))
 def test_readonly(self):
  before=self.s.copy();r=review(self.c,self.s);self.assertEqual(before,self.s);self.assertEqual(r,review(self.c,self.s))
if __name__=='__main__': unittest.main(verbosity=2)
