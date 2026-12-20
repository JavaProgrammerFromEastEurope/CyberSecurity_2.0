import unittest
from dataclasses import replace
import test_verifier
from custody import challenge,verify
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
class Tests(unittest.TestCase):
 def setUp(self):
  x=test_verifier.Tests(); x.setUp(); self.c=x.c; self.s=x.s; self.n=b'n'*32; self.k=x.x.k; self.p=self.k.sign(challenge(self.c,self.s,self.n))
 def check(self,**kw): return verify(**{**dict(context=self.c,submission=self.s,nonce=self.n,proof=self.p),**kw})
 def reject(self,**kw):
  with self.assertRaises(ValueError): self.check(**kw)
 def test_valid(self): self.assertEqual(self.check()['custody'],'POSSESSION_ONLY')
 def test_denial(self): self.assertEqual(self.check()['production'],'BLOCKED/NO-GO')
 def test_storage(self): self.assertEqual(self.check()['protected_storage'],'NOT_ESTABLISHED')
 def test_trust(self): self.assertEqual(self.check()['independent_trust'],'NOT_ESTABLISHED')
 def test_production(self): self.reject(mode='PRODUCTION')
 def test_hardware(self): self.reject(mode='HARDWARE')
 def test_missing(self): self.reject(proof=None)
 def test_wrong_key(self): self.reject(proof=Ed25519PrivateKey.generate().sign(challenge(self.c,self.s,self.n)))
 def test_nonce(self): self.reject(nonce=b'x'*32)
 def test_nonce_size(self): self.reject(nonce=b'x')
 def test_legacy(self): self.reject(proof=self.s['signature'])
 def test_context(self): self.reject(context=replace(self.c,at=11))
 def test_source(self): self.reject(submission={**self.s,'source':b'changed'})
 def test_claim(self): self.reject(submission={**self.s,'protected_storage':b'YES'})
 def test_readonly(self):
  before=self.s.copy(); self.assertEqual(self.check(),self.check()); self.assertEqual(before,self.s)
if __name__=='__main__': unittest.main(verbosity=2)
