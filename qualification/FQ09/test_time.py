import unittest
import hashlib
import test_custody
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from trusted_time import message, verify
class Tests(unittest.TestCase):
 def setUp(self):
  x=test_custody.Tests(); x.setUp(); self.k=Ed25519PrivateKey.generate(); key=self.k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw); t=x.c.at
  self.a=dict(context=x.c,submission=x.s,nonce=x.n,proof=x.p,timestamp=t,time_key=key,expected_time_key_sha256=hashlib.sha256(key).hexdigest(),time_signature=self.k.sign(message(x.c,x.s,x.n,x.p,t)),earliest=t-1,latest=t+1)
 def check(self,**kw): return verify(**{**self.a,**kw})
 def deny(self,**kw):
  with self.assertRaises(ValueError): self.check(**kw)
 def test_valid(self): self.assertEqual(self.check()['result'],'PASS')
 def test_trust(self): self.assertEqual(self.check()['time_trust'],'NOT_ESTABLISHED')
 def test_production_receipt(self): self.assertEqual(self.check()['production'],'BLOCKED/NO-GO')
 def test_production(self): self.deny(mode='PRODUCTION')
 def test_trusted(self): self.deny(mode='TRUSTED')
 def test_missing(self): self.deny(time_signature=None)
 def test_pin(self): self.deny(expected_time_key_sha256='0'*64)
 def test_signature(self): self.deny(time_signature=b'x'*64)
 def test_before(self): self.deny(earliest=self.a['timestamp']+1)
 def test_after(self): self.deny(latest=self.a['timestamp']-1)
 def test_bool(self): self.deny(timestamp=True)
 def test_context(self): self.deny(timestamp=self.a['timestamp']+1)
 def test_nonce(self): self.deny(nonce=b'x'*32)
 def test_same_key(self):
  key=self.a['submission']['public_key']; self.deny(time_key=key,expected_time_key_sha256=hashlib.sha256(key).hexdigest())
 def test_readonly(self):
  before=self.a['submission'].copy(); self.assertEqual(self.check(),self.check()); self.assertEqual(before,self.a['submission'])
if __name__=='__main__': unittest.main(verbosity=2)
