import unittest
import hashlib
import test_time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from monotonic import message, verify
class Tests(unittest.TestCase):
 def setUp(self):
  t=test_time.Tests(); t.setUp(); k=Ed25519PrivateKey.generate(); key=k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw); d=b'a'*32
  self.a=dict(previous=7,counter=8,previous_digest=d,expected_previous_digest=d,state_key=key,expected_key_sha256=hashlib.sha256(key).hexdigest(),signature=k.sign(message(7,8,d,t.a)),time_args=t.a)
 def check(self,**kw): return verify(**{**self.a,**kw})
 def deny(self,**kw):
  with self.assertRaises(ValueError): self.check(**kw)
 def test_valid(self): self.assertEqual(self.check()['counter'],8)
 def test_trust(self): self.assertEqual(self.check()['monotonic_trust'],'NOT_ESTABLISHED')
 def test_production_receipt(self): self.assertEqual(self.check()['production'],'BLOCKED/NO-GO')
 def test_production(self): self.deny(mode='PRODUCTION')
 def test_hardware(self): self.deny(mode='HARDWARE')
 def test_regression(self): self.deny(counter=6)
 def test_equal(self): self.deny(counter=7)
 def test_gap(self): self.deny(counter=9)
 def test_bool(self): self.deny(previous=True)
 def test_overflow(self): self.deny(previous=2**63-1,counter=2**63)
 def test_previous_pin(self): self.deny(expected_previous_digest=b'b'*32)
 def test_rebound(self): self.deny(previous_digest=b'b'*32,expected_previous_digest=b'b'*32)
 def test_signature(self): self.deny(signature=b'x'*64)
 def test_time(self): self.deny(time_args={**self.a['time_args'],'time_signature':b'x'*64})
 def test_readonly(self):
  before=self.a.copy(); self.assertEqual(self.check(),self.check()); self.assertEqual(before,self.a)
if __name__=='__main__': unittest.main(verbosity=2)
