import unittest, hashlib
import test_monotonic
from rollback import verify,message
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from monotonic import verify as state_verify
h=lambda b:hashlib.sha256(b).hexdigest()
class Tests(unittest.TestCase):
 def setUp(self):
  t=test_monotonic.Tests();t.setUp();self.s=t.a
  r=state_verify(**self.s);self.k=Ed25519PrivateKey.generate();key=self.k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw);d=bytes.fromhex(r['state_sha256']);p=message(8,d)
  self.a=dict(state_args=self.s,anchor_counter=8,anchor_digest=d,anchor_key=key,anchor_pin=h(key),checkpoint_pin=h(p),signature=self.k.sign(p))
 def check(self,**kw):return verify(**{**self.a,**kw})
 def deny(self,**kw):
  with self.assertRaises(ValueError):self.check(**kw)
 def checkpoint(self,n,d):
  p=message(n,d);return dict(anchor_counter=n,anchor_digest=d,checkpoint_pin=h(p),signature=self.k.sign(p))
 def test_valid(self):self.assertEqual(self.check()['counter'],8)
 def test_trust(self):self.assertEqual(self.check()['rollback_resistance'],'NOT_ESTABLISHED')
 def test_production_receipt(self):self.assertEqual(self.check()['production'],'BLOCKED/NO-GO')
 def test_production(self):self.deny(mode='PRODUCTION')
 def test_hardware(self):self.deny(mode='HARDWARE')
 def test_stale(self):self.deny(**self.checkpoint(9,self.a['anchor_digest']))
 def test_ahead(self):self.deny(**self.checkpoint(7,self.a['anchor_digest']))
 def test_fork(self):self.deny(**self.checkpoint(8,b'x'*32))
 def test_checkpoint_pin(self):self.deny(checkpoint_pin='0'*64)
 def test_anchor_pin(self):self.deny(anchor_pin='0'*64)
 def test_signature(self):self.deny(signature=b'x'*64)
 def test_missing(self):self.deny(signature=None)
 def test_anchor_separation(self):
  key=self.s['state_key'];self.deny(anchor_key=key,anchor_pin=h(key))
 def test_state_pin(self):
  with self.assertRaisesRegex(ValueError,'state key pin'):self.check(state_args={**self.s,'expected_key_sha256':'0'*64})
 def test_state_separation(self):
  for key in (self.s['time_args']['time_key'],self.s['time_args']['submission']['public_key']):
   with self.subTest(key=key),self.assertRaisesRegex(ValueError,'key separation'):self.check(state_args={**self.s,'state_key':key,'expected_key_sha256':h(key)})
 def test_bool(self):self.deny(anchor_counter=True)
 def test_readonly(self):
  before=repr(self.a);self.assertEqual(self.check(),self.check());self.assertEqual(before,repr(self.a))
if __name__=='__main__':unittest.main(verbosity=2)
