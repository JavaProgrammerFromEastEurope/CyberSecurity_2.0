import unittest
import test_rollback
from replay import verify,message,registry_bytes,digest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
class Tests(unittest.TestCase):
 def setUp(self):
  t=test_rollback.Tests();t.setUp();self.r=t.a;self.k=Ed25519PrivateKey.generate();key=self.k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw);i=b'i'*32;p=digest(registry_bytes(()));self.a=dict(rollback_args=self.r,identifier=i,consumed=(),registry_pin=p,replay_key=key,key_pin=digest(key),signature=self.k.sign(message(i,self.r['checkpoint_pin'],p)))
 def check(self,**kw):return verify(**{**self.a,**kw})
 def deny(self,**kw):
  with self.assertRaises(ValueError):self.check(**kw)
 def test_valid(self):self.assertEqual(self.check()['identifier'],self.a['identifier'].hex())
 def test_trust(self):self.assertEqual(self.check()['replay_resistance'],'NOT_ESTABLISHED')
 def test_production_receipt(self):self.assertEqual(self.check()['production'],'BLOCKED/NO-GO')
 def test_production(self):self.deny(mode='PRODUCTION')
 def test_hardware(self):self.deny(mode='HARDWARE')
 def test_consumed(self):
  c=(self.a['identifier'],);p=digest(registry_bytes(c));self.deny(consumed=c,registry_pin=p,signature=self.k.sign(message(c[0],self.r['checkpoint_pin'],p)))
 def test_registry_pin(self):self.deny(registry_pin='0'*64)
 def test_duplicate(self):self.deny(consumed=(b'a'*32,b'a'*32))
 def test_order(self):self.deny(consumed=(b'b'*32,b'a'*32))
 def test_identifier(self):self.deny(identifier=b'x'*32)
 def test_signature(self):self.deny(signature=b'x'*64)
 def test_missing(self):self.deny(signature=None)
 def test_key_pin(self):self.deny(key_pin='0'*64)
 def test_key_separation(self):
  s=self.r['state_args'];t=s['time_args']
  for k in (self.r['anchor_key'],s['state_key'],t['time_key'],t['submission']['public_key']):
   with self.subTest(key=k):self.deny(replay_key=k,key_pin=digest(k))
 def test_readonly(self):
  before=repr(self.a);self.assertEqual(self.check(),self.check());self.assertEqual(before,repr(self.a));self.assertEqual(self.check()['consumption'],'NOT_PERFORMED')
 def test_anchor_time_separation(self):
  k=self.r['state_args']['time_args']['time_key']
  with self.assertRaisesRegex(ValueError,'anchor key separation'):self.check(rollback_args={**self.r,'anchor_key':k,'anchor_pin':digest(k)})
 def test_anchor_evidence_separation(self):
  k=self.r['state_args']['time_args']['submission']['public_key']
  with self.assertRaisesRegex(ValueError,'anchor key separation'):self.check(rollback_args={**self.r,'anchor_key':k,'anchor_pin':digest(k)})
if __name__=='__main__':unittest.main(verbosity=2)
