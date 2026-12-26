import unittest
import fixture_registry as f
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from signature import DOMAIN
from domain import verify
class Tests(unittest.TestCase):
 def setUp(self):
  x=f.Tests();x.setUp();self.k=Ed25519PrivateKey.generate();p=self.k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw);self.args={**x.args,'public_key':p,'signature':self.k.sign(DOMAIN+x.args['envelope'])};i=f.h(p);self.r=f.encode(dict(schema='FQ09-REGISTRY/1',keys=[dict(id=i,public_key=p.hex())]));self.l=f.encode(dict(schema='FQ09-LIFECYCLE/1',registry_sha256=f.h(self.r),keys=[dict(id=i,start=10,end=20,status='ACTIVE')]));self.a=f.encode(dict(schema='FQ09-AUTHORIZATION/1',registry_sha256=f.h(self.r),lifecycle_sha256=f.h(self.l),signers=[dict(id=i,signer='test-signer',scope='LOCAL_SYNTHETIC')]));self.obj=dict(schema='FQ09-DOMAIN/1',domain='alpha',authorization_sha256=f.h(self.a),registry_sha256=f.h(self.r),lifecycle_sha256=f.h(self.l));self.raw=f.encode(self.obj);self.sig=self.k.sign(b'FQ09-DOMAIN/1\x00'+bytes.fromhex(f.h(self.raw))+bytes.fromhex(self.args['expected']))
 def check(self,**kw): return verify(**{**dict(policy=self.raw,pin=f.h(self.raw),domain='alpha',domain_signature=self.sig,authorization=self.a,authorization_pin=f.h(self.a),registry=self.r,registry_pin=f.h(self.r),lifecycle=self.l,lifecycle_pin=f.h(self.l),at=10,signer='test-signer'),**self.args,**kw})
 def reject(self,**kw):
  with self.assertRaises(ValueError): self.check(**kw)
 def test_valid(self): self.assertEqual(self.check()['domain'],'alpha')
 def test_denial(self): self.assertEqual(self.check()['production'],'BLOCKED/NO-GO')
 def test_independent(self): self.assertEqual(self.check()['independent_trust'],'NOT_ESTABLISHED')
 def test_cross_domain(self): self.reject(domain='beta')
 def test_rebound_domain(self):
  p=f.encode({**self.obj,'domain':'beta'});self.reject(domain='beta',policy=p,pin=f.h(p))
 def test_pin(self): self.reject(pin='0'*64)
 def test_signature(self): self.reject(domain_signature=bytes(64))
 def test_legacy_signature(self): self.reject(domain_signature=self.args['signature'])
 def test_expired(self): self.reject(at=20)
 def test_signer(self): self.reject(signer='other')
 def test_source(self): self.reject(source=b'other')
 def test_registry(self): self.reject(registry_pin='0'*64)
 def test_lifecycle(self): self.reject(lifecycle_pin='0'*64)
 def test_authorization(self): self.reject(authorization_pin='0'*64)
 def test_readonly(self):
  before=(self.raw,self.args.copy(),self.obj.copy());self.check();self.assertEqual(before,(self.raw,self.args,self.obj))
if __name__=='__main__': unittest.main(verbosity=2)
