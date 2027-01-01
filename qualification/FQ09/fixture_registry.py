import unittest,json,hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from envelope import canonical
from signature import DOMAIN
from registry import verify,identity,load
h=lambda b:hashlib.sha256(b).hexdigest()
def encode(o): return json.dumps(o,sort_keys=True,separators=(',',':')).encode()
class Tests(unittest.TestCase):
 def setUp(self):
  k=Ed25519PrivateKey.generate(); p=k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw); s,a=b'source',b'artifact'; e=canonical(dict(schema='FQ09-ENVELOPE/1',scope='LOCAL_SYNTHETIC',production='BLOCKED/NO-GO',source_sha256=h(s),artifact_sha256=h(a)))
  self.args=dict(envelope=e,expected=h(e),source=s,artifact=a,manifest=(h(a)+'  artifact\n'+h(s)+'  source\n').encode(),public_key=p,signature=k.sign(DOMAIN+e)); self.row=dict(id=identity(p),public_key=p.hex()); self.raw=encode(dict(schema='FQ09-REGISTRY/1',keys=[self.row]))
 def check(self,**kw): return verify(self.raw,h(self.raw),**{**self.args,**kw})
 def reject(self,raw):
  with self.assertRaises(ValueError): load(raw,h(raw))
 def test_valid(self): self.assertEqual(self.check()['key_trust'],'SYNTHETIC_ALLOWLIST')
 def test_denial(self): self.assertEqual(self.check()['production'],'BLOCKED/NO-GO')
 def test_independent(self): self.assertEqual(self.check()['independent_trust'],'NOT_ESTABLISHED')
 def test_identity(self): self.assertEqual(self.check()['key_id'],h(self.args['public_key']))
 def test_unknown(self):
  k=Ed25519PrivateKey.generate(); p=k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
  with self.assertRaises(ValueError): self.check(public_key=p,signature=k.sign(DOMAIN+self.args['envelope']))
 def test_signature(self):
  with self.assertRaises(ValueError): self.check(signature=bytes(64))
 def test_source(self):
  with self.assertRaises(ValueError): self.check(source=b'other')
 def test_pin(self):
  with self.assertRaises(ValueError): load(self.raw,'0'*64)
 def test_duplicate(self): self.reject(encode(dict(schema='FQ09-REGISTRY/1',keys=[self.row,self.row])))
 def test_wrong_identity(self): self.reject(encode(dict(schema='FQ09-REGISTRY/1',keys=[{**self.row,'id':'0'*64}])))
 def test_fields(self): self.reject(encode(dict(schema='FQ09-REGISTRY/1',keys=[{**self.row,'extra':True}])))
 def test_noncanonical(self): self.reject(self.raw+b'\n')
 def test_empty(self): self.reject(encode(dict(schema='FQ09-REGISTRY/1',keys=[])))
 def test_duplicate_json(self): self.reject(b'{"schema":"FQ09-REGISTRY/1","schema":"FQ09-REGISTRY/1","keys":[]}')
 def test_readonly(self):
  before=(self.raw,self.args.copy()); self.check(); self.assertEqual(before,(self.raw,self.args))
if __name__=='__main__': unittest.main(verbosity=2)
