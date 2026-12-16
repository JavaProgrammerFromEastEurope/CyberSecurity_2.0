import unittest
import test_custody
from hardware import verify, HardwareUnavailable
class Tests(unittest.TestCase):
 def setUp(self):
  x=test_custody.Tests(); x.setUp(); self.args=dict(context=x.c,submission=x.s,nonce=x.n,proof=x.p)
 def check(self,**kw): return verify(**{**self.args,**kw})
 def deny(self,**kw):
  with self.assertRaises(HardwareUnavailable): self.check(**kw)
 def test_valid(self): self.assertEqual(self.check()['result'],'PASS')
 def test_root(self): self.assertEqual(self.check()['hardware_root'],'NOT_ESTABLISHED')
 def test_admission(self): self.assertEqual(self.check()['hardware_admission'],'DENIED')
 def test_production_receipt(self): self.assertEqual(self.check()['production'],'BLOCKED/NO-GO')
 def test_storage(self): self.assertEqual(self.check()['protected_storage'],'NOT_ESTABLISHED')
 def test_trust(self): self.assertEqual(self.check()['independent_trust'],'NOT_ESTABLISHED')
 def test_hardware(self): self.deny(mode='HARDWARE')
 def test_production(self): self.deny(mode='PRODUCTION')
 def test_unknown(self): self.deny(mode='TPM')
 def test_type(self): self.deny(mode=True)
 def test_claim(self): self.deny(hardware_evidence={'attested':True})
 def test_empty(self): self.deny(hardware_evidence=b'')
 def test_signed_claim(self): self.deny(mode='HARDWARE',hardware_evidence=self.args['proof'])
 def test_bad_proof(self):
  with self.assertRaises(ValueError): self.check(proof=b'x'*64)
 def test_readonly(self):
  before=self.args['submission'].copy(); self.assertEqual(self.check(),self.check()); self.assertEqual(before,self.args['submission'])
if __name__=='__main__': unittest.main(verbosity=2)
