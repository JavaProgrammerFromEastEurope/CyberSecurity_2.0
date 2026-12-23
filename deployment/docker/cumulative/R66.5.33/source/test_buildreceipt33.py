import unittest
from pathlib import Path
from buildreceipt33 import review,EXPECTED
class ReceiptTests(unittest.TestCase):
 def setUp(self):
  self.raw=Path('accepted_context.tar').read_bytes(); self.i='sha256:'+'a'*64
  self.r={'exit':0,'snapshot_sha256':EXPECTED,'image_id':self.i}
  self.d=[{'Id':self.i,'Os':'linux','Architecture':'arm64','Config':{'User':'10001:10001','Entrypoint':['python','-B','/opt/doctor.py'],'Cmd':None}}]
 def test_valid(self): self.assertEqual(review(self.r,self.d,self.raw)['provenance'],'UNVERIFIED')
 def test_exit(self):
  self.r['exit']=1
  with self.assertRaises(ValueError): review(self.r,self.d,self.raw)
 def test_bool(self):
  self.r['exit']=False
  with self.assertRaises(ValueError): review(self.r,self.d,self.raw)
 def test_id(self):
  self.r['image_id']='sha256:'+'b'*64
  with self.assertRaises(ValueError): review(self.r,self.d,self.raw)
 def test_snapshot(self):
  with self.assertRaises(ValueError): review(self.r,self.d,self.raw+b'x')
 def test_arch(self):
  self.d[0]['Architecture']='amd64'
  with self.assertRaises(ValueError): review(self.r,self.d,self.raw)
