import unittest
from buildqual33 import qualify
class Tests(unittest.TestCase):
    def setUp(self): self.d={'Id':'sha256:'+'a'*64,'Os':'linux','Architecture':'arm64','Config':{'User':'10001:10001','Entrypoint':['python','-B','/opt/doctor.py'],'Cmd':None}}
    def test_good(self): self.assertEqual(qualify([self.d])['build'],'UNVERIFIED')
    def test_arch(self):
        self.d['Architecture']='amd64'
        with self.assertRaises(ValueError): qualify([self.d])
    def test_user(self):
        self.d['Config']['User']='0'
        with self.assertRaises(ValueError): qualify([self.d])
    def test_entry(self):
        self.d['Config']['Entrypoint']=['sh']
        with self.assertRaises(ValueError): qualify([self.d])
    def test_id(self):
        self.d['Id']='latest'
        with self.assertRaises(ValueError): qualify([self.d])
    def test_multiple(self):
        with self.assertRaises(ValueError): qualify([self.d,self.d])
