import unittest,json,gzip,hashlib,pathlib
from recovery26 import config,diff_id,cyclonedx_fixture
from verify import EXPECTED
class Recovery(unittest.TestCase):
 def test_config(self): config(json.dumps(EXPECTED))
 def test_bool_type(self):
    x=json.loads(json.dumps(EXPECTED)); x['services']['doctor']['cpus']=True
    self.assertRaises(ValueError,config,json.dumps(x))
 def test_duplicate(self): self.assertRaises(ValueError,config,'{"services":{},"services":{}}')
 def test_plain(self): self.assertTrue(diff_id(b'abc','application/vnd.oci.image.layer.v1.tar','sha256:'+hashlib.sha256(b'abc').hexdigest()))
 def test_gzip(self): self.assertTrue(diff_id(gzip.compress(b'abc'),'application/vnd.oci.image.layer.v1.tar+gzip','sha256:'+hashlib.sha256(b'abc').hexdigest()))
 def test_mismatch(self): self.assertRaises(ValueError,diff_id,b'abc','application/vnd.oci.image.layer.v1.tar','sha256:'+'0'*64)
 def test_limit(self): self.assertRaises(ValueError,diff_id,gzip.compress(b'abc'),'application/vnd.oci.image.layer.v1.tar+gzip','x',2)
 def test_context(self):
    self.assertTrue(pathlib.Path('doctor.py').stat().st_size>0); self.assertEqual(pathlib.Path('.dockerignore').read_text().splitlines(),['*','!Dockerfile','!doctor.py'])
 def test_sbom(self): self.assertEqual(cyclonedx_fixture()['bomFormat'],'CycloneDX')
