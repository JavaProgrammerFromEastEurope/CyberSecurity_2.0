import unittest, copy, tempfile, pathlib, hashlib, json
from verify import EXPECTED, check_config, verify_blob, ROOT
class Tests(unittest.TestCase):
    def test_config(self): check_config(json.loads((ROOT/'compose.json').read_text()))
    def test_drift(self):
        for key in EXPECTED['services']['doctor']:
            with self.subTest(key=key):
                c=copy.deepcopy(EXPECTED); del c['services']['doctor'][key]
                with self.assertRaises(ValueError): check_config(c)
    def test_privileged(self):
        c=copy.deepcopy(EXPECTED); c['services']['doctor']['privileged']=True
        with self.assertRaises(ValueError): check_config(c)
    def test_blob(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d); b=root/'blobs'/'sha256'; b.mkdir(parents=True)
            digest=hashlib.sha256(b'abc').hexdigest(); p=b/digest; p.write_bytes(b'abc'); desc={'digest':'sha256:'+digest,'size':3}
            self.assertTrue(verify_blob(root,desc)); p.write_bytes(b'abd')
            with self.assertRaises(ValueError): verify_blob(root,desc)
    def test_invalid_descriptor(self):
        with self.assertRaises(ValueError): verify_blob(ROOT,{'digest':'sha256:../x','size':1})
    def test_pin(self): self.assertRegex((ROOT/'Dockerfile').read_text().splitlines()[0],r'@sha256:[0-9a-f]{64}$')
