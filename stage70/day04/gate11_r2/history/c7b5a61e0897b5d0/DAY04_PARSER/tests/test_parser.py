import json,pathlib,sys,tempfile,unittest,os
from unittest.mock import patch
import launcher,remote
class Test(unittest.TestCase):
    def setUp(self):self.marker=(launcher.ROOT/'marker.yaml').read_bytes();self.good={'exit_code':0,'stdout':'All templates validated successfully','stderr':''};self.ver={'exit_code':0,'stdout':'Nuclei v3.11.1','stderr':''}
    def test_pin(self):self.assertEqual(remote.sha(self.marker),remote.TEMPLATE_SHA)
    def test_version(self):self.assertTrue(remote.version_ok(self.ver))
    def test_version_wrong(self):self.assertFalse(remote.version_ok(dict(self.ver,stdout='3.11.10')))
    def test_version_exit(self):self.assertFalse(remote.version_ok(dict(self.ver,exit_code=1)))
    def test_parser(self):self.assertTrue(remote.parser_ok(self.good))
    def test_parser_no_marker(self):self.assertFalse(remote.parser_ok(dict(self.good,stdout='nothing')))
    def test_parser_exit(self):self.assertFalse(remote.parser_ok(dict(self.good,exit_code=1)))
    def test_parser_error(self):self.assertFalse(remote.parser_ok(dict(self.good,stderr='encountered errors while performing template validation')))
    def test_payload_pin(self):
        with self.assertRaises(ValueError):launcher.payload(b'bad')
    def test_payload_compile(self):compile(launcher.payload(self.marker),'remote','exec')
    def test_no_remote_on_wrong_arch(self):
        with patch.object(remote.platform,'machine',return_value='x86_64'),patch.object(remote,'command') as c:
            d,code=remote.run(self.marker);self.assertEqual(code,4);c.assert_not_called()
    def test_real_child(self):
        with tempfile.TemporaryDirectory() as td:
            r=remote.command([sys.executable,'-c','print("hello")'],{},td,5);self.assertEqual(r['exit_code'],0);self.assertEqual(r['stdout'].strip(),'hello')
    def test_real_timeout(self):
        with tempfile.TemporaryDirectory() as td:
            r=remote.command([sys.executable,'-c','import time;time.sleep(3)'],{},td,.1);self.assertEqual(r['exit_code'],124)
    def test_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'x';p.write_bytes(b'wrong');p.chmod(0o600)
            with self.assertRaisesRegex(ValueError,'HASH_MISMATCH'):remote.validate_file(p,remote.BIN_SHA)
    def test_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'x';p.write_bytes(b'x');q=p.with_name('y');q.symlink_to(p)
            with self.assertRaisesRegex(ValueError,'NOT_REGULAR'):remote.validate_file(q,remote.sha(b'x'))
    def test_classify(self):
        d={'classification':'NATIVE_PARSER_ONLY','parser':'PASS','binary_sha256':remote.BIN_SHA,'template_sha256':remote.TEMPLATE_SHA,'architecture':'aarch64','active_scan':'NOT_RUN','nuclei_scan':'NOT_RUN','production':'BLOCKED/NO-GO','lab_admission':'BLOCKED','version':self.ver,'validation':self.good}
        self.assertTrue(launcher.classify(0,json.dumps(d)));self.assertFalse(launcher.classify(4,json.dumps(d)))
        for k in ('binary_sha256','template_sha256','lab_admission','nuclei_scan','production','architecture'):
            self.assertFalse(launcher.classify(0,json.dumps(dict(d,**{k:'bad'}))))
    def test_invalid_json(self):self.assertFalse(launcher.classify(0,b'{}'));self.assertFalse(launcher.classify(0,b'not json'))
if __name__=='__main__':unittest.main()
