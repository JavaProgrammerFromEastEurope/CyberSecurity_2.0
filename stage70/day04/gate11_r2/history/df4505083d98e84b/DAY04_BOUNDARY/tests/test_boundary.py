import base64,copy,json,os,pathlib,subprocess,sys,tempfile,unittest
from unittest.mock import patch
import boundary as b,launcher as l
# Synthetic adapter source, deliberately instrumented. Real Git blob is verified on UTM.
RAW=b'''class ScanContext:
    def __init__(self,*args): pass
class ZapPassiveAdapter:
    def __init__(self,api_url=None,api_key=None): pass
    def run(self,context):
        raise AssertionError('unsafe run')
    def _api(self,component,category,action,params=None):
        raise AssertionError('unsafe api')
    def other(self):
        return 42
class Registry:
    def get(self,name): return ZapPassiveAdapter()
def default_registry(): return Registry()
'''
class BoundaryTests(unittest.TestCase):
    def test_denial_all(self):
        for k in b.OPERATIONS:
            with self.subTest(k=k),self.assertRaisesRegex(PermissionError,'DAY03_MATRIX_INCOMPLETE'):b.deny(k)
    def test_callback_never_called(self):
        for k in b.OPERATIONS:
            with self.assertRaises(PermissionError):b.execute(k,lambda:self.fail('dispatch'))
    def test_unknown(self):
        for x in ('fixture','',None,True,{},'STARTUP'):
            with self.assertRaisesRegex(PermissionError,'UNKNOWN_OPERATION'):b.deny(x)
    def test_exact_blob_pin(self):
        with self.assertRaisesRegex(ValueError,'GIT_BLOB_PIN'):b.candidate(RAW)
    def test_tamper(self):
        with patch.object(b,'BLOB',b.blob(RAW)),self.assertRaises(ValueError):b.candidate(RAW+b'\n')
    def test_methods(self):
        with patch.object(b,'BLOB',b.blob(RAW)):
            p=b.candidate(RAW);self.assertEqual(p.count(b'raise PermissionError'),2);self.assertIn(b'def other(self):\n        return 42',p);self.assertNotIn(b'unsafe api',p)
    def test_missing_method(self):
        with self.assertRaisesRegex(ValueError,'METHOD_SET'):b._transform(b'class ZapPassiveAdapter:\n    def run(self):\n        pass\n')
    def test_missing_class(self):
        with self.assertRaisesRegex(ValueError,'ADAPTER_SHAPE'):b._transform(b'class Other: pass\n')
    def test_duplicate_class(self):
        with self.assertRaisesRegex(ValueError,'ADAPTER_SHAPE'):b._transform(RAW+b'class ZapPassiveAdapter: pass\n')
    def test_duplicate_method(self):
        with self.assertRaisesRegex(ValueError,'METHOD_SHAPE'):b._transform(RAW.replace(b'    def other',b'    def run'))
    def test_decorator(self):
        with self.assertRaisesRegex(ValueError,'METHOD_SHAPE'):b._transform(RAW.replace(b'    def run',b'    @staticmethod\n    def run'))
    def test_probe(self):
        with patch.object(b,'BLOB',b.blob(RAW)):
            v=b.probe(RAW);self.assertEqual(len(v['cases']),9);self.assertEqual(v['io_events'],[]);self.assertEqual(v['scanner_starts'],0);self.assertEqual(v['day03_matrix'],'1/12')
    def test_probe_unexpected_registry_io(self):
        raw=RAW.replace(b'def default_registry(): return Registry()',b'def default_registry():\n    import socket\n    socket.socket()\n    return Registry()')
        with patch.object(b,'BLOB',b.blob(raw)),self.assertRaisesRegex(RuntimeError,'UNEXPECTED_EXEC_OR_NETWORK'):b.probe(raw)
    def test_cli_no_dispatch(self):
        for k in b.OPERATIONS:
            p=subprocess.run([sys.executable,'-B',str(l.ROOT/'launcher.py'),k],capture_output=True,timeout=5);self.assertEqual(p.returncode,4);self.assertIn(b'DAY03_MATRIX_INCOMPLETE',p.stderr)
    def test_wrong_platform(self):
        if sys.platform!='darwin':
            p=subprocess.run([sys.executable,'-B',str(l.ROOT/'launcher.py'),'fixture'],capture_output=True,timeout=5);self.assertEqual(p.returncode,4);self.assertIn(b'MAC_TTY_REQUIRED',p.stderr)
    def test_remote_code(self):
        with self.assertRaisesRegex(ValueError,'REMOTE_CONTRACT'):l.classify(4,{}, {},'unit',l.ROOT)
    def test_restore_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            d=pathlib.Path(td);(d/(l.BASE+'_SOURCE_LT10MB.zip')).write_bytes(b'bad')
            with self.assertRaisesRegex(ValueError,'BASE_PIN'):l.restore(d,d)
    def test_no_production_upgrade(self):
        self.assertEqual(b.GATE['production'],'BLOCKED/NO-GO');self.assertEqual(b.GATE['stage71'],'NOT_OPENED')
if __name__=='__main__':unittest.main()
