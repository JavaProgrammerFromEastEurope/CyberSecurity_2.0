import unittest
from fq19 import classify,makezip,readzip,manifest,lineage
J={'id':'one','class':'X','tests':['test_a','test_b']}
LOG=b'test_a (__main__.X.test_a) ... ok\ntest_b (__main__.X.test_b) ... ok\n\n'+b'-'*70+b'\nRan 2 tests in 0.001s\n\nOK\n'
class Intake(unittest.TestCase):
    def test_log_inventory(self):
        self.assertTrue(classify(J,0,LOG)[1])
        for log in (LOG.replace(b'test_b',b'test_a'),LOG.replace(b'test_b',b'test_c'),LOG.replace(b'... ok',b'... skipped x',1),LOG.replace(b'Ran 2',b'Ran 1'),LOG+b'warning\n'):
            self.assertFalse(classify(J,0,log)[1])
    def test_negative_rehashed(self):
        for log in (LOG.replace(b'... ok',b'... ERROR',1),LOG.replace(b'... ok',b'... FAIL',1)):
            f=readzip(makezip({'log':log}));manifest(f);self.assertFalse(classify(J,0,f['log'])[1])
        self.assertFalse(classify(J,1,LOG)[1])
    def test_manifest_and_source_pins(self):
        f=readzip(makezip({'a':b'b'}));self.assertEqual(len(manifest(f)),1);f['a']=b'c'
        with self.assertRaises(ValueError):manifest(f)
        with self.assertRaises(ValueError):lineage(makezip({'a':b'b'}),{'chain':[]})
    def test_no_credit_for_missing_runs(self):
        self.assertFalse(classify(J,0,b'')[1]);self.assertEqual(classify(J,124,b'')[0],{'test_a':'UNOBSERVED','test_b':'UNOBSERVED'})
        self.assertFalse(classify(J,124,LOG)[1]);self.assertFalse(classify(J,0,LOG.splitlines()[0])[1])
if __name__=='__main__':unittest.main(verbosity=2)
