import unittest,json,pathlib,os
from qualification27 import source_sbom,historical
import test_integrity
from integrity import CONFIG,MANIFEST
class Integrated(unittest.TestCase):
 def test_diffid_mismatch(self):
    t=test_integrity.Tests(); t.setUp(); self.addCleanup(t.doCleanups)
    c=t.blob({'architecture':'arm64','os':'linux','rootfs':{'type':'layers','diff_ids':['sha256:'+'0'*64]}},CONFIG)
    m=t.blob({'schemaVersion':2,'mediaType':MANIFEST,'config':c,'layers':[t.layer]},MANIFEST)
    t.index['manifests']=[m]; t.put('index.json',t.index); t.s['subjects']=[m['digest']]
    self.assertRaises(ValueError,t.runq)
 def test_sbom(self):
    p=pathlib.Path(__file__).parent; self.assertTrue(source_sbom((p/'source.cdx.json').read_bytes(),p))
 def test_sbom_tamper(self):
    p=pathlib.Path(__file__).parent; s=json.loads((p/'source.cdx.json').read_bytes()); s['components'][0]['hashes'][0]['content']='0'*64
    self.assertRaises(ValueError,source_sbom,json.dumps(s),p)
 def test_historical(self): self.assertEqual(historical(os.environ['HISTORICAL_ZIP']),79)
