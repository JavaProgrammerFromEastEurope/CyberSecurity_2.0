import io,zipfile,unittest,importlib.util,pathlib,os
ROOT=pathlib.Path(__file__).resolve().parents[1]
P=ROOT/'r13_r9_crosscheck.py'
spec=importlib.util.spec_from_file_location('r13_r9_crosscheck',P);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
class CrossCheckTests(unittest.TestCase):
 def test_valid_evidence(self):
  e=ROOT.parent/'EVIDENCE(20261127-151621)_R9_ORIGINAL.zip';d=mod.inspect(e)
  self.assertGreaterEqual(d['historic_three_ajax_records_observed'],1)
  self.assertEqual(d['message_id_url_resolution_in_this_evidence'],'NOT_VERIFIED')
 def test_forgery_refused(self):
  from tempfile import TemporaryDirectory
  with TemporaryDirectory() as td:
   p=pathlib.Path(td)/'fake.zip';p.write_bytes(b'wrong')
   with self.assertRaises(ValueError):mod.inspect(p)
 def test_optional_R9_source_mismatch_fails(self):
  from tempfile import TemporaryDirectory
  with TemporaryDirectory() as td:
   p=pathlib.Path(td)/'r9.zip';p.write_bytes(b'fake')
   with self.assertRaises(ValueError):mod.inspect(ROOT.parent/'EVIDENCE(20261127-151621)_R9_ORIGINAL.zip',p)
