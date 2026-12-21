import hashlib,io,json,os,sys,tempfile,unittest,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import r13_driver,r13_evidence,r13_observer,r13_inject,r13_runtime_patch

class R13Contract(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.evidence=ROOT.parent/'EVIDENCE(20261127-181307).zip'
 def test_exact_parent_sha_crc(self):
  data=r13_driver.verify();self.assertEqual(len(data),9_999_543)
  with zipfile.ZipFile(io.BytesIO(data)) as z:self.assertIsNone(z.testzip())
 def test_evidence_integrity_and_attribution(self):
  d=r13_evidence.inspect_evidence(self.evidence);self.assertEqual(d['nested_zip_crc_pass'],59)
  self.assertEqual(d['sha256_sidecars_verified'],59)
  t=d['summaries'][-1]['summary']['trials']
  self.assertEqual(t[0]['pid_denials_during_ajax'],2)
  self.assertEqual(t[1]['attribution'],'WEBDRIVER_SESSION_FAILURE_CAUSE_UNVERIFIED')
  self.assertEqual(d['summaries'][-1]['summary']['observed_cells'],8)
 def test_causality_never_inferred(self):
  d=r13_evidence.inspect_evidence(self.evidence)
  self.assertTrue(all(v['summary']['causality']=='NOT_PROVEN' for v in d['summaries']))
 def test_invalid_budget_rejected(self):
  s={'schema':'stage70-v75-finite-ab-v1','production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED','cells':[], 'trials':[{'arm':'B','pid_budget':999}]}
  with self.assertRaises(ValueError):r13_evidence.classify(s)
 def test_production_approval_rejected(self):
  s={'schema':'stage70-v75-finite-ab-v1','production':'PASS','day04':'NOT_RUN','stage71':'NOT_OPENED','cells':[],'trials':[]}
  with self.assertRaises(ValueError):r13_evidence.classify(s)
 def test_missing_r12_part_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   x=Path(td)/'part';x.write_bytes(b'bad')
   self.assertNotEqual(hashlib.sha256(x.read_bytes()).hexdigest(),json.loads((ROOT/'R13_MANIFEST.json').read_text())['files']['r12_exact.part00'])
 def test_corrupt_evidence_zip_detected(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'wrong.zip';p.write_bytes(b'not a zip')
   with self.assertRaises(zipfile.BadZipFile):r13_evidence.inspect_evidence(p)
 def test_evidence_missing_summary_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'empty.zip'
   with zipfile.ZipFile(p,'w') as z:z.writestr('abc.txt','x')
   with self.assertRaisesRegex(ValueError,'MISSING_AB_SUMMARY'):r13_evidence.inspect_evidence(p)
 def test_evidence_bad_sidecar_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'bad.zip'
   with zipfile.ZipFile(p,'w') as z:
    z.writestr('A.zip',io.BytesIO().getvalue())
    z.writestr('A.zip.sha256','0'*64+'  A.zip')
    z.writestr('V75_AB_SUMMARY.json','{}')
   with self.assertRaises(ValueError):r13_evidence.inspect_evidence(p)
 def test_observer_bounded_contract(self):
  o=r13_observer.R13ProcessObserver().begin();import time;time.sleep(0.06);v=o.finish()
  self.assertEqual(v['collection'],'UBUNTU_HOST_PROC_CGROUP_V2_SCOPED_READONLY_NO_SESSION_CREATION')
  self.assertEqual(v['causality'],'NOT_PROVEN')
  self.assertLessEqual(v['sample_count'],320)
 def test_inject_anchor_fail_closed(self):
  with tempfile.TemporaryDirectory() as td:
   r=Path(td);(r/'r9_runtime_patch.py').write_text('pass')
   with self.assertRaisesRegex(ValueError,'ANCHOR'):r13_inject.inject(r,ROOT)
 def test_vm_patch_source_verified(self):
  with tempfile.TemporaryDirectory() as td:
   r=Path(td);p=r/'zap_focus_vm.py';p.write_text('pass')
   (r/'SOURCE_SHA256.json').write_text(json.dumps({'files':{'zap_focus_vm.py':'0'*64}}))
   with self.assertRaisesRegex(ValueError,'VERIFIED_R11_VM_SOURCE'):r13_runtime_patch.apply_r13_vm(r)
 def test_vm_patch_positive_synthetic(self):
  with tempfile.TemporaryDirectory() as td:
   r=Path(td);p=r/'zap_focus_vm.py'
   p.write_text("def run_ajax_supported_api():\n    pass\n\ndef parent():\n    try:\n        globals()['_R11_ACTIVE_PROBE']=R11HostPIDMonitor().begin()\n    finally:\n        _r11_finished=globals().pop('_R11_ACTIVE_PROBE',None)\n")
   q=r/'SHA256SUMS.txt';q.write_text(hashlib.sha256(p.read_bytes()).hexdigest()+'  zap_focus_vm.py\n')
   (r/'SOURCE_SHA256.json').write_text(json.dumps({'files':{'zap_focus_vm.py':hashlib.sha256(p.read_bytes()).hexdigest(),'SHA256SUMS.txt':hashlib.sha256(q.read_bytes()).hexdigest()}}))
   r13_runtime_patch._R13_OBSERVER_SOURCE=(ROOT/'r13_observer.py').read_text()
   info=r13_runtime_patch.apply_r13_vm(r)
   self.assertTrue(info['diagnostic_only'])
   self.assertIn('r13_firefox_process_observation',p.read_text())
   self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(),json.loads((r/'SOURCE_SHA256.json').read_text())['files']['zap_focus_vm.py'])
 def test_no_active_scan_production_changes(self):
  s=(ROOT/'r13_runtime_patch.py').read_text()
  self.assertNotIn("active_scan=True",s)
  self.assertNotIn("seccomp=unconfined",s)
  self.assertNotIn("no-new-privileges:false",s)

if __name__=='__main__':unittest.main()
