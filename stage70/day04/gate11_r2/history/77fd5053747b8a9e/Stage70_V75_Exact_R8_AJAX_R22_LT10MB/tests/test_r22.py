"""R22 strict regressions — never SSH or scan; only immutable nested evidence."""
from __future__ import annotations
import hashlib,io,importlib.util,json,os,shutil,subprocess,sys,tempfile,unittest,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import r22_driver as d
import r22_evidence as e
import r22_hook as h

class EvidenceTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.bundle,cls.trace=e.restore_original_r8(ROOT.parent/d.QA)
  cls.aud=(ROOT.parent/d.AUDITOR)
 def test_exact_filename(self):self.assertEqual(e.R8_FILENAME,'EVIDENCE(20261127-145844).zip')
 def test_exact_sha(self):self.assertEqual(e.sha(self.bundle),e.PIN_R8)
 def test_pinned_sha_literal(self):self.assertEqual(e.PIN_R8,'914bf0d866ce907a22a13c78d496e526fcb8cb30b4e704d82fee955b8e639687')
 def test_qa_layers(self):self.assertEqual(len(self.trace),9)
 def test_qa_member_r12(self):self.assertEqual(self.trace[-1]['qa'],'R12_QA_AND_EVIDENCE_IMMUTABLE.zip')
 def test_qa_member_r20(self):self.assertEqual(self.trace[0]['qa'],'R20_QA_AND_EVIDENCE_IMMUTABLE.zip')
 def test_qa_sha_unique(self):self.assertEqual(len(set(x['sha256'] for x in self.trace)),9)
 def test_r8_standalone_bytes(self):self.assertEqual(self.bundle,(ROOT.parent/e.R8_FILENAME).read_bytes())
 def test_original_auditor_sha(self):self.assertEqual(e.sha_file(self.aud),e.PIN_R8_AUDITOR)
 def test_r8_auditor_exact_type(self):self.assertNotIn('R22',self.aud.read_text())
 def test_r8_audit(self):
  with tempfile.TemporaryDirectory() as td:
   proof=e.original_r8_audit(self.bundle,self.aud,Path(td))
   self.assertEqual(proof['result'],'BLOCKED_EXIT_4')
   self.assertEqual(proof['ajax'],'NOT_RUN')
   self.assertEqual(proof['budget'],256)
   self.assertEqual(proof['zip_sha256_sidecars_verified'],28)
 def test_r8_bad_bytes_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   with self.assertRaisesRegex(ValueError,'R8_EVIDENCE_HASH_REFUSED'):
    e.original_r8_audit(self.bundle+b'a',self.aud,Path(td))
 def test_r8_original_auditor_modified_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'r8_bad.py';p.write_bytes(self.aud.read_bytes()+b'\n# tainted')
   with self.assertRaisesRegex(ValueError,'R8_AUDITOR_SOURCE_HASH_REFUSED'):
    e.original_r8_audit(self.bundle,p,Path(td))
 def test_r8_symlink_auditor_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'audit.py';p.symlink_to(self.aud)
   with self.assertRaisesRegex(ValueError,'R8_AUDITOR_SOURCE_HASH_REFUSED'):
    e.original_r8_audit(self.bundle,p,Path(td))
 def test_duplicate_destination_refused(self):
  with tempfile.TemporaryDirectory() as td:
   (Path(td)/e.R8_FILENAME).write_bytes(b'')
   with self.assertRaisesRegex(ValueError,'R8_DESTINATION_EXISTS'):
    e.original_r8_audit(self.bundle,self.aud,Path(td))
 def test_bad_qa_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   q=Path(td)/'bad.zip';q.write_bytes(b'bad')
   with self.assertRaises(zipfile.BadZipFile):e.restore_original_r8(q)
 def test_symlink_qa_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   q=Path(td)/'bad.zip';q.symlink_to(ROOT.parent/d.QA)
   with self.assertRaisesRegex(ValueError,'MISSING_EXACT_R21_QA'):e.restore_original_r8(q)
 def test_absent_qa_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   with self.assertRaisesRegex(ValueError,'MISSING_EXACT_R21_QA'):e.restore_original_r8(Path(td)/'notfound.zip')
 def test_qa_missing_chain_member_refused(self):
  with tempfile.TemporaryDirectory() as td:
   q=Path(td)/'bad.zip'
   with zipfile.ZipFile(q,'w') as z:z.writestr('abc','123')
   with self.assertRaisesRegex(ValueError,'HISTORIC_QA_CHAIN_MEMBER_MISSING'):e.restore_original_r8(q)
 def test_zip_duplicate_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   q=Path(td)/'duplicate.zip'
   import warnings
   with warnings.catch_warnings():
    warnings.simplefilter('ignore',UserWarning)
    with zipfile.ZipFile(q,'w') as z:z.writestr('a','1');z.writestr('a','2')
   with zipfile.ZipFile(q) as z:
    with self.assertRaisesRegex(ValueError,'DUPLICATE_OR_CRC'):e.checked(z)

class ManifestTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):cls.man,cls.trace=d.integrity()
 def test_manifest(self):self.assertEqual(self.man['schema'],'stage70-r22-exact-r8-evidence-forwarding-v1')
 def test_manual(self):self.assertEqual(self.man['manual_consent'],d.MANUAL)
 def test_manual_length(self):self.assertEqual(len(d.MANUAL),7)
 def test_budget(self):self.assertEqual(self.man['budgets'],[256,384])
 def test_unchanged_source(self):self.assertEqual(self.man['r21_exact_sha256'],d.PIN_R21)
 def test_unchanged_qa(self):self.assertEqual(self.man['r21_qa_sha256'],d.PIN_R21_QA)
 def test_no_active_scan(self):self.assertFalse(self.man['active_scan'])
 def test_stage70_no_go(self):self.assertEqual(self.man['stage70'],'BLOCKED/NO-GO')
 def test_prod_no_go(self):self.assertEqual(self.man['production'],'BLOCKED/NO-GO')
 def test_day04_not_run(self):self.assertEqual(self.man['day04'],'NOT_RUN')
 def test_stage71_not_opened(self):self.assertEqual(self.man['stage71'],'NOT_OPENED')
 def test_new_ubuntu_not_run(self):self.assertEqual(self.man['new_ubuntu_e2e'],'NOT_RUN')
 def test_r8_original_gate(self):self.assertEqual(self.man['original_r8_audit'],'MANDATORY_UNCHANGED')
 def test_r21_byte_exact(self):self.assertEqual(e.sha_file(ROOT/'r21_exact.zip'),d.PIN_R21)
 def test_qa_byte_exact(self):self.assertEqual(e.sha_file(ROOT.parent/d.QA),d.PIN_R21_QA)
 def test_source_pins(self):
  for n,s in self.man['files'].items():self.assertEqual(e.sha_file(ROOT/n),s)
 def test_terminals(self):self.assertEqual(set(self.man['terminals']),set(d.TERMINALS))
 def test_terminal_1(self):self.assertIn('R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE',(ROOT.parent/d.TERMINALS[0]).read_text())
 def test_terminal_2(self):self.assertIn('FileNotFoundError',(ROOT.parent/d.TERMINALS[1]).read_text())
 def test_qa_zip_crc(self):
  with zipfile.ZipFile(ROOT.parent/d.QA) as z:self.assertTrue(e.checked(z))
 def test_r21_zip_crc(self):
  with zipfile.ZipFile(ROOT/d.PARENT) as z:self.assertTrue(e.checked(z))
 def test_audit_semantics(self):
  a=d.audit();self.assertEqual(a['new_remote_quiescence'],'UNVERIFIED')
  self.assertEqual(a['matrix'],'BLOCKED_INCOMPLETE')
  self.assertEqual(a['r10_original_callsite'],'m.run_inner(mode) WITHOUT r8_evidence')
 def test_source_does_not_send_yes(self):
  src=(ROOT/'r22_driver.py').read_text()+(ROOT/'r22_hook.py').read_text()
  self.assertNotIn('communicate(input=',src)
  self.assertNotIn('os.system(',src)
  self.assertNotIn('ssh ',src)
 def test_py_hook_scope(self):self.assertEqual(h.NAME,'r10_verified_r9_launcher')
 def test_py_hook_sha(self):self.assertEqual(len(h.EXPECTED_R9_LAUNCHER),64)
 def test_py_hook_r8(self):self.assertEqual(h.EXPECTED_R8,e.PIN_R8)
 def test_no_automatic_yes_sitecustomize(self):self.assertEqual((ROOT/'r22_sitecustomize.py').read_text().strip().splitlines()[-1],'install()')

class HookTests(unittest.TestCase):
 def test_hook_scoped_import_and_negative(self):
  # Import exact original R9 launcher into a PRIVATE local sandbox. Never call remote.
  original=ROOT.parent/'UPSTREAM_READONLY_R9'
  with tempfile.TemporaryDirectory() as td:
   q=Path(td)
   for name in ('r9_launcher.py','r9_inner_patch.py','r9_runtime_patch.py'):
    (q/name).write_bytes((original/name).read_bytes())
   old_spec=importlib.util.spec_from_file_location
   try:
    h._installed=False;h.install()
    sys.path.insert(0,str(q))
    spec=importlib.util.spec_from_file_location(h.NAME,q/'r9_launcher.py')
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    self.assertTrue(mod.run_inner._r22_verified_forwarding)
    self.assertEqual(mod.PIN_R8,'702b3720f614ee5781ddb6de8a25eb3b2c674497b68b13be701a321fc814b5dc')
    old_env=os.environ.pop('R22_VERIFIED_R8_EVIDENCE',None)
    try:
     with self.assertRaisesRegex(ValueError,'R8_EVIDENCE_PATH_MISSING'):mod.run_inner('remote-audit')
    finally:
     if old_env is not None:os.environ['R22_VERIFIED_R8_EVIDENCE']=old_env
   finally:
    importlib.util.spec_from_file_location=old_spec;h._installed=False
    sys.path.remove(str(q));sys.modules.pop('r9_inner_patch',None);sys.modules.pop('r9_runtime_patch',None)
 def test_hook_does_not_generate_yes(self):self.assertNotIn('"YES"',(ROOT/'r22_hook.py').read_text())
 def test_hook_no_network(self):self.assertNotIn('subprocess.',(ROOT/'r22_hook.py').read_text())
 def test_hook_no_remote_api(self):self.assertNotIn('requests.',(ROOT/'r22_hook.py').read_text())
 def test_hook_rejects_bad_r9_sha(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'r9_launcher.py';p.write_text('not original')
   old_spec=importlib.util.spec_from_file_location
   try:
    h._installed=False;h.install()
    with self.assertRaisesRegex(ValueError,'SOURCE_PIN_REFUSED'):
     importlib.util.spec_from_file_location(h.NAME,p)
   finally:importlib.util.spec_from_file_location=old_spec;h._installed=False

class StartupHookAdmissionTests(unittest.TestCase):
 def test_no_hook_no_remote_admission(self):
  # This is intentionally a controlled negative, not an actual lab invocation.
  from unittest.mock import patch
  fake=subprocess.CompletedProcess(['python','-c','...'],4,'','NOT_INSTALLED')
  with patch.object(d.subprocess,'run',return_value=fake) as run:
   with self.assertRaisesRegex(ValueError,'STARTUP_HOOK_NOT_VERIFIED_NO_SSH'):
    d.verify_remote_startup_hook({'PYTHONPATH':'/no/hook'},ROOT.parent/'UPSTREAM_READONLY_R9/r9_launcher.py')
   self.assertEqual(run.call_count,1)
 def test_verified_startup_marker_unit_only(self):
  from unittest.mock import patch
  fake=subprocess.CompletedProcess(['python','-c','...'],0,'R22_STARTUP_HOOK_AND_PINNED_R9_R8_PROBE_PASS\n','')
  with patch.object(d.subprocess,'run',return_value=fake):
   self.assertTrue(d.verify_remote_startup_hook({},ROOT.parent/'UPSTREAM_READONLY_R9/r9_launcher.py'))
 def test_r22_does_not_replace_original_r8_auditor(self):
  original=(ROOT.parent/'r8_evidence_audit_original.py').read_bytes()
  self.assertEqual(hashlib.sha256(original).hexdigest(),e.PIN_R8_AUDITOR)
 def test_original_r10_callsite_exact(self):
  self.assertEqual(d.audit()['r10_original_callsite'],'m.run_inner(mode) WITHOUT r8_evidence')
  self.assertEqual(e.sha_file(ROOT.parent/'UPSTREAM_READONLY_R9/r9_launcher.py'),h.EXPECTED_R9_LAUNCHER)

class ModesTests(unittest.TestCase):
 def test_integrity_in_process(self):self.assertEqual(d.main(['--mode','integrity']),0)
 def test_audit_in_process(self):self.assertEqual(d.main(['--mode','r8-preflight']),0)
 def test_verify_trial_requires_files(self):
  with self.assertRaisesRegex(ValueError,'EXPLICIT_REAL_TRIAL_FILES_REQUIRED'):d.main(['--mode','verify-trial'])
 def test_remote_requires_real_tty_no_ssh(self):
  if os.isatty(0) and os.isatty(1):self.skipTest('live operator tty')
  with self.assertRaisesRegex(ValueError,'REAL_HUMAN_TTY_REQUIRED'):
   d.run_parent('remote-audit')
 def test_paired_requires_real_tty_no_ssh(self):
  if os.isatty(0) and os.isatty(1):self.skipTest('live operator tty')
  with self.assertRaisesRegex(ValueError,'REAL_HUMAN_TTY_REQUIRED'):
   d.run_parent('paired-diagnostic')


class ExtractedR8CollisionTests(unittest.TestCase):
 def test_exact_r21_qa_missing_root_r8_then_original_auditor_restores(self):
  # The R21 QA is not the R22 QA. Its root has no R8 member today.
  with tempfile.TemporaryDirectory() as td:
   staged=Path(td)
   d.extract(ROOT/'r21_exact.zip',staged)
   d.extract(ROOT.parent/d.QA,staged)
   dst=staged/d.R8_FILENAME
   self.assertFalse(dst.exists())
   proof=e.original_r8_audit((ROOT.parent/d.R8_FILENAME).read_bytes(),ROOT.parent/d.AUDITOR,staged)
   self.assertEqual(proof['result'],'BLOCKED_EXIT_4')
   self.assertEqual(e.sha_file(dst),e.PIN_R8)
 def test_existing_verified_r8_uses_separate_original_audit_directory(self):
  with tempfile.TemporaryDirectory() as td:
   staged=Path(td)
   original=(ROOT.parent/d.R8_FILENAME).read_bytes()
   existing=staged/d.R8_FILENAME;existing.write_bytes(original)
   with self.assertRaisesRegex(ValueError,'DESTINATION_EXISTS'):
    e.original_r8_audit(original,ROOT.parent/d.AUDITOR,staged)
   scratch=staged/'auditor-only';scratch.mkdir(mode=0o700)
   proof=e.original_r8_audit(original,ROOT.parent/d.AUDITOR,scratch)
   self.assertEqual(proof['result'],'BLOCKED_EXIT_4')
   self.assertEqual(existing.read_bytes(),original)
 def test_runner_remote_preflight_survives_immutable_r21_qa(self):
  from unittest.mock import patch,MagicMock
  if os.environ.get('R22_VERIFIED_R8_EVIDENCE') or os.environ.get('R22_HOOK_ACTIVE'):
   self.skipTest('R22 environment already set')
  child=MagicMock();child.wait.return_value=4
  cm=MagicMock();cm.__enter__.return_value=child;cm.__exit__.return_value=False
  with patch.object(d.os,'isatty',return_value=True),\
       patch.object(d,'verify_remote_startup_hook',return_value=True) as probe,\
       patch.object(d.subprocess,'Popen',return_value=cm) as child_spawn:
   self.assertEqual(d.run_parent('remote-audit'),4)
   self.assertEqual(probe.call_count,1)
   self.assertEqual(child_spawn.call_count,1)
   self.assertTrue(child_spawn.call_args.kwargs['env']['R22_VERIFIED_R8_EVIDENCE'].endswith(d.R8_FILENAME))

if __name__=='__main__':unittest.main()
